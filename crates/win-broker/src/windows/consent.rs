use super::{check, files::PrivateDir, launch, token, Handle};
use crate::wire::{
    v2::{ConsentSubmission, FileEvidence},
    ConsentPrompt,
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    ffi::OsString,
    os::windows::io::{AsRawHandle, OwnedHandle},
    path::Path,
    sync::{mpsc, Mutex},
    time::{Duration, Instant},
};
use win_common::{launch_high_integrity_consent, ConsentLaunch};
use win_ipc::PipePeer;
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE, WAIT_TIMEOUT},
    System::Threading::{GetProcessId, GetProcessTimes, WaitForSingleObject},
};

const TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Default)]
pub struct Consents(Mutex<HashMap<[u8; 32], Pending>>);

struct Pending {
    process: OwnedHandle,
    _prompt_dir: PrivateDir,
    pid: u32,
    creation: u64,
    sid: String,
    session: u32,
    logon_sid: String,
    digest: [u8; 32],
    justification: bool,
    terminate_on_drop: bool,
    deadline: Instant,
    reply: mpsc::SyncSender<Option<String>>,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.terminate_on_drop {
            unsafe {
                windows_sys::Win32::System::Threading::TerminateProcess(
                    self.process.as_raw_handle(),
                    1,
                )
            };
        }
    }
}

impl Consents {
    pub fn request(
        &self,
        image: &Path,
        work: &Path,
        peer: &PipePeer,
        evidence: &FileEvidence,
        argv: &[String],
        digest: [u8; 32],
        justification: bool,
    ) -> Result<String> {
        let logon = peer
            .identity
            .logon_sid()
            .context("caller logon SID missing")?;
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow::anyhow!("random generation failed: {error}"))?;
        let (send, receive) = mpsc::sync_channel(1);
        {
            let mut pending = self
                .0
                .lock()
                .map_err(|_| anyhow::anyhow!("consent registry unavailable"))?;
            ensure!(pending.len() < 4, "too many pending consent dialogs");
            ensure!(!pending.contains_key(&nonce), "duplicate consent nonce");
            let parent = image
                .parent()
                .context("missing tray installation directory")?;
            let windows = launch::windows_path()?;
            let prompt_dir = PrivateDir::create(work)?;
            prompt_dir.grant(logon.as_str(), "FRFX")?;
            let prompt_path = prompt_dir.0.join("consent.json");
            let mut prompt = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&prompt_path)?;
            serde_json::to_writer(
                &mut prompt,
                &ConsentPrompt {
                    path: evidence.final_path.clone(),
                    sha256: hex::encode(&evidence.file_sha256),
                    signer: evidence.signer_cn.clone(),
                    args: argv.to_vec(),
                    justification,
                },
            )?;
            drop(prompt);
            let args: [OsString; 4] = [
                "--consent-dialog".into(),
                hex::encode(nonce).into(),
                hex::encode(digest).into(),
                prompt_path.into_os_string(),
            ];
            // Only SYSTEM may change the UI process or thread security descriptors.
            let sddl = "O:SYD:P(A;;GA;;;SY)S:(ML;;NW;;;HI)";
            let process = launch_high_integrity_consent(
                &peer.token,
                &ConsentLaunch {
                    image,
                    args: &args,
                    directory: parent,
                    environment: &[
                        ("SystemRoot".into(), windows.clone().into()),
                        ("WINDIR".into(), windows.into()),
                    ],
                    process_sddl: sddl,
                    thread_sddl: sddl,
                },
            )?;
            let handle = process.as_raw_handle();
            let pid = unsafe { GetProcessId(handle) };
            let creation = process_creation(handle).and_then(|creation| {
                token::require_high_integrity(handle)?;
                Ok(creation)
            });
            if creation.is_err() {
                unsafe { windows_sys::Win32::System::Threading::TerminateProcess(handle, 1) };
            }
            let creation = creation?;
            pending.insert(
                nonce,
                Pending {
                    process,
                    _prompt_dir: prompt_dir,
                    pid,
                    creation,
                    sid: peer.identity.user.to_string(),
                    session: peer.identity.session_id,
                    logon_sid: logon.to_string(),
                    digest,
                    justification,
                    terminate_on_drop: true,
                    deadline: Instant::now() + TIMEOUT,
                    reply: send,
                },
            );
        }
        let result = receive.recv_timeout(TIMEOUT);
        let mut pending = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("consent registry unavailable"))?;
        if result.is_err() {
            pending.remove(&nonce);
        }
        result
            .ok()
            .flatten()
            .context("consent was cancelled or expired")
    }

    pub fn reply(
        &self,
        peer: &PipePeer,
        request_digest: &str,
        submission: &ConsentSubmission,
    ) -> Result<()> {
        let nonce: [u8; 32] = submission.nonce.as_slice().try_into()?;
        let digest = hex::decode(request_digest)?;
        let mut pending = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("consent registry unavailable"))?;
        let entry = pending
            .get(&nonce)
            .context("unknown or consumed consent nonce")?;
        let process = entry.process.as_raw_handle();
        ensure!(
            entry.deadline > Instant::now()
                && entry.pid == peer.pid()
                && entry.creation == peer.creation_time()
                && entry.sid == peer.identity.user.as_str()
                && entry.session == peer.identity.session_id
                && peer
                    .identity
                    .logon_sid()
                    .is_some_and(|sid| sid.as_str() == entry.logon_sid)
                && digest == entry.digest
                && unsafe { WaitForSingleObject(process, 0) } == WAIT_TIMEOUT,
            "consent response process or request did not match"
        );
        token::require_high_integrity(process)?;
        let reason = submission.justification.trim();
        ensure!(
            reason.chars().count() <= 500 && !reason.chars().any(char::is_control),
            "invalid justification"
        );
        ensure!(
            !submission.approved || !entry.justification || !reason.is_empty(),
            "justification is required"
        );
        let mut entry = pending.remove(&nonce).context("consent already consumed")?;
        entry.terminate_on_drop = false;
        entry
            .reply
            .send(submission.approved.then(|| reason.to_owned()))
            .map_err(|_| anyhow::anyhow!("consent request is no longer waiting"))
    }
}

pub fn process_creation(process: HANDLE) -> Result<u64> {
    let (mut create, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    check(unsafe { GetProcessTimes(process, &mut create, &mut exit, &mut kernel, &mut user) })?;
    Ok((u64::from(create.dwHighDateTime) << 32) | u64::from(create.dwLowDateTime))
}

pub fn peer_process(peer: &PipePeer) -> Result<Handle> {
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let process =
        Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, peer.pid()) })?;
    ensure!(
        process_creation(process.0)? == peer.creation_time(),
        "caller process changed"
    );
    Ok(process)
}
