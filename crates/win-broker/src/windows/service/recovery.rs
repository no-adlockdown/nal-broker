use super::App;
use crate::windows::{check, wide, Handle};
use crate::Action;
use anyhow::{Context, Result};
use std::{
    collections::HashMap,
    path::Path,
    ptr::{null, null_mut},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, task};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_TIMEOUT},
    System::{
        Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock},
        RemoteDesktop::{
            WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken, WTS_SESSION_INFOW,
        },
        Threading::{
            CreateProcessAsUserW, WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT,
            PROCESS_INFORMATION, STARTUPINFOW,
        },
    },
};

pub async fn supervise(app: Arc<App>, mut stop: watch::Receiver<bool>) -> Result<()> {
    let mut trays = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(15));
    loop {
        tokio::select! {
            _ = tick.tick() => {},
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { return Ok(()); }
            }
        }
        let app = app.clone();
        trays = task::spawn_blocking(move || {
            match win_common::start_peer_if_stopped("NalAgent") {
                Ok(true) => {
                    let _ = app.record(
                        None,
                        None,
                        None,
                        None,
                        1006,
                        Action::Allow,
                        None,
                        None,
                        "restarted stopped NalAgent through SCM",
                    );
                }
                Err(error) => eprintln!("NAL agent watchdog: {error}"),
                Ok(false) => {}
            }
            if app.tray_image.is_file() {
                if let Err(error) = restart_trays(&app.tray_image, &mut trays) {
                    eprintln!("NAL tray watchdog: {error:#}");
                }
            }
            trays
        })
        .await?;
    }
}

fn restart_trays(image: &Path, trays: &mut HashMap<u32, Handle>) -> Result<()> {
    let mut sessions: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0;
    check(unsafe { WTSEnumerateSessionsW(null_mut(), 0, 1, &mut sessions, &mut count) })?;
    struct Sessions(*mut WTS_SESSION_INFOW);
    impl Drop for Sessions {
        fn drop(&mut self) {
            unsafe { WTSFreeMemory(self.0.cast()) };
        }
    }
    let _sessions = Sessions(sessions);
    if count == 0 {
        return Ok(());
    }
    let sessions = unsafe { std::slice::from_raw_parts(sessions, count as usize) };
    trays.retain(|_, handle| unsafe { WaitForSingleObject(handle.0, 0) == WAIT_TIMEOUT });
    for session in sessions
        .iter()
        .filter(|session| session.State == WTSActive && session.SessionId != 0)
    {
        if let std::collections::hash_map::Entry::Vacant(entry) = trays.entry(session.SessionId) {
            match start_tray(image, session.SessionId) {
                Ok(process) => {
                    entry.insert(process);
                }
                Err(error) => eprintln!("NAL tray session {}: {error:#}", session.SessionId),
            }
        }
    }
    Ok(())
}

fn start_tray(image: &Path, session: u32) -> Result<Handle> {
    let mut token: HANDLE = null_mut();
    check(unsafe { WTSQueryUserToken(session, &mut token) })?;
    let token = Handle::new(token)?;
    let mut environment = null_mut();
    check(unsafe { CreateEnvironmentBlock(&mut environment, token.0, 0) })?;
    struct Environment(*mut std::ffi::c_void);
    impl Drop for Environment {
        fn drop(&mut self) {
            unsafe { DestroyEnvironmentBlock(self.0) };
        }
    }
    let environment = Environment(environment);
    let path = image.to_str().context("invalid tray path")?;
    let app = wide(path);
    let mut command = wide(&format!("\"{path}\""));
    let directory = wide(
        image
            .parent()
            .and_then(Path::to_str)
            .context("invalid tray directory")?,
    );
    let mut desktop = wide("winsta0\\default");
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        lpDesktop: desktop.as_mut_ptr(),
        ..Default::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    check(unsafe {
        CreateProcessAsUserW(
            token.0,
            app.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_UNICODE_ENVIRONMENT,
            environment.0,
            directory.as_ptr(),
            &startup,
            &mut process,
        )
    })?;
    drop(Handle::new(process.hThread)?);
    Handle::new(process.hProcess)
}
