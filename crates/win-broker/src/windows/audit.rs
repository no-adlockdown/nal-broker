use super::wide;
use anyhow::{ensure, Context, Result};
use common_proto::Event;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};
use uuid::Uuid;
use win_ipc::Frame;
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

const MAX_PENDING: usize = 20_000;

#[derive(Debug, Serialize, Deserialize)]
pub struct Record {
    pub event: Event,
    pub request_id: Option<Uuid>,
    pub client_pid: Option<u32>,
    pub session_id: Option<u32>,
    pub process_pid: Option<u32>,
    pub policy_version: Option<u64>,
    pub reason: String,
}

#[derive(Serialize, Deserialize)]
struct Batch {
    id: String,
    sequences: Vec<u64>,
}

#[derive(Serialize)]
pub struct Events {
    pub events: Vec<Event>,
    pub batch_id: String,
}

pub struct Audit {
    root: PathBuf,
    pending: std::collections::BTreeSet<u64>,
    highest: u64,
    batch: Option<Batch>,
    notices: std::collections::VecDeque<(String, String, u32, crate::wire::v2::UserBlockNotice)>,
}

impl Audit {
    pub fn load(root: PathBuf) -> Result<Self> {
        let pending = fs::read_dir(&root)?
            .filter_map(|entry| {
                let path = match entry {
                    Ok(entry) => entry.path(),
                    Err(error) => return Some(Err(error.into())),
                };
                path.file_stem()?.to_str()?.parse::<u64>().ok().map(Ok)
            })
            .collect::<Result<std::collections::BTreeSet<_>>>()?;
        let highest = read_optional::<u64>(&root.join("sequence.json"))?
            .unwrap_or_default()
            .max(pending.last().copied().unwrap_or_default());
        let mut audit = Self {
            highest,
            pending,
            batch: read_optional(&root.join("batch.json"))?,
            root,
            notices: Default::default(),
        };
        // A crash during ACK can leave a partially removed batch. Preserve its ID
        // so the agent's existing receipt continues to deduplicate the retry.
        if audit.batch.as_ref().is_some_and(|batch| {
            batch
                .sequences
                .iter()
                .all(|seq| !audit.pending.contains(seq))
        }) {
            audit.remove_batch()?;
        }
        Ok(audit)
    }

    pub fn record(&mut self, mut record: Record) -> Result<()> {
        ensure!(self.pending.len() < MAX_PENDING, "audit spool is full");
        let now: u64 = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)?
            .as_micros()
            .try_into()?;
        self.highest = now.max(
            self.highest
                .checked_add(1)
                .context("audit sequence exhausted")?,
        );
        record.event.sequence = self.highest;
        let sequence = self.highest;
        atomic_json(&self.root.join("sequence.json"), &sequence)?;
        atomic_json(&self.event_path(sequence), &record)?;
        self.pending.insert(sequence);
        Ok(())
    }

    pub fn notice(&mut self, peer: &win_ipc::PipePeer, path: &str) -> Result<()> {
        let Some(logon) = peer.identity.logon_sid() else {
            return Ok(());
        };
        if self.notices.len() >= 128 {
            self.notices.pop_front();
        }
        self.notices.push_back((
            peer.identity.user.to_string(),
            logon.to_string(),
            peer.identity.session_id,
            crate::wire::v2::UserBlockNotice {
                timestamp: crate::unix_seconds()?,
                event_id: 1001,
                path: path.chars().take(256).collect(),
                ..Default::default()
            },
        ));
        Ok(())
    }

    pub fn notices(&self, peer: &win_ipc::PipePeer) -> Vec<crate::wire::v2::UserBlockNotice> {
        self.notices
            .iter()
            .rev()
            .filter(|(sid, logon, session, _)| {
                sid == peer.identity.user.as_str()
                    && *session == peer.identity.session_id
                    && peer
                        .identity
                        .logon_sid()
                        .is_some_and(|actual| actual.as_str() == logon)
            })
            .take(8)
            .map(|(_, _, _, notice)| notice.clone())
            .collect()
    }

    pub fn events(&mut self) -> Result<Frame> {
        if let Some(batch) = &self.batch {
            let events = batch
                .sequences
                .iter()
                .filter(|seq| self.pending.contains(seq))
                .map(|seq| self.read_event(*seq))
                .collect::<Result<Vec<_>>>()?;
            return Frame::json(&Events {
                events,
                batch_id: batch.id.clone(),
            })
            .map_err(Into::into);
        }
        let mut batch = Batch {
            id: Uuid::new_v4().to_string(),
            sequences: Vec::new(),
        };
        let mut events = Events {
            batch_id: String::new(),
            events: Vec::new(),
        };
        let mut frame = Frame::json(&events)?;
        events.batch_id.clone_from(&batch.id);
        for seq in self.pending.iter().take(32) {
            events.events.push(self.read_event(*seq)?);
            match Frame::json(&events) {
                Ok(candidate) => {
                    batch.sequences.push(*seq);
                    frame = candidate;
                }
                Err(win_ipc::FrameError::Oversize(_)) if !batch.sequences.is_empty() => break,
                Err(error) => return Err(error.into()),
            }
        }
        if !batch.sequences.is_empty() {
            atomic_json(&self.root.join("batch.json"), &batch)?;
            self.batch = Some(batch);
        }
        Ok(frame)
    }

    pub fn ack(&mut self, id: &str) -> Result<()> {
        if let Some(batch) = self.batch.as_ref().filter(|batch| batch.id == id) {
            for seq in &batch.sequences {
                match fs::remove_file(self.event_path(*seq)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                self.pending.remove(seq);
            }
            self.remove_batch()?;
        }
        Ok(())
    }

    fn remove_batch(&mut self) -> Result<()> {
        fs::remove_file(self.root.join("batch.json"))?;
        self.batch = None;
        Ok(())
    }

    fn event_path(&self, sequence: u64) -> PathBuf {
        self.root.join(format!("{sequence}.json"))
    }

    fn read_event(&self, sequence: u64) -> Result<Event> {
        let record: Record = read(&self.event_path(sequence))?;
        Ok(record.event)
    }
}

fn open_state(path: &Path) -> Result<File> {
    use std::os::windows::fs::MetadataExt;
    let info = fs::symlink_metadata(path)?;
    ensure!(
        info.is_file() && info.file_attributes() & 0x400 == 0,
        "invalid broker state file"
    );
    Ok(File::open(path)?)
}

pub fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    Ok(serde_json::from_reader(std::io::BufReader::new(
        open_state(path)?,
    ))?)
}

pub fn read_optional<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match read(path) {
        Ok(value) => Ok(Some(value)),
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let temp = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| {
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        serde_json::to_writer(&mut output, value)?;
        output.flush()?;
        output.sync_all()?;
        drop(output);
        super::check(unsafe {
            MoveFileExW(
                wide(temp.to_str().context("invalid temporary path")?).as_ptr(),
                wide(path.to_str().context("invalid state path")?).as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
