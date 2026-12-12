mod m2_service;
mod recovery;

use super::{
    audit::{self, Audit, Record},
    files::Inspected,
    launch,
};
use crate::wire::{BrokerRequest, BrokerResponse};
use crate::{
    evaluate, unix_seconds, Action, Caller, FileFacts, Operation, PolicyCache, PolicyTrust,
    Request, Response, SCHEMA_VERSION,
};
use anyhow::{ensure, Context, Result};
use common_proto::Event;
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use std::{
    collections::{HashMap, VecDeque},
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};
use tokio::{
    sync::{watch, Semaphore},
    task,
};
use uuid::Uuid;
use win_common::AccessToken;
use win_ipc::{Frame, PipeListener, PipePeer, PipeRequest};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const SERVICE: &str = "NalBroker";
const DEADLINE: Duration = Duration::from_secs(2);
const USER_RATE: usize = 12;
const RATE_WINDOW: Duration = Duration::from_secs(60);
const REPLAY_WINDOW: Duration = Duration::from_secs(600);
const MAX_SESSIONS: usize = 1024;
const MAX_REPLAYS: usize = 32_768;

define_windows_service!(service_main, run_service);

pub fn dispatch() -> Result<()> {
    service_dispatcher::start(SERVICE, service_main)?;
    Ok(())
}

fn run_service(_: Vec<OsString>) {
    let (stop, watcher) = watch::channel(false);
    let Ok(status) = service_control_handler::register(SERVICE, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = stop.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let set_status = |current_state, controls_accepted, exit_code, wait_hint| {
        status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted,
            exit_code,
            checkpoint: u32::from(matches!(
                current_state,
                ServiceState::StartPending | ServiceState::StopPending
            )),
            wait_hint,
            process_id: None,
        })
    };
    let result = (|| -> Result<()> {
        set_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            Duration::from_secs(15),
        )?;
        let app = Arc::new(App::load()?);
        win_common::configure_service_recovery(SERVICE)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(12)
            .enable_all()
            .build()?;
        let result = rt.block_on(async {
            let user = PipeListener::bind_broker()?;
            let agent = PipeListener::bind_internal(&app.agent_image)?;
            let agent_v2 = PipeListener::bind_internal_v2(&app.agent_image)?;
            set_status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                ServiceExitCode::Win32(0),
                Duration::ZERO,
            )?;
            tokio::try_join!(
                accept(user, app.clone(), watcher.clone(), Endpoint::User),
                accept(agent, app.clone(), watcher.clone(), Endpoint::InternalV1),
                accept(agent_v2, app.clone(), watcher.clone(), Endpoint::InternalV2),
                recovery::supervise(app, watcher)
            )?;
            Ok(())
        });
        set_status(
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            Duration::from_secs(2),
        )?;
        rt.shutdown_timeout(Duration::from_secs(1));
        result
    })();
    let code = match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("NAL broker service: {error:#}");
            1
        }
    };
    let _ = set_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(code),
        Duration::ZERO,
    );
}

#[derive(Clone, Copy)]
enum Endpoint {
    User,
    InternalV1,
    InternalV2,
}

async fn accept(
    mut listener: PipeListener,
    app: Arc<App>,
    mut stop: watch::Receiver<bool>,
    endpoint: Endpoint,
) -> Result<()> {
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let pending = tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() { return Ok(()); }
                continue;
            }
            incoming = listener.accept(DEADLINE) => match incoming {
                Ok(value) => value,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => continue,
                Err(error) => return Err(error.into()),
            }
        };
        let app = app.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let pipe = match pending.receive(DEADLINE).await {
                Ok(pipe) => pipe,
                Err(error) => {
                    let _ = task::spawn_blocking(move || {
                        app.record(
                            None,
                            None,
                            None,
                            None,
                            1005,
                            Action::Deny,
                            None,
                            None,
                            &format!("pipe rejected: {error}"),
                        )
                    })
                    .await;
                    return;
                }
            };
            let result = task::spawn_blocking(move || {
                let reply = match endpoint {
                    Endpoint::InternalV1 => app.internal(&pipe),
                    Endpoint::InternalV2 => app.internal_v2(&pipe),
                    Endpoint::User => app.user(&pipe, &stop),
                };
                (pipe, reply)
            })
            .await;
            match result {
                Ok((pipe, Ok(frame))) => {
                    let _ = pipe.respond(&frame, DEADLINE).await;
                }
                Ok((_, Err(error))) => eprintln!("NAL broker request: {error:#}"),
                Err(error) => eprintln!("NAL broker worker: {error:#}"),
            }
        });
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    host_id: String,
    host_group_id: String,
    root_public_keys_hex: Vec<String>,
    #[serde(default)]
    revoked_key_ids: Vec<String>,
    #[serde(default = "initial_generation")]
    target_generation: u64,
}

fn initial_generation() -> u64 {
    1
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Internal {
    Policy {
        host_id: String,
        envelope_hex: String,
    },
    Ack {
        batch_id: String,
    },
}

struct State {
    cache: PolicyCache,
    generation: u64,
}

struct App {
    config: Config,
    roots: Vec<VerifyingKey>,
    agent_image: PathBuf,
    tray_image: PathBuf,
    ledger: Mutex<super::ledger::Ledger>,
    agent_features: std::sync::atomic::AtomicU32,
    consents: super::consent::Consents,
    cache_file: PathBuf,
    work: PathBuf,
    os_drive: String,
    state: RwLock<State>,
    audit: Mutex<Audit>,
    guard: Mutex<RequestGuard>,
    inspections: Arc<Semaphore>,
    children: Arc<Semaphore>,
}

impl App {
    fn load() -> Result<Self> {
        ensure!(
            AccessToken::current_process()?
                .identity()?
                .user
                .is_local_system(),
            "broker must run as LocalSystem"
        );
        let image = std::env::current_exe()?;
        let install = image.parent().context("missing install directory")?;
        let data = install.join("broker-data");
        let work = data.join("work");
        // The installer provisions an admin-owned local root and fixed leaf
        // directories. Never follow a replaced leaf when loading privileged state.
        for path in [&data, &work, &data.join("audit")] {
            ensure!(
                trusted_directory(path)?,
                "broker directory is missing or is a reparse point"
            );
        }
        let config: Config = audit::read(&data.join("config.json"))?;
        ensure!(
            !config.host_id.is_empty()
                && !config.host_group_id.is_empty()
                && !config.root_public_keys_hex.is_empty(),
            "invalid broker host or policy trust configuration"
        );
        let roots = config
            .root_public_keys_hex
            .iter()
            .map(|value| {
                let bytes = hex::decode(value)?;
                Ok(VerifyingKey::try_from(bytes.as_slice())?)
            })
            .collect::<Result<Vec<_>>>()?;
        let cache_file = data.join("policy-cache.json");
        let state = RwLock::new(State {
            cache: audit::read_optional(&cache_file)?.unwrap_or_default(),
            generation: 0,
        });
        let audit = Mutex::new(Audit::load(data.join("audit"))?);
        let ledger = Mutex::new(super::ledger::Ledger::open(&data, &config.revoked_key_ids)?);
        Ok(Self {
            config,
            roots,
            agent_image: install.join("nal-agent.exe"),
            tray_image: install.join("nal-tray.exe"),
            ledger,
            consents: super::consent::Consents::default(),
            agent_features: Default::default(),
            cache_file,
            work,
            os_drive: launch::os_drive()?,
            state,
            audit,
            guard: Mutex::new(RequestGuard::default()),
            inspections: Arc::new(Semaphore::new(4)),
            children: Arc::new(Semaphore::new(48)),
        })
    }

    fn trust(&self) -> PolicyTrust<'_> {
        PolicyTrust {
            roots: &self.roots,
            revoked: &self.config.revoked_key_ids,
            group: &self.config.host_group_id,
        }
    }

    fn internal(&self, pipe: &PipeRequest) -> Result<Frame> {
        match pipe.frame().decode_json()? {
            Internal::Policy {
                host_id,
                envelope_hex,
            } => {
                let mut state = self
                    .state
                    .write()
                    .map_err(|_| anyhow::anyhow!("policy state unavailable"))?;
                let update = (|| -> Result<()> {
                    ensure!(host_id == self.config.host_id, "agent host ID mismatch");
                    ensure!(
                        self.ledger()?.policy()?.is_none(),
                        "legacy policy disabled by v2 floor"
                    );
                    let next =
                        state
                            .cache
                            .receive(&envelope_hex, &self.trust(), unix_seconds()?)?;
                    if state.cache.envelope_hex != next.envelope_hex {
                        atomic_update(&self.cache_file, &mut state, next)?;
                    }
                    Ok(())
                })();
                if let Err(error) = update {
                    // Preserve the watermark and invalidate the active authorization window
                    // in the same serialized state change that rejected the incoming policy.
                    let persisted = if state.cache.envelope_hex.is_some() {
                        let clear = PolicyCache {
                            highest: state.cache.highest,
                            digest: state.cache.digest,
                            envelope_hex: None,
                        };
                        let persisted = atomic_update(&self.cache_file, &mut state, clear);
                        if persisted.is_err() {
                            state.cache.envelope_hex = None;
                            state.generation = state.generation.wrapping_add(1);
                        }
                        persisted
                    } else {
                        Ok(())
                    };
                    drop(state);
                    let _ = self.record(
                        None,
                        Some(pipe.peer()),
                        None,
                        None,
                        1005,
                        Action::Deny,
                        None,
                        None,
                        &format!("policy sync rejected: {error:#}"),
                    );
                    persisted?;
                } else {
                    drop(state);
                }
                self.audit
                    .lock()
                    .map_err(|_| anyhow::anyhow!("audit state unavailable"))?
                    .events()
            }
            Internal::Ack { batch_id } => {
                ensure!(Uuid::parse_str(&batch_id).is_ok(), "invalid audit batch ID");
                self.audit
                    .lock()
                    .map_err(|_| anyhow::anyhow!("audit state unavailable"))?
                    .ack(&batch_id)?;
                Ok(Frame::json(&serde_json::json!({}))?)
            }
        }
    }

    fn user(self: &Arc<Self>, pipe: &PipeRequest, stop: &watch::Receiver<bool>) -> Result<Frame> {
        let decoded = pipe
            .frame()
            .decode_protobuf::<BrokerRequest>()
            .map_err(anyhow::Error::from);
        let decoded = match decoded {
            Ok(header)
                if (4..=8).contains(&header.operation)
                    || ((1..=3).contains(&header.operation)
                        && self.ledger()?.policy()?.is_some()) =>
            {
                let request = if (1..=3).contains(&header.operation) {
                    crate::wire::v2::BrokerRequest {
                        version: header.version,
                        request_id: header.request_id,
                        operation: header.operation,
                        path: header.path,
                        args: header.args,
                        ..Default::default()
                    }
                } else {
                    pipe.frame()
                        .decode_protobuf::<crate::wire::v2::BrokerRequest>()?
                };
                return self.user_v2(pipe.peer(), request, stop);
            }
            Ok(header) => Request::try_from(header),
            Err(error) => Err(error),
        };
        let request = match decoded {
            Ok(request) => request,
            Err(error) => {
                let _ = self.record(
                    None,
                    Some(pipe.peer()),
                    None,
                    None,
                    1001,
                    Action::Deny,
                    None,
                    None,
                    &error.to_string(),
                );
                return Ok(Frame::protobuf(&BrokerResponse::from(Response {
                    version: SCHEMA_VERSION,
                    request_id: None,
                    action: Action::Deny,
                    rule_id: None,
                    pid: None,
                    reason: "malformed request".into(),
                }))?);
            }
        };
        let mut reply = Response {
            version: SCHEMA_VERSION,
            request_id: Some(request.request_id),
            action: Action::Deny,
            rule_id: None,
            pid: None,
            reason: String::new(),
        };
        let peer = pipe.peer();
        let mut evidence = None;
        let mut policy_version = None;
        let result = self.authorize(
            peer,
            &request,
            &mut reply,
            &mut evidence,
            &mut policy_version,
            stop,
        );
        if let Err(error) = result {
            reply.action = Action::Deny;
            reply.reason = format!("{error:#}").chars().take(512).collect();
        }
        let event = if reply.action == Action::Deny {
            1001
        } else if reply.pid.is_some() {
            1003
        } else {
            1002
        };
        let audit_result = self.record(
            Some(&request),
            Some(peer),
            evidence.as_ref(),
            reply.rule_id.as_deref(),
            event,
            reply.action,
            reply.pid,
            policy_version,
            &reply.reason,
        );
        if reply.pid.is_none() && reply.action != Action::Deny && audit_result.is_err() {
            reply.action = Action::Deny;
            reply.reason = "audit record could not be persisted".into();
        }
        if let Err(error) = audit_result {
            eprintln!("NAL broker audit result: {error:#}");
        }
        Ok(Frame::protobuf(&BrokerResponse::from(reply))?)
    }

    fn authorize(
        self: &Arc<Self>,
        peer: &PipePeer,
        request: &Request,
        reply: &mut Response,
        evidence: &mut Option<FileFacts>,
        policy_version: &mut Option<u64>,
        stop: &watch::Receiver<bool>,
    ) -> Result<()> {
        request.validate()?;
        self.guard
            .lock()
            .map_err(|_| anyhow::anyhow!("request guard unavailable"))?
            .admit(peer, request.request_id)?;
        let _inspect = self
            .inspections
            .clone()
            .try_acquire_owned()
            .context("broker inspection capacity reached")?;
        let (mut bundle, generation) = {
            let state = self
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("policy state unavailable"))?;
            (
                state.cache.bundle(&self.trust(), unix_seconds()?)?,
                state.generation,
            )
        };
        *policy_version = Some(bundle.version);
        // Windows resolves this compiler macro from the trusted native Windows directory.
        if let Some(policy) = &mut bundle.broker_rules {
            use common_proto::matcher::Value;
            for rule in &mut policy.rules {
                if let Some(Value::Path(path)) = rule
                    .matcher
                    .as_mut()
                    .and_then(|matcher| matcher.value.as_mut())
                {
                    if let Some(rest) = path.strip_prefix("%OSDRIVE%") {
                        *path = format!("{}{rest}", self.os_drive);
                    }
                }
            }
        }
        let mut inspected = Inspected::open(&self.work, peer, &request.path)
            .context("executable inspection failed")?;
        *evidence = Some(inspected.facts.clone());
        let caller = Caller {
            sid: peer.identity.user.as_str(),
            enabled_group_sids: peer
                .identity
                .groups
                .iter()
                .filter(|group| group.is_enabled())
                .map(|group| group.sid.as_str())
                .collect(),
            deny_only_group_sids: peer
                .identity
                .groups
                .iter()
                .filter(|group| group.attributes & 0x10 != 0)
                .map(|group| group.sid.as_str())
                .collect(),
        };
        let decision = evaluate(&bundle, &caller, &inspected.facts, request, unix_seconds()?);
        reply.rule_id = decision.rule_id.map(str::to_owned);
        reply.reason = decision.reason.into();
        reply.action = decision.action;
        if decision.action == Action::Deny || request.operation == Operation::Check {
            let state = self
                .state
                .read()
                .map_err(|_| anyhow::anyhow!("policy state unavailable"))?;
            ensure!(
                state.generation == generation,
                "policy changed while inspecting image"
            );
            if decision.action != Action::Deny {
                ensure!(
                    self.ledger()?.policy()?.is_none(),
                    "v2 policy transition began"
                );
                state.cache.bundle(&self.trust(), unix_seconds()?)?;
            }
            return Ok(());
        }
        if decision.stage {
            let trustee = if decision.action == Action::Elevate {
                "BA"
            } else {
                peer.identity
                    .logon_sid()
                    .context("caller logon SID missing")?
                    .as_str()
            };
            inspected.stage(&self.work, trustee)?;
        }
        let permit = self
            .children
            .clone()
            .try_acquire_owned()
            .context("broker process capacity reached")?;
        let expires = decision.deadline.context("missing decision expiry")?;
        reply.pid = Some(launch::execute_windows(
            peer,
            inspected,
            &self.work,
            request,
            &decision,
            |pid| {
                let stopping = stop.borrow();
                ensure!(!*stopping, "service is stopping");
                let state = self
                    .state
                    .read()
                    .map_err(|_| anyhow::anyhow!("policy state unavailable"))?;
                let now = unix_seconds()?;
                ensure!(
                    state.generation == generation && now < expires,
                    "policy changed or expired while preparing launch"
                );
                ensure!(
                    self.ledger()?.policy()?.is_none(),
                    "v2 policy transition began"
                );
                state.cache.bundle(&self.trust(), now)?;
                self.record(
                    Some(request),
                    Some(peer),
                    evidence.as_ref(),
                    decision.rule_id,
                    1004,
                    decision.action,
                    Some(pid),
                    *policy_version,
                    "suspended image verified and launch authorized",
                )?;
                Ok((state, stopping))
            },
            permit,
        )?);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        request: Option<&Request>,
        peer: Option<&PipePeer>,
        facts: Option<&FileFacts>,
        rule_id: Option<&str>,
        event_id: u32,
        action: Action,
        process_pid: Option<u32>,
        policy_version: Option<u64>,
        reason: &str,
    ) -> Result<()> {
        let event = Event {
            sequence: 0,
            timestamp: unix_seconds()?,
            provider: "NAL.Broker".into(),
            event_id,
            user_sid: peer.map_or_else(String::new, |p| p.identity.user.to_string()),
            path: facts
                .map(|f| f.path.as_str())
                .or_else(|| request.map(|r| r.path.as_str()))
                .unwrap_or_default()
                .chars()
                .take(4096)
                .collect(),
            authenticode_sha256: facts.map_or_else(Vec::new, |f| f.authenticode_sha256.to_vec()),
            publisher: facts
                .and_then(|f| f.publisher.as_ref())
                .map_or_else(String::new, |p| p.common_name.chars().take(256).collect()),
            rule_id: rule_id.unwrap_or_default().into(),
            token_elevation_type: format!("{action:?}"),
        };
        let record = Record {
            event,
            request_id: request.map(|r| r.request_id),
            client_pid: peer.map(PipePeer::pid),
            session_id: peer.map(|p| p.identity.session_id),
            process_pid,
            policy_version,
            reason: reason.chars().take(512).collect(),
        };
        self.audit
            .lock()
            .map_err(|_| anyhow::anyhow!("audit state unavailable"))?
            .record(record)
    }
}

fn atomic_update(cache_file: &Path, state: &mut State, next: PolicyCache) -> Result<()> {
    audit::atomic_json(cache_file, &next)?;
    state.cache = next;
    state.generation = state.generation.wrapping_add(1);
    Ok(())
}

fn trusted_directory(path: &Path) -> Result<bool> {
    use std::os::windows::fs::MetadataExt;
    let info = std::fs::symlink_metadata(path)?;
    Ok(info.is_dir() && info.file_attributes() & 0x400 == 0)
}

#[derive(Default)]
struct RequestGuard {
    rates: HashMap<(String, u32), VecDeque<Instant>>,
    seen: HashMap<Uuid, Instant>,
}
impl RequestGuard {
    fn admit(&mut self, peer: &PipePeer, request: Uuid) -> Result<()> {
        let now = Instant::now();
        self.rates.retain(|_, times| {
            while times
                .front()
                .is_some_and(|old| now.duration_since(*old) >= RATE_WINDOW)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
        self.seen
            .retain(|_, time| now.duration_since(*time) < REPLAY_WINDOW);
        let key = (peer.identity.user.to_string(), peer.identity.session_id);
        ensure!(
            self.rates.contains_key(&key) || self.rates.len() < MAX_SESSIONS,
            "request rate table is full"
        );
        let times = self.rates.entry(key).or_default();
        ensure!(times.len() < USER_RATE, "request rate limit exceeded");
        times.push_back(now);
        ensure!(!self.seen.contains_key(&request), "request ID already used");
        ensure!(
            self.seen.len() < MAX_REPLAYS,
            "request replay table is full"
        );
        self.seen.insert(request, now);
        Ok(())
    }
}
