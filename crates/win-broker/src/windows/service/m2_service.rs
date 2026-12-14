use super::super::{
    files::Inspected,
    launch,
    ledger::{self, Ledger},
    policy_v2, token,
};
use super::{App, Caller, Frame, Operation, PipePeer, PipeRequest, Request, SCHEMA_VERSION};
use crate::wire::ResponseAction;
use crate::{
    m2::{bind_arguments, consume_grant, requires_consent},
    wire::{
        self,
        v2::{
            ApprovalKind, ApprovalSubmission, BrokerRequest, BrokerResponse, FileEvidence,
            RequestOperation, UserApprovalSummary, UserTrayState,
        },
    },
    Action, Decision,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use common_crypto::{BundleTarget, Trust};
use common_proto::{
    m2::{AclRule, Attributes, Evidence, Grant},
    ApprovalRequest, FileKind, PayloadType, SignedEnvelope,
};
use prost::Message;
use rusqlite::params;
use std::{ffi::OsString, path::Path, sync::MutexGuard, time::Instant};
use tokio::sync::watch;
use uuid::Uuid;
use win_common::LockedFile;
use win_ipc::internal_v2::{
    Batch, DecisionSync, Hello, InternalFrame, Operation as Internal, Receipt, SubmitApproval,
};

const FEATURES: &[u32] = &[1, 2];
const READ: u32 = 0x0012_0089;
const MODIFY: u32 = 0x0013_01bf;

impl App {
    pub(super) fn ledger(&self) -> Result<MutexGuard<'_, Ledger>> {
        self.ledger
            .lock()
            .map_err(|_| anyhow!("approval ledger unavailable"))
    }

    fn v2_trust<'a>(&'a self, time: i64, revoked: &'a [String]) -> Trust<'a> {
        Trust {
            roots: &self.roots,
            revoked_key_ids: revoked,
            trusted_unix_seconds: time,
        }
    }

    fn supported_features(&self) -> Vec<u32> {
        let agent = self
            .agent_features
            .load(std::sync::atomic::Ordering::Acquire);
        FEATURES
            .iter()
            .copied()
            .chain((3..=7).filter(|bit| agent & (1 << bit) != 0))
            .collect()
    }

    fn target<'a>(&'a self, features: &'a [u32]) -> BundleTarget<'a> {
        BundleTarget {
            group: &self.config.host_group_id,
            host: &self.config.host_id,
            generation: self.config.target_generation,
            features,
        }
    }

    pub(super) fn internal_v2(&self, pipe: &PipeRequest) -> Result<Frame> {
        let InternalFrame { correlation_id, op } = pipe.frame().decode_internal_v2()?;
        let response = self
            .internal_operation(op.context("missing v2 operation")?)
            .unwrap_or_else(|error| {
                Internal::Receipt(Receipt {
                    phase: "error".into(),
                    error: format!("{error:#}").chars().take(512).collect(),
                    ..Default::default()
                })
            });
        Ok(Frame::internal_v2(&InternalFrame {
            correlation_id,
            op: Some(response),
        })?)
    }

    fn internal_operation(&self, operation: Internal) -> Result<Internal> {
        match operation {
            Internal::Hello(hello) => {
                ensure!(
                    hello.host_id == self.config.host_id
                        && hello.generation == self.config.target_generation,
                    "agent target mismatch"
                );
                if let Some(set) = hello.revocations {
                    let mut ledger = self.ledger()?;
                    let trust = self.v2_trust(super::unix_seconds()?, &self.config.revoked_key_ids);
                    let merged = crate::m2::revocations::accept(
                        &mut ledger.db,
                        &set.raw_payload,
                        &set.signature,
                        &trust,
                    )?;
                    if ledger.revoked.as_ref() != merged.as_slice() {
                        ledger.clock = None;
                        ledger.challenge = None;
                        ledger.revoked = merged.into();
                    }
                }
                let mask = hello
                    .features
                    .into_iter()
                    .filter(|bit| (3..=7).contains(bit))
                    .fold(0u32, |mask, bit| mask | (1 << bit));
                self.agent_features
                    .store(mask, std::sync::atomic::Ordering::Release);
                Ok(Internal::Hello(Hello {
                    host_id: self.config.host_id.clone(),
                    generation: self.config.target_generation,
                    features: FEATURES.to_vec(),
                    revocations: None,
                }))
            }
            Internal::DrainGrantReceipts(request) => {
                let events = crate::m2::receipts::drain(
                    &mut self.ledger()?.db,
                    request.ack_through_seq,
                    request.limit,
                )?;
                Ok(Internal::GrantReceipts(
                    win_ipc::internal_v2::DrainGrantReceiptsResponse { events },
                ))
            }
            Internal::Poll(poll) if poll.cursor == b"time" => {
                let mut ledger = self.ledger()?;
                let mut nonce = [0; 32];
                getrandom::fill(&mut nonce)
                    .map_err(|error| anyhow::anyhow!("random generation failed: {error}"))?;
                ledger.challenge = Some((nonce, Instant::now()));
                Ok(Internal::Receipt(Receipt {
                    phase: "challenge".into(),
                    observed: nonce.to_vec(),
                    ..Default::default()
                }))
            }
            Internal::Receipt(receipt) if receipt.phase == "time" => {
                let mut ledger = self.ledger()?;
                let trusted = ledger.now().or_else(|_| super::unix_seconds())?;
                let revoked = ledger.revoked.clone();
                ledger::sync_clock(
                    &mut ledger,
                    &receipt.observed,
                    &self.v2_trust(trusted, &revoked),
                    &self.config.host_id,
                )?;
                Ok(Internal::Receipt(Receipt {
                    phase: "time".into(),
                    ..Default::default()
                }))
            }
            Internal::Install(install) => {
                let state = self
                    .state
                    .read()
                    .map_err(|_| anyhow!("policy state unavailable"))?;
                let mut db = self.ledger()?;
                let revoked = db.revoked.clone();
                let trust = self.v2_trust(db.now()?, &revoked);
                match ledger::envelope_type(&install.raw_envelope)? {
                    PayloadType::BundleV2 => Ok(Internal::Receipt(db.install_policy(
                        &install.raw_envelope,
                        &trust,
                        &self.target(&self.supported_features()),
                        state.cache.highest,
                    )?)),
                    PayloadType::Grant => {
                        let envelope = SignedEnvelope::decode(install.raw_envelope.as_slice())?;
                        let grant = Grant::decode(envelope.payload.as_slice())?;
                        let pending = db.pending(&grant.request_id)?;
                        let (_, policy_digest) =
                            db.active(&trust, &self.target(&self.supported_features()))?;
                        db.sync(
                            &DecisionSync {
                                request_id: grant.request_id,
                                revision: if pending.state == "approved_grant" {
                                    pending.revision
                                } else {
                                    pending.revision.saturating_add(1).max(1)
                                },
                                state: "approved_grant".into(),
                                raw_grant_envelope: Some(install.raw_envelope),
                                ..Default::default()
                            },
                            &trust,
                            &self.config.host_id,
                            Some(&policy_digest),
                        )?;
                        Ok(Internal::Receipt(Receipt {
                            phase: "accepted".into(),
                            ..Default::default()
                        }))
                    }
                    _ => bail!("unsupported installation envelope"),
                }
            }
            Internal::Receipt(receipt) => {
                let mut ledger = self.ledger()?;
                let revoked = ledger.revoked.clone();
                let trust = self.v2_trust(ledger.now()?, &revoked);
                Ok(Internal::Receipt(ledger.commit_policy(
                    &receipt,
                    &trust,
                    &self.target(&self.supported_features()),
                )?))
            }
            Internal::Poll(poll) => {
                let cursor = poll.cursor.strip_prefix(b"approvals:").unwrap_or_default();
                if poll.cursor != b"audit" {
                    if let Some(raw_approval_request) = self.ledger()?.next_submission(cursor)? {
                        return Ok(Internal::SubmitApproval(SubmitApproval {
                            raw_approval_request,
                        }));
                    }
                }
                let frame = self
                    .audit
                    .lock()
                    .map_err(|_| anyhow!("audit state unavailable"))?
                    .events()?;
                #[derive(serde::Deserialize)]
                struct Events {
                    events: Vec<common_proto::Event>,
                    batch_id: String,
                }
                let events: Events = frame.decode_json()?;
                Ok(Internal::Batch(Batch {
                    batch_id: events.batch_id.into_bytes(),
                    records: events.events.iter().map(Message::encode_to_vec).collect(),
                    next_cursor: Vec::new(),
                }))
            }
            Internal::AckBatchId(id) => {
                let id = std::str::from_utf8(&id)?;
                ensure!(Uuid::parse_str(id).is_ok(), "invalid audit batch ID");
                self.audit
                    .lock()
                    .map_err(|_| anyhow!("audit state unavailable"))?
                    .ack(id)?;
                Ok(Internal::Receipt(Receipt::default()))
            }
            Internal::DecisionSync(mut decision) => {
                decision.state = match decision.state.to_ascii_lowercase().as_str() {
                    "queued" | "awaitingpublication" | "pending" => "pending",
                    "approved_grant" => "approved_grant",
                    "applied" => "applied",
                    "published" => "published",
                    "rejected" | "failed" => "rejected",
                    "expired" => "expired",
                    _ => bail!("unrecognized decision state"),
                }
                .into();
                let mut ledger = self.ledger()?;
                let revoked = ledger.revoked.clone();
                let trust =
                    self.v2_trust(ledger.now().or_else(|_| super::unix_seconds())?, &revoked);
                let policy_digest = if decision.state == "approved_grant" {
                    ledger.now()?;
                    Some(
                        ledger
                            .active(&trust, &self.target(&self.supported_features()))?
                            .1,
                    )
                } else {
                    None
                };
                ledger.sync(
                    &decision,
                    &trust,
                    &self.config.host_id,
                    policy_digest.as_ref(),
                )?;
                Ok(Internal::Receipt(Receipt {
                    phase: "accepted".into(),
                    ..Default::default()
                }))
            }
            Internal::DisableReason(reason) => {
                self.ledger()?.clock = None;
                self.record(
                    None,
                    None,
                    None,
                    None,
                    1005,
                    Action::Deny,
                    None,
                    None,
                    &reason,
                )?;
                Ok(Internal::Receipt(Receipt {
                    phase: "disabled".into(),
                    ..Default::default()
                }))
            }
            _ => bail!("unsupported request on Internal.v2"),
        }
    }

    pub(super) fn user_v2(
        &self,
        peer: &PipePeer,
        request: BrokerRequest,
        stop: &watch::Receiver<bool>,
    ) -> Result<Frame> {
        let mut response = BrokerResponse {
            version: SCHEMA_VERSION,
            request_id: request.request_id.clone(),
            action: ResponseAction::Allow as i32,
            ..Default::default()
        };
        let result = self.handle_v2(peer, &request, &mut response, stop);
        if let Err(error) = result {
            response.action = ResponseAction::Deny as i32;
            response.reason = format!("{error:#}").chars().take(512).collect();
            if matches!(request.operation, 1..=3 | 8) {
                if let Ok(mut audit) = self.audit.lock() {
                    let _ = audit.notice(peer, &request.path);
                }
            }
        }
        if matches!(request.operation, 1..=3 | 5 | 8) {
            let audit_request = Uuid::from_slice(&request.request_id)
                .ok()
                .map(|request_id| Request {
                    version: request.version,
                    request_id,
                    path: request.path.clone(),
                    operation: Operation::Check,
                    args: Vec::new(),
                });
            let action = match ResponseAction::try_from(response.action) {
                Ok(ResponseAction::Allow) => Action::Allow,
                Ok(ResponseAction::Elevate) => Action::Elevate,
                Ok(ResponseAction::DropRights) => Action::DropRights,
                _ => Action::Deny,
            };
            let _ = self.record(
                audit_request.as_ref(),
                Some(peer),
                None,
                response.rule_id.as_deref(),
                if action == Action::Deny { 1001 } else { 1002 },
                action,
                response.pid,
                None,
                &response.reason,
            );
        }
        Ok(Frame::protobuf(&response)?)
    }

    fn handle_v2(
        &self,
        peer: &PipePeer,
        request: &BrokerRequest,
        response: &mut BrokerResponse,
        stop: &watch::Receiver<bool>,
    ) -> Result<()> {
        ensure!(
            peer.identity.is_interactive() && peer.identity.session_id != 0,
            "interactive caller required"
        );
        token::require_interactive_integrity(peer)?;
        let id = Uuid::from_slice(&request.request_id)?;
        ensure!(
            request.version == SCHEMA_VERSION
                && id.get_version_num() == 4
                && id.get_variant() == uuid::Variant::RFC4122,
            "invalid broker version or request ID"
        );
        let operation = RequestOperation::try_from(request.operation)?;
        if operation != RequestOperation::ConsentReply {
            self.guard
                .lock()
                .map_err(|_| anyhow!("request guard unavailable"))?
                .admit(peer, id)?;
        }
        match operation {
            RequestOperation::ConsentReply => {
                self.consents.reply(
                    peer,
                    &request.path,
                    request.consent.as_ref().context("missing consent reply")?,
                )?;
            }
            RequestOperation::QueryUserState => response.tray_state = Some(self.tray_state(peer)?),
            RequestOperation::Inspect => {
                ensure!(request.args.is_empty(), "inspect does not accept arguments");
                let _quota = self
                    .inspections
                    .try_acquire()
                    .context("broker inspection capacity reached")?;
                response.evidence = Some(
                    match Inspected::collect(&self.work, peer, &request.path, false) {
                        Ok(file) => file.evidence,
                        Err(error) => self.inspect_folder(peer, &request.path).or(Err(error))?,
                    },
                );
            }
            RequestOperation::SubmitApproval => {
                let _quota = self
                    .inspections
                    .try_acquire()
                    .context("broker inspection capacity reached")?;
                let submission = request
                    .approval
                    .as_ref()
                    .context("missing approval fields")?;
                self.submit(peer, request, submission, id)?;
                response.approval_ticket_id = Some(id.to_string());
                response.reason = "queued_offline".into();
            }
            RequestOperation::Check
            | RequestOperation::Elevate
            | RequestOperation::Drop
            | RequestOperation::RunGrant => {
                self.execute_m2(peer, request, id, operation, response, stop)?;
            }
            _ => bail!("unsupported user operation"),
        }
        Ok(())
    }

    fn submit(
        &self,
        peer: &PipePeer,
        request: &BrokerRequest,
        s: &ApprovalSubmission,
        id: Uuid,
    ) -> Result<()> {
        let kind = ApprovalKind::try_from(s.kind)?;
        let now = super::unix_seconds()?;
        let mut approval = ApprovalRequest {
            request_id: id.to_string(),
            user_sid: peer.identity.user.to_string(),
            reason: s.reason.trim().into(),
            template_id: s.template_or_preset.clone(),
            requested_duration_seconds: s.requested_duration_seconds,
            revision: 1,
            session_correlation: peer
                .identity
                .logon_sid()
                .context("caller logon SID missing")?
                .as_str()
                .as_bytes()
                .to_vec(),
            client_nonce: id.as_bytes().to_vec(),
            args: request.args.clone(),
            ..Default::default()
        };
        ensure!(
            s.requested_duration_seconds <= 31_536_000,
            "requested duration exceeds one year"
        );
        let path = if kind == ApprovalKind::ApprovalAclGrant {
            ensure!(
                request.args.is_empty(),
                "folder requests do not accept arguments"
            );
            approval.action = 6;
            approval.argv_digest = common_policy::compute_argv_digest(&[]).to_vec();
            let (acl, path) = self.folder(peer, s, id, &request.path)?;
            approval.acl_request = Some(acl);
            path
        } else {
            let item = Inspected::collect(&self.work, peer, &request.path, false)?;
            let evidence = &item.evidence;
            match kind {
                ApprovalKind::ApprovalElevate => approval.action = 3,
                ApprovalKind::ApprovalDropRights => approval.action = 4,
                ApprovalKind::ApprovalAllowExec => approval.action = 1,
                _ => unreachable!(),
            }
            ensure!(
                kind == ApprovalKind::ApprovalElevate || s.requested_duration_seconds > 0,
                "duration is required for this request"
            );
            let kind = policy_v2::file_kind(evidence);
            let digest = if matches!(approval.action, 3 | 4) {
                ensure!(
                    kind != FileKind::Msi
                        || (approval.action == 3 && s.template_or_preset == "elev.installer"),
                    "MSI elevation requires the fixed installer template"
                );
                bind_arguments(kind, &evidence.final_path, &request.args)?
            } else {
                ensure!(
                    request.args.is_empty(),
                    "direct execution policy does not accept argument restrictions"
                );
                common_policy::compute_argv_digest(&[])
            };
            if let Some(expected) = &s.expected_argv_digest {
                ensure!(*expected == digest, "arguments changed; review them again");
            }
            if let Some(expected) = &s.expected_identity_digest {
                ensure!(
                    *expected == wire::identity_digest(evidence),
                    "file evidence changed; inspect it again"
                );
            }
            approval.file_sha256.clone_from(&evidence.file_sha256);
            approval.argv_digest = digest.to_vec();
            approval.evidence = Some(gateway_evidence(
                evidence,
                kind,
                now,
                item.chain_hashes.clone(),
            ));
            evidence.final_path.clone()
        };
        common_policy::validate_approval_request(&approval).map_err(|error| anyhow!(error))?;
        self.ledger()?.submit(peer, &approval, &path, s.kind, now)?;
        Ok(())
    }

    fn inspect_folder(&self, peer: &PipePeer, path: &str) -> Result<FileEvidence> {
        ensure!(
            common_policy::valid_local_path(path),
            "unsupported directory path"
        );
        let additional = [self
            .tray_image
            .parent()
            .context("missing installation directory")?
            .to_owned()];
        let pinned = token::as_interactive_peer(peer, || {
            Ok(win_acl::PinnedPath::inspect(Path::new(path), &additional)?)
        })?;
        let target = pinned.target();
        ensure!(target.identity().is_directory, "expected a directory");
        let canonical = target
            .path()
            .to_str()
            .context("folder path is not Unicode")?;
        let ledger = self.ledger()?;
        let now = ledger.now()?;
        let (bundle, _) = ledger.active(
            &self.v2_trust(now, &ledger.revoked),
            &self.target(&self.supported_features()),
        )?;
        let (root, relative) = registered_root(
            &bundle,
            &self.config.host_id,
            canonical,
            &additional,
            target.identity(),
        )?;
        Ok(folder_evidence(
            canonical,
            root,
            &relative,
            target.identity(),
        ))
    }

    fn folder(
        &self,
        peer: &PipePeer,
        s: &ApprovalSubmission,
        id: Uuid,
        path: &str,
    ) -> Result<(AclRule, String)> {
        ensure!(
            common_policy::valid_local_path(path),
            "unsupported folder path"
        );
        let ledger = self.ledger()?;
        let now = ledger.now()?;
        let (bundle, _) = ledger.active(
            &self.v2_trust(now, &ledger.revoked),
            &self.target(&self.supported_features()),
        )?;
        let additional = [self
            .tray_image
            .parent()
            .context("missing installation directory")?
            .to_owned()];
        let user_path = token::as_interactive_peer(peer, || {
            Ok(win_acl::PinnedPath::inspect(Path::new(path), &additional)?)
        })?;
        let target = user_path.target();
        let identity = target.identity();
        ensure!(identity.is_directory, "folder request requires a directory");
        let canonical = target
            .path()
            .to_str()
            .context("folder path is not Unicode")?;
        let (root, relative) = registered_root(
            &bundle,
            &self.config.host_id,
            canonical,
            &additional,
            identity,
        )?;
        if let Some(expected) = &s.expected_identity_digest {
            ensure!(
                *expected
                    == wire::identity_digest(&folder_evidence(
                        canonical, root, &relative, identity
                    )),
                "folder evidence changed; inspect it again"
            );
        }
        let mask = match s.template_or_preset.as_str() {
            "read" => READ,
            "modify" if s.acl_recursive => MODIFY,
            "modify" => MODIFY & !0x0001_0000,
            _ => bail!("unsupported permission preset"),
        };
        ensure!(
            s.selected_rights == 0 || s.selected_rights == mask,
            "ACL mask does not match the preset"
        );
        let sid = peer.identity.user.as_str();
        ensure!(
            s.trustee_sid.is_empty() || s.trustee_sid == sid,
            "only self-service folder requests are permitted"
        );
        Ok((
            AclRule {
                rule_id: id.to_string(),
                revision: 1,
                host: self.config.host_id.clone(),
                trustee_sid: sid.into(),
                root_id: root.root_id.clone(),
                relative_components: relative,
                target_volume_file_id: Some(ledger::object_id(identity.volume, &identity.file_id)),
                kind: "directory".into(),
                scope: if s.acl_recursive { "tree" } else { "self" }.into(),
                mask,
                nbf: now,
                exp: now
                    .checked_add(s.requested_duration_seconds.try_into()?)
                    .context("invalid folder expiry")?,
                coverage: s.coverage.clone(),
            },
            canonical.to_owned(),
        ))
    }

    fn tray_state(&self, peer: &PipePeer) -> Result<UserTrayState> {
        let ledger = self.ledger()?;
        let trusted = ledger.now().ok();
        let time = trusted.unwrap_or(super::unix_seconds()?);
        let bundle = trusted.and_then(|now| {
            ledger
                .active(
                    &self.v2_trust(now, &ledger.revoked),
                    &self.target(&self.supported_features()),
                )
                .ok()
                .map(|pair| pair.0)
        });
        let legacy = self
            .state
            .try_read()
            .ok()
            .and_then(|state| state.cache.bundle(&self.trust(), time).ok());
        let mut tray = UserTrayState {
            server_online: trusted.is_some(),
            applied_bundle_version: bundle
                .as_ref()
                .map(|bundle| bundle.version)
                .or_else(|| legacy.as_ref().map(|legacy| legacy.version))
                .unwrap_or_default(),
            enforce_mode: bundle.is_some_and(|bundle| {
                bundle
                    .collection_modes
                    .iter()
                    .any(|mode| mode.mode == "Enforce")
            }),
            last_sync_unix: ledger.clock.as_ref().map_or(0, |clock| clock.server),
            recent_blocks: self
                .audit
                .lock()
                .map_err(|_| anyhow!("audit state unavailable"))?
                .notices(peer),
            ..Default::default()
        };
        let logon = peer
            .identity
            .logon_sid()
            .context("caller logon SID missing")?;
        let mut statement = ledger.db.prepare(
            "SELECT a.id,a.kind,a.path,a.state,a.note,a.grant_id,g.exp,g.remaining,a.request,l.completed,l.pid
             FROM approval a LEFT JOIN grant_use g ON a.grant_id=g.id AND g.revoked=0
             LEFT JOIN grant_last_launch l ON l.grant_id=a.grant_id
             WHERE a.sid=?1 AND a.session=?2 AND a.logon_sid=?3 ORDER BY a.submitted DESC,a.id LIMIT 100"
        )?;
        let mut rows = statement.query(params![
            peer.identity.user.as_str(),
            peer.identity.session_id,
            logon.as_str()
        ])?;
        while let Some(row) = rows.next()? {
            let raw: Vec<u8> = row.get(8)?;
            let request = ApprovalRequest::decode(raw.as_slice())?;
            let exp: Option<i64> = row.get(6)?;
            let remaining: Option<u32> = row.get(7)?;
            let state: String = row.get(3)?;
            let is_grant = state == "approved_grant";
            let summary = UserApprovalSummary {
                request_id: row.get(0)?,
                kind: row.get(1)?,
                target_path: row.get(2)?,
                state: if exp.is_some_and(|exp| exp <= time) {
                    "expired".into()
                } else if is_grant && remaining == Some(0) {
                    "consumed".into()
                } else {
                    state
                },
                decision_note: format!(
                    "{}\r\n{}",
                    row.get::<_, String>(4)?,
                    crate::m2::receipts::launch_note(row.get(9)?, row.get(10)?)
                ),
                grant_id: row.get(5)?,
                expires_at: exp,
                remaining_uses: remaining.unwrap_or_default(),
                approved_args: if is_grant { request.args } else { Vec::new() },
                argv_digest: is_grant.then_some(request.argv_digest),
                template_id: is_grant.then_some(request.template_id),
            };
            if tray.encoded_len() + summary.encoded_len() > 62_000 {
                break;
            }
            tray.my_approvals.push(summary);
        }
        Ok(tray)
    }

    fn execute_m2(
        &self,
        peer: &PipePeer,
        input: &BrokerRequest,
        id: Uuid,
        operation: RequestOperation,
        reply: &mut BrokerResponse,
        stop: &watch::Receiver<bool>,
    ) -> Result<()> {
        let permit = self
            .inspections
            .try_acquire()
            .context("broker inspection capacity reached")?;
        let mut item = Inspected::collect(&self.work, peer, &input.path, false)?;
        let kind = policy_v2::file_kind(&item.evidence);
        let argv = bind_arguments(kind, &item.evidence.final_path, &input.args)?;
        let request = Request {
            version: SCHEMA_VERSION,
            request_id: id,
            path: item.evidence.final_path.clone(),
            args: input.args.clone(),
            operation: match operation {
                RequestOperation::Check => Operation::Check,
                RequestOperation::Drop => Operation::Drop,
                _ => Operation::Elevate,
            },
        };
        ensure!(
            request.operation != Operation::Check || request.args.is_empty(),
            "check does not accept arguments"
        );
        let caller = caller(peer);
        let (bundle, digest, now, grant) = {
            let ledger = self.ledger()?;
            let now = ledger.now()?;
            let trust = self.v2_trust(now, &ledger.revoked);
            let (bundle, digest) =
                ledger.active(&trust, &self.target(&self.supported_features()))?;
            let grant = if operation == RequestOperation::RunGrant {
                let grant_id = input.grant_id.as_deref().context("missing grant ID")?;
                let (raw, pending) = ledger.raw_grant(grant_id, peer)?;
                let grant = pending.verify(&trust, &self.config.host_id, &digest, &raw)?;
                ensure!(
                    grant.grant.grant_id == grant_id
                        && grant.grant.target_path == item.evidence.final_path
                        && grant.grant.target_volume_file_id
                            == Some(ledger::object_id(
                                item.evidence.volume_serial,
                                &item.evidence.file_id_128
                            ))
                        && grant.grant.full_sha256 == item.evidence.file_sha256
                        && grant.grant.argv_digest == argv,
                    "file or arguments do not match the approved grant"
                );
                Some(grant)
            } else {
                None
            };
            (bundle, digest, now, grant)
        };
        let (decision, consent) = if let Some(grant) = &grant {
            policy_v2::matching(&bundle, &caller, &item.facts, &item.evidence, now)?;
            let action = if grant.grant.action == 3 {
                Action::Elevate
            } else {
                Action::DropRights
            };
            (
                Decision {
                    action,
                    rule_id: None,
                    reason: "approved grant",
                    template: Some(policy_v2::template(&grant.grant.template_id)?),
                    stage: grant.grant.require_staging || item.evidence.user_writable,
                    deadline: Some(grant.grant.exp.min(bundle.expires)),
                    max_duration: grant.grant.max_duration_seconds,
                },
                if action == Action::Elevate {
                    requires_consent(grant.grant.flow, true, !request.args.is_empty(), true)?
                } else {
                    None
                },
            )
        } else {
            policy_v2::authorize(
                &bundle,
                &caller,
                &item.facts,
                &item.evidence,
                &request,
                now,
                true,
            )?
        };
        reply.rule_id = decision.rule_id.map(str::to_owned);
        reply.reason = decision.reason.into();
        reply.action = match decision.action {
            Action::Allow => ResponseAction::Allow,
            Action::Elevate => ResponseAction::Elevate,
            Action::DropRights => ResponseAction::DropRights,
            Action::Deny => ResponseAction::Deny,
        } as i32;
        if request.operation == Operation::Check {
            return Ok(());
        }
        ensure!(
            item.evidence.signature_source != "Untrusted",
            "target signature verification failed"
        );
        let msi = if kind == FileKind::Msi {
            ensure!(decision.action == Action::Elevate && grant.as_ref().is_some_and(|grant| grant.grant.template_id == "elev.installer")
                || decision.rule_id.is_some_and(|id| bundle.rules.iter().any(|rule| rule.id == id
                    && matches!(rule.execution.as_ref(), Some(common_proto::m2::rule_v2::Execution::Elevation(spec))
                        if spec.template_id == "elev.installer") && rule.action == 3)),
                "MSI needs the fixed installer template");
            Some(())
        } else {
            None
        };
        if decision.stage {
            let trustee = if decision.action == Action::Elevate {
                "BA"
            } else {
                peer.identity
                    .logon_sid()
                    .context("caller logon SID missing")?
                    .as_str()
            };
            item.stage(&self.work, trustee)?;
        }
        let image = item
            .staged
            .as_ref()
            .map_or(&item.original, |staged| &staged.0);
        let path = image
            .path
            .to_str()
            .context("execution path is not Unicode")?;
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        ensure!(
            bind_arguments(kind, path, &request.args)? == argv,
            "staged arguments changed"
        );
        let msi_launch = if msi.is_some() {
            Some(launch::msi_launch(image, &request)?)
        } else {
            None
        };
        drop(permit);
        let mut binding = wire::identity_digest(&item.evidence).to_vec();
        binding.extend_from_slice(&argv);
        binding.extend_from_slice(&digest);
        binding.extend_from_slice(request.request_id.as_bytes());
        if let Some(grant) = &grant {
            binding.extend_from_slice(&grant.digest);
        }
        let consent_digest = ledger::raw_digest(&binding);
        let reason = match consent {
            Some(justification) => {
                let mut tray = LockedFile::open(&self.tray_image)?;
                tray.verify_authenticode()
                    .context("consent UI signature verification failed")?;
                self.consents.request(
                    &self.tray_image,
                    &self.work,
                    peer,
                    &item.evidence,
                    &request.args,
                    consent_digest,
                    justification,
                )?
            }
            None => String::new(),
        };
        let child = self
            .children
            .clone()
            .try_acquire_owned()
            .context("broker process capacity reached")?;
        let mut ledger = self.ledger()?;
        let stopping = stop.borrow();
        ensure!(!*stopping, "service is stopping");
        let current = ledger.now()?;
        let revoked = ledger.revoked.clone();
        let trust = self.v2_trust(current, &revoked);
        ensure!(
            ledger
                .active(&trust, &self.target(&self.supported_features()))?
                .1
                == digest
                && decision.deadline.is_some_and(|deadline| current < deadline),
            "policy changed or approval expired before execution"
        );
        self.record(
            Some(&request),
            Some(peer),
            Some(&item.facts),
            decision.rule_id,
            1004,
            decision.action,
            None,
            Some(bundle.version),
            if reason.is_empty() {
                decision.reason
            } else {
                &reason
            },
        )?;
        let debit = if let Some(grant) = &grant {
            // Consent may have waited across a revocation-set replacement.
            let pending = ledger.pending(&grant.grant.request_id)?;
            pending.verify(&trust, &self.config.host_id, &digest, &grant.raw)?;
            Some(consume_grant(
                &mut ledger.db,
                &grant.grant.grant_id,
                &grant.digest,
                current,
            )?)
        } else {
            None
        };
        let result = launch::execute_windows_m2(
            peer, item, &self.work, &request, &decision, msi_launch, child,
        );
        if let (Some(seq), Some(grant)) = (debit, grant.as_ref()) {
            let now = ledger.now().unwrap_or(current);
            let outcome = result
                .as_ref()
                .copied()
                .map_err(|error| format!("{error:#}"));
            crate::m2::receipts::finish_launch(
                &mut ledger.db,
                &grant.grant.grant_id,
                seq,
                now,
                outcome.as_ref().copied().map_err(String::as_str),
            )?;
        }
        let pid = result?;
        reply.pid = Some(pid);
        Ok(())
    }
}

fn registered_root<'a>(
    bundle: &'a common_proto::m2::BundleV2,
    host: &str,
    canonical: &str,
    additional: &[std::path::PathBuf],
    identity: win_acl::Identity,
) -> Result<(&'a common_proto::m2::ManagedRoot, Vec<String>)> {
    let (root, relative) = bundle
        .roots
        .iter()
        .filter(|root| root.host == host)
        .filter_map(|root| {
            relative_components(canonical, &root.path).map(|relative| (root, relative))
        })
        .max_by_key(|(root, _)| root.path.len())
        .context("folder is outside registered roots")?;
    let registered = win_acl::PinnedPath::open(Path::new(&root.path), additional)?;
    let root_identity = registered.target().identity();
    ensure!(
        root_identity.volume == root.volume && root_identity.file_id.as_slice() == root.file_id,
        "registered root identity has changed"
    );
    if relative.is_empty() {
        ensure!(root_identity == identity, "root identity changed");
    } else {
        registered.open_beneath(
            &relative.iter().map(OsString::from).collect::<Vec<_>>(),
            identity,
        )?;
    }
    Ok((root, relative))
}

fn folder_evidence(
    canonical: &str,
    root: &common_proto::m2::ManagedRoot,
    relative: &[String],
    identity: win_acl::Identity,
) -> FileEvidence {
    FileEvidence {
        final_path: canonical.into(),
        is_directory: true,
        volume_serial: identity.volume,
        file_id_128: identity.file_id.to_vec(),
        matched_managed_root_id: Some(root.root_id.clone()),
        relative_to_root: Some(relative.join(r"\")),
        ..Default::default()
    }
}

fn relative_components(child: &str, root: &str) -> Option<Vec<String>> {
    let mut components = child.split('\\');
    for component in root.split('\\') {
        if components.next()?.to_uppercase() != component.to_uppercase() {
            return None;
        }
    }
    Some(components.map(str::to_owned).collect())
}

fn caller(peer: &PipePeer) -> Caller<'_> {
    Caller {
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
    }
}

fn gateway_evidence(
    file: &FileEvidence,
    kind: FileKind,
    now: i64,
    chain_der_hashes: Vec<Vec<u8>>,
) -> Evidence {
    let attr = |s: &String| (!s.is_empty()).then(|| s.clone());
    Evidence {
        full_sha256: file.file_sha256.clone(),
        ci_hashes: [file.authenticode_sha256.clone()]
            .into_iter()
            .filter(|hash| !hash.is_empty())
            .chain(file.ci_page_hashes.clone())
            .collect(),
        applocker_hash: file.applocker_hash.clone(),
        size: file.file_size,
        kind: kind as i32,
        trust_status: file.wintrust_status,
        chain_der_hashes,
        ca_tbs: file.ca_tbs_sha256.clone(),
        publisher_dn: file.publisher_dn.clone(),
        attribs: Some(Attributes {
            product: attr(&file.product_name),
            company: attr(&file.company_name),
            original_filename: attr(&file.original_filename),
            internal_name: attr(&file.internal_name),
            description: attr(&file.file_description),
            ..Default::default()
        }),
        motw_zone: file.motw_zone,
        volume_file_id: Some(ledger::object_id(file.volume_serial, &file.file_id_128)),
        verified_at: now,
        final_path: file.final_path.clone(),
        leaf_cn: file.signer_cn.clone(),
        user_writable: file.user_writable,
        collection_error: None,
        msi_has_custom_actions: file.msi_has_custom_actions,
        file_version: file.file_version.clone(),
        msi_custom_action_summary: file.msi_custom_action_summary.clone(),
    }
}
