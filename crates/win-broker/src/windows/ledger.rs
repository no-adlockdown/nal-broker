use anyhow::{anyhow, bail, ensure, Context, Result};
use common_crypto::{
    verify_bundle_v2, verify_grant, BundleFloor, BundleTarget, Disposition, GrantTarget, Phase,
    Trust,
};
use common_proto::{
    m2::{BundleV2, Grant, ObjectId},
    ApprovalRequest, PayloadType, SignedEnvelope, TimeToken,
};
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use win_ipc::{
    internal_v2::{DecisionSync, Receipt},
    PipePeer,
};

pub struct Ledger {
    pub db: Connection,
    pub revoked: std::sync::Arc<[String]>,
    pub clock: Option<Clock>,
    pub challenge: Option<([u8; 32], Instant)>,
}

pub struct Clock {
    pub server: i64,
    pub expiration: i64,
    pub received: Instant,
}

pub struct PolicyRow {
    pub version: u64,
    pub digest: [u8; 32],
    raw: Vec<u8>,
    applied: bool,
}

pub struct Pending {
    pub request: ApprovalRequest,
    pub path: String,
    pub state: String,
    pub revision: u64,
}

pub struct Granted {
    pub grant: Grant,
    pub digest: [u8; 32],
    pub raw: Vec<u8>,
}

impl Ledger {
    pub fn open(path: &Path, configured: &[String]) -> Result<Self> {
        use std::os::windows::fs::MetadataExt;
        let database = path.join("grants.sqlite");
        let marker = path.join("grants.initialized");
        let initialized = marker.try_exists()?;
        if initialized {
            let info = database
                .symlink_metadata()
                .context("approval ledger is missing")?;
            ensure!(
                info.is_file() && info.len() > 0 && info.file_attributes() & 0x400 == 0,
                "invalid approval ledger"
            );
        }
        let db = Connection::open(database)?;
        if initialized {
            let app_id: u32 = db.pragma_query_value(None, "application_id", |row| row.get(0))?;
            let tables: u32 = db.query_row(
                "SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('policy_m2','approval','grant_use')",
                [], |row| row.get(0),
            )?;
            ensure!(
                app_id == 0x4e414c32 && tables == 3,
                "approval ledger is missing its schema"
            );
        }
        db.execute_batch(
            "PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA application_id = 1312902194;
             CREATE TABLE IF NOT EXISTS policy_m2 (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                version INTEGER NOT NULL, digest BLOB NOT NULL, raw BLOB NOT NULL,
                applied INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS approval (
                id TEXT PRIMARY KEY, sid TEXT NOT NULL, session INTEGER NOT NULL,
                logon_sid TEXT NOT NULL, path TEXT NOT NULL, kind INTEGER NOT NULL,
                request BLOB NOT NULL, submitted INTEGER NOT NULL,
                revision INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'queued_offline',
                note TEXT NOT NULL DEFAULT '', grant_id TEXT
             );
             CREATE TABLE IF NOT EXISTS grant_use (
                id TEXT PRIMARY KEY, envelope_hash BLOB NOT NULL, raw_envelope BLOB NOT NULL,
                exp INTEGER NOT NULL, remaining INTEGER NOT NULL CHECK(remaining >= 0),
                revoked INTEGER NOT NULL DEFAULT 0, request_id TEXT NOT NULL UNIQUE REFERENCES approval(id)
             );",
        )?;
        db.execute_batch(crate::m2::receipts::SCHEMA)?;
        db.execute_batch(crate::m2::revocations::SCHEMA)?;
        let revoked = crate::m2::revocations::load(&db, configured)?.into();
        if !initialized {
            super::audit::atomic_json(&marker, &true)?;
        }
        Ok(Self {
            revoked,
            db,
            clock: None,
            challenge: None,
        })
    }

    pub fn now(&self) -> Result<i64> {
        let clock = self
            .clock
            .as_ref()
            .context("trusted time has not been synchronized")?;
        let now = clock
            .server
            .checked_add(clock.received.elapsed().as_secs().try_into()?)
            .context("trusted time overflow")?;
        ensure!(now <= clock.expiration, "trusted time has expired");
        Ok(now)
    }

    pub fn policy(&self) -> Result<Option<PolicyRow>> {
        Ok(self
            .db
            .query_row(
                "SELECT version, digest, raw, applied FROM policy_m2 WHERE singleton = 1",
                [],
                |row| {
                    let digest: Vec<u8> = row.get(1)?;
                    Ok(PolicyRow {
                        version: row.get(0)?,
                        digest: digest
                            .try_into()
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        raw: row.get(2)?,
                        applied: row.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn active(&self, trust: &Trust, target: &BundleTarget) -> Result<(BundleV2, [u8; 32])> {
        let row = self.policy()?.context("no v2 policy installed")?;
        ensure!(
            row.applied,
            "policy is prepared and awaiting OS application"
        );
        let (verified, _) = verify_bundle_v2(&row.raw, trust, target, &row.floor())?;
        Ok((verified.payload, verified.raw_envelope_digest))
    }

    pub fn install_policy(
        &mut self,
        raw: &[u8],
        trust: &Trust,
        target: &BundleTarget,
        legacy_floor: u64,
    ) -> Result<Receipt> {
        let floor = self
            .policy()?
            .map(|row| row.floor())
            .unwrap_or(BundleFloor {
                min_domain: 1,
                highest_seen: legacy_floor,
                digest: [0; 32],
                phase: Phase::Applied,
            });
        let (verified, outcome) = verify_bundle_v2(raw, trust, target, &floor)?;
        let version = verified.payload.version;
        let digest = verified.raw_envelope_digest;
        if outcome == Disposition::Prepare {
            self.db.execute(
                "INSERT INTO policy_m2 VALUES (1, ?1, ?2, ?3, 0)
                 ON CONFLICT(singleton) DO UPDATE SET version=excluded.version,
                 digest=excluded.digest, raw=excluded.raw, applied=0",
                params![version, digest.as_slice(), raw],
            )?;
        }
        Ok(policy_receipt(
            version,
            &digest,
            outcome == Disposition::Acknowledge,
        ))
    }

    pub fn commit_policy(
        &mut self,
        receipt: &Receipt,
        trust: &Trust,
        target: &BundleTarget,
    ) -> Result<Receipt> {
        let row = self.policy()?.context("policy was not prepared")?;
        ensure!(
            receipt.phase == "applied"
                && receipt.error.is_empty()
                && !receipt.observed.is_empty()
                && row.version == receipt.version
                && row.digest.as_slice() == receipt.raw_sha256,
            "policy application receipt mismatch"
        );
        verify_bundle_v2(&row.raw, trust, target, &row.floor())?;
        self.db
            .execute("UPDATE policy_m2 SET applied=1 WHERE singleton=1", [])?;
        Ok(policy_receipt(row.version, &row.digest, true))
    }

    pub fn submit(
        &mut self,
        peer: &PipePeer,
        request: &ApprovalRequest,
        path: &str,
        kind: i32,
        now: i64,
    ) -> Result<()> {
        let logon = peer
            .identity
            .logon_sid()
            .context("caller logon SID missing")?;
        let active: u32 = self.db.query_row(
            "SELECT count(*) FROM approval WHERE sid=?1 AND state IN ('queued_offline','pending')",
            [&request.user_sid],
            |row| row.get(0),
        )?;
        ensure!(active < 32, "too many pending approval requests");
        self.db.execute(
            "INSERT INTO approval (id,sid,session,logon_sid,path,kind,request,submitted)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                request.request_id,
                request.user_sid,
                peer.identity.session_id,
                logon.as_str(),
                path,
                kind,
                request.encode_to_vec(),
                now
            ],
        )?;
        Ok(())
    }

    pub fn next_submission(&self, cursor: &[u8]) -> Result<Option<Vec<u8>>> {
        let after = std::str::from_utf8(cursor)?;
        Ok(self.db.query_row(
            "SELECT request FROM approval WHERE state = 'queued_offline' AND id > ?1 ORDER BY id LIMIT 1",
            [after], |row| row.get(0),
        ).optional()?)
    }

    pub fn pending(&self, id: &str) -> Result<Pending> {
        let (request, path, state, revision): (Vec<u8>, String, String, u64) = self
            .db
            .query_row(
                "SELECT request,path,state,revision FROM approval WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .context("approval request not found")?;
        Ok(Pending {
            request: ApprovalRequest::decode(request.as_slice())?,
            path,
            state,
            revision,
        })
    }

    pub fn sync(
        &mut self,
        decision: &DecisionSync,
        trust: &Trust,
        host: &str,
        policy_digest: Option<&[u8; 32]>,
    ) -> Result<()> {
        let pending = self.pending(&decision.request_id)?;
        ensure!(
            decision.revision >= pending.revision && decision.revision > 0,
            "stale approval revision"
        );
        ensure!(
            matches!(
                decision.state.as_str(),
                "pending" | "approved_grant" | "published" | "applied" | "rejected" | "expired"
            ),
            "unknown approval decision"
        );
        if pending.state == "approved_grant" {
            ensure!(
                matches!(
                    decision.state.as_str(),
                    "approved_grant" | "rejected" | "expired"
                ),
                "invalid transition from approved grant"
            );
        }
        if decision.revision == pending.revision {
            ensure!(
                decision.state == pending.state,
                "conflicting approval revision"
            );
        }
        let grant = match (decision.state.as_str(), &decision.raw_grant_envelope) {
            ("approved_grant", Some(raw)) => Some(pending.verify(
                trust,
                host,
                policy_digest.context("no active policy")?,
                raw,
            )?),
            ("approved_grant", None) | (_, Some(_)) => bail!("unexpected grant envelope"),
            _ => None,
        };
        let tx = self.db.transaction()?;
        let grant_id = if let Some(grant) = &grant {
            crate::m2::receipts::install(
                &tx,
                &grant.grant,
                &grant.digest,
                &grant.raw,
                trust.trusted_unix_seconds,
            )?;
            Some(grant.grant.grant_id.as_str())
        } else {
            if matches!(decision.state.as_str(), "rejected" | "expired") {
                tx.execute(
                    "UPDATE grant_use SET revoked=1 WHERE request_id=?1",
                    [&decision.request_id],
                )?;
            }
            None
        };
        let note: String = decision.decision_note.chars().take(500).collect();
        tx.execute(
            "UPDATE approval SET state=?1,revision=?2,note=?3,grant_id=?4 WHERE id=?5",
            params![
                decision.state,
                decision.revision,
                note,
                grant_id,
                decision.request_id
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn raw_grant(&self, id: &str, peer: &PipePeer) -> Result<(Vec<u8>, Pending)> {
        let logon = peer
            .identity
            .logon_sid()
            .context("caller logon SID missing")?;
        let (raw, request_id): (Vec<u8>, String) = self
            .db
            .query_row(
                "SELECT g.raw_envelope,a.id FROM grant_use g JOIN approval a ON a.id=g.request_id
             WHERE g.id=?1 AND g.revoked=0 AND g.remaining>0
               AND a.state='approved_grant' AND a.grant_id=g.id
               AND a.sid=?2 AND a.session=?3 AND a.logon_sid=?4",
                params![
                    id,
                    peer.identity.user.as_str(),
                    peer.identity.session_id,
                    logon.as_str()
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .context("grant is unavailable")?;
        Ok((raw, self.pending(&request_id)?))
    }
}

impl PolicyRow {
    fn floor(&self) -> BundleFloor {
        BundleFloor {
            highest_seen: self.version,
            digest: self.digest,
            min_domain: 2,
            phase: if self.applied {
                Phase::Applied
            } else {
                Phase::Prepared
            },
        }
    }
}

impl Pending {
    pub fn verify(
        &self,
        trust: &Trust,
        host: &str,
        policy_digest: &[u8; 32],
        raw: &[u8],
    ) -> Result<Granted> {
        let evidence = self
            .request
            .evidence
            .as_ref()
            .context("request has no executable evidence")?;
        let target = GrantTarget {
            host,
            request_id: &self.request.request_id,
            user_sid: &self.request.user_sid,
            full_sha256: evidence.full_sha256.as_slice().try_into()?,
            argv_digest: self.request.argv_digest.as_slice().try_into()?,
            policy_digest,
            template_id: &self.request.template_id,
            path: &self.path,
            object: evidence
                .volume_file_id
                .as_ref()
                .context("request has no object binding")?,
            action: self.request.action,
        };
        let grant = verify_grant(raw, trust, &target)?;
        Ok(Granted {
            grant: grant.payload,
            digest: grant.raw_envelope_digest,
            raw: raw.to_vec(),
        })
    }
}

pub fn policy_receipt(version: u64, digest: &[u8; 32], applied: bool) -> Receipt {
    Receipt {
        version,
        raw_sha256: digest.to_vec(),
        phase: if applied { "applied" } else { "prepared" }.into(),
        ..Default::default()
    }
}

pub fn object_id(volume: u64, file_id: &[u8]) -> ObjectId {
    ObjectId {
        volume,
        file_id: file_id.to_vec(),
    }
}

pub fn envelope_type(raw: &[u8]) -> Result<PayloadType> {
    let envelope = SignedEnvelope::decode(raw)?;
    PayloadType::try_from(envelope.r#type).map_err(|error| anyhow!(error))
}

pub fn raw_digest(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}

pub fn sync_clock(ledger: &mut Ledger, encoded: &[u8], trust: &Trust, host: &str) -> Result<()> {
    let (nonce, issued) = ledger
        .challenge
        .take()
        .context("no outstanding time challenge")?;
    ensure!(
        issued.elapsed() < Duration::from_secs(120),
        "time challenge expired"
    );
    let envelope = SignedEnvelope::decode(encoded)?;
    let candidate = TimeToken::decode(envelope.payload.as_slice())?;
    // Tolerate network delay and different wall-clock second boundaries. The
    // new clock only uses this value after common-crypto authenticates it.
    ensure!(
        candidate.server_time <= trust.trusted_unix_seconds.saturating_add(15),
        "signed time is too far ahead of the local clock"
    );
    let verification = Trust {
        trusted_unix_seconds: trust.trusted_unix_seconds.max(candidate.server_time),
        ..*trust
    };
    let token = common_crypto::verify_time_token(&envelope, &verification, host, &nonce)?;
    let minimum = ledger.clock.as_ref().map_or(token.server_time, |clock| {
        clock.server.saturating_add(
            clock
                .received
                .elapsed()
                .as_secs()
                .try_into()
                .unwrap_or(i64::MAX),
        )
    });
    ensure!(
        token.server_time.saturating_add(5) >= minimum,
        "trusted time moved backwards"
    );
    ledger.clock = Some(Clock {
        server: token.server_time.max(minimum),
        expiration: token.expires_at,
        received: Instant::now(),
    });
    Ok(())
}
