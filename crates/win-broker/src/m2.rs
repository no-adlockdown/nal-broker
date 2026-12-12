#[cfg(any(windows, test))]
pub(crate) mod receipts;
#[cfg(any(windows, test))]
pub(crate) mod revocations;
use anyhow::{anyhow, ensure, Result};
use common_policy::{build_command_line, compute_argv_digest, execution_arguments};
use common_proto::{m2::ElevationFlowV2, FileKind};

pub fn bind_arguments(kind: FileKind, path: &str, args: &[String]) -> Result<[u8; 32]> {
    ensure!(
        args.len() <= 128 && args.iter().all(|arg| !arg.chars().any(char::is_control)),
        "invalid arguments"
    );
    let (image, fixed_args) = execution_arguments(kind, path, args).map_err(|e| anyhow!(e))?;
    let command = build_command_line(&image, &fixed_args).map_err(|e| anyhow!(e))?;
    ensure!(
        command.encode_utf16().count() < 30_000,
        "command line too long"
    );
    Ok(compute_argv_digest(args))
}

pub fn requires_consent(
    flow: i32,
    grant: bool,
    has_args: bool,
    constrained: bool,
) -> Result<Option<bool>> {
    use ElevationFlowV2::*;
    match ElevationFlowV2::try_from(flow)? {
        ElevationFlowAuto if grant || !has_args || constrained => Ok(None),
        ElevationFlowConsent => Ok(Some(false)),
        ElevationFlowJustification => Ok(Some(true)),
        ElevationFlowApproval if !grant => Err(anyhow!("this rule requires an approved grant")),
        _ => Err(anyhow!("elevation flow does not authorize this request")),
    }
}

#[cfg(any(windows, test))]
pub(crate) fn consume_grant(
    database: &mut rusqlite::Connection,
    id: &str,
    digest: &[u8; 32],
    now: i64,
) -> Result<u64> {
    let tx = database.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE grant_use SET remaining = remaining - 1
         WHERE id = ?1 AND envelope_hash = ?2 AND exp > ?3 AND remaining > 0 AND revoked = 0",
        rusqlite::params![id, digest.as_slice(), now],
    )?;
    ensure!(changed == 1, "grant is unavailable, expired or exhausted");
    let seq = receipts::append(&tx, id, common_policy::GRANT_CONSUMED, now, "")?;
    tx.execute("INSERT OR REPLACE INTO grant_last_launch(grant_id,debit_seq,completed,error) VALUES(?1,?2,0,'')",rusqlite::params![id,seq])?;
    tx.commit()?;
    Ok(seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_binding_distinguishes_empty_argument_and_msi_switches() {
        let exe = r"C:\NAL Work\테스트.exe";
        assert_ne!(
            bind_arguments(FileKind::Exe, exe, &[]).unwrap(),
            bind_arguments(FileKind::Exe, exe, &[String::new()]).unwrap()
        );
        let msi = r"C:\NAL Work\테스트.msi";
        assert_eq!(
            bind_arguments(FileKind::Msi, msi, &[]).unwrap(),
            compute_argv_digest(&[])
        );
        assert!(bind_arguments(FileKind::Msi, msi, &["TRANSFORMS=other.mst".into()]).is_err());
    }

    #[test]
    fn flows_require_explicit_authority() {
        assert!(requires_consent(0, false, false, false).is_err());
        assert!(requires_consent(4, false, false, false).is_err());
        assert!(requires_consent(4, true, false, false).is_err());
        assert!(requires_consent(1, false, true, false).is_err());
        assert_eq!(requires_consent(1, true, true, false).unwrap(), None);
        assert_eq!(
            requires_consent(2, false, false, false).unwrap(),
            Some(false)
        );
        assert_eq!(requires_consent(3, true, false, false).unwrap(), Some(true));
    }

    #[test]
    fn mismatched_and_exhausted_grants_do_not_consume() {
        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE grant_use(id TEXT, envelope_hash BLOB, exp INT, remaining INT, revoked INT, request_id TEXT DEFAULT '00000000-0000-0000-0000-000000000001')").unwrap();
        db.execute_batch(receipts::SCHEMA).unwrap();
        let digest = [1u8; 32];
        db.execute(
            "INSERT INTO grant_use(id,envelope_hash,exp,remaining,revoked) VALUES ('00000000-0000-0000-0000-000000000002', ?, 10, 1, 0)",
            [digest.as_slice()],
        )
        .unwrap();
        assert!(
            consume_grant(&mut db, "00000000-0000-0000-0000-000000000002", &[2; 32], 9).is_err()
        );
        assert!(
            consume_grant(&mut db, "00000000-0000-0000-0000-000000000002", &digest, 10).is_err()
        );
        consume_grant(&mut db, "00000000-0000-0000-0000-000000000002", &digest, 9).unwrap();
        assert!(
            consume_grant(&mut db, "00000000-0000-0000-0000-000000000002", &digest, 9).is_err()
        );
    }

    #[test]
    fn explorer_folder_sentinel_removes_exactly_one_dot() {
        let folder = crate::wire::folder_argument;
        assert_eq!(folder(r"C:\.").unwrap(), r"C:\");
        assert_eq!(folder(r"C:\팀 폴더..").unwrap(), r"C:\팀 폴더.");
        assert!(folder(r"C:\팀 폴더").is_err());
    }
}

#[cfg(test)]
mod gateway_test {
    use super::*;
    use common_crypto::{certify, sign_grant, verify_grant, GrantTarget, Trust};
    use common_proto::{
        m2::{Evidence, Grant, ObjectId},
        ApprovalRequest, KeyCert, PayloadType,
    };
    use ed25519_dalek::SigningKey;
    use prost::Message;
    use win_ipc::{
        internal_v2::{DecisionSync, InternalFrame, Operation, SubmitApproval},
        Frame,
    };

    #[test]
    fn mock_gateway_round_trip_binds_approval_to_signed_grant_before_use() {
        let path = r"C:\Apps\Fixture.exe";
        let args = vec!["report name".to_owned(), String::new()];
        let argv = bind_arguments(FileKind::Exe, path, &args).unwrap();
        let request_id = "a7a37b5e-da00-4ef7-ac37-bac8a8673d78";
        let grant_id = "c6ea4e0a-e8f4-447d-90d8-c1ce744049fd";
        let object = ObjectId {
            volume: 2,
            file_id: vec![7; 16],
        };
        let sha256 = [1; 32];
        let policy_digest = [2; 32];
        let request = ApprovalRequest {
            request_id: request_id.into(),
            user_sid: "S-1-5-21-1-2-3-1001".into(),
            file_sha256: sha256.to_vec(),
            template_id: "elev.app.nochild".into(),
            reason: "Run approved report".into(),
            action: 3,
            args,
            evidence: Some(Evidence {
                full_sha256: sha256.to_vec(),
                final_path: path.into(),
                volume_file_id: Some(object.clone()),
                ..Default::default()
            }),
            session_correlation: vec![1],
            client_nonce: vec![9],
            argv_digest: argv.to_vec(),
            revision: 1,
            ..Default::default()
        };
        let outbound = Frame::internal_v2(&InternalFrame {
            correlation_id: vec![3; 16],
            op: Some(Operation::SubmitApproval(SubmitApproval {
                raw_approval_request: request.encode_to_vec(),
            })),
        })
        .unwrap();
        let received = outbound.decode_internal_v2().unwrap();
        let Some(Operation::SubmitApproval(submission)) = received.op else {
            panic!("wrong wire operation")
        };
        let approved = ApprovalRequest::decode(submission.raw_approval_request.as_slice()).unwrap();
        common_policy::validate_approval_request(&approved).unwrap();
        let mut tampered = approved.clone();
        tampered.args.pop();
        assert!(common_policy::validate_approval_request(&tampered).is_err());

        let grant = Grant {
            grant_id: grant_id.into(),
            request_id: request_id.into(),
            host: "host-one".into(),
            user_sid: approved.user_sid.clone(),
            full_sha256: approved.file_sha256.clone(),
            argv_digest: approved.argv_digest.clone(),
            template_id: approved.template_id.clone(),
            policy_digest: policy_digest.to_vec(),
            nbf: 1,
            exp: 100,
            max_uses: 1,
            action: 3,
            flow: ElevationFlowV2::ElevationFlowConsent as i32,
            max_duration_seconds: Some(5),
            require_staging: true,
            target_path: path.into(),
            target_volume_file_id: Some(object.clone()),
        };
        let root = SigningKey::from_bytes(&[90; 32]);
        let signer = SigningKey::from_bytes(&[91; 32]);
        let cert = certify(
            &root,
            &KeyCert {
                key_id: "grant-signer".into(),
                public_key: signer.verifying_key().to_bytes().to_vec(),
                usages: vec![PayloadType::Grant as i32],
                not_before: 0,
                not_after: 200,
            },
        );
        let envelope = sign_grant(&signer, &cert, &grant).encode_to_vec();
        let reply = Frame::internal_v2(&InternalFrame {
            correlation_id: received.correlation_id,
            op: Some(Operation::DecisionSync(DecisionSync {
                request_id: request_id.into(),
                revision: 2,
                state: "approved_grant".into(),
                raw_grant_envelope: Some(envelope),
                ..Default::default()
            })),
        })
        .unwrap();
        let Some(Operation::DecisionSync(decision)) = reply.decode_internal_v2().unwrap().op else {
            panic!("wrong decision operation")
        };
        let raw = decision.raw_grant_envelope.unwrap();
        let roots = [root.verifying_key()];
        let trust = Trust {
            roots: &roots,
            revoked_key_ids: &[],
            trusted_unix_seconds: 45,
        };
        let mut target = GrantTarget {
            host: "host-one",
            request_id,
            user_sid: &approved.user_sid,
            full_sha256: &sha256,
            argv_digest: &argv,
            policy_digest: &policy_digest,
            template_id: &approved.template_id,
            path,
            object: &object,
            action: 3,
        };
        let altered = bind_arguments(FileKind::Exe, path, &tampered.args).unwrap();
        target.argv_digest = &altered;
        assert!(verify_grant(&raw, &trust, &target).is_err());
        target.argv_digest = &argv;
        let swapped_id = ObjectId {
            volume: 2,
            file_id: vec![8; 16],
        };
        target.object = &swapped_id;
        assert!(verify_grant(&raw, &trust, &target).is_err());
        target.object = &object;
        let verified = verify_grant(&raw, &trust, &target).unwrap();
        let revoked = Trust {
            revoked_key_ids: &["grant-signer".into()],
            ..trust
        };
        assert!(matches!(
            verify_grant(&raw, &revoked, &target),
            Err(common_crypto::Error::Usage)
        ));
        assert_eq!(verified.payload.max_duration_seconds, Some(5));

        let mut db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE grant_use(id TEXT, envelope_hash BLOB, exp INT, remaining INT, revoked INT, request_id TEXT DEFAULT '00000000-0000-0000-0000-000000000001')").unwrap();
        db.execute_batch(receipts::SCHEMA).unwrap();
        db.execute(
            "INSERT INTO grant_use(id,envelope_hash,exp,remaining,revoked,request_id) VALUES (?, ?, ?, 1, 0, ?)",
            rusqlite::params![
                grant_id,
                verified.raw_envelope_digest.as_slice(),
                verified.payload.exp,request_id
            ],
        )
        .unwrap();
        consume_grant(&mut db, grant_id, &verified.raw_envelope_digest, 45).unwrap();
        assert!(consume_grant(&mut db, grant_id, &verified.raw_envelope_digest, 45).is_err());
        let events = receipts::drain(&mut db, 0, 16).unwrap();
        let response = Frame::internal_v2(&InternalFrame {
            correlation_id: vec![1],
            op: Some(Operation::GrantReceipts(
                win_ipc::internal_v2::DrainGrantReceiptsResponse { events },
            )),
        })
        .unwrap();
        let Some(Operation::GrantReceipts(batch)) = response.decode_internal_v2().unwrap().op
        else {
            panic!("wrong receipt operation");
        };
        assert_eq!(batch.events.len(), 1);
        let event = &batch.events[0];
        assert_eq!(event.grant_envelope_sha256, verified.raw_envelope_digest);
        assert_eq!(event.request_id, request_id);
        assert_eq!(event.phase, common_policy::GRANT_CONSUMED);
        assert!(receipts::drain(&mut db, event.seq, 16).unwrap().is_empty());
    }
}
