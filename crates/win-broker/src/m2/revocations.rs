use anyhow::{Context, Result};
use common_crypto::{verify_revocation_set, Trust};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeSet;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS broker_revocations (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1), epoch BLOB NOT NULL,
        digest BLOB NOT NULL, raw BLOB NOT NULL, signature BLOB NOT NULL, ids TEXT NOT NULL);";

pub(crate) fn load(db: &Connection, configured: &[String]) -> Result<Vec<String>> {
    let persisted: Option<String> = db
        .query_row(
            "SELECT ids FROM broker_revocations WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let mut ids: BTreeSet<String> = configured.iter().cloned().collect();
    if let Some(json) = persisted {
        ids.extend(serde_json::from_str::<Vec<String>>(&json)?);
    }
    Ok(ids.into_iter().collect())
}

pub(crate) fn accept(
    db: &mut Connection,
    raw: &[u8],
    signature: &[u8],
    trust: &Trust<'_>,
) -> Result<Vec<String>> {
    let tx = db.transaction()?;
    let previous = tx
        .query_row(
            "SELECT epoch,digest FROM broker_revocations WHERE singleton=1",
            [],
            |row| Ok((row.get::<_, [u8; 8]>(0)?, row.get::<_, [u8; 32]>(1)?)),
        )
        .optional()?;
    let now = trust.trusted_unix_seconds.try_into()?;
    let floor = previous.map_or(0, |(epoch, _)| u64::from_be_bytes(epoch));
    let verified = trust
        .roots
        .iter()
        .find_map(|root| {
            verify_revocation_set(
                root,
                raw,
                signature,
                now,
                floor,
                previous.as_ref().map(|p| &p.1),
            )
            .ok()
        })
        .context("invalid, expired or conflicting root revocation set")?;
    let ids = verified.merged_key_ids(&Trust {
        revoked_key_ids: &[],
        ..*trust
    });
    tx.execute(
        "INSERT OR REPLACE INTO broker_revocations(singleton,epoch,digest,raw,signature,ids)
        VALUES(1,?1,?2,?3,?4,?5)",
        params![
            verified.epoch().to_be_bytes(),
            verified.digest(),
            raw,
            signature,
            serde_json::to_string(&ids)?
        ],
    )?;
    tx.commit()?;
    Ok(verified.merged_key_ids(trust))
}

#[cfg(test)]
mod tests {
    use super::*;
    use common_crypto::{
        certify, sign_bundle_v2, sign_revocation_set, verify_bundle_v2, BundleFloor, BundleTarget,
        Phase,
    };
    use common_proto::{
        m2::{BundleV2, RevocationSet},
        KeyCert, PayloadType,
    };
    use ed25519_dalek::SigningKey;
    use prost::Message;

    #[test]
    fn persists_signed_floor_rejects_conflicts_and_denies_revoked_bundle_key() -> Result<()> {
        let root = SigningKey::from_bytes(&[31; 32]);
        let signer = SigningKey::from_bytes(&[41; 32]);
        let configured = ["config-key".into()];
        let trust = Trust {
            roots: &[root.verifying_key()],
            revoked_key_ids: &configured,
            trusted_unix_seconds: 5,
        };
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let signed = |epoch, key: &str| {
            sign_revocation_set(
                &root,
                &RevocationSet {
                    epoch,
                    revoked_key_ids: vec![key.into()],
                    issued_at_unix: 1,
                    expires_at_unix: 20,
                },
            )
        };
        let set = signed(2, "bundle-key")?;
        let ids = accept(&mut db, &set.raw_payload, &set.signature, &trust)?;
        assert_eq!(ids, ["bundle-key", "config-key"]);
        assert_eq!(
            accept(&mut db, &set.raw_payload, &set.signature, &trust)?,
            ids
        );
        for bad in [signed(1, "older")?, signed(2, "fork")?] {
            assert!(accept(&mut db, &bad.raw_payload, &bad.signature, &trust).is_err());
        }
        assert!(accept(&mut db, &set.raw_payload, &[0; 64], &trust).is_err());
        let expired = Trust {
            trusted_unix_seconds: 20,
            ..trust
        };
        assert!(accept(&mut db, &set.raw_payload, &set.signature, &expired).is_err());
        let persisted = load(&db, &configured)?;
        assert_eq!(persisted, ids);
        let cert = certify(
            &root,
            &KeyCert {
                key_id: "bundle-key".into(),
                public_key: signer.verifying_key().to_bytes().to_vec(),
                usages: vec![PayloadType::BundleV2 as i32],
                not_before: 0,
                not_after: 10,
            },
        );
        let raw = sign_bundle_v2(&signer, &cert, &BundleV2::default()).encode_to_vec();
        let target = BundleTarget {
            host: "host",
            group: "group",
            generation: 1,
            features: &[],
        };
        let floor = BundleFloor {
            highest_seen: 0,
            digest: [0; 32],
            phase: Phase::Applied,
            min_domain: 2,
        };
        let revoked = Trust {
            revoked_key_ids: &persisted,
            ..trust
        };
        assert!(matches!(
            verify_bundle_v2(&raw, &revoked, &target, &floor),
            Err(common_crypto::Error::Usage)
        ));
        Ok(())
    }
}
