use anyhow::{ensure, Result};
use common_proto::m2::GrantReceiptEvent;
use rusqlite::{params, Connection, Row, Transaction};

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS grant_receipt_outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, grant_id TEXT NOT NULL,
        request_id TEXT NOT NULL, envelope_hash BLOB NOT NULL, phase TEXT NOT NULL,
        occurred INTEGER NOT NULL, pid INTEGER, error TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS grant_last_launch (
        grant_id TEXT PRIMARY KEY, debit_seq INTEGER NOT NULL, completed INTEGER NOT NULL,
        pid INTEGER, error TEXT NOT NULL);";

fn event(row: &Row<'_>) -> rusqlite::Result<GrantReceiptEvent> {
    Ok(GrantReceiptEvent {
        seq: row.get(0)?,
        grant_id: row.get(1)?,
        request_id: row.get(2)?,
        grant_envelope_sha256: row.get(3)?,
        phase: row.get(4)?,
        occurred_at_unix: row.get(5)?,
        pid: row.get(6)?,
        error: row.get(7)?,
    })
}

// Read the immutable identity from the same ledger row as the state change.
pub(crate) fn append(
    tx: &Transaction<'_>,
    id: &str,
    phase: &str,
    now: i64,
    error: &str,
) -> Result<u64> {
    let receipt = tx.query_row(
        "INSERT INTO grant_receipt_outbox(grant_id, request_id, envelope_hash, phase, occurred, error)
         SELECT id, request_id, envelope_hash, ?2, ?3, ?4 FROM grant_use WHERE id=?1
         RETURNING seq, grant_id, request_id, envelope_hash, phase, occurred, pid, error",
        params![id, phase, now, error], event)?;
    ensure!(
        common_policy::validate_grant_receipt(&receipt),
        "invalid grant receipt"
    );
    Ok(receipt.seq)
}

pub(crate) fn install(
    tx: &Transaction<'_>,
    grant: &common_proto::m2::Grant,
    digest: &[u8; 32],
    raw: &[u8],
    now: i64,
) -> Result<()> {
    let inserted = tx.execute(
        "INSERT INTO grant_use (id,envelope_hash,raw_envelope,exp,remaining,request_id)
         VALUES (?1,?2,?3,?4,?5,?6) ON CONFLICT(id) DO NOTHING",
        params![
            grant.grant_id,
            digest,
            raw,
            grant.exp,
            grant.max_uses,
            grant.request_id
        ],
    )?;
    if inserted == 1 {
        append(tx, &grant.grant_id, common_policy::GRANT_INSTALLED, now, "")?;
    } else {
        let same: bool = tx.query_row(
            "SELECT envelope_hash=?2 FROM grant_use WHERE id=?1",
            params![grant.grant_id, digest],
            |r| r.get(0),
        )?;
        ensure!(same, "immutable grant envelope changed");
    }
    Ok(())
}

pub(crate) fn finish_launch(
    db: &mut Connection,
    id: &str,
    debit: u64,
    now: i64,
    outcome: Result<u32, &str>,
) -> Result<()> {
    let (pid, reason) = match outcome {
        Ok(pid) => (Some(pid), ""),
        Err(reason) => {
            let trimmed = reason.trim();
            (
                None,
                if trimmed.is_empty() {
                    "launch failed"
                } else {
                    &trimmed[..trimmed.floor_char_boundary(1024)]
                },
            )
        }
    };
    let tx = db.transaction()?;
    let updated = tx.execute(
        "UPDATE grant_last_launch SET completed=1,pid=?3,error=?4
        WHERE grant_id=?1 AND debit_seq=?2 AND completed=0",
        params![id, debit, pid, reason],
    )?;
    ensure!(updated == 1, "missing grant launch");
    if let Some(pid) = pid {
        let changed = tx.execute(
            "UPDATE grant_receipt_outbox SET pid=?1 WHERE seq=?2",
            params![pid, debit],
        )?;
        ensure!(changed == 1, "missing grant debit receipt");
    } else {
        append(&tx, id, common_policy::GRANT_FAILED, now, reason)?;
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn drain(db: &mut Connection, ack: u64, limit: u32) -> Result<Vec<GrantReceiptEvent>> {
    let tx = db.transaction()?;
    // Deletion is the durable ACK. Older ACKs cannot restore deleted rows and
    // AUTOINCREMENT prevents sequence reuse after the queue becomes empty.
    let highest: u64 = tx.query_row(
        "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='grant_receipt_outbox'),0)",
        [],
        |row| row.get(0),
    )?;
    ensure!(ack <= highest, "ACK exceeds last issued sequence");
    tx.execute("DELETE FROM grant_receipt_outbox WHERE seq <= ?1", [ack])?;
    let events = tx
        .prepare(
            "SELECT seq,grant_id,request_id,envelope_hash,phase,occurred,pid,error
         FROM grant_receipt_outbox ORDER BY seq LIMIT ?1",
        )?
        .query_map([limit.min(128)], event)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    tx.commit()?;
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::m2::consume_grant;
    use common_policy::{GRANT_CONSUMED, GRANT_FAILED, GRANT_INSTALLED};
    use common_proto::m2::Grant;

    #[test]
    fn receipts_commit_with_grant_transitions_and_replay_until_ack() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        db.execute_batch(
            "CREATE TABLE grant_use(id TEXT PRIMARY KEY,request_id TEXT,envelope_hash BLOB,
            raw_envelope BLOB,exp INTEGER,remaining INTEGER,revoked INTEGER DEFAULT 0)",
        )?;
        db.execute_batch(SCHEMA)?;
        let grant = Grant {
            grant_id: uuid::Uuid::new_v4().to_string(),
            request_id: uuid::Uuid::new_v4().to_string(),
            exp: 100,
            max_uses: 3,
            ..Default::default()
        };
        let id = &grant.grant_id;
        let digest = [4; 32];
        {
            let tx = db.transaction()?;
            assert!(install(&tx, &grant, &digest, b"raw", 0).is_err());
        }
        assert_eq!(
            db.query_row("SELECT count(*) FROM grant_use", [], |r| r.get::<_, i32>(0))?,
            0
        );
        let tx = db.transaction()?;
        install(&tx, &grant, &digest, b"raw", 1)?;
        install(&tx, &grant, &digest, b"raw", 1)?;
        tx.commit()?;
        assert!(consume_grant(&mut db, id, &digest, 0).is_err());
        assert_eq!(
            db.query_row("SELECT remaining FROM grant_use", [], |r| r
                .get::<_, i32>(0))?,
            3
        );
        let debit = consume_grant(&mut db, id, &digest, 2)?;
        finish_launch(&mut db, id, debit, 2, Ok(124))?;
        let debit = consume_grant(&mut db, id, &digest, 3)?;
        assert!(finish_launch(&mut db, id, debit, 0, Err("failed")).is_err());
        finish_launch(&mut db, id, debit, 3, Err(&"오류".repeat(512)))?;
        let events = drain(&mut db, 0, 10)?;
        assert_eq!(
            events.iter().map(|e| e.phase.as_str()).collect::<Vec<_>>(),
            [
                GRANT_INSTALLED,
                GRANT_CONSUMED,
                GRANT_CONSUMED,
                GRANT_FAILED
            ]
        );
        assert!(events.iter().all(common_policy::validate_grant_receipt));
        assert_eq!(events[1].pid, Some(124));
        assert_eq!(drain(&mut db, 0, 2)?, events[..2]);
        assert_eq!(drain(&mut db, events[1].seq, 1)?, events[2..3]);
        assert_eq!(drain(&mut db, events[0].seq, 20)?, events[2..]);
        assert!(drain(&mut db, events[3].seq, 1)?.is_empty());
        assert!(consume_grant(&mut db, id, &digest, 4)? > events[3].seq);
        Ok(())
    }
}

/// An interrupted debit can survive with no verified launch result.
pub(crate) fn launch_note(completed: Option<bool>, pid: Option<u32>) -> String {
    match (completed, pid) {
        (Some(true), Some(pid)) => {
            format!("프로세스 시작 확인 (PID {pid}) · 종료 결과는 알 수 없습니다.")
        }
        (Some(true), None) => {
            "시작 실패 · 권한이 소진될 수 있습니다. 지원번호로 문의하세요.".into()
        }
        (Some(false), _) => {
            "실행 시도 · 결과 미확인. 다시 실행하기 전에 지원번호로 문의하세요.".into()
        }
        _ => "실행 정보 없음".into(),
    }
}
#[test]
fn launch_requires_a_completed_receipt() {
    assert!(launch_note(None, None).contains("정보 없음"));
    assert!(launch_note(Some(false), Some(42)).contains("미확인"));
    assert!(launch_note(Some(true), None).contains("실패"));
    assert!(launch_note(Some(true), Some(42)).contains("PID 42"));
}
