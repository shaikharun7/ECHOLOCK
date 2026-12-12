import hashlib
import json
from datetime import datetime, timezone
import sqlite3

GENESIS_HASH = "0" * 64


def _compute_entry_hash(
    prev_hash: str, timestamp_utc: str, action: str, target_type: str, target_id: str, details: str
) -> str:
    payload = f"{prev_hash}|{timestamp_utc}|{action}|{target_type}|{target_id}|{details}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def log_audit(
    conn: sqlite3.Connection,
    action: str,
    target_type: str,
    target_id: str | int,
    details: dict | str = "",
) -> dict:
    """Append a tamper-evident entry to the hash-chained audit log."""
    last = conn.execute("SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH

    timestamp_utc = datetime.now(timezone.utc).isoformat()
    details_str = json.dumps(details, sort_keys=True) if isinstance(details, dict) else str(details)
    target_id_str = str(target_id)
    entry_hash = _compute_entry_hash(prev_hash, timestamp_utc, action, target_type, target_id_str, details_str)

    cur = conn.execute(
        """INSERT INTO audit_logs (timestamp_utc, action, target_type, target_id, details, prev_hash, entry_hash)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (timestamp_utc, action, target_type, target_id_str, details_str, prev_hash, entry_hash),
    )
    return {
        "id": cur.lastrowid,
        "timestamp_utc": timestamp_utc,
        "action": action,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(conn: sqlite3.Connection) -> dict:
    """Walk the entire audit_logs table and verify cryptographic continuity."""
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id ASC").fetchall()
    expected_prev = GENESIS_HASH

    for row in rows:
        if row["prev_hash"] != expected_prev:
            return {
                "valid": False,
                "checked_entries": row["id"],
                "broken_at_id": row["id"],
                "reason": "prev_hash mismatch (possible deleted or reordered row)",
            }
        recomputed = _compute_entry_hash(
            row["prev_hash"],
            row["timestamp_utc"],
            row["action"],
            row["target_type"],
            row["target_id"],
            row["details"],
        )
        if recomputed != row["entry_hash"]:
            return {
                "valid": False,
                "checked_entries": row["id"],
                "broken_at_id": row["id"],
                "reason": "entry_hash mismatch (row content modified after logging)",
            }
        expected_prev = row["entry_hash"]

    return {
        "valid": True,
        "total_entries": len(rows),
        "head_hash": expected_prev,
    }
