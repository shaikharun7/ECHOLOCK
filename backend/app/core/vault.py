import hashlib
import os
import re
import shutil
import sqlite3
import stat
import uuid
from pathlib import Path
from fastapi import HTTPException, UploadFile

from app.core.audit import log_audit
from app.core.config import MAX_FILE_BYTES, UPLOAD_CHUNK_SIZE


def sanitize_filename(raw_name: str) -> str:
    """Strip directory paths and unsafe characters from uploaded filenames."""
    base = Path(raw_name or "evidence.bin").name
    clean = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    return clean or "evidence.bin"


def lock_readonly(file_path: Path) -> None:
    """Mark a vaulted evidence file read-only to resist accidental edits."""
    if file_path.exists():
        os.chmod(file_path, stat.S_IREAD)


def unlock_writable(file_path: Path) -> None:
    """Restore write permission before controlled deletion."""
    if file_path.exists():
        os.chmod(file_path, stat.S_IWRITE | stat.S_IREAD)


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 in 1 MB chunks to keep memory usage flat."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(UPLOAD_CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


async def stream_upload_to_temp(upload_file: UploadFile, dest_dir: Path) -> tuple[Path, str, int]:
    """Stream an uploaded file to disk in 1 MB chunks while computing SHA-256."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    temp_path = dest_dir / f".tmp_{uuid.uuid4().hex}"
    hasher = hashlib.sha256()
    total_bytes = 0

    try:
        with open(temp_path, "wb") as out:
            while chunk := await upload_file.read(UPLOAD_CHUNK_SIZE):
                total_bytes += len(chunk)
                if total_bytes > MAX_FILE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MB limit.",
                    )
                hasher.update(chunk)
                out.write(chunk)
    except Exception:
        if temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise

    return temp_path, hasher.hexdigest(), total_bytes


def verify_evidence_integrity(conn: sqlite3.Connection, ev_id: int) -> dict:
    """Mandatory Pre-Processing Integrity Gate."""
    ev = conn.execute("SELECT * FROM evidence WHERE id = ?", (ev_id,)).fetchone()
    if not ev:
        raise HTTPException(status_code=404, detail="Evidence item not found.")

    file_path = Path(ev["stored_path"])
    if not file_path.exists():
        conn.execute("UPDATE evidence SET status = 'missing' WHERE id = ?", (ev_id,))
        log_audit(conn, "INTEGRITY_FILE_MISSING", "evidence", ev_id, {"filename": ev["filename"]})
        conn.commit()
        raise HTTPException(status_code=404, detail="Stored evidence file is missing from the vault.")

    current_hash = compute_sha256(file_path)
    if current_hash != ev["sha256"]:
        conn.execute("UPDATE evidence SET status = 'integrity_failed' WHERE id = ?", (ev_id,))
        log_audit(
            conn,
            "INTEGRITY_CHECK_FAILED",
            "evidence",
            ev_id,
            {
                "filename": ev["filename"],
                "expected_sha256": ev["sha256"],
                "actual_sha256": current_hash,
            },
        )
        conn.commit()
        raise HTTPException(
            status_code=409,
            detail="SHA-256 mismatch! Evidence file was altered after ingestion. Processing aborted.",
        )

    log_audit(
        conn,
        "INTEGRITY_CHECK_PASSED",
        "evidence",
        ev_id,
        {"filename": ev["filename"], "sha256": current_hash},
    )
    conn.commit()
    return dict(ev)


def remove_vault_file(file_path: Path) -> bool:
    """Unlock read-only attribute and delete the file from disk."""
    if not file_path.exists():
        return False
    unlock_writable(file_path)
    file_path.unlink()
    return True


def finalize_vault_file(temp_path: Path, final_path: Path) -> None:
    """Move verified temp upload into its permanent vault path and lock read-only."""
    if final_path.exists():
        unlock_writable(final_path)
        final_path.unlink()
    shutil.move(str(temp_path), str(final_path))
    lock_readonly(final_path)
