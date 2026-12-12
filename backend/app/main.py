from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
from pathlib import Path
import threading
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.core.audit import log_audit, verify_audit_chain
from app.core.config import ALLOWED_EXTENSIONS, FRONTEND_DIR, VAULT_DIR
from app.core.database import get_conn, init_db
from app.core.vault import (
    finalize_vault_file,
    remove_vault_file,
    sanitize_filename,
    stream_upload_to_temp,
    verify_evidence_integrity,
)
from app.ingestion.structured import STRUCTURED_EXTENSIONS, ingest_structured_evidence
from app.ingestion.unstructured import UNSTRUCTURED_EXTENSIONS, ingest_unstructured_evidence
from app.intelligence.embeddings import prewarm_embedding_model
from app.intelligence.graph import build_chronological_graph
from app.intelligence.rag import (
    answer_question,
    explain_finding,
    generate_case_summary,
    get_evidence_item_context,
    get_ollama_status,
    prewarm_ollama_model,
)
from app.intelligence.triage import load_rules
from app.reports.exporter import export_timeline_csv, generate_investigation_pdf

init_db()

_PROCESSING_IDS: set[int] = set()
_PROCESSING_LOCK = threading.Lock()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not os.getenv("PYTEST_CURRENT_TEST"):
        is_render = os.getenv("RENDER", "").strip().lower() in {"1", "true", "yes"}
        disable_prewarm = os.getenv("ECHOLOCK_DISABLE_PREWARM", "").strip().lower() in {"1", "true", "yes"}
        if not (is_render or disable_prewarm):
            threading.Thread(target=prewarm_embedding_model, daemon=True).start()
        threading.Thread(target=prewarm_ollama_model, daemon=True).start()
    yield


app = FastAPI(
    title="ECHOLOCK — Offline Digital Evidence Intelligence",
    version="2.0.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class InvestigationIn(BaseModel):
    name: str
    description: str = ""


class FindingReviewIn(BaseModel):
    status: str  # open, confirmed, false_positive
    analyst_note: str = ""


class AssistantAskIn(BaseModel):
    query: str
    top_k: int = 6
    use_llm: bool = True
    model: str | None = None


@app.get("/api/health")
def health():
    return {"status": "ok", "mode": "offline_local_first", "version": "2.0.0"}


@app.get("/api/assistant/status")
def assistant_status(model: str | None = None):
    return get_ollama_status(model=model)


@app.post("/api/investigations")
def create_investigation(payload: InvestigationIn):
    now = datetime.now(timezone.utc).isoformat()
    conn = get_conn()
    cur = conn.execute(
        "INSERT INTO investigations (name, description, created_at) VALUES (?, ?, ?)",
        (payload.name.strip(), payload.description.strip(), now),
    )
    inv_id = cur.lastrowid
    log_audit(conn, "CREATE_INVESTIGATION", "investigation", inv_id, {"name": payload.name.strip()})
    conn.commit()
    row = dict(conn.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone())
    conn.close()
    return row


@app.get("/api/investigations")
def list_investigations():
    conn = get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM investigations ORDER BY id DESC").fetchall()]
    conn.close()
    return rows


@app.get("/api/audit")
def list_audit_logs():
    conn = get_conn()
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()]
    conn.close()
    return rows


@app.get("/api/audit/verify")
def verify_audit():
    conn = get_conn()
    result = verify_audit_chain(conn)
    conn.close()
    return result


@app.post("/api/investigations/{inv_id}/evidence")
async def upload_evidence(inv_id: int, file: UploadFile = File(...)):
    conn = get_conn()
    inv = conn.execute("SELECT id FROM investigations WHERE id = ?", (inv_id,)).fetchone()
    if not inv:
        conn.close()
        raise HTTPException(status_code=404, detail="Investigation not found.")

    clean_name = sanitize_filename(file.filename)
    ext = Path(clean_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        conn.close()
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}",
        )

    case_vault_dir = VAULT_DIR / f"inv_{inv_id}"
    temp_path, sha256, size_bytes = await stream_upload_to_temp(file, case_vault_dir)
    final_path: Path | None = None

    try:
        dup = conn.execute(
            "SELECT id, filename FROM evidence WHERE investigation_id = ? AND sha256 = ?",
            (inv_id, sha256),
        ).fetchone()
        if dup:
            raise HTTPException(
                status_code=409,
                detail=f"Duplicate evidence in this investigation (matches '{dup['filename']}', ID #{dup['id']}).",
            )

        candidate_path = case_vault_dir / f"{sha256[:12]}_{clean_name}"
        collision = conn.execute(
            "SELECT id FROM evidence WHERE investigation_id = ? AND stored_path = ?",
            (inv_id, str(candidate_path)),
        ).fetchone()
        final_path = case_vault_dir / f"{sha256}_{clean_name}" if collision else candidate_path

        now = datetime.now(timezone.utc).isoformat()
        cur = conn.execute(
            """INSERT INTO evidence (investigation_id, filename, stored_path, sha256, size_bytes, uploaded_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (inv_id, clean_name, str(final_path), sha256, size_bytes, now),
        )
        ev_id = cur.lastrowid
        log_audit(
            conn,
            "UPLOAD_EVIDENCE",
            "evidence",
            ev_id,
            {"investigation_id": inv_id, "filename": clean_name, "sha256": sha256, "size_bytes": size_bytes},
        )
        finalize_vault_file(temp_path, final_path)
        conn.commit()
        row = dict(conn.execute("SELECT * FROM evidence WHERE id = ?", (ev_id,)).fetchone())
        return row
    except HTTPException:
        conn.rollback()
        raise
    except Exception:
        conn.rollback()
        if final_path is not None and final_path.exists():
            recorded = conn.execute(
                "SELECT id FROM evidence WHERE stored_path = ?", (str(final_path),)
            ).fetchone()
            if not recorded:
                remove_vault_file(final_path)
        raise
    finally:
        temp_path.unlink(missing_ok=True)
        conn.close()


@app.get("/api/investigations/{inv_id}/evidence")
def list_evidence(inv_id: int):
    conn = get_conn()
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM evidence WHERE investigation_id = ? ORDER BY id DESC", (inv_id,)
        ).fetchall()
    ]
    conn.close()
    return rows


@app.post("/api/evidence/{ev_id}/verify")
def verify_evidence(ev_id: int):
    conn = get_conn()
    try:
        ev = verify_evidence_integrity(conn, ev_id)
        return {"evidence_id": ev["id"], "filename": ev["filename"], "integrity": "verified", "sha256": ev["sha256"]}
    finally:
        conn.close()


@app.delete("/api/evidence/{ev_id}")
def delete_evidence(ev_id: int):
    conn = get_conn()
    ev = conn.execute("SELECT * FROM evidence WHERE id = ?", (ev_id,)).fetchone()
    if not ev:
        conn.close()
        raise HTTPException(status_code=404, detail="Evidence item not found.")

    removed_from_disk = remove_vault_file(Path(ev["stored_path"]))
    _clear_evidence_derived_rows(conn, ev_id, commit=False)
    conn.execute("DELETE FROM evidence WHERE id = ?", (ev_id,))
    log_audit(
        conn,
        "DELETE_EVIDENCE",
        "evidence",
        ev_id,
        {
            "investigation_id": ev["investigation_id"],
            "filename": ev["filename"],
            "sha256": ev["sha256"],
            "removed_from_disk": removed_from_disk,
        },
    )
    conn.commit()
    conn.close()
    return {"deleted": True, "evidence_id": ev_id, "filename": ev["filename"]}


def _clear_evidence_derived_rows(conn, ev_id: int, commit: bool = True) -> None:
    """Remove previously extracted events, chunks, embeddings, and rebuild FTS5 indexes."""
    event_ids = [r[0] for r in conn.execute("SELECT id FROM events WHERE evidence_id = ?", (ev_id,)).fetchall()]
    chunk_ids = [r[0] for r in conn.execute("SELECT id FROM pdf_chunks WHERE evidence_id = ?", (ev_id,)).fetchall()]

    if event_ids:
        placeholders = ",".join("?" for _ in event_ids)
        conn.execute(f"DELETE FROM embeddings WHERE item_type = 'event' AND item_id IN ({placeholders})", event_ids)
    if chunk_ids:
        placeholders = ",".join("?" for _ in chunk_ids)
        conn.execute(f"DELETE FROM embeddings WHERE item_type = 'pdf_chunk' AND item_id IN ({placeholders})", chunk_ids)

    conn.execute("DELETE FROM events WHERE evidence_id = ?", (ev_id,))
    conn.execute("DELETE FROM pdf_chunks WHERE evidence_id = ?", (ev_id,))
    if event_ids:
        conn.execute("INSERT INTO events_fts(events_fts) VALUES('rebuild')")
    if chunk_ids:
        conn.execute("INSERT INTO pdf_chunks_fts(pdf_chunks_fts) VALUES('rebuild')")
    if commit:
        conn.commit()


@app.post("/api/evidence/{ev_id}/process")
def process_evidence(
    ev_id: int,
    source_tz: str | None = None,
    embed: bool = True,
    reprocess: bool = False,
):
    with _PROCESSING_LOCK:
        if ev_id in _PROCESSING_IDS:
            raise HTTPException(status_code=409, detail="Evidence item is already being processed.")
        _PROCESSING_IDS.add(ev_id)

    conn = get_conn()
    try:
        ev = verify_evidence_integrity(conn, ev_id)
        if ev["status"] == "processed" and not reprocess:
            raise HTTPException(status_code=409, detail="Evidence item has already been processed.")

        if reprocess:
            _clear_evidence_derived_rows(conn, ev_id)

        ext = Path(ev["stored_path"]).suffix.lower()
        if ext in STRUCTURED_EXTENSIONS:
            result = ingest_structured_evidence(
                conn, ev, source_tz=source_tz, generate_embeddings=embed
            )
            return {"status": "processed", "integrity": "verified", "pipeline": "structured", **result}

        if ext in UNSTRUCTURED_EXTENSIONS:
            result = ingest_unstructured_evidence(conn, ev, generate_embeddings=embed)
            return {"status": "processed", "integrity": "verified", "pipeline": "unstructured", **result}

        raise HTTPException(status_code=400, detail=f"No parser registered for '{ext}'.")
    finally:
        conn.close()
        with _PROCESSING_LOCK:
            _PROCESSING_IDS.discard(ev_id)


@app.get("/api/investigations/{inv_id}/timeline")
def get_timeline(
    inv_id: int,
    source: str | None = None,
    username: str | None = None,
    unparsed_only: bool = False,
    include_raw: bool = False,
):
    conn = get_conn()
    clauses = ["investigation_id = ?"]
    params: list = [inv_id]

    if source:
        clauses.append("source = ?")
        params.append(source)
    if username:
        clauses.append("username = ?")
        params.append(username)
    if unparsed_only:
        clauses.append("timestamp_utc IS NULL")

    where_sql = " AND ".join(clauses)
    cols = (
        "*"
        if include_raw
        else "id, investigation_id, evidence_id, timestamp_utc, raw_timestamp, ts_assumption, source, username, host, ip_address, action, message"
    )
    rows = conn.execute(
        f"""SELECT {cols} FROM events
            WHERE {where_sql}
            ORDER BY CASE WHEN timestamp_utc IS NULL THEN 1 ELSE 0 END,
                     timestamp_utc ASC, id ASC""",
        params,
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.get("/api/investigations/{inv_id}/documents")
def list_document_chunks(inv_id: int, evidence_id: int | None = None):
    conn = get_conn()
    if evidence_id is not None:
        rows = conn.execute(
            "SELECT * FROM pdf_chunks WHERE investigation_id = ? AND evidence_id = ? ORDER BY page_num, id",
            (inv_id, evidence_id),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM pdf_chunks WHERE investigation_id = ? ORDER BY evidence_id, page_num, id",
            (inv_id,),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.get("/api/rules")
def list_triage_rules():
    return [{k: v for k, v in r.items() if k != "regex"} for r in load_rules()]


@app.get("/api/investigations/{inv_id}/findings")
def list_findings(inv_id: int, status: str | None = None, severity: str | None = None):
    conn = get_conn()
    clauses = ["f.investigation_id = ?"]
    params: list = [inv_id]

    if status:
        clauses.append("f.status = ?")
        params.append(status)
    if severity:
        clauses.append("f.severity = ?")
        params.append(severity)

    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        f"""SELECT f.*, e.timestamp_utc, e.source, e.username, e.host, e.ip_address, e.message
            FROM findings f
            JOIN events e ON f.event_id = e.id
            WHERE {where_sql}
            ORDER BY f.id DESC""",
        params,
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


@app.patch("/api/findings/{finding_id}/review")
def review_finding(finding_id: int, payload: FindingReviewIn):
    if payload.status not in {"open", "confirmed", "false_positive"}:
        raise HTTPException(
            status_code=400,
            detail="Status must be one of: open, confirmed, false_positive.",
        )

    conn = get_conn()
    existing = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if not existing:
        conn.close()
        raise HTTPException(status_code=404, detail="Finding not found.")

    conn.execute(
        "UPDATE findings SET status = ?, analyst_note = ? WHERE id = ?",
        (payload.status, payload.analyst_note.strip(), finding_id),
    )
    log_audit(
        conn,
        "REVIEW_FINDING",
        "finding",
        finding_id,
        {
            "rule_id": existing["rule_id"],
            "old_status": existing["status"],
            "new_status": payload.status,
            "analyst_note": payload.analyst_note.strip(),
        },
    )
    conn.commit()
    updated = dict(conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone())
    conn.close()
    return updated


@app.get("/api/investigations/{inv_id}/graph")
def get_relationship_graph(inv_id: int):
    conn = get_conn()
    events = [
        dict(r)
        for r in conn.execute(
            "SELECT id, timestamp_utc, source, username, host, ip_address FROM events WHERE investigation_id = ?",
            (inv_id,),
        ).fetchall()
    ]
    conn.close()
    return build_chronological_graph(events)


@app.post("/api/investigations/{inv_id}/assistant/ask")
def assistant_ask(inv_id: int, payload: AssistantAskIn):
    conn = get_conn()
    try:
        result = answer_question(
            conn,
            inv_id,
            payload.query,
            top_k=payload.top_k,
            use_llm=payload.use_llm,
            model=payload.model,
        )
        log_audit(
            conn,
            "ASSISTANT_QUERY",
            "investigation",
            inv_id,
            {
                "query": payload.query,
                "mode": result["mode"],
                "model": result.get("model"),
                "hits": len(result["evidence"]),
            },
        )
        conn.commit()
        return result
    finally:
        conn.close()


@app.get("/api/investigations/{inv_id}/context/{item_type}/{item_id}")
def evidence_item_context(inv_id: int, item_type: str, item_id: int, window: int = 2):
    if item_type not in {"event", "pdf_chunk"}:
        raise HTTPException(status_code=400, detail="item_type must be 'event' or 'pdf_chunk'.")
    conn = get_conn()
    try:
        ctx = get_evidence_item_context(conn, inv_id, item_type, item_id, window=max(1, min(window, 10)))
        if not ctx:
            raise HTTPException(status_code=404, detail="Evidence item not found in this investigation.")
        return ctx
    finally:
        conn.close()


@app.post("/api/investigations/{inv_id}/assistant/summary")
def assistant_summary(inv_id: int, use_llm: bool = True, model: str | None = None):
    conn = get_conn()
    try:
        result = generate_case_summary(conn, inv_id, use_llm=use_llm, model=model)
        if "error" in result:
            raise HTTPException(status_code=404, detail=result["error"])
        log_audit(
            conn,
            "ASSISTANT_SUMMARY",
            "investigation",
            inv_id,
            {"llm_used": result["llm_used"], "model": result.get("model")},
        )
        conn.commit()
        return result
    finally:
        conn.close()


@app.post("/api/findings/{finding_id}/explain")
def assistant_explain_finding(finding_id: int, use_llm: bool = True, model: str | None = None):
    conn = get_conn()
    try:
        result = explain_finding(conn, finding_id, use_llm=use_llm, model=model)
        if "error" in result:
            raise HTTPException(status_code=404, detail=result["error"])
        log_audit(
            conn,
            "ASSISTANT_EXPLAIN_FINDING",
            "finding",
            finding_id,
            {
                "rule_id": result["rule_id"],
                "llm_used": result["llm_used"],
                "model": result.get("model"),
            },
        )
        conn.commit()
        return result
    finally:
        conn.close()


@app.get("/api/investigations/{inv_id}/export/events.csv")
def download_events_csv(inv_id: int):
    conn = get_conn()
    try:
        csv_text = export_timeline_csv(conn, inv_id)
        log_audit(conn, "EXPORT_CSV", "investigation", inv_id, {"format": "csv"})
        conn.commit()
    finally:
        conn.close()

    return StreamingResponse(
        iter([csv_text]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=echolock_case_{inv_id}_timeline.csv"},
    )


@app.get("/api/investigations/{inv_id}/report.pdf")
def download_report_pdf(inv_id: int):
    conn = get_conn()
    try:
        pdf_bytes = generate_investigation_pdf(conn, inv_id)
        log_audit(conn, "EXPORT_PDF_REPORT", "investigation", inv_id, {"format": "pdf"})
        conn.commit()
    except ValueError:
        raise HTTPException(status_code=404, detail="Investigation not found.")
    finally:
        conn.close()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=echolock_case_{inv_id}_report.pdf"},
    )


if FRONTEND_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run("app.main:app", host=host, port=port)
