import csv
import hashlib
import io
import json
import re
import sqlite3
import sys
from datetime import timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from dateutil import parser as dt_parser

from app.core.audit import log_audit
from app.intelligence.embeddings import encode_texts, store_embedding_blobs
from app.intelligence.triage import run_triage_for_evidence

try:
    csv.field_size_limit(sys.maxsize)
except OverflowError:
    csv.field_size_limit(10 * 1024 * 1024)

STRUCTURED_EXTENSIONS = {".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".txt", ".log"}
_PLACEHOLDER_VALUES = {"n/a", "na", "none", "-", "null", "unknown"}
_TIMESTAMP_KEYS = {
    "datetime", "timestamp", "time", "date", "@timestamp", "timestamp_utc",
    "event_date", "incident_date", "arrest_date", "discovery_date",
    "created_at", "occurred_at", "event_time", "event_time_ist", "time_utc",
}
IPV4_REGEX = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
LOG_TS_REGEX = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$"
)


def extract_ip(text: str) -> str:
    match = IPV4_REGEX.search(text or "")
    return match.group(0) if match else ""


def normalize_timestamp(raw_ts: str | None, source_tz: str | None = None) -> tuple[str | None, str]:
    """Normalize timestamps to ISO-8601 UTC while recording explicit assumptions."""
    if raw_ts is None or not str(raw_ts).strip():
        return None, "Missing timestamp"

    raw_str = str(raw_ts).strip()
    try:
        dt = dt_parser.parse(raw_str)
    except Exception:
        return None, "Malformed timestamp (unparsed)"

    if dt.tzinfo is None:
        if source_tz:
            try:
                tz = ZoneInfo(source_tz)
                dt_utc = dt.replace(tzinfo=tz).astimezone(timezone.utc)
                return dt_utc.isoformat(), f"Naive timestamp converted from {source_tz} to UTC"
            except ZoneInfoNotFoundError:
                pass
        dt_utc = dt.replace(tzinfo=timezone.utc)
        return dt_utc.isoformat(), "Naive timestamp assumed UTC"

    return dt.astimezone(timezone.utc).isoformat(), "Converted to UTC from explicit offset"


def _first_nonempty(rec: dict, *keys: str, ignore_placeholders: bool = False) -> str | None:
    lower_map = {str(k).strip().lower(): v for k, v in rec.items() if k is not None}
    for k in keys:
        val = lower_map.get(k.lower())
        if val is not None:
            s = str(val).strip()
            if s and (not ignore_placeholders or s.lower() not in _PLACEHOLDER_VALUES):
                return s
    return None


def _extract_raw_timestamp(rec: dict, source_tz: str | None) -> tuple[str | None, str | None]:
    direct = _first_nonempty(rec, "datetime", "timestamp", "time", "date", "@timestamp", "timestamp_utc")
    if direct is not None:
        return direct, source_tz

    ev_date = _first_nonempty(rec, "event_date", "incident_date", "arrest_date", "discovery_date", "created_at", "occurred_at")
    if ev_date is None:
        return None, source_tz

    ev_time_ist = _first_nonempty(rec, "event_time_ist")
    if ev_time_ist is not None:
        return f"{ev_date} {ev_time_ist}", source_tz or "Asia/Kolkata"

    ev_time = _first_nonempty(rec, "event_time", "time_utc")
    if ev_time is not None:
        return f"{ev_date} {ev_time}", source_tz

    return ev_date, source_tz


def _build_compact_message(rec: dict) -> str:
    direct = _first_nonempty(
        rec,
        "message",
        "desc",
        "short",
        "description",
        "event_description",
        "forensic_finding",
        "summary",
        "details",
    )
    if direct:
        extras = []
        for k in ("Evidence_Item", "Evidence_Category", "Suspect_Name", "Suspect_Role", "Offense_Sections"):
            v = _first_nonempty(rec, k)
            if v and v.lower() not in direct.lower():
                extras.append(f"{k.replace('_', ' ')}: {v}")
        return f"{direct} ({'; '.join(extras[:3])})" if extras else direct

    priority_keys = [
        "Record_Type", "Activity_Type", "Action", "Anomaly_Type", "Label",
        "Threat_Type", "Attack_Type", "Severity",
        "Resource_Accessed", "File_Name", "User_ID", "IP_Address",
        "Suspect_Name", "Accused_Rank", "Suspect_Role",
        "Evidence_Item", "Evidence_Category", "Recovery_Location",
        "Custody_History", "Offense_Sections", "Case_Status",
        "Victim_Name", "Case_ID", "FIR_Number",
    ]
    parts: list[str] = []
    seen_lower: set[str] = set()
    for k in priority_keys:
        v = _first_nonempty(rec, k)
        if v:
            parts.append(f"{k.replace('_', ' ')}: {v}")
            seen_lower.add(k.lower())
    for k, v in rec.items():
        if k is None:
            continue
        ks = str(k).strip()
        kl = ks.lower()
        if kl in seen_lower or kl in _TIMESTAMP_KEYS:
            continue
        if v is not None and str(v).strip():
            parts.append(f"{ks}: {str(v).strip()}")
            seen_lower.add(kl)
    return " | ".join(parts[:12]) if parts else json.dumps(rec, ensure_ascii=False)


def map_record(rec: dict, default_source: str, source_tz: str | None = None) -> dict:
    """Map Plaso-compatible and generic CSV/log fields into the ECHOLOCK event schema."""
    raw_ts, effective_tz = _extract_raw_timestamp(rec, source_tz)
    utc_ts, assumption = normalize_timestamp(raw_ts, source_tz=effective_tz)

    message = _build_compact_message(rec)
    ip_addr = str(
        _first_nonempty(rec, "ip_address", "ip", "src_ip", "source_ip", "client_ip", "dest_ip", "dst_ip")
        or extract_ip(message)
    )
    action = (
        _first_nonempty(
            rec, "action", "activity_type", "event_type", "event_id", "record_type", "event_phase",
            ignore_placeholders=True,
        )
        or _first_nonempty(rec, "action", "activity_type", "event_type", "event_id", "record_type", "event_phase")
        or "log_event"
    )

    return {
        "timestamp_utc": utc_ts,
        "raw_timestamp": str(raw_ts) if raw_ts is not None else "",
        "ts_assumption": assumption,
        "source": str(
            _first_nonempty(rec, "source", "parser", "activity_type", "filename", "police_station", "analysis_agency")
            or default_source
        ),
        "username": str(
            _first_nonempty(rec, "username", "user", "user_id", "userid", "account", "suspect_name", "actor") or ""
        ),
        "host": str(
            _first_nonempty(
                rec, "host", "hostname", "computer", "computer_name", "device",
                "resource_accessed", "event_location", "recovery_location", "district",
            )
            or ""
        ),
        "ip_address": ip_addr,
        "action": str(action),
        "message": message,
        "raw_json": json.dumps(rec, ensure_ascii=False, sort_keys=True),
    }


def _decode_text_smart(file_path: Path) -> str:
    """Decode UTF-8 (with optional BOM), UTF-16, or CP1252 CSV/text cleanly."""
    raw = file_path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if b"\x00" in raw[:256]:
        return raw.decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def _detect_delimiter(text: str) -> str:
    """Detect CSV delimiter via csv.Sniffer with header-count fallback for irregular rows."""
    lines = [line for line in text.splitlines()[:20] if line.strip()]
    if not lines:
        return ","
    sample = "\n".join(lines)[:8192]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        if dialect.delimiter in {",", ";", "\t", "|"}:
            return dialect.delimiter
    except csv.Error:
        pass

    header = lines[0]
    best_delim = ","
    best_count = header.count(",")
    for candidate in (";", "\t", "|"):
        cnt = header.count(candidate)
        if cnt > best_count:
            best_delim = candidate
            best_count = cnt
    return best_delim


def _read_delimited_records(file_path: Path, is_tsv: bool = False) -> list[dict]:
    """Parse CSV/TSV with BOM stripping, delimiter sniffing, and safe header normalization."""
    text = _decode_text_smart(file_path)
    if not text.strip():
        return []

    delimiter = "\t" if is_tsv else _detect_delimiter(text)

    reader = csv.reader(io.StringIO(text), delimiter=delimiter)
    headers: list[str] | None = None
    records: list[dict] = []

    for row in reader:
        if not any(str(cell).strip() for cell in row):
            continue
        if headers is None:
            seen_counts: dict[str, int] = {}
            headers = []
            for idx, col in enumerate(row):
                base = str(col).strip().lstrip("\ufeff") or f"col_{idx + 1}"
                cnt = seen_counts.get(base, 0) + 1
                seen_counts[base] = cnt
                headers.append(base if cnt == 1 else f"{base}_{cnt}")
            continue

        rec = {
            headers[i]: (row[i] if i < len(row) else "")
            for i in range(len(headers))
        }
        if len(row) > len(headers):
            rec["_extra_columns"] = row[len(headers):]
        records.append(rec)

    return records


def parse_structured_file(
    file_path: Path, source_tz: str | None = None, default_source: str | None = None
) -> list[dict]:
    """Parse CSV, TSV, JSON, JSONL/NDJSON, TXT, or LOG files into normalized event dicts."""
    ext = file_path.suffix.lower()
    raw_records: list[dict] = []

    if ext == ".json":
        data = json.loads(_decode_text_smart(file_path))
        if isinstance(data, list):
            raw_records = [r for r in data if isinstance(r, dict)]
        elif isinstance(data, dict):
            raw_records = data.get("events", [data])
    elif ext in {".jsonl", ".ndjson"}:
        for line in _decode_text_smart(file_path).splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
                raw_records.append(obj if isinstance(obj, dict) else {"message": str(obj)})
            except json.JSONDecodeError:
                raw_records.append({"message": line.strip()})
    elif ext in {".csv", ".tsv"}:
        raw_records = _read_delimited_records(file_path, is_tsv=(ext == ".tsv"))
    elif ext in {".txt", ".log"}:
        for line in _decode_text_smart(file_path).splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            match = LOG_TS_REGEX.match(stripped)
            if match:
                raw_records.append({"timestamp": match.group(1), "message": match.group(2)})
            else:
                raw_records.append({"message": stripped})

    src_name = default_source or file_path.name
    return [map_record(r, default_source=src_name, source_tz=source_tz) for r in raw_records]


def ingest_structured_evidence(
    conn: sqlite3.Connection,
    ev: dict,
    source_tz: str | None = None,
    generate_embeddings: bool = True,
) -> dict:
    """Insert normalized events into SQLite + FTS5, embed, and run MITRE triage."""
    file_path = Path(ev["stored_path"])
    records = parse_structured_file(
        file_path, source_tz=source_tz, default_source=ev.get("filename") or file_path.name
    )

    duplicates = 0
    unparsed_ts = 0
    seen_hashes: set[str] = set()
    unique_records: list[tuple[str, dict]] = []
    event_texts: list[str] = []

    for rec in records:
        row_hash = hashlib.sha256(rec["raw_json"].encode("utf-8")).hexdigest()
        if row_hash in seen_hashes:
            duplicates += 1
            continue
        seen_hashes.add(row_hash)

        if rec["timestamp_utc"] is None:
            unparsed_ts += 1

        unique_records.append((row_hash, rec))
        event_texts.append(
            f"{rec['source']} {rec['username']} {rec['host']} {rec['action']} {rec['message']}"
        )

    # Compute CPU embeddings before opening a SQLite write transaction so concurrent API writes never hit 'database is locked'.
    blobs = encode_texts(event_texts) if (generate_embeddings and event_texts) else []

    inserted = 0
    event_ids: list[int] = []
    for row_hash, rec in unique_records:
        cur = conn.execute(
            """INSERT INTO events
               (investigation_id, evidence_id, row_hash, timestamp_utc, raw_timestamp, ts_assumption,
                source, username, host, ip_address, action, message, raw_json)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                ev["investigation_id"],
                ev["id"],
                row_hash,
                rec["timestamp_utc"],
                rec["raw_timestamp"],
                rec["ts_assumption"],
                rec["source"],
                rec["username"],
                rec["host"],
                rec["ip_address"],
                rec["action"],
                rec["message"],
                rec["raw_json"],
            ),
        )
        event_id = cur.lastrowid
        conn.execute(
            """INSERT INTO events_fts (rowid, message, source, username, host, action)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (event_id, rec["message"], rec["source"], rec["username"], rec["host"], rec["action"]),
        )
        event_ids.append(event_id)
        inserted += 1

    embedded_count = 0
    if blobs and event_ids:
        embedded_count = store_embedding_blobs(
            conn, ev["investigation_id"], "event", event_ids, blobs
        )

    findings_created = run_triage_for_evidence(conn, ev["investigation_id"], ev["id"])
    conn.execute("UPDATE evidence SET status = 'processed' WHERE id = ?", (ev["id"],))

    summary = {
        "evidence_id": ev["id"],
        "filename": ev["filename"],
        "events_inserted": inserted,
        "duplicates_skipped": duplicates,
        "unparsed_timestamps": unparsed_ts,
        "embeddings_stored": embedded_count,
        "findings_created": findings_created,
        "source_tz": source_tz or "UTC (default)",
    }
    log_audit(conn, "PROCESS_STRUCTURED_EVIDENCE", "evidence", ev["id"], summary)
    conn.commit()
    return summary
