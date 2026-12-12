import re
import sqlite3
import yaml

from app.core.config import BASE_DIR

RULES_PATH = BASE_DIR / "backend" / "rules" / "mitre_rules.yaml"

_CACHED_RULES: list[dict] = []
_CACHED_MTIME: float = 0.0


def load_rules() -> list[dict]:
    """Load and compile MITRE ATT&CK regex rules from YAML, hot-reloading on file edits."""
    global _CACHED_RULES, _CACHED_MTIME
    if not RULES_PATH.exists():
        return []

    mtime = RULES_PATH.stat().st_mtime
    if _CACHED_RULES and mtime == _CACHED_MTIME:
        return _CACHED_RULES

    raw = yaml.safe_load(RULES_PATH.read_text(encoding="utf-8")) or {}
    compiled = []
    for item in raw.get("rules", []):
        compiled.append({
            "rule_id": item["rule_id"],
            "title": item["title"],
            "severity": item.get("severity", "medium"),
            "mitre_id": item.get("mitre_id", "UNKNOWN"),
            "description": item.get("description", ""),
            "pattern_str": item["pattern"],
            "regex": re.compile(item["pattern"], re.IGNORECASE),
        })

    _CACHED_RULES = compiled
    _CACHED_MTIME = mtime
    return _CACHED_RULES


def evaluate_event(event: dict, rules: list[dict]) -> list[dict]:
    """Evaluate a single normalized event against all loaded rules."""
    haystack = f"{event.get('action', '')} {event.get('message', '')} {event.get('source', '')}"
    return [r for r in rules if r["regex"].search(haystack)]


def run_triage_for_evidence(
    conn: sqlite3.Connection, investigation_id: int, evidence_id: int
) -> int:
    """Scan all events from an evidence item and insert matched triage findings."""
    rules = load_rules()
    if not rules:
        return 0

    events = conn.execute(
        "SELECT id, action, message, source FROM events WHERE investigation_id = ? AND evidence_id = ?",
        (investigation_id, evidence_id),
    ).fetchall()

    created = 0
    for ev in events:
        hits = evaluate_event(dict(ev), rules)
        for rule in hits:
            conn.execute(
                """INSERT INTO findings (investigation_id, event_id, rule_id, title, severity, mitre_id)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    investigation_id,
                    ev["id"],
                    rule["rule_id"],
                    rule["title"],
                    rule["severity"],
                    rule["mitre_id"],
                ),
            )
            created += 1

    return created
