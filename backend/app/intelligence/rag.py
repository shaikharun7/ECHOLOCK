import json
import os
import re
import sqlite3
import httpx
import numpy as np

from app.core import config as cfg
from app.core.audit import verify_audit_chain
from app.intelligence.embeddings import encode_query

STRICT_SYSTEM_PROMPT = """You are ECHOLOCK, a strict digital forensics assistant.
Rules:
1. Answer ONLY using the provided Evidence Context below.
2. Cite EVERY factual claim inline using ONLY the exact tag provided: [Event #ID] or [Filename p.X] (never copy footnote numbers like [1] from text).
3. Never speculate, invent timestamps, or assign unverified threat probability scores.
4. Distinguish between co-occurrence and proven causation.
5. If the provided evidence is insufficient to answer, state that explicitly."""


def search_fts5(conn: sqlite3.Connection, inv_id: int, query: str, limit: int = 15) -> list[tuple[str, int]]:
    """Run BM25 keyword search across both events_fts and pdf_chunks_fts."""
    tokens = [t for t in re.findall(r"\w+", query) if t]
    if not tokens:
        return []
    fts_query = " OR ".join(f'"{t}"' for t in tokens)

    event_rows = conn.execute(
        """SELECT e.id, bm25(events_fts) AS score
           FROM events_fts
           JOIN events e ON events_fts.rowid = e.id
           WHERE e.investigation_id = ? AND events_fts MATCH ?
           ORDER BY score LIMIT ?""",
        (inv_id, fts_query, limit),
    ).fetchall()

    pdf_rows = conn.execute(
        """SELECT p.id, bm25(pdf_chunks_fts) AS score
           FROM pdf_chunks_fts
           JOIN pdf_chunks p ON pdf_chunks_fts.rowid = p.id
           WHERE p.investigation_id = ? AND pdf_chunks_fts MATCH ?
           ORDER BY score LIMIT ?""",
        (inv_id, fts_query, limit),
    ).fetchall()

    combined = [("event", r["id"], r["score"]) for r in event_rows] + [
        ("pdf_chunk", r["id"], r["score"]) for r in pdf_rows
    ]
    combined.sort(key=lambda x: x[2])
    return [(item_type, item_id) for item_type, item_id, _ in combined[:limit]]


def search_vectors_with_scores(
    conn: sqlite3.Connection, inv_id: int, query: str, limit: int = 15
) -> list[tuple[str, int, float]]:
    """Run local cosine similarity search over stored float32 embeddings with scores."""
    rows = conn.execute(
        "SELECT item_type, item_id, vector_blob FROM embeddings WHERE investigation_id = ?",
        (inv_id,),
    ).fetchall()
    if not rows:
        return []

    q_vec = encode_query(query)
    scored: list[tuple[str, int, float]] = []

    for r in rows:
        vec = np.frombuffer(r["vector_blob"], dtype=np.float32)
        if vec.shape == q_vec.shape:
            sim = float(np.dot(q_vec, vec))
            scored.append((r["item_type"], r["item_id"], sim))

    scored.sort(key=lambda x: x[2], reverse=True)
    return scored[:limit]


def search_vectors(conn: sqlite3.Connection, inv_id: int, query: str, limit: int = 15) -> list[tuple[str, int]]:
    """Run local cosine similarity search over stored float32 embeddings."""
    return [(item_type, item_id) for item_type, item_id, _ in search_vectors_with_scores(conn, inv_id, query, limit=limit)]


def reciprocal_rank_fusion(
    fts_ranked: list[tuple[str, int]],
    vec_ranked: list[tuple[str, int]],
    k: int = 60,
    top_k: int = 6,
) -> list[tuple[str, int, float]]:
    """Merge FTS5 and Vector rankings using Reciprocal Rank Fusion (RRF)."""
    scores: dict[tuple[str, int], float] = {}
    for rank, key in enumerate(fts_ranked, start=1):
        scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank)
    for rank, key in enumerate(vec_ranked, start=1):
        scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank)

    ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)[:top_k]
    return [(item_type, item_id, round(score, 5)) for (item_type, item_id), score in ranked]


def _parse_raw_json(raw_text: str | None):
    if not raw_text:
        return None
    try:
        return json.loads(raw_text)
    except Exception:
        return raw_text


def hydrate_evidence(
    conn: sqlite3.Connection,
    fused: list[tuple[str, int, float | None]],
    provenance: dict[tuple[str, int], dict] | None = None,
) -> list[dict]:
    """Fetch full event or PDF chunk records with source provenance and exact citation tags."""
    items: list[dict] = []
    for item_type, item_id, rrf_score in fused:
        prov = (provenance or {}).get((item_type, item_id), {})
        if item_type == "event":
            row = conn.execute(
                """SELECT e.*, ev.filename AS evidence_filename, ev.sha256 AS evidence_sha256
                   FROM events e
                   LEFT JOIN evidence ev ON e.evidence_id = ev.id
                   WHERE e.id = ?""",
                (item_id,),
            ).fetchone()
            if row:
                items.append({
                    "type": "event",
                    "id": row["id"],
                    "citation": f"[Event #{row['id']}]",
                    "rrf_score": rrf_score,
                    "evidence_id": row["evidence_id"],
                    "filename": row["evidence_filename"] or "",
                    "sha256": row["evidence_sha256"] or "",
                    "timestamp_utc": row["timestamp_utc"],
                    "raw_timestamp": row["raw_timestamp"],
                    "ts_assumption": row["ts_assumption"],
                    "source": row["source"],
                    "username": row["username"],
                    "host": row["host"],
                    "ip_address": row["ip_address"],
                    "action": row["action"],
                    "row_hash": row["row_hash"],
                    "raw_json": _parse_raw_json(row["raw_json"]),
                    "text": row["message"],
                    **prov,
                })
        elif item_type == "pdf_chunk":
            row = conn.execute(
                """SELECT p.*, ev.sha256 AS evidence_sha256
                   FROM pdf_chunks p
                   LEFT JOIN evidence ev ON p.evidence_id = ev.id
                   WHERE p.id = ?""",
                (item_id,),
            ).fetchone()
            if row:
                items.append({
                    "type": "pdf_chunk",
                    "id": row["id"],
                    "citation": f"[{row['filename']} p.{row['page_num']}]",
                    "rrf_score": rrf_score,
                    "evidence_id": row["evidence_id"],
                    "filename": row["filename"],
                    "sha256": row["evidence_sha256"] or "",
                    "page_num": row["page_num"],
                    "extraction_method": row["extraction_method"],
                    "text": row["content"],
                    **prov,
                })
    return items


def format_context_block(items: list[dict], max_chars: int = 400) -> str:
    """Format retrieved items into a compact, citation-tagged context prompt."""
    lines = []
    for it in items:
        snippet = str(it["text"]).strip()
        if len(snippet) > max_chars:
            snippet = snippet[:max_chars] + "..."
        if it["type"] == "event":
            meta = f"UTC={it['timestamp_utc'] or 'Unparsed'} | src={it['source']} | user={it['username']} | host={it['host']}"
            lines.append(f"{it['citation']} ({meta}): {snippet}")
        else:
            lines.append(f"{it['citation']} ({it['extraction_method']}): {snippet}")
    return "\n".join(lines)


def _model_matches(target: str, installed: list[str]) -> bool:
    if target in installed:
        return True
    if ":" not in target and f"{target}:latest" in installed:
        return True
    return False


def _ollama_timeout(total_seconds: float) -> httpx.Timeout:
    """Use bounded connect timeout with configurable read/generation timeout."""
    return httpx.Timeout(timeout=total_seconds, connect=min(10.0, total_seconds))


def _format_ollama_error(base_url: str, exc: Exception) -> str:
    """Return a clean human-readable error when remote/tunnel Ollama calls fail."""
    if isinstance(exc, httpx.TimeoutException):
        return (
            f"Ollama request to {base_url} timed out "
            "(remote tunnel or GPU server did not respond in time)."
        )
    if isinstance(exc, httpx.ConnectError):
        msg = str(exc)
        low = msg.lower()
        if any(tok in low for tok in ("getaddrinfo", "name or service not known", "nodename nor servname", "dns")):
            return (
                f"Cannot resolve Ollama host at {base_url} "
                "(if using Cloudflare Tunnel, the tunnel link may have expired)."
            )
        return f"Cannot connect to Ollama at {base_url} ({msg})."
    if isinstance(exc, httpx.HTTPStatusError):
        status_code = exc.response.status_code
        detail = ""
        try:
            payload = exc.response.json()
            if isinstance(payload, dict):
                detail = str(payload.get("error") or "").strip()
        except Exception:
            body = (exc.response.text or "").strip()
            if body and "<html" not in body.lower():
                detail = body[:180]
        if not detail and status_code in {404, 502, 503, 524, 530}:
            detail = "remote tunnel or Ollama service may have expired or is offline"
        suffix = f" ({detail})" if detail else ""
        return f"Ollama endpoint at {base_url} returned HTTP {status_code}{suffix}."
    if isinstance(exc, ValueError):
        return (
            f"Ollama endpoint at {base_url} returned an unexpected non-JSON response "
            "(remote tunnel may have expired)."
        )
    return f"Ollama unavailable at {base_url} ({exc})."


def _candidate_ollama_urls() -> list[str]:
    """Return ordered list of valid Ollama base URLs (primary, then optional fallback)."""
    urls: list[str] = []
    for raw in (cfg.OLLAMA_BASE_URL, cfg.OLLAMA_FALLBACK_URL):
        u = (raw or "").strip().rstrip("/")
        if u.startswith(("http://", "https://")) and u not in urls:
            urls.append(u)
    return urls


def _get_cloud_llm_config() -> tuple[str, str, str, str] | None:
    """Return (provider, base_url, api_key, default_model) if a cloud LLM key is configured."""
    api_key = (cfg.LLM_API_KEY or "").strip()
    if not api_key:
        return None
    provider = (cfg.LLM_PROVIDER or "").strip().lower()
    custom_base = (cfg.LLM_BASE_URL or "").strip().rstrip("/")
    custom_model = (cfg.LLM_MODEL or "").strip()

    if custom_base:
        return (provider or "openai_compat", custom_base, api_key, custom_model or "llama-3.1-8b-instant")
    if provider == "groq" or (not provider and (os.getenv("GROQ_API_KEY") or api_key.startswith("gsk_"))):
        return ("groq", "https://api.groq.com/openai/v1", api_key, custom_model or "llama-3.1-8b-instant")
    if provider == "gemini" or (not provider and (os.getenv("GEMINI_API_KEY") or api_key.startswith("AIza"))):
        return (
            "gemini",
            "https://generativelanguage.googleapis.com/v1beta/openai",
            api_key,
            custom_model or "gemini-2.0-flash",
        )
    return (provider or "openai", "https://api.openai.com/v1", api_key, custom_model or "gpt-4o-mini")


def _get_cloud_llm_status(model: str | None = None) -> dict | None:
    """Verify configured OpenAI-compatible Cloud LLM endpoint and return assistant status."""
    cloud = _get_cloud_llm_config()
    if not cloud:
        return None
    provider, base_url, api_key, default_model = cloud
    requested = (model or "").strip()
    target_model = (
        requested if (requested and requested != cfg.OLLAMA_MODEL) else default_model
    )
    try:
        with httpx.Client(
            timeout=_ollama_timeout(cfg.OLLAMA_STATUS_TIMEOUT),
            trust_env=False,
            headers={"Authorization": f"Bearer {api_key}"},
        ) as client:
            resp = client.get(f"{base_url}/models")
            resp.raise_for_status()
            payload = resp.json()
            raw_models = payload.get("data", []) if isinstance(payload, dict) else []
            models = [
                str(m.get("id")).strip()
                for m in raw_models
                if isinstance(m, dict) and m.get("id")
            ]
        if default_model not in models:
            models.insert(0, default_model)
        else:
            models = [default_model] + [m for m in models if m != default_model]
        return {
            "available": True,
            "provider": provider,
            "url": base_url,
            "default_model": default_model,
            "active_model": target_model,
            "model_ready": True,
            "installed_models": models[:25],
            "error": None,
        }
    except Exception as exc:
        return {
            "available": False,
            "provider": provider,
            "url": base_url,
            "default_model": default_model,
            "active_model": target_model,
            "model_ready": False,
            "installed_models": [],
            "error": f"Cloud LLM ({provider}) error: {_format_ollama_error(base_url, exc)}",
        }


def _call_cloud_llm(
    prompt: str,
    system: str,
    model: str | None = None,
    max_tokens: int | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Call OpenAI-compatible Cloud LLM /chat/completions. Returns (text, model_used, error)."""
    cloud = _get_cloud_llm_config()
    if not cloud:
        return None, None, "Cloud LLM not configured."
    provider, base_url, api_key, default_model = cloud
    requested = (model or "").strip()
    selected_model = (
        requested if (requested and requested != cfg.OLLAMA_MODEL) else default_model
    )
    try:
        with httpx.Client(
            timeout=_ollama_timeout(cfg.OLLAMA_TIMEOUT),
            trust_env=False,
            headers={"Authorization": f"Bearer {api_key}"},
        ) as client:
            resp = client.post(
                f"{base_url}/chat/completions",
                json={
                    "model": selected_model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": max_tokens or cfg.OLLAMA_NUM_PREDICT,
                },
            )
            resp.raise_for_status()
            payload = resp.json()
            choices = payload.get("choices") if isinstance(payload, dict) else None
            text = ""
            if isinstance(choices, list) and choices:
                msg = choices[0].get("message") if isinstance(choices[0], dict) else None
                if isinstance(msg, dict):
                    text = str(msg.get("content") or "").strip()
            if not text:
                return None, None, f"Cloud LLM ({provider}) returned an empty response for '{selected_model}'."
            return text, selected_model, None
    except Exception as exc:
        return None, None, f"Cloud LLM ({provider}) failed: {_format_ollama_error(base_url, exc)}"


def get_ollama_status(model: str | None = None) -> dict:
    """Check configured Ollama availability (or optional Cloud LLM fallback) and list models."""
    default_model = cfg.OLLAMA_MODEL
    target_model = (model or default_model).strip() or default_model
    primary_url = (cfg.OLLAMA_BASE_URL or "").strip().rstrip("/")
    candidates = _candidate_ollama_urls()

    errors: list[str] = []
    for base_url in candidates:
        try:
            with httpx.Client(timeout=_ollama_timeout(cfg.OLLAMA_STATUS_TIMEOUT), trust_env=False) as client:
                resp = client.get(f"{base_url}/api/tags")
                resp.raise_for_status()
                payload = resp.json()
                if not isinstance(payload, dict):
                    raise ValueError("Invalid JSON object returned by /api/tags")
                models = [
                    m.get("name") or m.get("model")
                    for m in payload.get("models", [])
                    if isinstance(m, dict) and (m.get("name") or m.get("model"))
                ]
            return {
                "available": True,
                "provider": "ollama",
                "url": base_url,
                "default_model": default_model,
                "active_model": target_model,
                "model_ready": _model_matches(target_model, models),
                "installed_models": models,
                "error": None,
            }
        except Exception as exc:
            errors.append(_format_ollama_error(base_url, exc))

    cloud_status = _get_cloud_llm_status(model=model)
    if cloud_status:
        return cloud_status

    if not candidates:
        return {
            "available": False,
            "provider": "none",
            "url": primary_url,
            "default_model": default_model,
            "active_model": target_model,
            "model_ready": False,
            "installed_models": [],
            "error": "No OLLAMA_BASE_URL or Cloud LLM API key (GROQ_API_KEY / GEMINI_API_KEY) is configured.",
        }

    return {
        "available": False,
        "provider": "ollama",
        "url": primary_url,
        "default_model": default_model,
        "active_model": target_model,
        "model_ready": False,
        "installed_models": [],
        "error": errors[0] if errors else "Ollama unavailable.",
    }


def prewarm_ollama_model(model: str | None = None) -> bool:
    """Preload the default Ollama model into memory so the first query has no cold-load delay."""
    selected_model = (model or cfg.OLLAMA_MODEL).strip() or cfg.OLLAMA_MODEL
    for base_url in _candidate_ollama_urls():
        try:
            with httpx.Client(timeout=_ollama_timeout(cfg.OLLAMA_PREWARM_TIMEOUT), trust_env=False) as client:
                resp = client.post(
                    f"{base_url}/api/generate",
                    json={"model": selected_model, "keep_alive": cfg.OLLAMA_KEEP_ALIVE},
                )
                if resp.status_code == 200:
                    return True
        except Exception:
            continue
    return False


def call_ollama(
    prompt: str,
    system: str = STRICT_SYSTEM_PROMPT,
    model: str | None = None,
    max_tokens: int | None = None,
    num_ctx: int | None = None,
) -> tuple[str | None, str | None]:
    """Call configured Ollama /api/generate (or Cloud LLM fallback). Returns (response_text, error_message)."""
    selected_model = (model or cfg.OLLAMA_MODEL).strip() or cfg.OLLAMA_MODEL
    candidates = _candidate_ollama_urls()

    errors: list[str] = []
    for base_url in candidates:
        try:
            with httpx.Client(timeout=_ollama_timeout(cfg.OLLAMA_TIMEOUT), trust_env=False) as client:
                resp = client.post(
                    f"{base_url}/api/generate",
                    json={
                        "model": selected_model,
                        "system": system,
                        "prompt": prompt,
                        "stream": False,
                        "keep_alive": cfg.OLLAMA_KEEP_ALIVE,
                        "options": {
                            "temperature": 0.1,
                            "num_ctx": num_ctx or cfg.OLLAMA_NUM_CTX,
                            "num_predict": max_tokens or cfg.OLLAMA_NUM_PREDICT,
                        },
                    },
                )
                resp.raise_for_status()
                payload = resp.json()
                if not isinstance(payload, dict):
                    raise ValueError("Invalid JSON object returned by /api/generate")
                text = str(payload.get("response") or "").strip()
                if not text:
                    errors.append(f"Ollama returned an empty response for '{selected_model}'.")
                    continue
                return text, None
        except Exception as exc:
            errors.append(_format_ollama_error(base_url, exc))

    if _get_cloud_llm_config():
        text, _cloud_model, cloud_err = _call_cloud_llm(
            prompt, system=system, model=model, max_tokens=max_tokens
        )
        if text:
            return text, None
        if cloud_err:
            errors.append(cloud_err)

    if not candidates and not errors:
        return None, "No Ollama endpoint or Cloud LLM key configured. Falling back to deterministic hybrid retrieval."
    return None, f"{errors[0] if errors else 'LLM unavailable.'} Falling back to deterministic hybrid retrieval."


def _build_deterministic_answer(query: str, evidence: list[dict]) -> str:
    """Summarize top retrieved evidence with strict citations when LLM synthesis is off or offline."""
    lines = [
        f'Deterministic Hybrid RRF retrieval found {len(evidence)} cited evidence item(s) for "{query}":',
        "",
    ]
    for idx, item in enumerate(evidence, start=1):
        snippet = " ".join(str(item.get("text") or "").split())
        if len(snippet) > 220:
            snippet = snippet[:220] + "..."
        if item["type"] == "event":
            ts = item.get("timestamp_utc") or "Unparsed UTC"
            src = item.get("filename") or item.get("source") or "structured"
            lines.append(f"{idx}. {item['citation']} [{ts} | {src}] — {snippet}")
        else:
            lines.append(f"{idx}. {item['citation']} [{item.get('extraction_method', 'pdf')}] — {snippet}")
    return "\n".join(lines)


def get_evidence_item_context(
    conn: sqlite3.Connection,
    inv_id: int,
    item_type: str,
    item_id: int,
    window: int = 2,
) -> dict | None:
    """Return the exact hydrated evidence item plus immediate surrounding timeline/page context."""
    hydrated = hydrate_evidence(conn, [(item_type, item_id, None)])
    if not hydrated:
        return None
    item = hydrated[0]

    if item_type == "event":
        row = conn.execute(
            "SELECT id, investigation_id, evidence_id FROM events WHERE id = ? AND investigation_id = ?",
            (item_id, inv_id),
        ).fetchone()
        if not row:
            return None
        neighbors = conn.execute(
            """SELECT id, timestamp_utc, source, username, host, action, message
               FROM events
               WHERE investigation_id = ? AND evidence_id = ? AND id BETWEEN ? AND ?
               ORDER BY id ASC""",
            (inv_id, row["evidence_id"], item_id - window, item_id + window),
        ).fetchall()
        return {"item": item, "neighbors": [dict(n) for n in neighbors]}

    if item_type == "pdf_chunk":
        row = conn.execute(
            "SELECT id, investigation_id, evidence_id, page_num FROM pdf_chunks WHERE id = ? AND investigation_id = ?",
            (item_id, inv_id),
        ).fetchone()
        if not row:
            return None
        neighbors = conn.execute(
            """SELECT id, filename, page_num, extraction_method, content
               FROM pdf_chunks
               WHERE investigation_id = ? AND evidence_id = ? AND page_num BETWEEN ? AND ?
               ORDER BY page_num ASC, id ASC""",
            (inv_id, row["evidence_id"], max(1, row["page_num"] - 1), row["page_num"] + 1),
        ).fetchall()
        return {"item": item, "neighbors": [dict(n) for n in neighbors]}

    return None


def answer_question(
    conn: sqlite3.Connection,
    inv_id: int,
    query: str,
    top_k: int = 6,
    use_llm: bool = True,
    model: str | None = None,
) -> dict:
    """Mode 1: Hybrid FTS5 + Vector Q&A across logs and PDFs."""
    fts_hits = search_fts5(conn, inv_id, query, limit=15)
    vec_hits_scored = search_vectors_with_scores(conn, inv_id, query, limit=15)
    vec_hits = [(item_type, item_id) for item_type, item_id, _ in vec_hits_scored]
    fused = reciprocal_rank_fusion(fts_hits, vec_hits, top_k=top_k)

    fts_rank_map = {key: rank for rank, key in enumerate(fts_hits, start=1)}
    vec_rank_map = {
        (item_type, item_id): (rank, round(score, 4))
        for rank, (item_type, item_id, score) in enumerate(vec_hits_scored, start=1)
    }
    provenance: dict[tuple[str, int], dict] = {}
    for item_type, item_id, _ in fused:
        key = (item_type, item_id)
        fts_rank = fts_rank_map.get(key)
        vec_rank, vec_score = vec_rank_map.get(key, (None, None))
        if fts_rank and vec_rank:
            matched_by = "FTS5 + Vector"
        elif fts_rank:
            matched_by = "FTS5 Keyword"
        else:
            matched_by = "Vector Semantic"
        provenance[key] = {
            "fts_rank": fts_rank,
            "vector_rank": vec_rank,
            "vector_score": vec_score,
            "matched_by": matched_by,
        }

    evidence = hydrate_evidence(conn, fused, provenance=provenance)

    if not evidence:
        return {
            "query": query,
            "mode": "hybrid_rag",
            "answer": "No matching events or PDF chunks were found in this investigation.",
            "llm_used": False,
            "model": None,
            "evidence": [],
        }

    selected_model = (model or cfg.OLLAMA_MODEL).strip() or cfg.OLLAMA_MODEL
    answer = None
    fallback_note = None
    if use_llm:
        context = format_context_block(evidence)
        conn.commit()
        prompt = f"Evidence Context:\n{context}\n\nInvestigator Question: {query}\n\nProvide a concise, strictly cited answer:"
        answer, fallback_note = call_ollama(prompt, model=selected_model)

    return {
        "query": query,
        "mode": "hybrid_rag_ollama" if answer else "deterministic_hybrid_rrf",
        "llm_used": bool(answer),
        "model": selected_model if answer else None,
        "fallback_note": fallback_note,
        "answer": answer or _build_deterministic_answer(query, evidence),
        "evidence": evidence,
    }


def _evenly_sample(items: list, limit: int) -> list:
    """Pick up to `limit` items spread evenly from start to end of a sequence."""
    if limit <= 0 or len(items) <= limit:
        return items
    if limit == 1:
        return [items[0]]
    indices = sorted({round(i * (len(items) - 1) / (limit - 1)) for i in range(limit)})
    return [items[idx] for idx in indices]


def generate_case_summary(
    conn: sqlite3.Connection,
    inv_id: int,
    use_llm: bool = True,
    model: str | None = None,
) -> dict:
    """Mode 2: Executive case summary covering ALL evidence files around the Three Raw Truths."""
    inv = conn.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
    if not inv:
        return {"error": "Investigation not found"}

    audit_status = verify_audit_chain(conn)
    evidence_files = [
        dict(r)
        for r in conn.execute(
            "SELECT id, filename, status, size_bytes FROM evidence WHERE investigation_id = ? ORDER BY id ASC",
            (inv_id,),
        ).fetchall()
    ]
    failed_count = sum(1 for ev in evidence_files if ev["status"] == "integrity_failed")
    time_span = conn.execute(
        "SELECT MIN(timestamp_utc) AS first_utc, MAX(timestamp_utc) AS last_utc, COUNT(*) AS total_events FROM events WHERE investigation_id = ?",
        (inv_id,),
    ).fetchone()
    total_pdf_chunks = conn.execute(
        "SELECT COUNT(*) FROM pdf_chunks WHERE investigation_id = ?", (inv_id,)
    ).fetchone()[0]
    findings = [
        dict(r)
        for r in conn.execute(
            """SELECT f.id, f.rule_id, f.mitre_id, f.severity, f.title, f.status, f.event_id, e.timestamp_utc, e.message
               FROM findings f JOIN events e ON f.event_id = e.id
               WHERE f.investigation_id = ? ORDER BY f.id ASC LIMIT 10""",
            (inv_id,),
        ).fetchall()
    ]

    n_files = max(len(evidence_files), 1)
    events_per_file = max(3, min(8, 16 // n_files))
    chunks_per_file = max(2, min(5, 10 // n_files))

    facts_lines = [
        f"Case: {inv['name']} (ID #{inv['id']})",
        f"Integrity: Audit chain valid={audit_status['valid']}; Evidence files={len(evidence_files)}, integrity_failed={failed_count}",
        f"Timeline: {time_span['total_events']} structured events spanning {time_span['first_utc'] or 'N/A'} to {time_span['last_utc'] or 'N/A'} UTC | {total_pdf_chunks} document chunks",
        f"Evidence Coverage ({len(evidence_files)} files):",
    ]

    sampled_keys: list[tuple[str, int, float | None]] = []
    seen_keys: set[tuple[str, int]] = set()
    sampled_provenance: dict[tuple[str, int], dict] = {}

    for ev in evidence_files:
        ev_events = conn.execute(
            """SELECT id, timestamp_utc, action, username, host, message
               FROM events
               WHERE evidence_id = ?
               ORDER BY CASE WHEN timestamp_utc IS NULL THEN 1 ELSE 0 END,
                        timestamp_utc ASC, id ASC""",
            (ev["id"],),
        ).fetchall()
        ev_chunks = conn.execute(
            "SELECT id, filename, page_num, content FROM pdf_chunks WHERE evidence_id = ? ORDER BY page_num ASC, id ASC",
            (ev["id"],),
        ).fetchall()

        facts_lines.append(
            f"- File: {ev['filename']} [status={ev['status']}] ({len(ev_events)} events, {len(ev_chunks)} PDF/OCR chunks)"
        )

        if ev_events:
            for row in _evenly_sample(ev_events, events_per_file):
                msg = (row["message"] or "").strip()
                if len(msg) > 200:
                    msg = msg[:200] + "..."
                ts = row["timestamp_utc"] or "Unparsed"
                actor = f" | {row['username']}" if row["username"] else ""
                facts_lines.append(f"  * [Event #{row['id']}] ({ts} | {row['action']}{actor}): {msg}")
                key = ("event", row["id"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    sampled_keys.append((key[0], key[1], None))
                    sampled_provenance[key] = {"matched_by": "Case Summary Sample"}

        if ev_chunks:
            for chunk in _evenly_sample(ev_chunks, chunks_per_file):
                txt = (chunk["content"] or "").strip().replace("\n", " ")
                if len(txt) > 260:
                    txt = txt[:260] + "..."
                facts_lines.append(f"  * [{chunk['filename']} p.{chunk['page_num']}]: {txt}")
                key = ("pdf_chunk", chunk["id"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    sampled_keys.append((key[0], key[1], None))
                    sampled_provenance[key] = {"matched_by": "Case Summary Sample"}

    if findings:
        facts_lines.append("MITRE Triage Findings:")
        for f in findings:
            msg = (f["message"] or "").strip()
            if len(msg) > 180:
                msg = msg[:180] + "..."
            facts_lines.append(
                f"- [{f['severity'].upper()}] {f['rule_id']} ({f['mitre_id']}) {f['title']} | Status={f['status']} | [Event #{f['event_id']}] ({f['timestamp_utc']}): {msg}"
            )
            key = ("event", f["event_id"])
            if key not in seen_keys:
                seen_keys.add(key)
                sampled_keys.append((key[0], key[1], None))
                sampled_provenance[key] = {"matched_by": f"MITRE {f['rule_id']}"}

    summary_evidence = hydrate_evidence(conn, sampled_keys, provenance=sampled_provenance)

    selected_model = (model or cfg.OLLAMA_MODEL).strip() or cfg.OLLAMA_MODEL
    context = "\n".join(facts_lines)
    summary_text = None
    fallback_note = None

    if use_llm:
        conn.commit()
        prompt = (
            f"Case Facts:\n{context}\n\n"
            "Write a concise, complete executive case summary covering ALL evidence files listed above (every structured file AND every PDF document).\n"
            "Organize under three headings:\n"
            "1. Data Integrity (Can we prove no tampering?)\n"
            "2. Timeline Overview (When did key events happen across the evidence?)\n"
            "3. Key Findings & Evidence Across All Files (Synthesize concrete facts from every file; do not merely list filenames)\n"
            "Cite every factual claim using ONLY the exact [Event #ID] or [Filename p.X] tags above."
        )
        summary_text, fallback_note = call_ollama(
            prompt, model=selected_model, max_tokens=520, num_ctx=3072
        )

    return {
        "investigation_id": inv_id,
        "llm_used": bool(summary_text),
        "model": selected_model if summary_text else None,
        "fallback_note": fallback_note,
        "summary": summary_text or context,
        "evidence": summary_evidence,
        "three_truths_metrics": {
            "audit_chain_valid": audit_status["valid"],
            "evidence_count": len(evidence_files),
            "integrity_failures": failed_count,
            "total_events": time_span["total_events"],
            "first_utc": time_span["first_utc"],
            "last_utc": time_span["last_utc"],
            "pdf_chunks": total_pdf_chunks,
            "findings_count": len(findings),
        },
    }


def explain_finding(
    conn: sqlite3.Connection,
    finding_id: int,
    use_llm: bool = True,
    model: str | None = None,
) -> dict:
    """Mode 3: Explain why a MITRE rule fired and suggest manual verification steps."""
    finding = conn.execute(
        """SELECT f.*, e.timestamp_utc, e.source, e.username, e.host, e.ip_address, e.message
           FROM findings f JOIN events e ON f.event_id = e.id
           WHERE f.id = ?""",
        (finding_id,),
    ).fetchone()
    if not finding:
        return {"error": "Finding not found"}

    neighbors = conn.execute(
        """SELECT id, timestamp_utc, source, username, host, message
           FROM events
           WHERE investigation_id = ? AND id BETWEEN ? AND ?
           ORDER BY id ASC""",
        (finding["investigation_id"], finding["event_id"] - 3, finding["event_id"] + 3),
    ).fetchall()

    context_lines = [
        f"Finding: {finding['rule_id']} ({finding['mitre_id']}) — {finding['title']} [Severity: {finding['severity']}]",
        f"Trigger Event: [Event #{finding['event_id']}] ({finding['timestamp_utc']}) {finding['message']}",
        "Surrounding Timeline Context:",
    ]
    for n in neighbors:
        msg = (n["message"] or "").strip()
        if len(msg) > 220:
            msg = msg[:220] + "..."
        context_lines.append(f"- [Event #{n['id']}] ({n['timestamp_utc']}) {n['source']} | {n['username']}@{n['host']}: {msg}")

    selected_model = (model or cfg.OLLAMA_MODEL).strip() or cfg.OLLAMA_MODEL
    explanation = None
    fallback_note = None
    if use_llm:
        conn.commit()
        prompt = (
            f"{chr(10).join(context_lines)}\n\n"
            "Explain briefly:\n"
            "1. Why this MITRE indicator fired (cite [Event #ID]).\n"
            "2. What surrounding context shows (or does not show).\n"
            "3. Two concrete manual verification steps an analyst should check next."
        )
        explanation, fallback_note = call_ollama(prompt, model=selected_model)

    return {
        "finding_id": finding_id,
        "rule_id": finding["rule_id"],
        "mitre_id": finding["mitre_id"],
        "llm_used": bool(explanation),
        "model": selected_model if explanation else None,
        "fallback_note": fallback_note,
        "explanation": explanation or "\n".join(context_lines),
    }
