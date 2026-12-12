import importlib
import json
import os
import stat
from pathlib import Path
import fitz  # PyMuPDF
import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("ECHOLOCK_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ECHOLOCK_DB_PATH", str(tmp_path / "test.db"))

    import app.core.config as cfg
    import app.core.database as db
    import app.main as main_mod

    importlib.reload(cfg)
    importlib.reload(db)
    importlib.reload(main_mod)
    db.init_db()
    return TestClient(main_mod.app)


def test_full_three_truths_pipeline(client, tmp_path):
    inv = client.post("/api/investigations", json={"name": "Pytest Case"}).json()
    inv_id = inv["id"]

    events = [
        {"datetime": "2026-12-09T22:14:12+05:30", "source": "PowerShell", "username": "jdoe", "host": "WS01", "message": "powershell.exe -ep bypass -encodedcommand SQBFAFgA from 10.0.4.18"},
        {"datetime": "2026-12-09T22:14:12+05:30", "source": "PowerShell", "username": "jdoe", "host": "WS01", "message": "powershell.exe -ep bypass -encodedcommand SQBFAFgA from 10.0.4.18"},
        {"datetime": "invalid-date", "source": "Security", "username": "jdoe", "host": "WS01", "message": "wevtutil cl Security"},
    ]
    log_bytes = json.dumps(events).encode("utf-8")
    up = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("demo.json", log_bytes, "application/json")},
    )
    assert up.status_code == 200
    ev_id = up.json()["id"]

    dup = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("demo_copy.json", log_bytes, "application/json")},
    )
    assert dup.status_code == 409

    proc = client.post(f"/api/evidence/{ev_id}/process?embed=false")
    assert proc.status_code == 200
    assert proc.json()["events_inserted"] == 2
    assert proc.json()["duplicates_skipped"] == 1
    assert proc.json()["findings_created"] >= 2

    tl = client.get(f"/api/investigations/{inv_id}/timeline").json()
    assert len(tl) == 2
    assert tl[0]["timestamp_utc"].endswith("+00:00")
    assert tl[0]["ip_address"] == "10.0.4.18"
    assert tl[1]["timestamp_utc"] is None

    pdf_path = tmp_path / "incident_note.pdf"
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text((72, 200), "Incident memo: user jdoe ran PowerShell bypass on WS01.")
    doc.save(pdf_path)
    doc.close()

    up_pdf = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("incident_note.pdf", pdf_path.read_bytes(), "application/pdf")},
    )
    assert up_pdf.status_code == 200
    pdf_ev_id = up_pdf.json()["id"]

    proc_pdf = client.post(f"/api/evidence/{pdf_ev_id}/process?embed=false")
    assert proc_pdf.status_code == 200
    assert proc_pdf.json()["chunks_indexed"] >= 1

    ans = client.post(
        f"/api/investigations/{inv_id}/assistant/ask",
        json={"query": "PowerShell jdoe", "use_llm": False},
    ).json()
    assert len(ans["evidence"]) >= 2

    assert client.get(f"/api/investigations/{inv_id}/export/events.csv").status_code == 200
    pdf_resp = client.get(f"/api/investigations/{inv_id}/report.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")

    stored = Path(up.json()["stored_path"])
    os.chmod(stored, stat.S_IWRITE | stat.S_IREAD)
    stored.write_bytes(b"tampered")
    tamper = client.post(f"/api/evidence/{ev_id}/verify")
    assert tamper.status_code == 409

    audit = client.get("/api/audit/verify").json()
    assert audit["valid"] is True


def test_ollama_status_and_model_routing(client, monkeypatch):
    import app.intelligence.rag as rag_mod

    calls = []

    class FakeResp:
        def __init__(self, payload):
            self._payload = payload
            self.text = json.dumps(payload)

        def raise_for_status(self):
            return None

        def json(self):
            return self._payload

    class FakeClient:
        def __init__(self, *args, **kwargs):
            self.trust_env = kwargs.get("trust_env")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            calls.append(("GET", url, self.trust_env))
            return FakeResp({"models": [{"name": "llama3.2:3b"}, {"name": "qwen2.5:3b"}]})

        def post(self, url, json=None):
            calls.append(("POST", url, json, self.trust_env))
            return FakeResp({"response": f"Cited [Event #1] via {json['model']}"})

    monkeypatch.setattr(rag_mod.httpx, "Client", FakeClient)

    status_resp = client.get("/api/assistant/status")
    assert status_resp.status_code == 200
    status = status_resp.json()
    assert status["available"] is True
    assert status["model_ready"] is True
    assert "llama3.2:3b" in status["installed_models"]

    inv = client.post("/api/investigations", json={"name": "Ollama Test"}).json()
    inv_id = inv["id"]
    events = [
        {"datetime": "2026-12-09T22:14:12Z", "source": "PowerShell", "username": "jdoe", "host": "WS01", "message": "powershell.exe -ep bypass"}
    ]
    up = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("ps.json", json.dumps(events).encode("utf-8"), "application/json")},
    )
    ev_id = up.json()["id"]
    assert client.post(f"/api/evidence/{ev_id}/process?embed=false").status_code == 200

    ask = client.post(
        f"/api/investigations/{inv_id}/assistant/ask",
        json={"query": "powershell", "use_llm": True, "model": "qwen2.5:3b"},
    )
    assert ask.status_code == 200
    ask_data = ask.json()
    assert ask_data["llm_used"] is True
    assert ask_data["mode"] == "hybrid_rag_ollama"
    assert ask_data["model"] == "qwen2.5:3b"
    assert "qwen2.5:3b" in ask_data["answer"]

    summary = client.post(
        f"/api/investigations/{inv_id}/assistant/summary?use_llm=true&model=llama3.2:3b"
    )
    assert summary.status_code == 200
    assert summary.json()["llm_used"] is True
    assert summary.json()["model"] == "llama3.2:3b"

    findings = client.get(f"/api/investigations/{inv_id}/findings").json()
    assert len(findings) >= 1
    fid = findings[0]["id"]
    explain = client.post(f"/api/findings/{fid}/explain?use_llm=true&model=qwen2.5:3b")
    assert explain.status_code == 200
    assert explain.json()["llm_used"] is True
    assert explain.json()["model"] == "qwen2.5:3b"
    assert all(c[-1] is False for c in calls)
    post_calls = [c[2] for c in calls if c[0] == "POST"]
    assert [p["options"]["num_ctx"] for p in post_calls] == [2048, 3072, 2048]
    assert all(p["keep_alive"] == "30m" for p in post_calls)


def test_concurrent_processing_guard(client):
    import app.main as main_mod

    inv = client.post("/api/investigations", json={"name": "Lock Guard"}).json()
    up = client.post(
        f"/api/investigations/{inv['id']}/evidence",
        files={"file": ("e.json", b'[{"datetime":"2026-12-09T22:14:12Z","message":"ok"}]', "application/json")},
    )
    ev_id = up.json()["id"]

    main_mod._PROCESSING_IDS.add(ev_id)
    try:
        dup_proc = client.post(f"/api/evidence/{ev_id}/process?embed=false")
        assert dup_proc.status_code == 409
    finally:
        main_mod._PROCESSING_IDS.discard(ev_id)


def test_csv_date_ist_reprocess_and_multifile_summary(client, tmp_path):
    inv = client.post("/api/investigations", json={"name": "Multi-File Case"}).json()
    inv_id = inv["id"]

    csv_content = (
        "Record_Type,Suspect_Name,Event_Date,Event_Time_IST,Arrest_Date,Event_Description\n"
        "Suspect,Alice,,,2026-06-11,\n"
        "Timeline_Event,,2026-06-08,10:30:00,,Key witness statement recorded\n"
    ).encode("utf-8")
    up_csv = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("case_timeline.csv", csv_content, "text/csv")},
    )
    assert up_csv.status_code == 200
    csv_id = up_csv.json()["id"]

    proc_csv = client.post(f"/api/evidence/{csv_id}/process?embed=false")
    assert proc_csv.status_code == 200
    assert proc_csv.json()["events_inserted"] == 2
    assert proc_csv.json()["unparsed_timestamps"] == 0

    reproc = client.post(f"/api/evidence/{csv_id}/process?embed=false&reprocess=true")
    assert reproc.status_code == 200
    assert reproc.json()["events_inserted"] == 2

    tl = client.get(f"/api/investigations/{inv_id}/timeline").json()
    assert len(tl) == 2
    assert tl[0]["timestamp_utc"] == "2026-06-08T05:00:00+00:00"
    assert "Key witness statement recorded" in tl[0]["message"]
    assert "raw_json" not in tl[0]
    assert tl[1]["timestamp_utc"] == "2026-06-11T00:00:00+00:00"

    pdf_path = tmp_path / "court_order.pdf"
    doc = fitz.open()
    for pno in (1, 2):
        page = doc.new_page()
        page.insert_text((72, 200), f"Court order page {pno}: bail cancelled.")
    doc.save(pdf_path)
    doc.close()

    up_pdf = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("court_order.pdf", pdf_path.read_bytes(), "application/pdf")},
    )
    assert up_pdf.status_code == 200
    pdf_id = up_pdf.json()["id"]
    assert client.post(f"/api/evidence/{pdf_id}/process?embed=false").status_code == 200

    summary = client.post(f"/api/investigations/{inv_id}/assistant/summary?use_llm=false").json()
    text = summary["summary"]
    assert "case_timeline.csv" in text
    assert "court_order.pdf" in text
    assert "Key witness statement recorded" in text
    assert "Court order page 2: bail cancelled." in text
    assert len(summary["evidence"]) >= 2


def test_rag_evidence_detail_and_context(client, tmp_path):
    inv = client.post("/api/investigations", json={"name": "RAG Detail Case"}).json()
    inv_id = inv["id"]

    events = [
        {"datetime": "2026-12-09T10:00:00Z", "source": "Auth", "username": "alice", "host": "SRV1", "action": "login", "message": "alice logged in from 10.1.2.3"},
        {"datetime": "2026-12-09T10:01:00Z", "source": "PowerShell", "username": "alice", "host": "SRV1", "action": "exec", "message": "powershell.exe Invoke-WebRequest AND download payload"},
        {"datetime": "2026-12-09T10:02:00Z", "source": "Net", "username": "alice", "host": "SRV1", "action": "connect", "message": "outbound connection closed"},
    ]
    up = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("detail.json", json.dumps(events).encode("utf-8"), "application/json")},
    )
    assert up.status_code == 200
    ev_id = up.json()["id"]
    sha256 = up.json()["sha256"]
    assert client.post(f"/api/evidence/{ev_id}/process?embed=false").status_code == 200

    # Query containing uppercase FTS5 operator token 'AND' should not fail
    ask = client.post(
        f"/api/investigations/{inv_id}/assistant/ask",
        json={"query": "PowerShell AND payload", "use_llm": False, "top_k": 5},
    )
    assert ask.status_code == 200
    data = ask.json()
    assert len(data["evidence"]) >= 1
    first = data["evidence"][0]
    assert first["filename"] == "detail.json"
    assert first["sha256"] == sha256
    assert first["action"] == "exec"
    assert first["matched_by"] == "FTS5 Keyword"
    assert first["fts_rank"] == 1
    assert isinstance(first["raw_json"], dict)
    assert first["citation"] in data["answer"]

    ctx = client.get(f"/api/investigations/{inv_id}/context/event/{first['id']}?window=1")
    assert ctx.status_code == 200
    ctx_data = ctx.json()
    assert ctx_data["item"]["id"] == first["id"]
    assert len(ctx_data["neighbors"]) == 3
    assert client.get(f"/api/investigations/{inv_id}/context/invalid/1").status_code == 400


def test_csv_bom_semicolon_extra_columns_and_orphan_vault_recovery(client, tmp_path):
    inv = client.post("/api/investigations", json={"name": "CSV Edge Case"}).json()
    inv_id = inv["id"]

    # UTF-8 BOM + semicolon delimiter + cybercrime columns + N/A action + extra trailing column
    csv_bytes = (
        "\ufeffTimestamp;User_ID;IP_Address;Activity_Type;Resource_Accessed;File_Name;Action;Login_Attempts;File_Size;Anomaly_Type;Label\n"
        "2024-09-27 12:53:26.390859;9288;10.174.236.5;File_Modification;/network/logs/new_project.docx;new_project.docx;N/A;;30.66;DDoS_Attempt;Suspicious;extra_cell\n"
    ).encode("utf-8")

    # Simulate an orphaned read-only file left at the exact vault target path
    import hashlib
    from app.core.vault import lock_readonly
    sha = hashlib.sha256(csv_bytes).hexdigest()
    orphan_path = tmp_path / "vault" / f"inv_{inv_id}" / f"{sha[:12]}_cyber_edge.csv"
    orphan_path.parent.mkdir(parents=True, exist_ok=True)
    orphan_path.write_bytes(b"stale orphan")
    lock_readonly(orphan_path)

    up = client.post(
        f"/api/investigations/{inv_id}/evidence",
        files={"file": ("cyber_edge.csv", csv_bytes, "text/csv")},
    )
    assert up.status_code == 200
    ev_id = up.json()["id"]

    proc = client.post(f"/api/evidence/{ev_id}/process?embed=false")
    assert proc.status_code == 200
    assert proc.json()["events_inserted"] == 1
    assert proc.json()["unparsed_timestamps"] == 0

    tl = client.get(f"/api/investigations/{inv_id}/timeline").json()
    assert len(tl) == 1
    assert tl[0]["username"] == "9288"
    assert tl[0]["ip_address"] == "10.174.236.5"
    assert tl[0]["action"] == "File_Modification"
    assert "DDoS_Attempt" in tl[0]["message"]
    assert "Suspicious" in tl[0]["message"]


def test_env_ollama_base_url_and_tunnel_failure_handling(tmp_path, monkeypatch):
    import app.core.config as cfg
    import app.core.database as db
    import app.intelligence.rag as rag_mod
    import app.main as main_mod

    monkeypatch.setenv("ECHOLOCK_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ECHOLOCK_DB_PATH", str(tmp_path / "env_test.db"))
    monkeypatch.setenv("OLLAMA_BASE_URL", "https://expired-tunnel.trycloudflare.com/")
    monkeypatch.setenv("OLLAMA_FALLBACK_URL", "")
    monkeypatch.setenv("OLLAMA_MODEL", "llama3.2:3b")
    monkeypatch.setenv("OLLAMA_STATUS_TIMEOUT", "4.0")
    monkeypatch.setenv("OLLAMA_TIMEOUT", "15.0")

    importlib.reload(cfg)
    importlib.reload(db)
    importlib.reload(main_mod)
    db.init_db()
    test_client = TestClient(main_mod.app)

    assert cfg.OLLAMA_BASE_URL == "https://expired-tunnel.trycloudflare.com"
    assert cfg.OLLAMA_MODEL == "llama3.2:3b"
    assert cfg.OLLAMA_STATUS_TIMEOUT == 4.0
    assert cfg.OLLAMA_TIMEOUT == 15.0

    class TimeoutClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            raise rag_mod.httpx.ReadTimeout("timed out")

    monkeypatch.setattr(rag_mod.httpx, "Client", TimeoutClient)
    st = test_client.get("/api/assistant/status").json()
    assert st["available"] is False
    assert st["url"] == "https://expired-tunnel.trycloudflare.com"
    assert st["default_model"] == "llama3.2:3b"
    assert "timed out" in st["error"].lower()

    class DeadTunnelClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None):
            raise rag_mod.httpx.ConnectError("[Errno 11001] getaddrinfo failed")

    monkeypatch.setattr(rag_mod.httpx, "Client", DeadTunnelClient)
    text, err = rag_mod.call_ollama("Test prompt")
    assert text is None
    assert "expired" in err.lower()
    assert "falling back" in err.lower()


def test_single_origin_frontend_and_api_serving(client):
    home = client.get("/")
    assert home.status_code == 200
    assert "ECHOLOCK | Evidence Intelligence" in home.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_lightweight_embeddings_fallback_and_dot_product(monkeypatch):
    import numpy as np
    import app.intelligence.embeddings as emb

    monkeypatch.setenv("RENDER", "true")
    assert emb._use_lightweight_embeddings() is True
    blobs = emb.encode_texts(["powershell encodedcommand bypass", "unrelated login record"])
    assert len(blobs) == 2
    q = emb.encode_query("powershell bypass")
    assert q.shape == (emb.EMBEDDING_DIM,)
    v0 = np.frombuffer(blobs[0], dtype=np.float32)
    v1 = np.frombuffer(blobs[1], dtype=np.float32)
    assert float(np.dot(q, v0)) > float(np.dot(q, v1))


def test_ollama_fallback_url_used_when_primary_unreachable(monkeypatch):
    import app.core.config as cfg
    import app.intelligence.rag as rag_mod

    monkeypatch.setattr(cfg, "OLLAMA_BASE_URL", "https://expired-primary.trycloudflare.com")
    monkeypatch.setattr(cfg, "OLLAMA_FALLBACK_URL", "http://127.0.0.1:11434")
    monkeypatch.setattr(cfg, "OLLAMA_MODEL", "llama3.2:3b")

    class Resp:
        def __init__(self, status_code, data):
            self.status_code = status_code
            self._data = data
            self.text = json.dumps(data)

        def raise_for_status(self):
            return None

        def json(self):
            return self._data

    class FallbackClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            if "expired-primary" in url:
                raise rag_mod.httpx.ConnectError("[Errno 11001] getaddrinfo failed")
            return Resp(200, {"models": [{"name": "llama3.2:3b"}]})

        def post(self, url, json=None):
            if "expired-primary" in url:
                raise rag_mod.httpx.ConnectError("[Errno 11001] getaddrinfo failed")
            return Resp(200, {"response": "Fallback OK [Event #1]"})

    monkeypatch.setattr(rag_mod.httpx, "Client", FallbackClient)
    st = rag_mod.get_ollama_status()
    assert st["available"] is True
    assert st["url"] == "http://127.0.0.1:11434"
    txt, err = rag_mod.call_ollama("Test prompt")
    assert txt == "Fallback OK [Event #1]"
    assert err is None


def test_cloud_llm_fallback_and_render_default_url(tmp_path, monkeypatch):
    import app.core.config as cfg
    import app.core.database as db
    import app.intelligence.rag as rag_mod
    import app.main as main_mod

    monkeypatch.setenv("ECHOLOCK_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ECHOLOCK_DB_PATH", str(tmp_path / "cloud_test.db"))
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("OLLAMA_BASE_URL", "")
    monkeypatch.setenv("OLLAMA_URL", "")
    monkeypatch.setenv("OLLAMA_FALLBACK_URL", "")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_dummy_key")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("LLM_PROVIDER", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)

    importlib.reload(cfg)
    importlib.reload(db)
    importlib.reload(main_mod)
    db.init_db()
    test_client = TestClient(main_mod.app)

    assert cfg.IS_RENDER is True
    assert cfg.OLLAMA_BASE_URL == ""

    class CloudResp:
        def __init__(self, payload):
            self._payload = payload
            self.text = json.dumps(payload)

        def raise_for_status(self):
            return None

        def json(self):
            return self._payload

    class CloudClient:
        def __init__(self, *args, **kwargs):
            self.headers = kwargs.get("headers") or {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url):
            assert self.headers.get("Authorization") == "Bearer gsk_test_dummy_key"
            assert url == "https://api.groq.com/openai/v1/models"
            return CloudResp({"data": [{"id": "llama-3.1-8b-instant"}]})

        def post(self, url, json=None):
            assert url == "https://api.groq.com/openai/v1/chat/completions"
            assert json["model"] == "llama-3.1-8b-instant"
            return CloudResp({"choices": [{"message": {"content": "Groq answer [Event #1]"}}]})

    monkeypatch.setattr(rag_mod.httpx, "Client", CloudClient)
    st = test_client.get("/api/assistant/status").json()
    assert st["available"] is True
    assert st["provider"] == "groq"
    assert st["default_model"] == "llama-3.1-8b-instant"
    txt, err = rag_mod.call_ollama("Test prompt")
    assert txt == "Groq answer [Event #1]"
    assert err is None
