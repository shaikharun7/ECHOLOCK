# ECHOLOCK v2 — Offline Digital Evidence Intelligence

A 100% offline, local-first digital forensics workbench built around the **Three Raw Truths**:
1. **Can you prove you didn't tamper with the data?** — SHA-256 ingestion fingerprinting, OS-level read-only vault locking, mandatory pre-processing integrity re-checks, and an append-only hash-chained audit log.
2. **When did it happen?** — Multi-format structured ingestion (CSV, JSON, JSONL/NDJSON, TXT, LOG, Plaso exports) with strict UTC normalization, raw timestamp preservation, and per-file duplicate suppression.
3. **What happened?** — Zero-token PDF extraction (`PyMuPDF`) with `RapidOCR` fallback for scanned PDFs/images, editable YAML MITRE ATT&CK triage rules, chronological entity co-occurrence graphs, and a Hybrid Local RAG Assistant (SQLite FTS5 + local vector embeddings + optional local Ollama synthesis) with strict `[Event #ID]` and `[Filename p.X]` citations.

## Quick Start (Windows)
Double-click `start_echolock.bat` (requires Python 3.11+).

## Manual Setup
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r backend/requirements.txt
uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```
In a second terminal:
```bash
cd frontend
python -m http.server 5173
```
Open `http://localhost:5173` (API docs: `http://127.0.0.1:8000/docs`).

## Optional Ollama Synthesis (.env)
Copy `.env.example` to `.env` in the project root (`echolock/.env`) and set your local or remote Cloudflare Tunnel Ollama endpoint and model:
```env
OLLAMA_BASE_URL=https://your-tunnel-id.trycloudflare.com
OLLAMA_MODEL=llama3.2:3b
```
For local Ollama runs, set `OLLAMA_BASE_URL=http://127.0.0.1:11434` and run `ollama pull llama3.2:3b`.
If Ollama is unreachable or a tunnel expires, ECHOLOCK times out cleanly and falls back to deterministic Hybrid RRF retrieval.

## Run Verification Tests
```bash
cd backend
python -m pytest -q
```
