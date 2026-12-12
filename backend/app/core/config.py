import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parents[3]
load_dotenv(BASE_DIR / ".env", override=False)


def _read_int_env(name: str, default: int, minimum: int = 1) -> int:
    """Parse an integer environment variable with a safe lower bound."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _read_float_env(name: str, default: float, minimum: float = 1.0) -> float:
    """Parse a float environment variable with a safe lower bound."""
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, float(raw))
    except ValueError:
        return default


DATA_DIR = Path(os.getenv("ECHOLOCK_DATA_DIR", str(BASE_DIR / "data")))
VAULT_DIR = DATA_DIR / "vault"
DB_PATH = Path(os.getenv("ECHOLOCK_DB_PATH", str(DATA_DIR / "echolock.db")))
FRONTEND_DIR = Path(os.getenv("ECHOLOCK_FRONTEND_DIR", str(BASE_DIR / "frontend")))

DATA_DIR.mkdir(parents=True, exist_ok=True)
VAULT_DIR.mkdir(parents=True, exist_ok=True)

ALLOWED_EXTENSIONS = {
    ".csv", ".tsv", ".json", ".jsonl", ".ndjson",
    ".txt", ".log", ".pdf", ".png", ".jpg", ".jpeg", ".evtx",
}
MAX_FILE_BYTES = 200 * 1024 * 1024  # 200 MB (streamed in chunks)
UPLOAD_CHUNK_SIZE = 1024 * 1024     # 1 MB chunks

IS_RENDER = os.getenv("RENDER", "").strip().lower() in {"1", "true", "yes"}
_DEFAULT_OLLAMA_URL = "" if IS_RENDER else "http://127.0.0.1:11434"

OLLAMA_BASE_URL = (
    os.getenv("OLLAMA_BASE_URL")
    or os.getenv("OLLAMA_URL")
    or _DEFAULT_OLLAMA_URL
).strip().rstrip("/")
OLLAMA_FALLBACK_URL = (os.getenv("OLLAMA_FALLBACK_URL") or "").strip().rstrip("/")
OLLAMA_URL = OLLAMA_BASE_URL  # Backward-compatible alias
OLLAMA_MODEL = (os.getenv("OLLAMA_MODEL") or "llama3.2:3b").strip() or "llama3.2:3b"
OLLAMA_NUM_CTX = _read_int_env("OLLAMA_NUM_CTX", 2048)
OLLAMA_NUM_PREDICT = _read_int_env("OLLAMA_NUM_PREDICT", 280)
OLLAMA_KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "30m").strip() or "30m"
OLLAMA_STATUS_TIMEOUT = _read_float_env("OLLAMA_STATUS_TIMEOUT", 10.0)
OLLAMA_PREWARM_TIMEOUT = _read_float_env("OLLAMA_PREWARM_TIMEOUT", 30.0)
OLLAMA_TIMEOUT = _read_float_env("OLLAMA_TIMEOUT", 120.0)

# Optional Always-On Cloud LLM fallback (Groq, Gemini OpenAI endpoint, or OpenAI-compatible)
LLM_PROVIDER = (os.getenv("LLM_PROVIDER") or "").strip().lower()
LLM_API_KEY = (
    os.getenv("LLM_API_KEY")
    or os.getenv("GROQ_API_KEY")
    or os.getenv("GEMINI_API_KEY")
    or os.getenv("OPENAI_API_KEY")
    or ""
).strip()
LLM_BASE_URL = (os.getenv("LLM_BASE_URL") or "").strip().rstrip("/")
LLM_MODEL = (os.getenv("LLM_MODEL") or "").strip()
