import hashlib
import os
import re
import sqlite3
import threading
import numpy as np

os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

_MODEL = None
_MODEL_LOCK = threading.Lock()
EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"
EMBEDDING_DIM = 384


def _use_lightweight_embeddings() -> bool:
    """Use low-RAM deterministic feature-hashing vectors when running on Render or explicitly enabled."""
    override = os.getenv("ECHOLOCK_LIGHTWEIGHT_EMBEDDINGS", "").strip().lower()
    if override in {"1", "true", "yes"}:
        return True
    if override in {"0", "false", "no"}:
        return False
    return os.getenv("RENDER", "").strip().lower() in {"1", "true", "yes"}


def _fallback_encode_vector(text: str, dim: int = EMBEDDING_DIM) -> np.ndarray:
    """Deterministic L2-normalized signed token/trigram hashing vector (zero torch RAM overhead)."""
    vec = np.zeros(dim, dtype=np.float32)
    cleaned = re.sub(r"\s+", " ", str(text or "").lower()).strip()
    if not cleaned:
        return vec
    tokens = re.findall(r"\w+", cleaned)
    features: list[str] = list(tokens)
    for tok in tokens:
        if len(tok) >= 3:
            for i in range(len(tok) - 2):
                features.append(tok[i : i + 3])
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        idx = val % dim
        sign = 1.0 if ((val >> 8) & 1) else -1.0
        vec[idx] += sign
    norm = float(np.linalg.norm(vec))
    if norm > 0.0:
        vec /= norm
    return vec


def get_embedding_model():
    """Lazy-load the local sentence-transformers model once per process (offline-first)."""
    global _MODEL
    if _MODEL is not None:
        return _MODEL

    with _MODEL_LOCK:
        if _MODEL is None:
            from sentence_transformers import SentenceTransformer

            try:
                _MODEL = SentenceTransformer(EMBEDDING_MODEL_NAME, local_files_only=True)
            except Exception:
                _MODEL = SentenceTransformer(EMBEDDING_MODEL_NAME)
    return _MODEL


def prewarm_embedding_model() -> bool:
    """Warm up the embedding model in memory so first evidence processing is instant."""
    if _use_lightweight_embeddings():
        return True
    try:
        get_embedding_model()
        return True
    except Exception:
        return False


def encode_texts(texts: list[str], batch_size: int = 64) -> list[bytes]:
    """Encode a batch of strings into L2-normalized float32 byte blobs (deduplicating identical strings)."""
    if not texts:
        return []
    unique_texts: list[str] = []
    index_by_text: dict[str, int] = {}
    mapping: list[int] = []
    for txt in texts:
        idx = index_by_text.get(txt)
        if idx is None:
            idx = len(unique_texts)
            index_by_text[txt] = idx
            unique_texts.append(txt)
        mapping.append(idx)

    vectors = None
    if not _use_lightweight_embeddings():
        try:
            model = get_embedding_model()
            vectors = model.encode(
                unique_texts,
                batch_size=batch_size,
                normalize_embeddings=True,
                show_progress_bar=False,
            )
        except ImportError:
            vectors = None

    if vectors is None:
        vectors = [_fallback_encode_vector(txt) for txt in unique_texts]

    unique_blobs = [np.asarray(vec, dtype=np.float32).tobytes() for vec in vectors]
    return [unique_blobs[idx] for idx in mapping]


def encode_query(query: str) -> np.ndarray:
    """Encode a single query string into an L2-normalized float32 vector."""
    if not _use_lightweight_embeddings():
        try:
            model = get_embedding_model()
            vec = model.encode([query], normalize_embeddings=True, show_progress_bar=False)[0]
            return np.asarray(vec, dtype=np.float32)
        except ImportError:
            pass
    return _fallback_encode_vector(query)


def store_embedding_blobs(
    conn: sqlite3.Connection,
    investigation_id: int,
    item_type: str,
    item_ids: list[int],
    blobs: list[bytes],
) -> int:
    """Insert precomputed embedding blobs into the SQLite embeddings table."""
    if not item_ids or not blobs:
        return 0
    conn.executemany(
        """INSERT INTO embeddings (investigation_id, item_type, item_id, vector_blob)
           VALUES (?, ?, ?, ?)""",
        [(investigation_id, item_type, iid, blob) for iid, blob in zip(item_ids, blobs)],
    )
    return len(blobs)


def store_embeddings(
    conn: sqlite3.Connection,
    investigation_id: int,
    item_type: str,
    item_ids: list[int],
    texts: list[str],
) -> int:
    """Batch-embed and insert vectors into the SQLite embeddings table."""
    if not item_ids:
        return 0
    blobs = encode_texts(texts)
    return store_embedding_blobs(conn, investigation_id, item_type, item_ids, blobs)
