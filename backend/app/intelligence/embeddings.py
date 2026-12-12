import os
import sqlite3
import threading
import numpy as np

os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

_MODEL = None
_MODEL_LOCK = threading.Lock()
EMBEDDING_MODEL_NAME = "all-MiniLM-L6-v2"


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
    try:
        get_embedding_model()
        return True
    except Exception:
        return False


def encode_texts(texts: list[str], batch_size: int = 64) -> list[bytes]:
    """Encode a batch of strings into L2-normalized float32 byte blobs (deduplicating identical strings)."""
    if not texts:
        return []
    model = get_embedding_model()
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

    vectors = model.encode(
        unique_texts,
        batch_size=batch_size,
        normalize_embeddings=True,
        show_progress_bar=False,
    )
    unique_blobs = [np.asarray(vec, dtype=np.float32).tobytes() for vec in vectors]
    return [unique_blobs[idx] for idx in mapping]


def encode_query(query: str) -> np.ndarray:
    """Encode a single query string into an L2-normalized float32 vector."""
    model = get_embedding_model()
    vec = model.encode([query], normalize_embeddings=True, show_progress_bar=False)[0]
    return np.asarray(vec, dtype=np.float32)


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
