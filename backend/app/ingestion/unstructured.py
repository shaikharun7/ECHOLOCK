import re
import sqlite3
from pathlib import Path
import fitz  # PyMuPDF

from app.core.audit import log_audit
from app.intelligence.embeddings import encode_texts, store_embedding_blobs

PDF_EXTENSIONS = {".pdf"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg"}
UNSTRUCTURED_EXTENSIONS = PDF_EXTENSIONS | IMAGE_EXTENSIONS

_OCR_ENGINE = None


def get_ocr_engine():
    """Lazy-load RapidOCR (ONNX CPU) only when a scanned page or image is encountered."""
    global _OCR_ENGINE
    if _OCR_ENGINE is None:
        from rapidocr_onnxruntime import RapidOCR
        _OCR_ENGINE = RapidOCR()
    return _OCR_ENGINE


def run_ocr_on_bytes(img_bytes: bytes) -> str:
    """Extract text lines from an image buffer using local RapidOCR."""
    try:
        ocr = get_ocr_engine()
    except ImportError:
        return ""
    result, _ = ocr(img_bytes)
    if not result:
        return ""
    return "\n".join(item[1].strip() for item in result if item[1] and item[1].strip())


def semantic_chunk(text: str, max_chars: int = 800, overlap_sentences: int = 1) -> list[str]:
    """Split text into coherent chunks without breaking mid-sentence."""
    paragraphs = [p.strip() for p in text.split("\n\n") if p.strip()]
    chunks: list[str] = []
    buf: list[str] = []
    cur_len = 0

    for para in paragraphs:
        sentences = re.split(r"(?<=[.!?])\s+", para)
        for sent in sentences:
            if cur_len + len(sent) > max_chars and buf:
                chunks.append(" ".join(buf))
                buf = buf[-overlap_sentences:] if overlap_sentences else []
                cur_len = sum(len(s) for s in buf)
            buf.append(sent)
            cur_len += len(sent) + 1

    if buf:
        chunks.append(" ".join(buf))
    return chunks


def extract_pdf_pages(
    file_path: Path, header_margin: float = 0.08, footer_margin: float = 0.08
) -> list[tuple[int, str, str]]:
    """Extract text from each PDF page with margin cropping and RapidOCR fallback."""
    doc = fitz.open(file_path)
    extracted: list[tuple[int, str, str]] = []

    for page_num, page in enumerate(doc, start=1):
        rect = page.rect
        clip = fitz.Rect(0, rect.height * header_margin, rect.width, rect.height * (1.0 - footer_margin))
        blocks = page.get_text("blocks", clip=clip, sort=True)

        lines = []
        for b in blocks:
            if b[6] == 0:
                txt = re.sub(r"-\n(\w+)", r"\1", b[4].strip())
                txt = re.sub(r"[ \t]+", " ", txt)
                if txt:
                    lines.append(txt)

        clean_text = "\n\n".join(lines).strip()
        method = "pymupdf"

        if len(clean_text) < 20:
            pix = page.get_pixmap(dpi=200)
            ocr_text = run_ocr_on_bytes(pix.tobytes("png")).strip()
            if ocr_text:
                clean_text = ocr_text
                method = "rapidocr_fallback"

        if clean_text:
            extracted.append((page_num, method, clean_text))

    doc.close()
    return extracted


def ingest_unstructured_evidence(
    conn: sqlite3.Connection, ev: dict, generate_embeddings: bool = True
) -> dict:
    """Extract, chunk, FTS5-index, and locally embed PDFs or image screenshots."""
    file_path = Path(ev["stored_path"])
    ext = file_path.suffix.lower()

    if ext in PDF_EXTENSIONS:
        pages = extract_pdf_pages(file_path)
    else:
        ocr_text = run_ocr_on_bytes(file_path.read_bytes()).strip()
        pages = [(1, "rapidocr_image", ocr_text)] if ocr_text else []

    pending_chunks: list[tuple[int, str, str]] = []
    chunk_texts: list[str] = []
    ocr_pages = 0

    for page_num, method, text in pages:
        if "ocr" in method:
            ocr_pages += 1
        for chunk in semantic_chunk(text):
            pending_chunks.append((page_num, method, chunk))
            chunk_texts.append(chunk)

    # Compute embeddings before opening a SQLite write transaction.
    blobs = encode_texts(chunk_texts) if (generate_embeddings and chunk_texts) else []

    chunk_ids: list[int] = []
    for page_num, method, chunk in pending_chunks:
        cur = conn.execute(
            """INSERT INTO pdf_chunks
               (investigation_id, evidence_id, filename, page_num, extraction_method, content)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (ev["investigation_id"], ev["id"], ev["filename"], page_num, method, chunk),
        )
        cid = cur.lastrowid
        conn.execute(
            "INSERT INTO pdf_chunks_fts (rowid, content) VALUES (?, ?)",
            (cid, chunk),
        )
        chunk_ids.append(cid)

    embedded_count = 0
    if blobs and chunk_ids:
        embedded_count = store_embedding_blobs(
            conn, ev["investigation_id"], "pdf_chunk", chunk_ids, blobs
        )

    conn.execute("UPDATE evidence SET status = 'processed' WHERE id = ?", (ev["id"],))
    summary = {
        "evidence_id": ev["id"],
        "filename": ev["filename"],
        "pages_extracted": len(pages),
        "ocr_pages": ocr_pages,
        "chunks_indexed": len(chunk_ids),
        "embeddings_stored": embedded_count,
    }
    log_audit(conn, "PROCESS_UNSTRUCTURED_EVIDENCE", "evidence", ev["id"], summary)
    conn.commit()
    return summary
