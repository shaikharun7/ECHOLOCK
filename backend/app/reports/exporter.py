from collections import Counter
import csv
from datetime import datetime, timezone
import io
import sqlite3
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.audit import verify_audit_chain
from app.intelligence.graph import build_chronological_graph


def _safe_text(value: object, max_len: int | None = None) -> str:
    """Normalize text for ReportLab built-in fonts and escape XML markup."""
    s = str(value or "")
    replacements = {
        "\u2192": "->",
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2026": "...",
        "\u2022": "*",
        "\xa0": " ",
    }
    for src, dst in replacements.items():
        s = s.replace(src, dst)
    s = "".join(ch if ch == "\n" or ord(ch) >= 32 else " " for ch in s)
    s = s.encode("latin-1", "replace").decode("latin-1").strip()
    if max_len is not None and len(s) > max_len:
        s = s[: max_len - 3].rstrip() + "..."
    return s


def _p_text(value: object, max_len: int | None = None) -> str:
    return xml_escape(_safe_text(value, max_len=max_len)).replace("\n", "<br/>")


def _format_bytes(size_bytes: int | float | None) -> str:
    n = float(size_bytes or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{int(n)} {unit}" if unit == "B" or n >= 10 else f"{n:.1f} {unit}"
        n /= 1024
    return f"{int(n)} B"


def _evenly_sample(items: list, count: int) -> list:
    if len(items) <= count or count <= 0:
        return list(items)
    if count == 1:
        return [items[0]]
    step = (len(items) - 1) / (count - 1)
    indices = sorted({round(i * step) for i in range(count)})
    return [items[i] for i in indices]


def _describe_edge_reason(edge: dict, events_by_id: dict[int, dict]) -> str:
    """Build a concise, strictly DB-verified explanation of why two entities are linked."""
    matched = [events_by_id[eid] for eid in edge.get("event_ids", []) if eid in events_by_id]
    if not matched:
        return f"Co-occurred in {edge.get('weight', 0)} event record(s) (first seen {edge.get('first_seen_utc') or 'Unparsed'})."

    if len(matched) == 1:
        ev = matched[0]
        msg = _safe_text(ev.get("message"), 180)
        return f"[Event #{ev['id']}] ({ev.get('action') or 'event'}, {ev.get('timestamp_utc') or 'Unparsed'}): {msg}"

    actions = sorted({e.get("action") or "event" for e in matched})
    users = []
    for e in matched:
        u = e.get("username")
        if u and u not in users:
            users.append(u)
    actor_note = f" across actors {', '.join(users[:3])}{'...' if len(users) > 3 else ''}" if len(users) > 1 else ""
    first_id, last_id = matched[0]["id"], matched[-1]["id"]
    return (
        f"Linked in {len(matched)} {'/'.join(actions[:2])} records "
        f"([Event #{first_id}]..[Event #{last_id}]{actor_note}; first seen {edge.get('first_seen_utc') or 'Unparsed'})."
    )


def export_timeline_csv(conn: sqlite3.Connection, inv_id: int) -> str:
    """Export all normalized UTC events for an investigation as CSV text."""
    rows = conn.execute(
        """SELECT id, timestamp_utc, raw_timestamp, ts_assumption,
                  source, username, host, ip_address, action, message
           FROM events
           WHERE investigation_id = ?
           ORDER BY CASE WHEN timestamp_utc IS NULL THEN 1 ELSE 0 END,
                    timestamp_utc ASC, id ASC""",
        (inv_id,),
    ).fetchall()

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow([
        "id", "timestamp_utc", "raw_timestamp", "ts_assumption",
        "source", "username", "host", "ip_address", "action", "message",
    ])
    for r in rows:
        writer.writerow(list(r))
    return out.getvalue()


def generate_investigation_pdf(conn: sqlite3.Connection, inv_id: int) -> bytes:
    """Generate a detailed, multi-section offline PDF case summary grounded strictly in verified DB records."""
    inv = conn.execute("SELECT * FROM investigations WHERE id = ?", (inv_id,)).fetchone()
    if not inv:
        raise ValueError("Investigation not found")

    audit = verify_audit_chain(conn)
    evidence = [
        dict(r)
        for r in conn.execute(
            "SELECT id, filename, status, sha256, size_bytes, uploaded_at FROM evidence WHERE investigation_id = ? ORDER BY id ASC",
            (inv_id,),
        ).fetchall()
    ]
    events = [
        dict(r)
        for r in conn.execute(
            """SELECT id, timestamp_utc, raw_timestamp, ts_assumption,
                      source, username, host, ip_address, action, message
               FROM events
               WHERE investigation_id = ?
               ORDER BY CASE WHEN timestamp_utc IS NULL THEN 1 ELSE 0 END,
                        timestamp_utc ASC, id ASC""",
            (inv_id,),
        ).fetchall()
    ]
    pdf_chunks = [
        dict(r)
        for r in conn.execute(
            """SELECT id, evidence_id, filename, page_num, extraction_method, content
               FROM pdf_chunks
               WHERE investigation_id = ?
               ORDER BY evidence_id ASC, page_num ASC, id ASC""",
            (inv_id,),
        ).fetchall()
    ]
    findings = [
        dict(r)
        for r in conn.execute(
            """SELECT f.id, f.rule_id, f.mitre_id, f.severity, f.title, f.status,
                      f.event_id, f.analyst_note, e.timestamp_utc, e.message
               FROM findings f JOIN events e ON f.event_id = e.id
               WHERE f.investigation_id = ? ORDER BY f.id ASC""",
            (inv_id,),
        ).fetchall()
    ]

    valid_timestamps = [e["timestamp_utc"] for e in events if e.get("timestamp_utc")]
    first_utc = min(valid_timestamps) if valid_timestamps else "N/A"
    last_utc = max(valid_timestamps) if valid_timestamps else "N/A"
    unparsed_count = len(events) - len(valid_timestamps)

    graph = build_chronological_graph(events)
    events_by_id = {e["id"]: e for e in events}

    # Aggregate verified case summary statistics
    action_counts = Counter((e.get("action") or "event") for e in events)
    source_counts = Counter((e.get("source") or "Unknown") for e in events)
    host_counts = Counter(e["host"] for e in events if e.get("host"))
    user_counts = Counter(e["username"] for e in events if e.get("username"))
    ip_counts = Counter(e["ip_address"] for e in events if e.get("ip_address"))

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"ECHOLOCK Case #{inv['id']} - {_safe_text(inv['name'])}",
    )

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0f172a")
    slate = colors.HexColor("#334155")
    muted = colors.HexColor("#64748b")
    cyan = colors.HexColor("#0284c7")
    soft_bg = colors.HexColor("#f1f5f9")
    border_col = colors.HexColor("#cbd5e1")

    title_style = ParagraphStyle("TitleStyle", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=16, leading=20, textColor=navy, spaceAfter=4)
    subtitle_style = ParagraphStyle("SubStyle", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, leading=13, textColor=muted, spaceAfter=10)
    h2_style = ParagraphStyle("H2Style", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, leading=15, textColor=navy, spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("BodyStyle", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=13, textColor=slate, spaceAfter=5)
    bullet_style = ParagraphStyle("BulletStyle", parent=body_style, leftIndent=12, bulletIndent=4, spaceAfter=4)
    cell_style = ParagraphStyle("CellStyle", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=10.5, textColor=slate)
    cell_bold = ParagraphStyle("CellBold", parent=cell_style, fontName="Helvetica-Bold", textColor=navy)
    mono_cell = ParagraphStyle("MonoCell", parent=cell_style, fontName="Courier", fontSize=7.5, leading=9.5)

    story = []

    # Masthead
    story.append(Paragraph("ECHOLOCK -- Offline Digital Evidence &amp; Case Intelligence Report", title_style))
    meta_parts = [
        f"<b>Case #{inv['id']}:</b> {_p_text(inv['name'])}",
        f"<b>Generated (UTC):</b> {_p_text(datetime.now(timezone.utc).isoformat())}",
        "<b>Mode:</b> 100% Local-First (Verified SQLite &amp; Vault Records)",
    ]
    story.append(Paragraph(" | ".join(meta_parts), subtitle_style))
    if inv["description"]:
        story.append(Paragraph(f"<b>Case Description:</b> {_p_text(inv['description'])}", body_style))
    story.append(HRFlowable(width="100%", thickness=1, color=cyan, spaceAfter=10))

    # Executive Case Summary
    story.append(Paragraph("Executive Case Summary (Three Raw Truths)", h2_style))
    chain_state = f"VALID ({audit.get('total_entries', 0)} entries)" if audit["valid"] else f"BROKEN at ID #{audit.get('broken_at_id')}"
    failed_ev = sum(1 for ev in evidence if ev["status"] == "integrity_failed")

    exec_table_data = [
        [Paragraph("<b>Truth 1: Data Integrity</b>", cell_bold), Paragraph(_p_text(f"Audit Chain: {chain_state} | Vaulted Files: {len(evidence)} | Integrity Failures: {failed_ev}"), cell_style)],
        [Paragraph("<b>Truth 2: Temporal Span</b>", cell_bold), Paragraph(_p_text(f"{len(events)} structured events ({len(valid_timestamps)} UTC normalized, {unparsed_count} unparsed) | {len(pdf_chunks)} PDF/OCR chunks | Span: {first_utc} to {last_utc}"), cell_style)],
        [Paragraph("<b>Truth 3: Triage &amp; Topology</b>", cell_bold), Paragraph(_p_text(f"MITRE Indicators: {len(findings)} ({sum(1 for f in findings if f['status'] == 'confirmed')} confirmed, {sum(1 for f in findings if f['status'] == 'open')} open) | Entities: {graph['node_count']} nodes, {graph['edge_count']} co-occurrence links"), cell_style)],
    ]
    exec_table = Table(exec_table_data, colWidths=[1.8 * inch, 5.5 * inch])
    exec_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), soft_bg),
        ("GRID", (0, 0), (-1, -1), 0.5, border_col),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(exec_table)
    story.append(Spacer(1, 6))

    # Synthesized verified narrative bullets
    summary_bullets = []
    if evidence:
        ev_names = ", ".join(f"{e['filename']} [{e['status']}]" for e in evidence[:6])
        if len(evidence) > 6:
            ev_names += f" (+{len(evidence) - 6} more)"
        summary_bullets.append(f"<b>Evidence Scope:</b> {len(evidence)} vaulted artifact(s): {_p_text(ev_names)}.")
    if action_counts:
        act_str = ", ".join(f"{cnt} {act}" for act, cnt in action_counts.most_common(6))
        summary_bullets.append(f"<b>Record Breakdown:</b> {len(events)} structured records categorized as {_p_text(act_str)}.")
    if source_counts:
        src_str = ", ".join(f"{src} ({cnt})" for src, cnt in source_counts.most_common(4))
        summary_bullets.append(f"<b>Primary Sources:</b> {_p_text(src_str)}.")
    if user_counts:
        usr_str = ", ".join(f"{u} ({cnt})" for u, cnt in user_counts.most_common(8))
        summary_bullets.append(f"<b>Key Actors / Users ({len(user_counts)} unique):</b> {_p_text(usr_str)}.")
    if host_counts:
        hst_str = ", ".join(f"{h} ({cnt})" for h, cnt in host_counts.most_common(6))
        summary_bullets.append(f"<b>Key Locations / Hosts ({len(host_counts)} unique):</b> {_p_text(hst_str)}.")
    if ip_counts:
        ip_str = ", ".join(f"{ip} ({cnt})" for ip, cnt in ip_counts.most_common(6))
        summary_bullets.append(f"<b>Observed IP Addresses ({len(ip_counts)} unique):</b> {_p_text(ip_str)}.")
    if pdf_chunks:
        doc_files = Counter(c["filename"] for c in pdf_chunks)
        doc_str = ", ".join(f"{fn} ({cnt} pages/chunks)" for fn, cnt in doc_files.items())
        summary_bullets.append(f"<b>Unstructured Documents:</b> {_p_text(doc_str)}.")

    if not summary_bullets:
        summary_bullets.append("No evidence records or documents have been processed for this investigation yet.")

    for b in summary_bullets:
        story.append(Paragraph(f"&bull; {b}", bullet_style))

    # Section 1: Data Integrity & Vaulted Evidence
    story.append(Paragraph("1. Evidence Chain of Custody &amp; Cryptographic Integrity", h2_style))
    if audit.get("head_hash"):
        story.append(Paragraph(f"<b>Audit Chain Head Hash:</b> <font face='Courier' size='8'>{_p_text(audit['head_hash'])}</font>", body_style))

    if evidence:
        ev_rows = [[
            Paragraph("<b>ID</b>", cell_bold),
            Paragraph("<b>Filename</b>", cell_bold),
            Paragraph("<b>Status</b>", cell_bold),
            Paragraph("<b>Size</b>", cell_bold),
            Paragraph("<b>SHA-256 Digest</b>", cell_bold),
            Paragraph("<b>Uploaded (UTC)</b>", cell_bold),
        ]]
        for ev in evidence:
            ev_rows.append([
                Paragraph(f"#{ev['id']}", mono_cell),
                Paragraph(_p_text(ev["filename"]), cell_style),
                Paragraph(_p_text(ev["status"].upper()), cell_bold),
                Paragraph(_p_text(_format_bytes(ev["size_bytes"])), cell_style),
                Paragraph(_p_text(ev["sha256"]), mono_cell),
                Paragraph(_p_text((ev["uploaded_at"] or "")[:19].replace("T", " ") + "Z"), mono_cell),
            ])
        ev_tbl = Table(ev_rows, colWidths=[0.4 * inch, 1.8 * inch, 0.75 * inch, 0.65 * inch, 2.5 * inch, 1.2 * inch], repeatRows=1)
        ev_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), soft_bg),
            ("GRID", (0, 0), (-1, -1), 0.4, border_col),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ev_tbl)
    else:
        story.append(Paragraph("No evidence files uploaded for this investigation.", body_style))

    # Section 2: Entity Co-occurrence & Verified Connection Reasons
    story.append(Paragraph("2. Entity Relationships &amp; Verified Co-occurrence Summary", h2_style))
    if graph["edges"]:
        top_edges = sorted(graph["edges"], key=lambda e: (-e.get("weight", 0), e.get("first_seen_utc") or ""))[:18]
        story.append(Paragraph(
            f"Identified <b>{graph['node_count']}</b> unique entities linked by <b>{graph['edge_count']}</b> co-occurrence edges. "
            f"Showing the top {len(top_edges)} verified interconnections below:",
            body_style,
        ))
        edge_rows = [[
            Paragraph("<b>Entity A &lt;-&gt; Entity B</b>", cell_bold),
            Paragraph("<b>Links</b>", cell_bold),
            Paragraph("<b>Verified Connection Reason (From Case Records)</b>", cell_bold),
        ]]
        for edge in top_edges:
            reason = _describe_edge_reason(edge, events_by_id)
            edge_rows.append([
                Paragraph(_p_text(f"{edge['source']}\n<-> {edge['target']}"), mono_cell),
                Paragraph(str(edge.get("weight", 0)), cell_bold),
                Paragraph(_p_text(reason, 260), cell_style),
            ])
        edge_tbl = Table(edge_rows, colWidths=[2.3 * inch, 0.55 * inch, 4.45 * inch], repeatRows=1)
        edge_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), soft_bg),
            ("GRID", (0, 0), (-1, -1), 0.4, border_col),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(edge_tbl)
    else:
        story.append(Paragraph(
            f"{graph['node_count']} standalone entity node(s) and 0 co-occurrence edges detected in structured records.",
            body_style,
        ))

    # Section 3: Detailed Chronological Events & Case Records
    story.append(Paragraph("3. Detailed Case Timeline &amp; Structured Records", h2_style))
    if events:
        if len(events) <= 120:
            shown_events = events
            story.append(Paragraph(f"Complete chronological record of all <b>{len(events)}</b> structured case events:", body_style))
        else:
            flagged_ids = {f["event_id"] for f in findings}
            flagged_events = [e for e in events if e["id"] in flagged_ids]
            sampled_events = _evenly_sample(events, 55)
            merged = {e["id"]: e for e in flagged_events}
            for e in sampled_events:
                merged[e["id"]] = e
            shown_events = sorted(merged.values(), key=lambda e: (e["timestamp_utc"] is None, e["timestamp_utc"] or "", e["id"]))[:75]
            story.append(Paragraph(
                f"Total structured events: <b>{len(events)}</b>. Showing <b>{len(shown_events)}</b> flagged and evenly sampled chronological records across the case span:",
                body_style,
            ))

        tl_rows = [[
            Paragraph("<b>Event</b>", cell_bold),
            Paragraph("<b>UTC Timestamp</b>", cell_bold),
            Paragraph("<b>Source / Actor / Host</b>", cell_bold),
            Paragraph("<b>Action</b>", cell_bold),
            Paragraph("<b>Verified Record Details</b>", cell_bold),
        ]]
        for ev in shown_events:
            identity_bits = [ev.get("source") or "-"]
            actor_host = f"{ev.get('username') or '-'} @ {ev.get('host') or '-'}"
            if ev.get("ip_address"):
                actor_host += f" ({ev['ip_address']})"
            identity_bits.append(actor_host)
            ts_display = (ev.get("timestamp_utc") or "Unparsed")[:19].replace("T", " ")
            if ev.get("timestamp_utc"):
                ts_display += "Z"

            tl_rows.append([
                Paragraph(f"#{ev['id']}", mono_cell),
                Paragraph(_p_text(ts_display), mono_cell),
                Paragraph(_p_text("\n".join(identity_bits)), cell_style),
                Paragraph(_p_text(ev.get("action") or "-"), cell_bold),
                Paragraph(_p_text(ev.get("message") or "", 420), cell_style),
            ])

        tl_tbl = Table(tl_rows, colWidths=[0.55 * inch, 1.1 * inch, 1.55 * inch, 0.8 * inch, 3.3 * inch], repeatRows=1)
        tl_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), soft_bg),
            ("GRID", (0, 0), (-1, -1), 0.4, border_col),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(tl_tbl)
    else:
        story.append(Paragraph("No structured log or CSV/JSON events indexed for this case.", body_style))

    # Section 4: Extracted PDF / OCR Document Summaries
    story.append(Paragraph("4. Extracted PDF &amp; OCR Document Evidence", h2_style))
    if pdf_chunks:
        by_doc: dict[str, list[dict]] = {}
        for ch in pdf_chunks:
            by_doc.setdefault(ch["filename"], []).append(ch)
        story.append(Paragraph(
            f"Indexed <b>{len(pdf_chunks)}</b> text/OCR chunk(s) across <b>{len(by_doc)}</b> document(s). Key excerpts:",
            body_style,
        ))
        max_per_doc = max(3, min(10, 20 // max(1, len(by_doc))))
        for fname, chunks in by_doc.items():
            methods = sorted({c.get("extraction_method") or "pymupdf" for c in chunks})
            story.append(Paragraph(f"<b>Document:</b> {_p_text(fname)} ({len(chunks)} chunks via {', '.join(methods)})", body_style))
            for ch in _evenly_sample(chunks, max_per_doc):
                excerpt = _safe_text(ch.get("content"), 420).replace("\n", " ")
                story.append(Paragraph(f"&bull; <b>[{_p_text(fname)} p.{ch['page_num']}]</b> {_p_text(excerpt)}", bullet_style))
    else:
        story.append(Paragraph("No PDF or OCR image documents indexed for this case.", body_style))

    # Section 5: Automated MITRE ATT&CK Triage Findings
    story.append(Paragraph(f"5. Automated MITRE ATT&amp;CK Triage Findings ({len(findings)} Indicators)", h2_style))
    if findings:
        fn_rows = [[
            Paragraph("<b>Severity</b>", cell_bold),
            Paragraph("<b>Rule &amp; MITRE</b>", cell_bold),
            Paragraph("<b>Title &amp; Analyst Note</b>", cell_bold),
            Paragraph("<b>Event</b>", cell_bold),
            Paragraph("<b>Status</b>", cell_bold),
        ]]
        for f in findings:
            title_note = _p_text(f["title"])
            if f.get("analyst_note"):
                title_note += f"<br/><i>Analyst Note: {_p_text(f['analyst_note'])}</i>"
            fn_rows.append([
                Paragraph(_p_text(f["severity"].upper()), cell_bold),
                Paragraph(_p_text(f"{f['rule_id']}\n({f['mitre_id']})"), mono_cell),
                Paragraph(title_note, cell_style),
                Paragraph(f"#{f['event_id']}", mono_cell),
                Paragraph(_p_text(f["status"].upper()), cell_bold),
            ])
        fn_tbl = Table(fn_rows, colWidths=[0.8 * inch, 1.15 * inch, 3.65 * inch, 0.7 * inch, 1.0 * inch], repeatRows=1)
        fn_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), soft_bg),
            ("GRID", (0, 0), (-1, -1), 0.4, border_col),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(fn_tbl)
    else:
        story.append(Paragraph("No automated MITRE ATT&amp;CK triage indicators matched across structured logs.", body_style))

    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.5, color=border_col, spaceAfter=6))
    story.append(Paragraph(
        "<i>Verification Notice: All contents of this report are generated strictly from SHA-256 vaulted local case records in ECHOLOCK. "
        "Co-occurrence relationships and triage matches represent documented record indicators and do not independently establish causation or guilt.</i>",
        subtitle_style,
    ))

    def draw_footer(canvas_obj, doc_obj):
        canvas_obj.saveState()
        canvas_obj.setFont("Helvetica", 8)
        canvas_obj.setFillColor(muted)
        canvas_obj.drawString(0.55 * inch, 0.35 * inch, f"ECHOLOCK Case #{inv['id']} Report (Local-First Verified)")
        canvas_obj.drawRightString(letter[0] - 0.55 * inch, 0.35 * inch, f"Page {doc_obj.page}")
        canvas_obj.restoreState()

    doc.build(story, onFirstPage=draw_footer, onLaterPages=draw_footer)
    return buf.getvalue()
