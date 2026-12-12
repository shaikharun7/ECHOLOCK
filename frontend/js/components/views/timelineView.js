/* ECHOLOCK | Evidence Intelligence — Chronological Timeline & Extracted Documents View */

import { navigateTo } from "../../actions.js";
import { getTimelineSpan, state } from "../../state.js";
import { esc, formatUtcShort, icon } from "../../utils/format.js";
import { openContextDrawer } from "../drawer.js";

const PAGE_SIZE = 200;

export function renderTimelineView(container) {
  if (!state.activeCase) {
    container.innerHTML = `
      <div class="panel">
        <div class="empty-state">
          <div class="empty-icon-ring">${icon("clock", 18)}</div>
          <h3 style="margin:0; color:var(--text-primary);">No Investigation Selected</h3>
          <p class="muted">Select an investigation to inspect its chronological event stream and document chunks.</p>
          <button type="button" class="btn secondary btn-sm" id="tlGoCasesBtn">${icon("cases", 14)} Browse Investigations</button>
        </div>
      </div>`;
    container.querySelector("#tlGoCasesBtn")?.addEventListener("click", () => navigateTo("cases"));
    return;
  }

  const findingByEventId = new Map();
  for (const f of state.findings) {
    if (!findingByEventId.has(f.event_id)) findingByEventId.set(f.event_id, f);
  }

  const sources = [...new Set(state.timeline.map((t) => t.source).filter(Boolean))].sort();
  const span = getTimelineSpan();
  const filterText = state.timelineFilter.trim().toLowerCase();

  const filteredEvents = state.timeline.filter((t) => {
    if (state.timelineUtcFilter === "valid" && !t.timestamp_utc) return false;
    if (state.timelineUtcFilter === "unparsed" && t.timestamp_utc) return false;
    if (state.timelineUtcFilter === "flagged" && !findingByEventId.has(t.id)) return false;
    if (state.timelineSourceFilter && t.source !== state.timelineSourceFilter) return false;
    if (!filterText) return true;
    return `${t.id} ${t.source || ""} ${t.username || ""} ${t.host || ""} ${t.ip_address || ""} ${t.action || ""} ${t.message || ""}`
      .toLowerCase()
      .includes(filterText);
  });

  const totalPages = Math.max(1, Math.ceil(filteredEvents.length / PAGE_SIZE));
  state.timelinePage = Math.min(Math.max(1, state.timelinePage), totalPages);
  const start = (state.timelinePage - 1) * PAGE_SIZE;
  const slice = filteredEvents.slice(start, start + PAGE_SIZE);

  const filteredDocs = state.documents.filter((d) => {
    if (!filterText) return true;
    return `${d.filename || ""} ${d.extraction_method || ""} ${d.content || ""}`.toLowerCase().includes(filterText);
  });

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">Chronological Event Stream · Case #${state.activeCase.id}</h3>
          <p class="panel-subtitle">
            ${state.timeline.length.toLocaleString()} structured events${span ? ` (${esc(span)})` : ""} · ${state.documents.length.toLocaleString()} PDF / OCR chunks
          </p>
        </div>
        <div class="segmented" role="tablist">
          <button type="button" class="seg-btn ${state.timelineTab === "events" ? "active" : ""}" data-tl-tab="events">Events (${state.timeline.length})</button>
          <button type="button" class="seg-btn ${state.timelineTab === "docs" ? "active" : ""}" data-tl-tab="docs">PDF / OCR (${state.documents.length})</button>
        </div>
      </div>

      <div class="panel-toolbar" style="flex-direction:column; align-items:stretch; gap:10px;">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap;">
          <div class="toolbar-group" style="flex:1;">
            <input id="tlSearchInput" class="input input-inline" style="min-width:250px; flex:1; max-width:420px;"
              placeholder="Filter timeline (message, user, host, IP, action, ID)..." value="${esc(state.timelineFilter)}" />
            ${
              state.timelineTab === "events"
                ? `<div class="segmented">
                    <button type="button" class="seg-btn ${state.timelineUtcFilter === "all" ? "active" : ""}" data-utc-filter="all">All</button>
                    <button type="button" class="seg-btn ${state.timelineUtcFilter === "valid" ? "active" : ""}" data-utc-filter="valid">Valid UTC</button>
                    <button type="button" class="seg-btn ${state.timelineUtcFilter === "unparsed" ? "active" : ""}" data-utc-filter="unparsed">Unparsed</button>
                    <button type="button" class="seg-btn ${state.timelineUtcFilter === "flagged" ? "active" : ""}" data-utc-filter="flagged">Flagged (${findingByEventId.size})</button>
                  </div>`
                : ""
            }
          </div>

          ${
            state.timelineTab === "events" && filteredEvents.length > 0
              ? `<div class="toolbar-group muted" style="font-size:12px;">
                  <span class="tabular">${start + 1}–${Math.min(start + slice.length, filteredEvents.length)} of ${filteredEvents.length}</span>
                  ${
                    filteredEvents.length > PAGE_SIZE
                      ? `<button type="button" class="btn secondary btn-xs" id="tlPrevBtn" ${state.timelinePage <= 1 ? "disabled" : ""}>Prev</button>
                         <button type="button" class="btn secondary btn-xs" id="tlNextBtn" ${state.timelinePage >= totalPages ? "disabled" : ""}>Next</button>`
                      : ""
                  }
                </div>`
              : ""
          }
        </div>

        ${
          state.timelineTab === "events" && sources.length > 0
            ? `<div class="prompt-chips">
                <button type="button" class="prompt-chip ${state.timelineSourceFilter === "" ? "badge-accent" : ""}" data-source-chip="">All Sources (${sources.length})</button>
                ${sources
                  .slice(0, 12)
                  .map(
                    (s) =>
                      `<button type="button" class="prompt-chip ${state.timelineSourceFilter === s ? "badge-accent" : ""}" data-source-chip="${esc(s)}">${esc(s)}</button>`
                  )
                  .join("")}
              </div>`
            : ""
        }
      </div>

      <div class="table-wrap">
        ${
          state.timelineTab === "events"
            ? `<table class="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>UTC Timestamp</th>
                    <th>Source &amp; Identity</th>
                    <th>Action / Severity</th>
                    <th>Event Details (Click to expand)</th>
                  </tr>
                </thead>
                <tbody>
                  ${
                    slice.length
                      ? slice
                          .map((t) => {
                            const f = findingByEventId.get(t.id);
                            const expanded = state.timelineExpandedIds.has(t.id);
                            return `
                              <tr class="clickable" data-tl-toggle="${t.id}">
                                <td class="mono tabular" style="color:var(--accent-strong); font-weight:600;">#${t.id}</td>
                                <td>
                                  <div class="mono" style="font-size:12px; color:var(--text-primary);">${t.timestamp_utc ? esc(formatUtcShort(t.timestamp_utc)) : "<i>Unparsed</i>"}</div>
                                  ${t.ts_assumption ? `<div class="cell-sub">${esc(t.ts_assumption)}</div>` : ""}
                                </td>
                                <td>
                                  <div class="cell-primary">${esc(t.source || "—")}</div>
                                  <div class="cell-sub mono">${esc(t.username || "-")} @ ${esc(t.host || "-")} ${t.ip_address ? `(${esc(t.ip_address)})` : ""}</div>
                                </td>
                                <td>
                                  <span class="badge badge-neutral">${esc(t.action || "event")}</span>
                                  ${f ? `<span class="badge badge-${esc(f.severity)}" style="margin-left:4px;">${esc(f.severity)}</span>` : ""}
                                </td>
                                <td style="max-width:520px; word-break:break-word;">
                                  <div>${esc(expanded ? t.message : (t.message || "").slice(0, 180))}${!expanded && (t.message || "").length > 180 ? "…" : ""}</div>
                                  ${
                                    expanded
                                      ? `<div class="ev-meta-grid" style="margin-top:8px;">
                                          <div><div class="ev-meta-label">Raw Timestamp</div><div class="ev-meta-val mono">${esc(t.raw_timestamp || "—")}</div></div>
                                          <div><div class="ev-meta-label">Assumption</div><div class="ev-meta-val">${esc(t.ts_assumption || "—")}</div></div>
                                          <div><div class="ev-meta-label">Evidence ID</div><div class="ev-meta-val mono">#${esc(t.evidence_id)}</div></div>
                                        </div>
                                        <div style="margin-top:6px;">
                                          <button type="button" class="btn secondary btn-xs" data-tl-drawer="${t.id}">Inspect Provenance &amp; Context Window</button>
                                        </div>`
                                      : ""
                                  }
                                </td>
                              </tr>`;
                          })
                          .join("")
                      : `<tr><td colspan="5"><div class="empty-state">${state.timeline.length ? "No timeline events match current filters." : "No structured timeline events indexed yet."}</div></td></tr>`
                  }
                </tbody>
              </table>`
            : `<table class="data-table">
                <thead><tr><th>Document &amp; Page</th><th>Method</th><th>Extracted Excerpt (Click to inspect)</th></tr></thead>
                <tbody>
                  ${
                    filteredDocs.length
                      ? filteredDocs
                          .map(
                            (d) => `
                        <tr class="clickable" data-inspect-doc="${d.id}">
                          <td>
                            <div class="cell-primary">${esc(d.filename)}</div>
                            <div class="cell-sub mono">Page ${d.page_num} · Chunk #${d.id}</div>
                          </td>
                          <td><span class="badge badge-warn">${esc(d.extraction_method)}</span></td>
                          <td style="max-width:660px; white-space:pre-wrap;">${esc((d.content || "").slice(0, 420))}${(d.content || "").length > 420 ? "…" : ""}</td>
                        </tr>`
                          )
                          .join("")
                      : `<tr><td colspan="3"><div class="empty-state">${state.documents.length ? "No document chunks match this filter." : "No PDF or OCR document chunks indexed yet."}</div></td></tr>`
                  }
                </tbody>
              </table>`
        }
      </div>
    </div>
  `;

  container.querySelectorAll("[data-tl-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.timelineTab = btn.getAttribute("data-tl-tab");
      renderTimelineView(container);
    });
  });

  const searchInput = container.querySelector("#tlSearchInput");
  searchInput?.addEventListener("input", () => {
    const caret = searchInput.selectionStart;
    state.timelineFilter = searchInput.value;
    state.timelinePage = 1;
    renderTimelineView(container);
    const next = container.querySelector("#tlSearchInput");
    if (next) {
      next.focus();
      if (caret !== null) next.setSelectionRange(caret, caret);
    }
  });

  container.querySelectorAll("[data-utc-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.timelineUtcFilter = btn.getAttribute("data-utc-filter");
      state.timelinePage = 1;
      renderTimelineView(container);
    });
  });

  container.querySelectorAll("[data-source-chip]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.timelineSourceFilter = btn.getAttribute("data-source-chip");
      state.timelinePage = 1;
      renderTimelineView(container);
    });
  });

  container.querySelector("#tlPrevBtn")?.addEventListener("click", () => {
    state.timelinePage -= 1;
    renderTimelineView(container);
  });
  container.querySelector("#tlNextBtn")?.addEventListener("click", () => {
    state.timelinePage += 1;
    renderTimelineView(container);
  });

  container.querySelectorAll("[data-tl-toggle]").forEach((row) => {
    row.addEventListener("click", (e) => {
      if (e.target.closest("button")) return;
      const id = Number(row.getAttribute("data-tl-toggle"));
      if (state.timelineExpandedIds.has(id)) state.timelineExpandedIds.delete(id);
      else state.timelineExpandedIds.add(id);
      renderTimelineView(container);
    });
  });

  container.querySelectorAll("[data-tl-drawer]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openContextDrawer("event", Number(btn.getAttribute("data-tl-drawer")));
    });
  });

  container.querySelectorAll("[data-inspect-doc]").forEach((row) => {
    row.addEventListener("click", () => {
      openContextDrawer("pdf_chunk", Number(row.getAttribute("data-inspect-doc")));
    });
  });
}
