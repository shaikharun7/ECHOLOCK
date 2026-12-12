/* ECHOLOCK | Evidence Intelligence — Overview View */

import { clearActiveCase, navigateTo, selectCase } from "../../actions.js";
import { api } from "../../api.js";
import { getActiveCase, getTimelineSpan, state } from "../../state.js";
import { esc, formatUtcShort, icon, shortHash } from "../../utils/format.js";
import { openCreateCaseModal } from "../drawer.js";

export function renderOverviewView(container) {
  const activeCase = getActiveCase();

  let totalEvidence = 0;
  let verifiedFindings = 0;
  let pendingIndicators = 0;

  if (activeCase) {
    totalEvidence = state.evidence.length;
    verifiedFindings = state.findings.filter((f) => f.status === "confirmed").length;
    pendingIndicators =
      state.findings.filter((f) => f.status === "open").length +
      state.evidence.filter((e) => e.status === "uploaded").length;
  } else {
    for (const c of state.cases) {
      const m = state.caseMetrics[c.id];
      if (m) {
        totalEvidence += m.evidenceCount;
        verifiedFindings += m.confirmedCount;
        pendingIndicators += m.openCount;
      }
    }
  }

  const chainOk = state.auditVerify.valid;
  const recentAudit = state.audit.slice(0, 6);
  const span = getTimelineSpan();

  container.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card featured">
        <div class="kpi-label">Active Investigations</div>
        <div class="kpi-value">${state.cases.length}</div>
        <div class="kpi-sub">${activeCase ? `Scoped to Case #${activeCase.id}` : "Global forensic workspace"}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Evidence Items</div>
        <div class="kpi-value">${totalEvidence.toLocaleString()}</div>
        <div class="kpi-sub">${activeCase ? `${state.evidence.filter((e) => e.status === "processed").length} SHA-256 processed` : "Across all vaulted cases"}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Verified Findings</div>
        <div class="kpi-value" style="color:var(--led-ok);">${verifiedFindings.toLocaleString()}</div>
        <div class="kpi-sub">Analyst-confirmed MITRE indicators</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Pending Indicators</div>
        <div class="kpi-value" style="color:${pendingIndicators > 0 ? "var(--led-warn)" : "var(--text-primary)"};">${pendingIndicators.toLocaleString()}</div>
        <div class="kpi-sub">Unverified alerts &amp; queued uploads</div>
      </div>
    </div>

    <div class="status-banner ${chainOk ? "ok" : "fail"}">
      <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
        <span class="badge ${chainOk ? "badge-ok" : "badge-fail"}">
          ${chainOk ? "Chain Verified" : "Tamper Detected"}
        </span>
        <span>
          ${
            state.apiConnected
              ? chainOk
                ? `SHA-256 audit ledger intact (${state.auditVerify.total_entries || 0} sequential entries).`
                : `Hash chain break detected at entry #${esc(state.auditVerify.broken_at_id ?? "?")}.`
              : "Running in offline LOCAL MODE — connect backend API for vaulted SHA-256 verification."
          }
          ${activeCase && span ? ` · UTC Span: <span class="mono">${esc(span)}</span>` : ""}
        </span>
      </div>
      <button type="button" class="btn secondary btn-xs" id="ovAuditJumpBtn">Audit Ledger</button>
    </div>

    <div class="grid-overview">
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title-wrap">
            <h3 class="panel-title">${activeCase ? `Active Case #${activeCase.id}: ${esc(activeCase.name)}` : "Investigations Directory"}</h3>
            <p class="panel-subtitle">
              ${
                activeCase
                  ? `${esc(activeCase.description || "Local-first forensic investigation")} · ${state.timeline.length.toLocaleString()} events · ${state.documents.length} PDF/OCR chunks`
                  : "Select an investigation below to scope the Evidence Vault, Timeline, Findings, Graph, and Assistant."
              }
            </p>
          </div>
          <div class="toolbar-group">
            ${
              activeCase
                ? `<button type="button" class="btn ghost btn-xs" id="ovClearCaseBtn">Global View</button>
                   <button type="button" class="btn secondary btn-xs" id="ovExportPdfBtn">PDF Report</button>`
                : `<button type="button" class="btn secondary btn-xs" id="ovAllCasesBtn">View All (${state.cases.length})</button>`
            }
          </div>
        </div>

        <div class="panel-body">
          ${
            activeCase
              ? `
                <div class="toolbar-group" style="margin-bottom:14px;">
                  <button type="button" class="btn primary btn-sm" data-ql="evidence">${icon("vault", 14)} Open Evidence Vault</button>
                  <button type="button" class="btn secondary btn-sm" data-ql="timeline">${icon("clock", 14)} Timeline (${state.timeline.length})</button>
                  <button type="button" class="btn secondary btn-sm" data-ql="findings">${icon("alert", 14)} Findings (${state.findings.length})</button>
                  <button type="button" class="btn secondary btn-sm" data-ql="graph">${icon("graph", 14)} Relationship Graph (${state.graph.node_count || 0})</button>
                  <button type="button" class="btn secondary btn-sm" data-ql="assistant">${icon("sparkles", 14)} Evidence Assistant</button>
                </div>
                <div class="activity-list">
                  ${
                    state.evidence.length
                      ? state.evidence
                          .slice(0, 5)
                          .map(
                            (e) => `
                        <div class="activity-item">
                          <div style="min-width:0;">
                            <div style="font-weight:600; color:var(--text-primary);">${esc(e.filename)}</div>
                            <div class="mono muted" style="font-size:11px;">SHA-256: ${esc(shortHash(e.sha256, 24))}</div>
                          </div>
                          <span class="badge badge-${esc(e.status)}">${esc(e.status)}</span>
                        </div>`
                          )
                          .join("")
                      : `<div class="empty-state" style="padding:24px;">
                          <div class="empty-icon-ring">${icon("vault", 18)}</div>
                          <div>No evidence uploaded for this investigation yet.</div>
                        </div>`
                  }
                </div>`
              : `
                <div class="activity-list">
                  ${
                    state.cases.length
                      ? state.cases
                          .slice(0, 6)
                          .map((c) => {
                            const m = state.caseMetrics[c.id];
                            return `
                              <button type="button" class="activity-item clickable" style="width:100%; text-align:left;" data-ov-select-case="${c.id}">
                                <div style="min-width:0;">
                                  <div style="font-weight:600; color:var(--text-primary);">#${c.id} — ${esc(c.name)}</div>
                                  <div class="muted" style="font-size:11.5px;">
                                    ${m ? `${m.evidenceCount} files · ${m.eventCount.toLocaleString()} events · ${m.findingCount} findings` : `Created ${esc((c.created_at || "").slice(0, 10))}`}
                                  </div>
                                </div>
                                <span class="badge badge-accent">Open Case</span>
                              </button>`;
                          })
                          .join("")
                      : `<div class="empty-state" style="padding:24px;">
                          <div class="empty-icon-ring">${icon("cases", 18)}</div>
                          <div>No investigations created yet.</div>
                          <button type="button" class="btn primary btn-sm" id="ovCreateCaseEmpty">${icon("plus", 14)} New investigation</button>
                        </div>`
                  }
                </div>`
          }
        </div>
      </div>

      <div style="display:flex; flex-direction:column; gap:16px;">
        <div class="panel">
          <div class="panel-header">
            <div class="panel-title-wrap">
              <h3 class="panel-title">Quick Launch <span class="script-note" style="margin-left:4px;">fast jump</span></h3>
              <p class="panel-subtitle">Jump directly to any forensic workflow</p>
            </div>
          </div>
          <div class="panel-body" style="display:flex; gap:8px; flex-wrap:wrap;">
            <button type="button" class="btn secondary btn-sm" id="qlNewCaseBtn">${icon("plus", 14)} New investigation</button>
            <button type="button" class="btn secondary btn-sm" data-ql="cases">${icon("cases", 14)} Manage Cases</button>
            <button type="button" class="btn secondary btn-sm" data-ql="evidence">${icon("vault", 14)} Upload Evidence</button>
            <button type="button" class="btn secondary btn-sm" data-ql="graph">${icon("graph", 14)} Inspect Graph</button>
            <button type="button" class="btn secondary btn-sm" data-ql="assistant">${icon("sparkles", 14)} Ask Assistant</button>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <div class="panel-title-wrap">
              <h3 class="panel-title">Recent Activity Feed</h3>
              <p class="panel-subtitle">Append-only chain of custody &amp; triage events</p>
            </div>
          </div>
          <div class="panel-body">
            ${
              recentAudit.length
                ? `<div class="activity-list">
                    ${recentAudit
                      .map(
                        (a) => `
                      <div class="activity-item">
                        <div style="min-width:0;">
                          <div style="font-size:12.5px; font-weight:600; color:var(--text-primary);">${esc(a.action)}</div>
                          <div class="mono muted" style="font-size:11px;">#${a.id} · ${esc(a.target_type)}:${esc(a.target_id)} · ${esc(formatUtcShort(a.timestamp_utc))}</div>
                        </div>
                        <span class="mono muted" style="font-size:11px;">${esc(shortHash(a.entry_hash, 10))}</span>
                      </div>`
                      )
                      .join("")}
                  </div>`
                : `<div class="empty-state" style="padding:18px;">No recent audit activity recorded.</div>`
            }
          </div>
        </div>
      </div>
    </div>
  `;

  container.querySelector("#ovAuditJumpBtn")?.addEventListener("click", () => navigateTo("evidence"));
  container.querySelector("#ovClearCaseBtn")?.addEventListener("click", clearActiveCase);
  container.querySelector("#ovAllCasesBtn")?.addEventListener("click", () => navigateTo("cases"));
  container.querySelector("#ovExportPdfBtn")?.addEventListener("click", () => {
    if (activeCase && state.apiConnected) {
      window.open(api.exportUrl(activeCase.id, "report.pdf"), "_blank");
    }
  });
  container.querySelector("#qlNewCaseBtn")?.addEventListener("click", () => openCreateCaseModal());
  container.querySelector("#ovCreateCaseEmpty")?.addEventListener("click", () => openCreateCaseModal());

  container.querySelectorAll("[data-ql]").forEach((btn) => {
    btn.addEventListener("click", () => navigateTo(btn.getAttribute("data-ql")));
  });

  container.querySelectorAll("[data-ov-select-case]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = Number(btn.getAttribute("data-ov-select-case"));
      const found = state.cases.find((c) => c.id === id);
      if (found) selectCase(found);
    });
  });
}
