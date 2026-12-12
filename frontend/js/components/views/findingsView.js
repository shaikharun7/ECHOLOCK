/* ECHOLOCK | Tactile Forensic Glass — MITRE ATT&CK Triage Board */

import { navigateTo, refreshCaseData } from "../../actions.js";
import { api } from "../../api.js";
import { persistFallbackState, state } from "../../state.js";
import { esc, formatUtcShort, icon } from "../../utils/format.js";
import { showToast } from "../../utils/toast.js";
import { openContextDrawer, openFindingReviewDrawer, openRulesDrawer } from "../drawer.js";

function statusLabel(status) {
  if (status === "confirmed") return "Verified";
  if (status === "false_positive") return "Dismissed";
  return "Unverified";
}

function severityLedClass(severity) {
  if (severity === "critical" || severity === "high") return "fail";
  if (severity === "medium") return "warn";
  return "ok";
}

export function renderFindingsView(container) {
  if (!state.activeCase) {
    container.innerHTML = `
      <div class="panel">
        <div class="empty-card">
          <div class="empty-icon-ring">${icon("shield", 20)}</div>
          <h3 style="margin:0; color:var(--text-primary);">No Investigation Selected</h3>
          <p class="muted" style="margin:0; max-width:420px;">
            Select an investigation to inspect automated MITRE ATT&amp;CK indicators and analyst verification decisions.
          </p>
          <button type="button" class="btn primary btn-sm" id="fnGoCasesBtn">${icon("cases", 14)} Browse Investigations</button>
        </div>
      </div>`;
    container.querySelector("#fnGoCasesBtn")?.addEventListener("click", () => navigateTo("cases"));
    return;
  }

  const filterText = state.findingsFilter.trim().toLowerCase();
  const filtered = state.findings.filter((f) => {
    if (state.findingsSeverity !== "all" && f.severity !== state.findingsSeverity) return false;
    if (state.findingsStatus !== "all" && f.status !== state.findingsStatus) return false;
    if (!filterText) return true;
    return `${f.rule_id} ${f.mitre_id} ${f.title} ${f.message || ""} ${f.username || ""} ${f.host || ""} ${f.analyst_note || ""}`
      .toLowerCase()
      .includes(filterText);
  });

  const sevCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const statusCounts = { open: 0, confirmed: 0, false_positive: 0 };
  for (const f of state.findings) {
    if (sevCounts[f.severity] !== undefined) sevCounts[f.severity] += 1;
    if (statusCounts[f.status] !== undefined) statusCounts[f.status] += 1;
  }

  const cardsHtml = filtered.length
    ? `<div class="mitre-alert-list">
        ${filtered
          .map(
            (f) => `
          <article class="mitre-alert-card">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:12px; flex-wrap:wrap;">
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <span class="badge badge-${esc(f.severity)}">
                  <span class="hw-led ${severityLedClass(f.severity)}"></span>
                  ${esc(f.severity)}
                </span>
                <span class="mitre-pill">${esc(f.mitre_id)}</span>
                <span class="mono muted" style="font-size:12px; font-weight:600;">${esc(f.rule_id)}</span>
              </div>
              <span class="badge badge-${esc(f.status)}">
                <span class="hw-led ${f.status === "confirmed" ? "ok" : f.status === "open" ? "warn" : ""}"></span>
                ${esc(statusLabel(f.status))}
              </span>
            </div>

            <div>
              <div style="font-size:15px; font-weight:700; color:var(--text-primary); letter-spacing:-0.01em;">
                ${esc(f.title)}
              </div>
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-top:6px;">
                <button type="button" class="cite-link" data-fn-event="${f.event_id}">[Event #${f.event_id}]</button>
                <span class="mono muted" style="font-size:11.5px;">${esc(formatUtcShort(f.timestamp_utc))}</span>
                ${f.username || f.host ? `<span class="mono muted" style="font-size:11.5px;">· ${esc(f.username || "-")} @ ${esc(f.host || "-")}</span>` : ""}
              </div>
            </div>

            <div class="code-block" style="margin:0;">${esc((f.message || "").slice(0, 260))}${(f.message || "").length > 260 ? "…" : ""}</div>

            ${
              f.analyst_note
                ? `<div class="status-banner info" style="padding:8px 12px;">
                    <span><b>Analyst Note:</b> ${esc(f.analyst_note)}</span>
                  </div>`
                : ""
            }

            <div class="actions-cell" style="justify-content:space-between; padding-top:4px; border-top:1px solid var(--seam-divider);">
              <div class="actions-cell">
                <button type="button" class="btn ok btn-xs" data-fn-review="${f.id}" data-fn-status="confirmed" data-fn-note="${esc(f.analyst_note || "")}">Verify</button>
                <button type="button" class="btn secondary btn-xs" data-fn-review="${f.id}" data-fn-status="false_positive" data-fn-note="${esc(f.analyst_note || "")}">Dismiss</button>
                <button type="button" class="btn ghost btn-xs" data-fn-review="${f.id}" data-fn-status="open" data-fn-note="${esc(f.analyst_note || "")}">Reset</button>
              </div>
              ${
                state.apiConnected
                  ? `<div class="actions-cell">
                      <button type="button" class="btn secondary btn-xs" data-fn-drawer="${f.id}">Note &amp; Inspect</button>
                      <button type="button" class="btn ghost btn-xs" data-fn-explain="${f.id}">${icon("sparkles", 12)} Explain</button>
                    </div>`
                  : ""
              }
            </div>
          </article>`
          )
          .join("")}
      </div>`
    : `<div class="empty-card">
        <div class="empty-icon-ring">${icon("shield", 20)}</div>
        <h4 style="margin:0; font-size:15px; color:var(--text-primary);">
          ${state.findings.length ? "No Matching Indicators" : "0 Automated Alerts Flagged"}
        </h4>
        <p class="muted" style="margin:0; max-width:440px; font-size:13px;">
          ${
            state.findings.length
              ? "Adjust your severity, verification state, or search filters to view indicators."
              : "No MITRE ATT&CK detection rules matched across this investigation's structured records."
          }
        </p>
        ${
          state.findings.length
            ? `<button type="button" class="btn secondary btn-sm" id="fnClearFiltersBtn">Reset Filters</button>`
            : `<button type="button" class="btn primary btn-sm" id="fnUploadEvidenceBtn">${icon("vault", 14)} Open Evidence Vault</button>`
        }
      </div>`;

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">MITRE ATT&amp;CK Triage Board · Case #${state.activeCase.id} (${state.findings.length})</h3>
          <p class="panel-subtitle">
            ${sevCounts.critical} critical · ${sevCounts.high} high · ${sevCounts.medium} medium · ${sevCounts.low} low
            · ${statusCounts.open} unverified · ${statusCounts.confirmed} verified · ${statusCounts.false_positive} dismissed
          </p>
        </div>
        ${
          state.apiConnected
            ? `<button type="button" class="btn secondary btn-sm" id="viewRulesBtn">${icon("book", 14)} View Triage Rules</button>`
            : ""
        }
      </div>

      <div class="panel-toolbar">
        <div class="toolbar-group" style="flex:1;">
          <input id="fnSearchInput" class="input input-inline" style="min-width:240px; flex:1; max-width:380px;"
            placeholder="Search rule, MITRE ID, actor, host, note..." value="${esc(state.findingsFilter)}" />
          <select id="fnSevSelect" class="select select-inline">
            <option value="all" ${state.findingsSeverity === "all" ? "selected" : ""}>All Severities</option>
            <option value="critical" ${state.findingsSeverity === "critical" ? "selected" : ""}>Critical (${sevCounts.critical})</option>
            <option value="high" ${state.findingsSeverity === "high" ? "selected" : ""}>High (${sevCounts.high})</option>
            <option value="medium" ${state.findingsSeverity === "medium" ? "selected" : ""}>Medium (${sevCounts.medium})</option>
            <option value="low" ${state.findingsSeverity === "low" ? "selected" : ""}>Low (${sevCounts.low})</option>
          </select>
          <select id="fnStatusSelect" class="select select-inline">
            <option value="all" ${state.findingsStatus === "all" ? "selected" : ""}>All Verification States</option>
            <option value="open" ${state.findingsStatus === "open" ? "selected" : ""}>Unverified (${statusCounts.open})</option>
            <option value="confirmed" ${state.findingsStatus === "confirmed" ? "selected" : ""}>Verified (${statusCounts.confirmed})</option>
            <option value="false_positive" ${state.findingsStatus === "false_positive" ? "selected" : ""}>Dismissed (${statusCounts.false_positive})</option>
          </select>
        </div>
      </div>

      ${cardsHtml}
    </div>

    <div id="findingExplainPanel"></div>
  `;

  renderFindingExplainPanel(container);

  container.querySelector("#viewRulesBtn")?.addEventListener("click", openRulesDrawer);
  container.querySelector("#fnUploadEvidenceBtn")?.addEventListener("click", () => navigateTo("evidence"));
  container.querySelector("#fnClearFiltersBtn")?.addEventListener("click", () => {
    state.findingsFilter = "";
    state.findingsSeverity = "all";
    state.findingsStatus = "all";
    renderFindingsView(container);
  });

  const searchInput = container.querySelector("#fnSearchInput");
  searchInput?.addEventListener("input", () => {
    const caret = searchInput.selectionStart;
    state.findingsFilter = searchInput.value;
    renderFindingsView(container);
    const next = container.querySelector("#fnSearchInput");
    if (next) {
      next.focus();
      if (caret !== null) next.setSelectionRange(caret, caret);
    }
  });

  container.querySelector("#fnSevSelect")?.addEventListener("change", (e) => {
    state.findingsSeverity = e.target.value;
    renderFindingsView(container);
  });

  container.querySelector("#fnStatusSelect")?.addEventListener("change", (e) => {
    state.findingsStatus = e.target.value;
    renderFindingsView(container);
  });

  container.querySelectorAll("[data-fn-event]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openContextDrawer("event", Number(btn.getAttribute("data-fn-event")));
    });
  });

  container.querySelectorAll("[data-fn-drawer]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = Number(btn.getAttribute("data-fn-drawer"));
      const f = state.findings.find((item) => item.id === id);
      if (f) {
        openFindingReviewDrawer(f, (finding, data, sec) => {
          state.findingExplanation = { finding, data, sec };
          renderFindingExplainPanel(container);
        });
      }
    });
  });

  container.querySelectorAll("[data-fn-review]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.getAttribute("data-fn-review"));
      const status = btn.getAttribute("data-fn-status");
      const note = btn.getAttribute("data-fn-note") || "";
      btn.disabled = true;

      if (!state.apiConnected) {
        const target = state.findings.find((item) => item.id === id);
        if (target) target.status = status;
        persistFallbackState();
        showToast(`Finding #${id} marked ${statusLabel(status)} (LOCAL MODE).`, "ok");
        renderFindingsView(container);
        return;
      }

      try {
        await api.reviewFinding(id, status, note);
        showToast(`Finding #${id} marked ${statusLabel(status)}.`, "ok");
        await refreshCaseData();
      } catch (err) {
        showToast(err.message, "fail");
        btn.disabled = false;
      }
    });
  });

  container.querySelectorAll("[data-fn-explain]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.getAttribute("data-fn-explain"));
      const finding = state.findings.find((item) => item.id === id);
      if (!finding) return;
      btn.disabled = true;
      btn.textContent = "Explaining...";
      const explainEl = container.querySelector("#findingExplainPanel");
      if (explainEl) {
        explainEl.innerHTML = `<div class="status-banner info" style="margin-top:14px;">Analyzing finding #${id} (${esc(finding.rule_id)})...</div>`;
      }
      const t0 = performance.now();
      try {
        const res = await api.explainFinding(id, { useLlm: state.useLlm, model: state.selectedModel });
        const sec = ((performance.now() - t0) / 1000).toFixed(1);
        state.findingExplanation = { finding, data: res, sec };
        renderFindingExplainPanel(container);
      } catch (err) {
        if (explainEl) {
          explainEl.innerHTML = `<div class="status-banner fail" style="margin-top:14px;">Failed to explain finding: ${esc(err.message)}</div>`;
        }
      } finally {
        btn.disabled = false;
        btn.innerHTML = `${icon("sparkles", 12)} Explain`;
      }
    });
  });
}

function renderFindingExplainPanel(container) {
  const host = container.querySelector("#findingExplainPanel");
  if (!host || !state.findingExplanation) return;
  const { finding, data, sec } = state.findingExplanation;
  const badge =
    data.llm_used && data.model
      ? `<span class="badge badge-ok">${esc(data.model)} (${sec}s)</span>`
      : `<span class="badge badge-neutral">deterministic (${sec}s)</span>`;

  host.innerHTML = `
    <div class="answer-card" style="margin-top:14px;">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
          <b>Explanation for ${esc(data.rule_id)} (${esc(data.mitre_id)})</b>
          <span class="muted">Finding #${finding.id}</span>
          ${badge}
        </div>
        <button type="button" class="btn ghost btn-xs" id="closeExplainPanelBtn">${icon("close", 13)} Dismiss</button>
      </div>
      ${data.fallback_note ? `<div class="muted" style="font-size:12px; margin-top:4px;">${esc(data.fallback_note)}</div>` : ""}
      <div class="answer-prose">${esc(data.explanation)}</div>
    </div>
  `;

  host.querySelector("#closeExplainPanelBtn")?.addEventListener("click", () => {
    state.findingExplanation = null;
    host.innerHTML = "";
  });
}
