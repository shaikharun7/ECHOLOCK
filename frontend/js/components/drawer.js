/* ECHOLOCK | Evidence Intelligence — Slide-Over Forensic Inspector Drawer */

import { api } from "../api.js";
import { refreshCaseData } from "../actions.js";
import { state } from "../state.js";
import { copyText, esc, icon } from "../utils/format.js";
import { showToast } from "../utils/toast.js";

function openDrawerShell(title, subtitle = "") {
  const backdrop = document.getElementById("drawerBackdrop");
  const panel = document.getElementById("drawerPanel");
  if (!backdrop || !panel) return null;
  panel.innerHTML = `
    <div class="overlay-head">
      <div>
        <h3 class="overlay-title">${esc(title)}</h3>
        ${subtitle ? `<div class="muted" style="font-size:12px; margin-top:2px;">${esc(subtitle)}</div>` : ""}
      </div>
      <button type="button" class="btn ghost btn-xs" id="drawerCloseBtn" aria-label="Close inspector">
        ${icon("close", 15)}
      </button>
    </div>
    <div class="overlay-body" id="drawerBody">
      <div class="muted">Loading forensic details...</div>
    </div>
  `;
  backdrop.classList.add("open");
  panel.querySelector("#drawerCloseBtn")?.addEventListener("click", closeDrawer);
  return panel.querySelector("#drawerBody");
}

export function closeDrawer() {
  document.getElementById("drawerBackdrop")?.classList.remove("open");
}

export async function openContextDrawer(itemType, itemId, windowSize = 3) {
  if (!state.activeCase) return;
  const safeType = itemType === "event" ? "event" : "pdf_chunk";
  const label = safeType === "event" ? `Event #${itemId}` : `Document Chunk #${itemId}`;
  const body = openDrawerShell(`Forensic Context · ${label}`, "Cryptographic provenance & surrounding sequence");
  if (!body) return;

  try {
    const data = await api.getContext(state.activeCase.id, safeType, itemId, windowSize);
    const item = data.item || {};
    const neighbors = data.neighbors || [];

    const metaPairs =
      safeType === "event"
        ? [
            ["Citation", item.citation || `[Event #${itemId}]`],
            ["Source File", item.filename || "—"],
            ["UTC Timestamp", item.timestamp_utc || "Unparsed"],
            ["Raw Timestamp", `${item.raw_timestamp || "—"}${item.ts_assumption ? ` (${item.ts_assumption})` : ""}`],
            ["Log Source", item.source || "—"],
            ["Username / Actor", item.username || "—"],
            ["Host", item.host || "—"],
            ["IP Address", item.ip_address || "—"],
            ["Action", item.action || "—"],
          ]
        : [
            ["Citation", item.citation || `[${item.filename} p.${item.page_num}]`],
            ["Document", item.filename || "—"],
            ["Page", `Page ${item.page_num ?? "—"}`],
            ["Extraction", item.extraction_method || "—"],
          ];

    const rawJsonText =
      safeType === "event" && item.raw_json
        ? typeof item.raw_json === "string"
          ? item.raw_json
          : JSON.stringify(item.raw_json, null, 2)
        : "";

    body.innerHTML = `
      <div class="ev-meta-grid">
        ${metaPairs
          .map(
            ([k, v]) => `
          <div>
            <div class="ev-meta-label">${esc(k)}</div>
            <div class="ev-meta-val">${esc(v)}</div>
          </div>`
          )
          .join("")}
      </div>

      <div>
        <div class="ev-meta-label">Primary Record Content</div>
        <div class="code-block">${esc(item.text || item.message || item.content || "")}</div>
      </div>

      <div class="status-banner" style="flex-direction:column; align-items:flex-start; gap:8px;">
        <div class="ev-meta-label">Digital Seal · Chain of Custody (Evidence #${esc(item.evidence_id ?? "—")})</div>
        ${
          item.sha256
            ? `<div class="sha-plaque">
                <span class="hw-led ok"></span>
                <span class="sha-plaque-code">${esc(item.sha256)}</span>
                <button type="button" class="sha-plaque-copy" id="copyDrawerShaBtn" title="Copy File SHA-256">${icon("copy", 12)}</button>
              </div>`
            : `<span class="mono muted" style="font-size:11.5px;">No SHA-256 hash recorded</span>`
        }
        ${item.row_hash ? `<div class="mono muted" style="font-size:11px; word-break:break-all;">Row Hash: ${esc(item.row_hash)}</div>` : ""}
      </div>

      ${
        rawJsonText
          ? `<details class="ev-detail" open><summary>Exact Raw Structured Record (JSON)</summary><pre class="code-block">${esc(rawJsonText)}</pre></details>`
          : ""
      }

      <div>
        <div class="ev-meta-label" style="margin-bottom:6px;">Surrounding Window (±${windowSize})</div>
        <div class="ctx-list">
          ${neighbors
            .map((n) =>
              safeType === "event"
                ? `
              <div class="ctx-row ${n.id === Number(itemId) ? "current" : ""}">
                <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap;">
                  <b>[Event #${n.id}] ${n.id === Number(itemId) ? '<span class="badge badge-ok">Target</span>' : ""}</b>
                  <span class="mono muted" style="font-size:11.5px;">${esc(n.timestamp_utc || "Unparsed")}</span>
                </div>
                <div class="muted" style="font-size:11.5px; margin-top:2px;">
                  ${esc(n.source || "-")} · ${esc(n.username || "-")} @ ${esc(n.host || "-")} · ${esc(n.action || "-")}
                </div>
                <div style="margin-top:5px;">${esc(n.message)}</div>
              </div>`
                : `
              <div class="ctx-row ${n.id === Number(itemId) ? "current" : ""}">
                <b>[${esc(n.filename)} p.${n.page_num}]</b> (chunk #${n.id})
                ${n.id === Number(itemId) ? '<span class="badge badge-ok">Target</span>' : ""}
                <span class="muted">${esc(n.extraction_method)}</span>
                <div style="margin-top:5px; white-space:pre-wrap;">${esc(n.content)}</div>
              </div>`
            )
            .join("")}
        </div>
      </div>
    `;

    body.querySelector("#copyDrawerShaBtn")?.addEventListener("click", async () => {
      if (await copyText(item.sha256)) showToast("SHA-256 copied to clipboard.", "ok");
    });
  } catch (err) {
    body.innerHTML = `<div class="status-banner fail">Failed to load context: ${esc(err.message)}</div>`;
  }
}

export function openFindingReviewDrawer(finding, onExplainCallback = null) {
  const body = openDrawerShell(
    `Finding #${finding.id} · ${finding.rule_id}`,
    `${finding.mitre_id} — ${finding.title}`
  );
  if (!body) return;

  body.innerHTML = `
    <div style="display:flex; gap:8px; flex-wrap:wrap; align-items:center;">
      <span class="badge badge-${esc(finding.severity)}">${esc(finding.severity)}</span>
      <span class="badge badge-${esc(finding.status)}">${esc(finding.status === "open" ? "Unverified" : finding.status === "confirmed" ? "Verified" : "Dismissed")}</span>
      <span class="mitre-pill">${esc(finding.mitre_id)}</span>
      <button type="button" class="btn ghost btn-xs" id="drawerInspectEventBtn">Inspect Event #${finding.event_id}</button>
    </div>

    <div class="ev-meta-grid">
      <div><div class="ev-meta-label">Timestamp (UTC)</div><div class="ev-meta-val mono">${esc(finding.timestamp_utc || "Unparsed")}</div></div>
      <div><div class="ev-meta-label">Source</div><div class="ev-meta-val">${esc(finding.source || "—")}</div></div>
      <div><div class="ev-meta-label">Actor / Host</div><div class="ev-meta-val">${esc(finding.username || "-")} @ ${esc(finding.host || "-")}</div></div>
      <div><div class="ev-meta-label">IP Address</div><div class="ev-meta-val mono">${esc(finding.ip_address || "—")}</div></div>
    </div>

    <div>
      <div class="ev-meta-label">Matched Event Message</div>
      <div class="code-block">${esc(finding.message || "")}</div>
    </div>

    <div class="field-group">
      <label class="field-label" for="drawerFindingStatus">Analyst Verification Status</label>
      <select id="drawerFindingStatus" class="select">
        <option value="open" ${finding.status === "open" ? "selected" : ""}>Unverified (Open)</option>
        <option value="confirmed" ${finding.status === "confirmed" ? "selected" : ""}>Verified (Confirmed)</option>
        <option value="false_positive" ${finding.status === "false_positive" ? "selected" : ""}>Dismissed (False Positive)</option>
      </select>
    </div>

    <div class="field-group">
      <label class="field-label" for="drawerAnalystNote">Analyst Note (logged to Audit Chain)</label>
      <textarea id="drawerAnalystNote" class="textarea" rows="4" placeholder="Document verification steps or containment notes...">${esc(finding.analyst_note || "")}</textarea>
    </div>

    <div style="display:flex; gap:8px; justify-content:space-between; flex-wrap:wrap;">
      <button type="button" class="btn secondary btn-sm" id="drawerExplainBtn">${icon("sparkles", 14)} Explain Indicator</button>
      <button type="button" class="btn primary btn-sm" id="drawerSaveReviewBtn">${icon("check", 14)} Save Verification</button>
    </div>

    <div id="drawerExplainOut"></div>
  `;

  body.querySelector("#drawerInspectEventBtn")?.addEventListener("click", () => {
    openContextDrawer("event", finding.event_id);
  });

  body.querySelector("#drawerSaveReviewBtn")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const status = body.querySelector("#drawerFindingStatus").value;
    const note = body.querySelector("#drawerAnalystNote").value;
    btn.disabled = true;
    btn.textContent = "Saving...";
    try {
      await api.reviewFinding(finding.id, status, note);
      showToast(`Finding #${finding.id} updated.`, "ok");
      closeDrawer();
      await refreshCaseData();
    } catch (err) {
      showToast(err.message, "fail");
      btn.disabled = false;
      btn.textContent = "Save Verification";
    }
  });

  body.querySelector("#drawerExplainBtn")?.addEventListener("click", async (e) => {
    const btn = e.currentTarget;
    const out = body.querySelector("#drawerExplainOut");
    btn.disabled = true;
    out.innerHTML = `<div class="status-banner info">Analyzing indicator #${finding.id}...</div>`;
    const t0 = performance.now();
    try {
      const res = await api.explainFinding(finding.id, { useLlm: state.useLlm, model: state.selectedModel });
      const sec = ((performance.now() - t0) / 1000).toFixed(1);
      out.innerHTML = `
        <div class="answer-card">
          <div style="display:flex; justify-content:space-between; gap:8px; align-items:center; flex-wrap:wrap;">
            <b>AI Indicator Analysis</b>
            <span class="badge ${res.llm_used ? "badge-ok" : "badge-neutral"}">${res.llm_used && res.model ? esc(res.model) : "deterministic"} · ${sec}s</span>
          </div>
          ${res.fallback_note ? `<div class="muted" style="font-size:12px; margin-top:4px;">${esc(res.fallback_note)}</div>` : ""}
          <div class="answer-prose">${esc(res.explanation)}</div>
        </div>`;
      if (typeof onExplainCallback === "function") onExplainCallback(finding, res, sec);
    } catch (err) {
      out.innerHTML = `<div class="status-banner fail">${esc(err.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  });
}

export async function openRulesDrawer() {
  const body = openDrawerShell("MITRE ATT&CK Triage Rules", "Automated detection rules loaded from backend/rules/mitre_rules.yaml");
  if (!body) return;
  try {
    const rules = await api.listRules();
    state.rules = rules;
    body.innerHTML = rules.length
      ? rules
          .map(
            (r) => `
          <div class="activity-item" style="flex-direction:column; align-items:stretch; gap:6px;">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
              <div>
                <b class="mono">${esc(r.rule_id || r.id)}</b>
                <span class="mitre-pill" style="margin-left:6px;">${esc(r.mitre_id)}</span>
              </div>
              <span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span>
            </div>
            <div style="font-weight:600; color:var(--text-primary);">${esc(r.title)}</div>
            ${r.description ? `<div class="muted" style="font-size:12px;">${esc(r.description)}</div>` : ""}
            <div class="mono muted" style="font-size:11.5px; word-break:break-all;">Pattern: ${esc(r.pattern_str || r.pattern || "—")}</div>
          </div>`
          )
          .join("")
      : `<div class="empty-state">No triage rules loaded.</div>`;
  } catch (err) {
    body.innerHTML = `<div class="status-banner fail">Failed to load rules: ${esc(err.message)}</div>`;
  }
}

export function openCreateCaseModal(onCreated = null) {
  import("../utils/toast.js").then(({ openModal, closeModal }) => {
    openModal({
      title: "New investigation",
      bodyHtml: `
        <div class="field-group">
          <label class="field-label" for="modalCaseName">Investigation Title</label>
          <input id="modalCaseName" class="input" placeholder="e.g. Incident WS01 — PowerShell Triage" autofocus />
        </div>
        <div class="field-group">
          <label class="field-label" for="modalCaseDesc">Scope / Description (Optional)</label>
          <textarea id="modalCaseDesc" class="textarea" rows="3" placeholder="Case background, evidence sources, or lead analyst notes..."></textarea>
        </div>
      `,
      footerHtml: `
        <button type="button" class="btn secondary btn-sm" id="cancelNewCaseBtn">Cancel</button>
        <button type="button" class="btn primary btn-sm" id="submitNewCaseBtn">${icon("plus", 14)} Create investigation</button>
      `,
      onMount: (panel) => {
        const nameInput = panel.querySelector("#modalCaseName");
        const descInput = panel.querySelector("#modalCaseDesc");
        const submitBtn = panel.querySelector("#submitNewCaseBtn");
        panel.querySelector("#cancelNewCaseBtn")?.addEventListener("click", closeModal);

        const submit = async () => {
          const name = nameInput.value.trim();
          if (!name) {
            nameInput.focus();
            return;
          }
          submitBtn.disabled = true;
          submitBtn.textContent = "Creating...";
          try {
            const { createCase } = await import("../actions.js");
            const created = await createCase(name, descInput.value);
            closeModal();
            if (typeof onCreated === "function") onCreated(created);
          } catch (err) {
            showToast(err.message, "fail");
            submitBtn.disabled = false;
            submitBtn.innerHTML = `${icon("plus", 14)} Create investigation`;
          }
        };

        submitBtn?.addEventListener("click", submit);
        nameInput?.addEventListener("keydown", (e) => {
          if (e.key === "Enter") submit();
        });
        setTimeout(() => nameInput?.focus(), 30);
      },
    });
  });
}
