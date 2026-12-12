/* ECHOLOCK | Evidence Intelligence — Hybrid Local Evidence Assistant View */

import { loadOllamaStatus, navigateTo } from "../../actions.js";
import { api } from "../../api.js";
import { state } from "../../state.js";
import { esc, highlightQueryText, icon } from "../../utils/format.js";
import { openContextDrawer } from "../drawer.js";

const QUICK_PROMPTS = [
  "Summarize suspicious activity in chronological order",
  "Find PowerShell, encoded command, or script execution",
  "List failed logins, credential access, or privilege changes",
  "Summarize key facts and entities from PDF documents",
];

function evDomId(type, id) {
  return `ev-card-${type}-${id}`;
}

function linkifyAnswerCitations(text, evidence) {
  let html = esc(text || "");
  const citeMap = new Map();
  for (const e of evidence || []) {
    if (e.citation && !citeMap.has(e.citation)) {
      citeMap.set(e.citation, { type: e.type, id: e.id });
    }
  }
  for (const [citation, target] of citeMap.entries()) {
    const escapedCite = esc(citation).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const safeType = target.type === "event" ? "event" : "pdf_chunk";
    const safeId = Number(target.id);
    html = html.replace(
      new RegExp(escapedCite, "g"),
      () => `<button type="button" class="cite-link" data-focus-type="${safeType}" data-focus-id="${safeId}">${esc(citation)}</button>`
    );
  }
  return html;
}

function renderEvidenceCardsHtml(evidence, query = "") {
  const items = evidence || [];
  if (!items.length) {
    return `<div class="empty-state" style="padding:22px;">No evidence items retrieved for this query.</div>`;
  }
  const evCount = items.filter((e) => e.type === "event").length;
  const pdfCount = items.filter((e) => e.type === "pdf_chunk").length;

  const toolbar = `
    <div id="evFilterBar" class="panel-toolbar" style="margin-top:16px; border:1px solid var(--neutral-border); border-radius:var(--radius-md);">
      <div class="toolbar-group">
        <b style="font-size:13px;">Cited Evidence Records (${items.length})</b>
        <div class="segmented">
          <button type="button" class="seg-btn active" data-ev-filter="all">All (${items.length})</button>
          <button type="button" class="seg-btn" data-ev-filter="event">Events (${evCount})</button>
          <button type="button" class="seg-btn" data-ev-filter="pdf_chunk">PDF / OCR (${pdfCount})</button>
        </div>
      </div>
      <div class="toolbar-group">
        <button type="button" class="btn secondary btn-xs" id="expandAllEvBtn">Expand All</button>
        <button type="button" class="btn secondary btn-xs" id="collapseAllEvBtn">Collapse All</button>
      </div>
    </div>`;

  const cards = items
    .map((e, idx) => {
      const isEvent = e.type === "event";
      const safeType = isEvent ? "event" : "pdf_chunk";
      const safeId = Number(e.id);
      const typeBadge = isEvent
        ? `<span class="badge badge-event">Structured Event</span>`
        : `<span class="badge badge-pdf_chunk">PDF / OCR Chunk</span>`;
      const matchBadge = e.matched_by ? `<span class="badge badge-neutral">${esc(e.matched_by)}</span>` : "";

      const scoreBits = [];
      if (e.rrf_score !== null && e.rrf_score !== undefined) scoreBits.push(`RRF: ${esc(e.rrf_score)}`);
      if (e.fts_rank) scoreBits.push(`FTS5 #${esc(e.fts_rank)}`);
      if (e.vector_rank) {
        scoreBits.push(`Vec #${esc(e.vector_rank)}${e.vector_score !== null && e.vector_score !== undefined ? ` (${esc(e.vector_score)})` : ""}`);
      }

      const metaCells = isEvent
        ? [
            ["Source File", e.filename || "—"],
            ["UTC Timestamp", e.timestamp_utc || "Unparsed"],
            ["Raw Timestamp", `${e.raw_timestamp || "—"}${e.ts_assumption ? ` (${e.ts_assumption})` : ""}`],
            ["Source / Log", e.source || "—"],
            ["Actor / Username", e.username || "—"],
            ["Host / Location", e.host || "—"],
            ["Action", e.action || "—"],
            ["IP Address", e.ip_address || "—"],
          ]
        : [
            ["Document File", e.filename || "—"],
            ["Page Number", `Page ${esc(e.page_num)}`],
            ["Extraction Method", e.extraction_method || "—"],
            ["Chunk ID", `#${safeId}`],
            ["File SHA-256", e.sha256 ? `${e.sha256.slice(0, 20)}…` : "—"],
          ];

      const metaGridHtml = `<div class="ev-meta-grid">${metaCells
        .map(
          ([k, v]) => `
        <div>
          <div class="ev-meta-label">${esc(k)}</div>
          <div class="ev-meta-val">${esc(v)}</div>
        </div>`
        )
        .join("")}</div>`;

      const rawRecordHtml =
        isEvent && e.raw_json
          ? `<div style="margin-top:8px;"><div class="ev-meta-label">Exact Raw Record (JSON)</div><pre class="code-block">${esc(typeof e.raw_json === "string" ? e.raw_json : JSON.stringify(e.raw_json, null, 2))}</pre></div>`
          : "";

      const provenanceHtml = `
        <div class="muted" style="margin-top:8px; font-size:12px;">
          Evidence ID: #${esc(e.evidence_id ?? "—")}
          ${e.sha256 ? ` · File SHA-256: <code>${esc(e.sha256)}</code>` : ""}
          ${e.row_hash ? ` · Row Hash: <code>${esc(e.row_hash.slice(0, 24))}…</code>` : ""}
        </div>`;

      return `
        <div id="${evDomId(safeType, safeId)}" class="ev-card" data-ev-type="${safeType}">
          <div class="ev-head">
            <div class="toolbar-group">
              <span class="mono muted">#${idx + 1}</span>
              <b class="mono" style="color:var(--accent-strong);">${esc(e.citation)}</b>
              ${typeBadge}
              ${matchBadge}
            </div>
            <div class="mono muted" style="font-size:11.5px;">${scoreBits.join(" · ")}</div>
          </div>
          ${metaGridHtml}
          <div class="ev-text">${highlightQueryText(e.text, query)}</div>
          <details class="ev-detail">
            <summary>View Exact Raw Record, SHA-256 Provenance &amp; Surrounding Context</summary>
            ${provenanceHtml}
            ${rawRecordHtml}
            <div class="toolbar-group" style="margin-top:10px;">
              <button type="button" class="btn secondary btn-xs" data-load-ctx-type="${safeType}" data-load-ctx-id="${safeId}">Load Surrounding Context</button>
              <button type="button" class="btn ghost btn-xs" data-drawer-ctx-type="${safeType}" data-drawer-ctx-id="${safeId}">Open in Side Inspector</button>
            </div>
            <div id="ctx-${safeType}-${safeId}"></div>
          </details>
        </div>`;
    })
    .join("");

  return toolbar + cards;
}

export function renderAssistantView(container) {
  if (!state.activeCase) {
    container.innerHTML = `
      <div class="panel">
        <div class="empty-state">
          <div class="empty-icon-ring">${icon("sparkles", 18)}</div>
          <h3 style="margin:0; color:var(--text-primary);">No Investigation Selected</h3>
          <p class="muted">Select an investigation to query its vaulted logs and PDFs with citation-backed Hybrid RAG.</p>
          <button type="button" class="btn secondary btn-sm" id="asGoCasesBtn">${icon("cases", 14)} Browse Investigations</button>
        </div>
      </div>`;
    container.querySelector("#asGoCasesBtn")?.addEventListener("click", () => navigateTo("cases"));
    return;
  }

  const st = state.ollama;
  const models = st.installed_models || [];
  const modelOptions = models.length
    ? models.map((m) => `<option value="${esc(m)}" ${m === state.selectedModel ? "selected" : ""}>${esc(m)}</option>`).join("")
    : `<option value="${esc(st.default_model || "")}">${esc(st.default_model ? `${st.default_model} (not pulled)` : "No configured model")}</option>`;

  const statusHint = st.error || (st.url ? `Endpoint: ${st.url}` : "");
  const providerLabel = st.provider && st.provider !== "ollama" ? st.provider.toUpperCase() : "Ollama";
  let statusBannerHtml = `<span class="badge badge-neutral">Checking LLM...</span>`;
  let offlineDiagHtml = "";
  if (st.checked) {
    if (st.available && st.model_ready) {
      statusBannerHtml = `<span class="badge badge-ok" title="${esc(statusHint)}">${esc(providerLabel)}: ${esc(state.selectedModel)}</span>`;
    } else if (st.available) {
      statusBannerHtml = `<span class="badge badge-warn" title="${esc(statusHint)}">Model Not Pulled</span>`;
    } else {
      statusBannerHtml = `<span class="badge badge-neutral" title="${esc(statusHint)}">Offline (Deterministic RRF)</span>`;
      offlineDiagHtml = `
        <div class="status-banner info" style="flex-direction:column; align-items:flex-start; gap:4px; font-size:12px;">
          <div><b>LLM Endpoint Offline:</b> ${esc(st.error || `Cannot connect to ${st.url || "configured endpoint"}`)}</div>
          <div class="muted">Search &amp; case summaries continue automatically in <b>Deterministic Hybrid RRF</b> mode. For a <b>permanent zero-.bat fix on Render</b>, add a free <code>GROQ_API_KEY</code> or <code>GEMINI_API_KEY</code> in Render &rarr; Environment (or set a permanent Cloudflare Named Tunnel as <code>OLLAMA_BASE_URL</code>).</div>
        </div>`;
    }
  }

  let outputHtml = "";
  if (state.assistantBusy) {
    outputHtml = `<div class="status-banner info" id="assistantLoadingBanner" style="margin-top:14px;">${esc(state.assistantLoadingLabel)}</div>`;
  } else if (state.assistantResult) {
    const { kind, data, sec, query } = state.assistantResult;
    if (kind === "error") {
      outputHtml = `<div class="status-banner fail" style="margin-top:14px;">${esc(data)}</div>`;
    } else {
      const answerText = kind === "summary" ? data.summary : data.answer;
      const title = kind === "summary" ? "Executive Case Summary" : `Answer (${esc(data.mode)})`;
      const modelChip =
        data.llm_used && data.model
          ? `<span class="badge badge-ok">${esc(data.model)} (${sec}s)</span>`
          : `<span class="badge badge-neutral">deterministic (${sec}s)</span>`;

      outputHtml = `
        <div class="answer-card" style="margin-top:14px;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
            <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
              <b>${title}</b>
              ${modelChip}
            </div>
            <span class="muted" style="font-size:11.5px;">Click any citation chip to inspect the underlying vault record</span>
          </div>
          ${data.fallback_note ? `<div class="muted" style="font-size:12px; margin-top:4px;">${esc(data.fallback_note)}</div>` : ""}
          <div class="answer-prose">${linkifyAnswerCitations(answerText, data.evidence)}</div>
        </div>
        ${renderEvidenceCardsHtml(data.evidence, query)}
      `;
    }
  }

  container.innerHTML = `
    <div class="status-banner warn">
      <span><b>Analyst Verification Reminder:</b> All assistant outputs cite vaulted <code>[Event #ID]</code> and <code>[Filename p.X]</code> records. Always verify cited artifacts before escalating findings.</span>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">Evidence Assistant · Case #${state.activeCase.id}</h3>
          <p class="panel-subtitle">SQLite FTS5 + MiniLM vector embeddings via RRF with optional Ollama synthesis (configured via .env).</p>
        </div>
        <div class="toolbar-group">
          ${statusBannerHtml}
          <select id="ollamaModelSelect" class="select select-inline" style="padding:5px 8px; font-size:12px;" aria-label="Ollama Model">
            ${modelOptions}
          </select>
          <button type="button" class="btn secondary btn-xs" id="refreshModelsBtn">${icon("refresh", 12)} Refresh</button>
        </div>
      </div>

      <div class="panel-body" style="display:flex; flex-direction:column; gap:12px;">
        ${offlineDiagHtml}
        <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
          <input id="ragQueryInput" class="input" style="flex:1; min-width:260px;"
            placeholder="Ask across structured logs &amp; PDFs (e.g., PowerShell, suspect roles, timeline)..."
            value="${esc(state.assistantQuery)}" />
          <label class="field-label" style="display:flex; align-items:center; gap:6px;">
            <span>Top K</span>
            <select id="ragTopKSelect" class="select select-inline" style="padding:7px 9px;">
              ${[6, 10, 15, 25].map((k) => `<option value="${k}" ${state.topK === k ? "selected" : ""}>${k}</option>`).join("")}
            </select>
          </label>
          <label class="field-label" style="display:flex; align-items:center; gap:6px; cursor:pointer;">
            <input type="checkbox" id="ragUseLlmChk" ${state.useLlm ? "checked" : ""} />
            <span>Use Ollama LLM</span>
          </label>
          <button type="button" class="btn primary" id="ragAskBtn" ${state.assistantBusy ? "disabled" : ""}>
            ${icon("search", 14)} Ask Assistant
          </button>
          <button type="button" class="btn secondary" id="ragSummaryBtn" ${state.assistantBusy ? "disabled" : ""}>
            ${icon("file", 14)} Case Summary
          </button>
        </div>

        <div class="prompt-chips">
          ${QUICK_PROMPTS.map((p) => `<button type="button" class="prompt-chip" data-quick-prompt="${esc(p)}">${esc(p)}</button>`).join("")}
        </div>
      </div>
    </div>

    <div id="assistantOutputArea">${outputHtml}</div>
  `;

  const qInput = container.querySelector("#ragQueryInput");
  const modelSel = container.querySelector("#ollamaModelSelect");
  const topKSel = container.querySelector("#ragTopKSelect");
  const useLlmChk = container.querySelector("#ragUseLlmChk");

  qInput?.addEventListener("input", () => {
    state.assistantQuery = qInput.value;
  });
  modelSel?.addEventListener("change", async () => {
    state.selectedModel = modelSel.value;
    await loadOllamaStatus(modelSel.value);
  });
  topKSel?.addEventListener("change", () => {
    state.topK = Number(topKSel.value || 6);
  });
  useLlmChk?.addEventListener("change", () => {
    state.useLlm = useLlmChk.checked;
  });
  container.querySelector("#refreshModelsBtn")?.addEventListener("click", () => loadOllamaStatus(state.selectedModel));

  const runAsk = async () => {
    const query = (qInput?.value || "").trim();
    if (!query || state.assistantBusy || !state.activeCase) return;
    state.assistantQuery = query;
    state.assistantBusy = true;
    const baseLabel = state.useLlm
      ? `Searching & generating answer with ${state.selectedModel || "Ollama"}...`
      : "Running hybrid FTS5 + Vector retrieval...";
    state.assistantLoadingLabel = `${baseLabel} (0s)`;
    renderAssistantView(container);

    const started = Date.now();
    const timer = setInterval(() => {
      const sec = Math.floor((Date.now() - started) / 1000);
      state.assistantLoadingLabel = `${baseLabel} (${sec}s)`;
      const banner = container.querySelector("#assistantLoadingBanner");
      if (banner) banner.textContent = state.assistantLoadingLabel;
    }, 1000);

    const t0 = performance.now();
    try {
      const res = await api.askAssistant(state.activeCase.id, {
        query,
        topK: state.topK,
        useLlm: state.useLlm,
        model: state.selectedModel || null,
      });
      const sec = ((performance.now() - t0) / 1000).toFixed(1);
      state.assistantResult = { kind: "ask", data: res, sec, query };
    } catch (err) {
      state.assistantResult = { kind: "error", data: err.message, sec: "0.0", query };
    } finally {
      clearInterval(timer);
      state.assistantBusy = false;
      renderAssistantView(container);
    }
  };

  const runSummary = async () => {
    if (state.assistantBusy || !state.activeCase) return;
    state.assistantBusy = true;
    const baseLabel = state.useLlm
      ? `Generating case summary with ${state.selectedModel || "Ollama"}...`
      : "Generating deterministic Three Raw Truths summary...";
    state.assistantLoadingLabel = `${baseLabel} (0s)`;
    renderAssistantView(container);

    const started = Date.now();
    const timer = setInterval(() => {
      const sec = Math.floor((Date.now() - started) / 1000);
      state.assistantLoadingLabel = `${baseLabel} (${sec}s)`;
      const banner = container.querySelector("#assistantLoadingBanner");
      if (banner) banner.textContent = state.assistantLoadingLabel;
    }, 1000);

    const t0 = performance.now();
    try {
      const res = await api.getCaseSummary(state.activeCase.id, {
        useLlm: state.useLlm,
        model: state.selectedModel,
      });
      const sec = ((performance.now() - t0) / 1000).toFixed(1);
      state.assistantResult = { kind: "summary", data: res, sec, query: "" };
    } catch (err) {
      state.assistantResult = { kind: "error", data: err.message, sec: "0.0", query: "" };
    } finally {
      clearInterval(timer);
      state.assistantBusy = false;
      renderAssistantView(container);
    }
  };

  container.querySelector("#ragAskBtn")?.addEventListener("click", runAsk);
  container.querySelector("#ragSummaryBtn")?.addEventListener("click", runSummary);
  qInput?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runAsk();
  });

  container.querySelectorAll("[data-quick-prompt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.assistantQuery = btn.getAttribute("data-quick-prompt");
      if (qInput) qInput.value = state.assistantQuery;
      runAsk();
    });
  });

  container.querySelectorAll("[data-focus-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const type = btn.getAttribute("data-focus-type");
      const id = btn.getAttribute("data-focus-id");
      const card = container.querySelector(`#${evDomId(type, id)}`);
      if (!card) return;
      card.style.display = "block";
      container.querySelectorAll(".ev-card.selected").forEach((el) => el.classList.remove("selected"));
      card.classList.add("selected");
      const det = card.querySelector("details.ev-detail");
      if (det) det.open = true;
      card.scrollIntoView({ behavior: "smooth", block: "center" });
    });
  });

  container.querySelectorAll("[data-ev-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.getAttribute("data-ev-filter");
      container.querySelectorAll("[data-ev-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      container.querySelectorAll(".ev-card").forEach((card) => {
        const cardType = card.getAttribute("data-ev-type");
        card.style.display = kind === "all" || cardType === kind ? "block" : "none";
      });
    });
  });

  container.querySelector("#expandAllEvBtn")?.addEventListener("click", () => {
    container.querySelectorAll("details.ev-detail").forEach((d) => {
      d.open = true;
    });
  });
  container.querySelector("#collapseAllEvBtn")?.addEventListener("click", () => {
    container.querySelectorAll("details.ev-detail").forEach((d) => {
      d.open = false;
    });
  });

  container.querySelectorAll("[data-load-ctx-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const safeType = btn.getAttribute("data-load-ctx-type");
      const itemId = Number(btn.getAttribute("data-load-ctx-id"));
      const box = container.querySelector(`#ctx-${safeType}-${itemId}`);
      if (!box || !state.activeCase) return;
      btn.disabled = true;
      btn.textContent = "Loading context...";
      try {
        const data = await api.getContext(state.activeCase.id, safeType, itemId, 2);
        const rows = data.neighbors || [];
        if (!rows.length) {
          box.innerHTML = `<div class="muted" style="margin-top:8px;">No surrounding records found.</div>`;
        } else if (safeType === "event") {
          box.innerHTML =
            `<div class="ctx-list">` +
            rows
              .map(
                (n) => `
              <div class="ctx-row ${n.id === itemId ? "current" : ""}">
                <b>[Event #${n.id}]</b> ${n.id === itemId ? '<span class="badge badge-ok">Exact Match</span>' : ""}
                <span class="muted">${esc(n.timestamp_utc || "Unparsed UTC")} | ${esc(n.source || "-")} | ${esc(n.username || "-")} @ ${esc(n.host || "-")} | ${esc(n.action || "-")}</span>
                <div style="margin-top:4px;">${esc(n.message)}</div>
              </div>`
              )
              .join("") +
            `</div>`;
        } else {
          box.innerHTML =
            `<div class="ctx-list">` +
            rows
              .map(
                (n) => `
              <div class="ctx-row ${n.id === itemId ? "current" : ""}">
                <b>[${esc(n.filename)} p.${n.page_num}]</b> (chunk #${n.id}) ${n.id === itemId ? '<span class="badge badge-ok">Exact Match</span>' : ""}
                <span class="muted">${esc(n.extraction_method)}</span>
                <div style="margin-top:4px; white-space:pre-wrap;">${esc(n.content)}</div>
              </div>`
              )
              .join("") +
            `</div>`;
        }
      } catch (err) {
        box.innerHTML = `<div class="status-banner fail" style="margin-top:8px;">Failed to load context: ${esc(err.message)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = "Refresh Surrounding Context";
      }
    });
  });

  container.querySelectorAll("[data-drawer-ctx-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      openContextDrawer(btn.getAttribute("data-drawer-ctx-type"), Number(btn.getAttribute("data-drawer-ctx-id")));
    });
  });
}
