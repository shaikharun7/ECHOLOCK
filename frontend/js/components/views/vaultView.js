/* ECHOLOCK | Evidence Intelligence — Evidence Vault & Audit Ledger View */

import { navigateTo, refreshAudit, refreshCaseData } from "../../actions.js";
import { api } from "../../api.js";
import { persistFallbackState, state } from "../../state.js";
import { copyText, esc, formatBytes, formatUtcShort, icon, shortHash } from "../../utils/format.js";
import { openConfirmModal, showToast } from "../../utils/toast.js";
import { openCreateCaseModal } from "../drawer.js";

const SUPPORTED_EXT_LABEL = ".csv, .tsv, .json, .jsonl, .ndjson, .txt, .log, .pdf, .png, .jpg, .jpeg, .evtx";
const DOC_EXTS = new Set([".pdf", ".png", ".jpg", ".jpeg"]);

function detectArtifactType(filename) {
  const lower = String(filename || "").toLowerCase();
  const dot = lower.lastIndexOf(".");
  const ext = dot >= 0 ? lower.slice(dot) : "";
  return DOC_EXTS.has(ext) ? `Document (${ext.replace(".", "").toUpperCase()})` : `Structured (${ext ? ext.replace(".", "").toUpperCase() : "DATA"})`;
}

async function computeLocalSha256(file) {
  const buf = await file.arrayBuffer();
  const hashBuf = await crypto.subtle.digest("SHA-256", buf);
  return [...new Uint8Array(hashBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function renderVaultStatusBanner() {
  const banner = document.getElementById("vaultStatusBanner");
  if (!banner) return;
  if (!state.vaultStatusMsg) {
    banner.style.display = "none";
    return;
  }
  banner.style.display = "flex";
  banner.className = `status-banner ${state.vaultStatusTone}`;
  banner.innerHTML = `<span>${esc(state.vaultStatusMsg)}</span>`;
}

async function handleUploadFile(file) {
  if (!state.activeCase) {
    showToast("Select or create an investigation before uploading evidence.", "warn");
    return;
  }
  if (!file) return;

  state.vaultStatusMsg = `Streaming & fingerprinting "${file.name}" (${formatBytes(file.size)})...`;
  state.vaultStatusTone = "info";
  renderVaultStatusBanner();

  if (!state.apiConnected) {
    const sha = await computeLocalSha256(file);
    const localEv = {
      id: Date.now(),
      investigation_id: state.activeCase.id,
      filename: file.name,
      sha256: sha,
      size_bytes: file.size,
      status: "uploaded",
      uploaded_at: new Date().toISOString(),
    };
    state.evidence = [localEv, ...state.evidence];
    persistFallbackState();
    state.vaultStatusMsg = `Fingerprinted "${file.name}" locally (SHA-256 ${sha.slice(0, 16)}…).`;
    state.vaultStatusTone = "ok";
    showToast(`Hashed ${file.name} locally (LOCAL MODE)`, "ok");
    await refreshCaseData();
    return;
  }

  try {
    const data = await api.uploadEvidence(state.activeCase.id, file);
    state.vaultStatusMsg = `Vaulted "${data.filename}" (SHA-256 ${data.sha256.slice(0, 16)}…). Click "Verify & Process" to index.`;
    state.vaultStatusTone = "ok";
    showToast(`Uploaded & fingerprinted ${data.filename}`, "ok");
  } catch (err) {
    state.vaultStatusMsg = `Upload failed: ${err.message}`;
    state.vaultStatusTone = "fail";
    showToast(err.message, "fail");
  }
  await refreshCaseData();
}

export function renderVaultView(container) {
  if (!state.activeCase) {
    container.innerHTML = `
      <div class="panel">
        <div class="empty-state">
          <div class="empty-icon-ring">${icon("vault", 18)}</div>
          <h3 style="margin:0; color:var(--text-primary);">No Investigation Selected</h3>
          <p class="muted" style="margin:4px 0 10px;">Select a case in Investigations or create a new case to ingest and verify evidence.</p>
          <div class="toolbar-group">
            <button type="button" class="btn secondary btn-sm" id="vaultGoCasesBtn">${icon("cases", 14)} Browse Investigations</button>
            <button type="button" class="btn primary btn-sm" id="vaultNewCaseBtn">${icon("plus", 14)} New investigation</button>
          </div>
        </div>
      </div>`;
    container.querySelector("#vaultGoCasesBtn")?.addEventListener("click", () => navigateTo("cases"));
    container.querySelector("#vaultNewCaseBtn")?.addEventListener("click", () => openCreateCaseModal());
    return;
  }

  const filterText = state.vaultFilter.trim().toLowerCase();
  const filteredEv = state.evidence.filter((e) => {
    if (state.vaultStatusFilter !== "all" && e.status !== state.vaultStatusFilter) return false;
    if (!filterText) return true;
    return `${e.id} ${e.filename} ${e.sha256}`.toLowerCase().includes(filterText);
  });

  const auditText = state.auditFilter.trim().toLowerCase();
  const auditRows = state.audit.filter((a) => {
    if (!auditText) return true;
    return `${a.id} ${a.action} ${a.target_type} ${a.target_id} ${a.details || ""} ${a.entry_hash}`
      .toLowerCase()
      .includes(auditText);
  });

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">Upload &amp; Fingerprint Evidence · Case #${state.activeCase.id}</h3>
          <p class="panel-subtitle">Supported formats: <span class="mono">${SUPPORTED_EXT_LABEL}</span></p>
        </div>
        <div class="toolbar-group">
          <label class="field-label" style="display:flex; align-items:center; gap:6px;">
            <span>Source TZ:</span>
            <select id="vaultTzSelect" class="select select-inline" style="padding:5px 8px; font-size:12px;">
              <option value="" ${state.vaultSourceTz === "" ? "selected" : ""}>Auto / UTC</option>
              <option value="Asia/Kolkata" ${state.vaultSourceTz === "Asia/Kolkata" ? "selected" : ""}>Asia/Kolkata (IST)</option>
              <option value="America/New_York" ${state.vaultSourceTz === "America/New_York" ? "selected" : ""}>America/New_York</option>
              <option value="Europe/London" ${state.vaultSourceTz === "Europe/London" ? "selected" : ""}>Europe/London</option>
            </select>
          </label>
          <label class="field-label" style="display:flex; align-items:center; gap:6px; cursor:pointer;">
            <input type="checkbox" id="vaultEmbedToggle" ${state.vaultEmbed ? "checked" : ""} />
            <span>Vector Embeddings</span>
          </label>
        </div>
      </div>

      <div class="panel-body" style="display:flex; flex-direction:column; gap:12px;">
        <div class="dropzone" id="vaultDropzone">
          <div>
            <div style="font-weight:600; color:var(--text-primary);">Drop forensic artifact here or browse files</div>
            <div class="muted" style="font-size:12px; margin-top:2px;">Files are SHA-256 hashed on arrival, write-locked in the vault, and logged to the audit chain.</div>
          </div>
          <div class="toolbar-group">
            <input type="file" id="vaultFileInput" style="display:none;" />
            <button type="button" class="btn primary btn-sm" id="vaultChooseBtn">${icon("upload", 14)} Select &amp; Upload File</button>
          </div>
        </div>
        <div id="vaultStatusBanner" class="status-banner info" style="display:none;"></div>
      </div>
    </div>

    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">Vaulted Artifacts (${state.evidence.length})</h3>
          <p class="panel-subtitle">Pre-processing SHA-256 re-verification guarantees zero tampering.</p>
        </div>
      </div>
      <div class="panel-toolbar">
        <input id="vaultSearchInput" class="input input-inline" style="min-width:240px; flex:1; max-width:380px;"
          placeholder="Search artifact name or SHA-256..." value="${esc(state.vaultFilter)}" />
        <select id="vaultStatusFilterSel" class="select select-inline">
          <option value="all" ${state.vaultStatusFilter === "all" ? "selected" : ""}>All Statuses</option>
          <option value="processed" ${state.vaultStatusFilter === "processed" ? "selected" : ""}>Processed</option>
          <option value="uploaded" ${state.vaultStatusFilter === "uploaded" ? "selected" : ""}>Uploaded</option>
          <option value="integrity_failed" ${state.vaultStatusFilter === "integrity_failed" ? "selected" : ""}>Integrity Failed</option>
        </select>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Artifact Name</th>
              <th>Type</th>
              <th>SHA-256 Hash</th>
              <th>Chain of Custody Status</th>
              <th>Ingested Timestamp (UTC)</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${
              filteredEv.length
                ? filteredEv
                    .map(
                      (e) => `
                  <tr>
                    <td>
                      <div class="cell-primary">${esc(e.filename)}</div>
                      <div class="cell-sub mono">#${e.id} · ${esc(formatBytes(e.size_bytes))}</div>
                    </td>
                    <td><span class="badge badge-neutral">${esc(detectArtifactType(e.filename))}</span></td>
                    <td>
                      <div class="sha-plaque" style="max-width:290px;">
                        <span class="hw-led ${e.status === "processed" ? "ok" : e.status === "integrity_failed" ? "fail" : "warn"}"></span>
                        <span class="sha-plaque-code" title="${esc(e.sha256)}">${esc(e.sha256)}</span>
                        <button type="button" class="sha-plaque-copy" data-copy-sha="${esc(e.sha256)}" title="Copy 64-char SHA-256">${icon("copy", 12)}</button>
                      </div>
                    </td>
                    <td><span class="badge badge-${esc(e.status)}">${esc(e.status)}</span></td>
                    <td class="mono muted" style="font-size:12px;">${esc(formatUtcShort(e.uploaded_at))}</td>
                    <td>
                      <div class="actions-cell">
                        ${e.status === "uploaded" && state.apiConnected ? `<button type="button" class="btn primary btn-xs" data-process-id="${e.id}" data-reprocess="false">Verify &amp; Process</button>` : ""}
                        ${e.status === "processed" && state.apiConnected ? `<button type="button" class="btn secondary btn-xs" data-process-id="${e.id}" data-reprocess="true">Reprocess</button>` : ""}
                        ${state.apiConnected ? `<button type="button" class="btn secondary btn-xs" data-verify-id="${e.id}">Verify</button>` : ""}
                        <button type="button" class="btn danger btn-xs" data-delete-id="${e.id}" data-delete-name="${esc(e.filename)}">Delete</button>
                      </div>
                    </td>
                  </tr>`
                    )
                    .join("")
                : `<tr><td colspan="6"><div class="empty-state">${state.evidence.length ? "No artifacts match this filter." : "No evidence artifacts uploaded for this case yet."}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </div>

    ${
      state.apiConnected
        ? `
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title-wrap">
            <h3 class="panel-title">Chain of Custody Audit Log (${state.auditVerify.total_entries || auditRows.length})</h3>
            <p class="panel-subtitle">Append-only hash-chained ledger verifying every upload, processing, review, and export action.</p>
          </div>
          <div class="toolbar-group">
            <span class="badge ${state.auditVerify.valid ? "badge-ok" : "badge-fail"}">
              ${state.auditVerify.valid ? "Chain Verified" : "Tamper Detected"}
            </span>
            <button type="button" class="btn secondary btn-xs" id="vaultReverifyBtn">${icon("refresh", 12)} Re-verify Chain</button>
          </div>
        </div>
        <div class="panel-toolbar">
          <input id="vaultAuditSearch" class="input input-inline" style="min-width:240px; flex:1; max-width:400px;"
            placeholder="Filter audit log by action, target, or hash..." value="${esc(state.auditFilter)}" />
        </div>
        <div class="table-wrap" style="max-height:300px; overflow-y:auto;">
          <table class="data-table">
            <thead>
              <tr><th>ID</th><th>Timestamp (UTC)</th><th>Action</th><th>Target</th><th>Entry Hash</th></tr>
            </thead>
            <tbody>
              ${
                auditRows.length
                  ? auditRows
                      .slice(0, 35)
                      .map(
                        (a) => `
                    <tr>
                      <td class="mono tabular">#${a.id}</td>
                      <td class="mono muted" style="font-size:12px;">${esc(formatUtcShort(a.timestamp_utc))}</td>
                      <td><span class="badge badge-accent">${esc(a.action)}</span></td>
                      <td class="mono" style="font-size:12px;">${esc(a.target_type)}:${esc(a.target_id)}</td>
                      <td class="mono muted" style="font-size:11.5px;" title="${esc(a.entry_hash)}">${esc(shortHash(a.entry_hash, 22))}</td>
                    </tr>`
                      )
                      .join("")
                  : `<tr><td colspan="5"><div class="empty-state">No audit entries found.</div></td></tr>`
              }
            </tbody>
          </table>
        </div>
      </div>`
        : ""
    }
  `;

  renderVaultStatusBanner();

  container.querySelector("#vaultTzSelect")?.addEventListener("change", (e) => {
    state.vaultSourceTz = e.target.value;
  });
  container.querySelector("#vaultEmbedToggle")?.addEventListener("change", (e) => {
    state.vaultEmbed = e.target.checked;
  });

  const fileInput = container.querySelector("#vaultFileInput");
  const chooseBtn = container.querySelector("#vaultChooseBtn");
  const dropzone = container.querySelector("#vaultDropzone");

  chooseBtn?.addEventListener("click", () => fileInput?.click());
  fileInput?.addEventListener("change", async () => {
    const file = fileInput.files?.[0];
    if (file) {
      chooseBtn.disabled = true;
      await handleUploadFile(file);
      fileInput.value = "";
      chooseBtn.disabled = false;
    }
  });

  dropzone?.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("drag-over");
  });
  dropzone?.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
  dropzone?.addEventListener("drop", async (e) => {
    e.preventDefault();
    dropzone.classList.remove("drag-over");
    const file = e.dataTransfer?.files?.[0];
    if (file) await handleUploadFile(file);
  });

  const searchInput = container.querySelector("#vaultSearchInput");
  searchInput?.addEventListener("input", () => {
    const caret = searchInput.selectionStart;
    state.vaultFilter = searchInput.value;
    renderVaultView(container);
    const next = container.querySelector("#vaultSearchInput");
    if (next) {
      next.focus();
      if (caret !== null) next.setSelectionRange(caret, caret);
    }
  });

  container.querySelector("#vaultStatusFilterSel")?.addEventListener("change", (e) => {
    state.vaultStatusFilter = e.target.value;
    renderVaultView(container);
  });

  const auditInput = container.querySelector("#vaultAuditSearch");
  auditInput?.addEventListener("input", () => {
    const caret = auditInput.selectionStart;
    state.auditFilter = auditInput.value;
    renderVaultView(container);
    const next = container.querySelector("#vaultAuditSearch");
    if (next) {
      next.focus();
      if (caret !== null) next.setSelectionRange(caret, caret);
    }
  });

  container.querySelector("#vaultReverifyBtn")?.addEventListener("click", async () => {
    await refreshAudit();
    showToast(state.auditVerify.valid ? "Audit chain verified." : "Audit chain tamper detected!", state.auditVerify.valid ? "ok" : "fail");
  });

  container.querySelectorAll("[data-copy-sha]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (await copyText(btn.getAttribute("data-copy-sha"))) showToast("SHA-256 hash copied.", "ok");
    });
  });

  container.querySelectorAll("[data-verify-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-verify-id");
      btn.disabled = true;
      btn.textContent = "Verifying...";
      try {
        const res = await api.verifyEvidence(id);
        state.vaultStatusTone = "ok";
        state.vaultStatusMsg = `Verified "${res.filename}": SHA-256 intact (${res.sha256.slice(0, 16)}…).`;
        showToast(`Verified ${res.filename}`, "ok");
      } catch (err) {
        state.vaultStatusTone = "fail";
        state.vaultStatusMsg = `Integrity check failed: ${err.message}`;
        showToast(err.message, "fail");
      }
      await refreshCaseData();
    });
  });

  container.querySelectorAll("[data-process-id]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-process-id");
      const reprocess = btn.getAttribute("data-reprocess") === "true";
      btn.disabled = true;
      btn.textContent = reprocess ? "Reprocessing..." : "Processing...";
      const started = Date.now();
      state.vaultStatusTone = "info";
      state.vaultStatusMsg = "Verifying SHA-256 & indexing evidence... (0s)";
      renderVaultStatusBanner();
      const timer = setInterval(() => {
        const sec = Math.floor((Date.now() - started) / 1000);
        state.vaultStatusMsg = `Verifying SHA-256 & indexing evidence... (${sec}s)`;
        renderVaultStatusBanner();
      }, 1000);

      try {
        const data = await api.processEvidence(id, {
          reprocess,
          embed: state.vaultEmbed,
          sourceTz: state.vaultSourceTz,
        });
        const detail =
          data.pipeline === "structured"
            ? `${data.events_inserted} events indexed (${data.findings_created} findings)`
            : `${data.pages_extracted} pages / ${data.chunks_indexed} chunks indexed`;
        state.vaultStatusTone = "ok";
        state.vaultStatusMsg = `Processed "${data.filename}": ${detail}.`;
        showToast(`${data.filename}: ${detail}`, "ok");
      } catch (err) {
        state.vaultStatusTone = "fail";
        state.vaultStatusMsg = `Processing failed: ${err.message}`;
        showToast(err.message, "fail");
      } finally {
        clearInterval(timer);
      }
      await refreshCaseData();
    });
  });

  container.querySelectorAll("[data-delete-id]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = Number(btn.getAttribute("data-delete-id"));
      const name = btn.getAttribute("data-delete-name");
      openConfirmModal({
        title: "Delete Evidence Artifact?",
        message: `Remove "${name}" from the vault and audit its deletion?`,
        confirmLabel: "Delete",
        danger: true,
        onConfirm: async () => {
          if (!state.apiConnected) {
            state.evidence = state.evidence.filter((item) => item.id !== id);
            persistFallbackState();
            showToast(`Removed ${name} locally.`, "info");
            await refreshCaseData();
            return;
          }
          try {
            await api.deleteEvidence(id);
            state.vaultStatusTone = "info";
            state.vaultStatusMsg = `Deleted "${name}" and logged to audit chain.`;
            showToast(`Deleted ${name}`, "ok");
            await refreshCaseData();
          } catch (err) {
            showToast(err.message, "fail");
          }
        },
      });
    });
  });
}
