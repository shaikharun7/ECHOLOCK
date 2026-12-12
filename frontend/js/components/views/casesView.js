/* ECHOLOCK | Evidence Intelligence — Investigations Directory View */

import { clearActiveCase, navigateTo, selectCase } from "../../actions.js";
import { api } from "../../api.js";
import { getActiveCase, state } from "../../state.js";
import { esc, formatUtcShort, icon } from "../../utils/format.js";
import { openCreateCaseModal } from "../drawer.js";

export function renderCasesView(container) {
  const activeCase = getActiveCase();
  const q = state.casesFilter.trim().toLowerCase();
  const filtered = q
    ? state.cases.filter((c) =>
        `${c.id} ${c.name} ${c.description || ""}`.toLowerCase().includes(q)
      )
    : state.cases;

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title-wrap">
          <h3 class="panel-title">Investigations (${state.cases.length})</h3>
          <p class="panel-subtitle">Click any investigation row to scope the workspace to that case.</p>
        </div>
        <div class="toolbar-group">
          ${activeCase ? `<button type="button" class="btn ghost btn-sm" id="casesClearScopeBtn">Clear Active Case</button>` : ""}
          <button type="button" class="btn primary btn-sm" id="casesCreateBtn">${icon("plus", 14)} New investigation</button>
        </div>
      </div>

      <div class="panel-toolbar">
        <input id="casesSearchInput" class="input input-inline" style="min-width:260px; flex:1; max-width:440px;"
          placeholder="Search cases by ID, title, or description..." value="${esc(state.casesFilter)}" />
        <span class="muted tabular" style="font-size:12px;">Showing ${filtered.length} of ${state.cases.length} cases</span>
      </div>

      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Case ID</th>
              <th>Title &amp; Scope</th>
              <th>Status</th>
              <th>Lead Analyst</th>
              <th>Evidence Count</th>
              <th>Last Updated (UTC)</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            ${
              filtered.length
                ? filtered
                    .map((c) => {
                      const isActive = activeCase && String(activeCase.id) === String(c.id);
                      const m = state.caseMetrics[c.id];
                      const evCount = m ? `${m.evidenceCount} files (${m.eventCount.toLocaleString()} events)` : "—";
                      return `
                        <tr class="clickable ${isActive ? "row-selected" : ""}" data-case-row="${c.id}">
                          <td class="mono tabular" style="font-weight:700; color:var(--accent-strong);">#${c.id}</td>
                          <td>
                            <div class="cell-primary">${esc(c.name)}</div>
                            <div class="cell-sub">${esc(c.description || "Digital forensics investigation")}</div>
                          </td>
                          <td>
                            ${
                              isActive
                                ? `<span class="badge badge-accent">Active Scope</span>`
                                : `<span class="badge badge-ok">Open</span>`
                            }
                          </td>
                          <td class="muted">Local Analyst</td>
                          <td class="mono tabular">${esc(evCount)}</td>
                          <td class="mono muted" style="font-size:12px;">${esc(formatUtcShort(c.created_at))}</td>
                          <td>
                            <div class="actions-cell">
                              <button type="button" class="btn ${isActive ? "secondary" : "primary"} btn-xs" data-select-case="${c.id}">
                                ${isActive ? "Open Vault" : "Select Case"}
                              </button>
                              ${
                                state.apiConnected
                                  ? `<button type="button" class="btn ghost btn-xs" data-pdf-case="${c.id}">PDF</button>`
                                  : ""
                              }
                            </div>
                          </td>
                        </tr>`;
                    })
                    .join("")
                : `<tr><td colspan="7"><div class="empty-state">${state.cases.length ? "No investigations match your search." : "No investigations yet. Create one to start ingesting evidence."}</div></td></tr>`
            }
          </tbody>
        </table>
      </div>
    </div>
  `;

  container.querySelector("#casesClearScopeBtn")?.addEventListener("click", clearActiveCase);
  container.querySelector("#casesCreateBtn")?.addEventListener("click", () => openCreateCaseModal());

  const searchInput = container.querySelector("#casesSearchInput");
  searchInput?.addEventListener("input", () => {
    const caret = searchInput.selectionStart;
    state.casesFilter = searchInput.value;
    renderCasesView(container);
    const next = container.querySelector("#casesSearchInput");
    if (next) {
      next.focus();
      if (caret !== null) next.setSelectionRange(caret, caret);
    }
  });

  container.querySelectorAll("[data-case-row]").forEach((row) => {
    row.addEventListener("click", async (e) => {
      if (e.target.closest("button")) return;
      const id = Number(row.getAttribute("data-case-row"));
      const found = state.cases.find((c) => c.id === id);
      if (found) await selectCase(found);
    });
  });

  container.querySelectorAll("[data-select-case]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = Number(btn.getAttribute("data-select-case"));
      const found = state.cases.find((c) => c.id === id);
      if (!found) return;
      if (activeCase && String(activeCase.id) === String(id)) {
        navigateTo("evidence");
      } else {
        await selectCase(found);
      }
    });
  });

  container.querySelectorAll("[data-pdf-case]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const id = Number(btn.getAttribute("data-pdf-case"));
      window.open(api.exportUrl(id, "report.pdf"), "_blank");
    });
  });
}
