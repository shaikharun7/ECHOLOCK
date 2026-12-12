/* ECHOLOCK | Evidence Intelligence — Actions, API Sync & Local Fallback */

import { api, getApiBase, resolveApiBase } from "./api.js";
import { persistFallbackState, state, notify } from "./state.js";
import { showToast } from "./utils/toast.js";

export const PAGE_TITLES = {
  overview: "Investigation overview",
  cases: "Investigations",
  evidence: "Evidence vault",
  timeline: "Timeline",
  findings: "Findings",
  graph: "Relationship graph",
  assistant: "Evidence assistant",
};

export function navigateTo(pageId) {
  if (!PAGE_TITLES[pageId]) return;
  state.activePage = pageId;
  document.getElementById("sidebar")?.classList.remove("open");
  document.getElementById("sidebarBackdrop")?.classList.remove("open");
  notify("navigation");
}

export async function checkApiHealth(silent = true) {
  const prev = state.apiHealth;
  const ok = await resolveApiBase();
  if (ok) {
    state.apiConnected = true;
    state.apiHealth = "online";
    state.apiError = "";
  } else {
    state.apiConnected = false;
    state.apiHealth = state.cases.length ? "local" : "local";
    state.apiError = `Backend unreachable at ${getApiBase()} — running in LOCAL MODE`;
  }
  if (!silent && prev !== state.apiHealth) {
    showToast(
      state.apiConnected ? `Connected to ECHOLOCK API (${getApiBase()})` : "Backend API offline — switched to LOCAL MODE",
      state.apiConnected ? "ok" : "warn"
    );
  }
  notify("health");
  return ok;
}

export async function loadOllamaStatus(modelOverride = undefined) {
  if (!state.apiConnected) {
    state.ollama = {
      checked: true,
      available: false,
      model_ready: false,
      url: "",
      default_model: "",
      active_model: "",
      installed_models: [],
      error: "Backend API offline",
    };
    notify("ollama");
    return;
  }
  try {
    const requested = modelOverride !== undefined ? modelOverride : state.selectedModel;
    const st = await api.assistantStatus(requested || "");
    const models = st.installed_models || [];
    state.ollama = { checked: true, ...st };
    if (models.length) {
      if (requested && models.includes(requested)) {
        state.selectedModel = requested;
      } else if (models.includes(st.active_model)) {
        state.selectedModel = st.active_model;
      } else {
        state.selectedModel = models[0];
      }
    } else {
      state.selectedModel = st.default_model || "";
    }
  } catch (err) {
    state.ollama.checked = true;
    state.ollama.available = false;
    state.ollama.error = err?.message || "Failed to query configured Ollama endpoint";
  }
  notify("ollama");
}

export async function refreshAudit() {
  if (!state.apiConnected) return;
  try {
    const [auditVerify, auditRows] = await Promise.all([api.verifyAudit(), api.listAudit()]);
    state.auditVerify = auditVerify;
    state.audit = auditRows;
  } catch (err) {
    state.auditVerify = { valid: false, total_entries: 0, broken_at_id: "?", error: err.message };
  }
  notify("audit");
}

async function hydrateCaseMetrics() {
  if (!state.apiConnected || !state.cases.length) return;
  const targets = state.cases.slice(0, 12);
  await Promise.allSettled(
    targets.map(async (c) => {
      const [ev, tl, fn] = await Promise.allSettled([
        api.listEvidence(c.id),
        api.getTimeline(c.id),
        api.listFindings(c.id),
      ]);
      const findings = fn.status === "fulfilled" ? fn.value : [];
      state.caseMetrics[c.id] = {
        evidenceCount: ev.status === "fulfilled" ? ev.value.length : 0,
        eventCount: tl.status === "fulfilled" ? tl.value.length : 0,
        findingCount: findings.length,
        confirmedCount: findings.filter((f) => f.status === "confirmed").length,
        openCount: findings.filter((f) => f.status === "open").length,
      };
    })
  );
  notify("metrics");
}

export async function refreshCaseData() {
  if (!state.apiConnected) {
    notify("caseData");
    return;
  }

  if (!state.activeCase) {
    state.evidence = [];
    state.timeline = [];
    state.documents = [];
    state.findings = [];
    state.graph = { node_count: 0, edge_count: 0, nodes: [], edges: [] };
    await Promise.all([refreshAudit(), hydrateCaseMetrics()]);
    notify("caseData");
    return;
  }

  const invId = state.activeCase.id;
  const [ev, tl, docs, fn, gr] = await Promise.allSettled([
    api.listEvidence(invId),
    api.getTimeline(invId),
    api.getDocuments(invId),
    api.listFindings(invId),
    api.getGraph(invId),
  ]);

  if (ev.status === "fulfilled") state.evidence = ev.value;
  if (tl.status === "fulfilled") state.timeline = tl.value;
  if (docs.status === "fulfilled") state.documents = docs.value;
  if (fn.status === "fulfilled") state.findings = fn.value;
  if (gr.status === "fulfilled") state.graph = gr.value;

  state.caseMetrics[invId] = {
    evidenceCount: state.evidence.length,
    eventCount: state.timeline.length,
    findingCount: state.findings.length,
    confirmedCount: state.findings.filter((f) => f.status === "confirmed").length,
    openCount: state.findings.filter((f) => f.status === "open").length,
  };

  await refreshAudit();
  notify("caseData");
}

export async function loadCases() {
  if (!state.apiConnected) {
    notify("cases");
    return;
  }
  try {
    const list = await api.listInvestigations();
    state.cases = list;
    if (state.activeCase) {
      const matched = list.find((i) => String(i.id) === String(state.activeCase.id));
      state.activeCase = matched || null;
    }
    persistFallbackState();
    notify("cases");
    await refreshCaseData();
  } catch (err) {
    state.apiConnected = false;
    state.apiHealth = "offline";
    state.apiError = err.message;
    notify("all");
  }
}

export async function selectCase(caseObj) {
  state.activeCase = caseObj ? { ...caseObj } : null;
  state.assistantResult = null;
  state.findingExplanation = null;
  state.vaultStatusMsg = "";
  state.graphSelectedItem = null;
  state.timelinePage = 1;
  state.graphPage = 1;
  state.timelineExpandedIds = new Set();
  persistFallbackState();
  notify("activeCase");
  await refreshCaseData();
  if (caseObj) {
    showToast(`Scoped workspace to Case #${caseObj.id}: ${caseObj.name}`, "ok");
  }
}

export async function clearActiveCase() {
  await selectCase(null);
  showToast("Cleared active case filter — showing global workspace.", "info");
}

export async function createCase(name, description = "") {
  const cleanName = (name || "").trim();
  if (!cleanName) throw new Error("Investigation title is required.");

  if (state.apiConnected) {
    const created = await api.createInvestigation(cleanName, description.trim());
    state.cases = [created, ...state.cases];
    await selectCase(created);
    showToast(`Created Case #${created.id}: ${created.name}`, "ok");
    return created;
  }

  // Local fallback when API is offline
  const nextId = state.cases.reduce((max, c) => Math.max(max, Number(c.id || 0)), 0) + 1;
  const created = {
    id: nextId,
    name: cleanName,
    description: description.trim(),
    created_at: new Date().toISOString(),
  };
  state.cases = [created, ...state.cases];
  await selectCase(created);
  showToast(`Created local Case #${created.id}: ${created.name} (LOCAL MODE)`, "warn");
  return created;
}

export async function bootstrapWorkspace() {
  await checkApiHealth(true);
  await Promise.all([loadCases(), loadOllamaStatus()]);
}
