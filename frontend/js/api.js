/* ECHOLOCK v2 — Backend API Client (Zero Backend Modifications) */

const DEFAULT_API_CANDIDATES = [
  "http://127.0.0.1:8000/api",
  "http://127.0.0.1:8001/api",
  "http://127.0.0.1:8010/api",
];

let apiBase = DEFAULT_API_CANDIDATES[0];

export function getApiBase() {
  return apiBase;
}

export async function readJsonSafe(resp) {
  const txt = await resp.text();
  try {
    return JSON.parse(txt);
  } catch {
    return { detail: txt || resp.statusText };
  }
}

export async function isEchoLockApi(baseUrl, timeoutMs = 1500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(`${baseUrl}/health`, { signal: ctrl.signal });
    if (!res.ok) return false;
    const data = await res.json();
    return Boolean(data && data.status === "ok" && data.mode === "offline_local_first");
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

export async function resolveApiBase() {
  const paramApi = new URLSearchParams(window.location.search).get("api");
  if (paramApi) {
    apiBase = paramApi.replace(/\/+$/, "");
    return await isEchoLockApi(apiBase, 4000);
  }
  if (window.location.origin && window.location.origin.startsWith("http")) {
    const sameOriginApi = `${window.location.origin.replace(/\/+$/, "")}/api`;
    if (await isEchoLockApi(sameOriginApi, 3500)) {
      apiBase = sameOriginApi;
      return true;
    }
  }
  for (const candidate of DEFAULT_API_CANDIDATES) {
    if (await isEchoLockApi(candidate, 1200)) {
      apiBase = candidate;
      return true;
    }
  }
  return false;
}

export async function fetchJson(path, options = undefined) {
  const url = path.startsWith("http") ? path : `${apiBase}${path}`;
  const res = await fetch(url, options);
  const data = await readJsonSafe(res);
  if (!res.ok) {
    throw new Error(data.detail || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  // Health & Assistant Status
  health: () => fetchJson("/health"),
  assistantStatus: (model = "") => {
    const qs = model ? `?model=${encodeURIComponent(model)}` : "";
    return fetchJson(`/assistant/status${qs}`);
  },

  // Investigations
  listInvestigations: () => fetchJson("/investigations"),
  createInvestigation: (name, description = "") =>
    fetchJson("/investigations", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, description }),
    }),

  // Evidence Vault
  listEvidence: (invId) => fetchJson(`/investigations/${invId}/evidence`),
  uploadEvidence: async (invId, file) => {
    const fd = new FormData();
    fd.append("file", file);
    const res = await fetch(`${apiBase}/investigations/${invId}/evidence`, {
      method: "POST",
      body: fd,
    });
    const data = await readJsonSafe(res);
    if (!res.ok) {
      throw new Error(data.detail || `Upload failed (HTTP ${res.status})`);
    }
    return data;
  },
  verifyEvidence: (evId) =>
    fetchJson(`/evidence/${evId}/verify`, { method: "POST" }),
  processEvidence: (evId, { reprocess = false, embed = true, sourceTz = "" } = {}) => {
    const qs = new URLSearchParams();
    if (reprocess) qs.set("reprocess", "true");
    if (!embed) qs.set("embed", "false");
    if (sourceTz) qs.set("source_tz", sourceTz);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return fetchJson(`/evidence/${evId}/process${suffix}`, { method: "POST" });
  },
  deleteEvidence: (evId) =>
    fetchJson(`/evidence/${evId}`, { method: "DELETE" }),

  // Timeline & Documents
  getTimeline: (invId) => fetchJson(`/investigations/${invId}/timeline`),
  getDocuments: (invId) => fetchJson(`/investigations/${invId}/documents`),
  getContext: (invId, itemType, itemId, windowSize = 2) =>
    fetchJson(`/investigations/${invId}/context/${itemType}/${itemId}?window=${windowSize}`),

  // Findings & MITRE Rules
  listRules: () => fetchJson("/rules"),
  listFindings: (invId) => fetchJson(`/investigations/${invId}/findings`),
  reviewFinding: (findingId, status, analystNote = "") =>
    fetchJson(`/findings/${findingId}/review`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ status, analyst_note: analystNote }),
    }),
  explainFinding: (findingId, { useLlm = true, model = "" } = {}) => {
    const qs = new URLSearchParams({ use_llm: String(useLlm) });
    if (model) qs.set("model", model);
    return fetchJson(`/findings/${findingId}/explain?${qs.toString()}`, { method: "POST" });
  },

  // Co-occurrence Graph
  getGraph: (invId) => fetchJson(`/investigations/${invId}/graph`),

  // Hybrid RAG Assistant
  askAssistant: (invId, { query, topK = 6, useLlm = true, model = null }) =>
    fetchJson(`/investigations/${invId}/assistant/ask`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query, top_k: topK, use_llm: useLlm, model }),
    }),
  getCaseSummary: (invId, { useLlm = true, model = "" } = {}) => {
    const qs = new URLSearchParams({ use_llm: String(useLlm) });
    if (model) qs.set("model", model);
    return fetchJson(`/investigations/${invId}/assistant/summary?${qs.toString()}`, {
      method: "POST",
    });
  },

  // Audit Chain
  listAudit: () => fetchJson("/audit"),
  verifyAudit: () => fetchJson("/audit/verify"),

  // Exports
  exportUrl: (invId, path) => `${apiBase}/investigations/${invId}/${path}`,
};
