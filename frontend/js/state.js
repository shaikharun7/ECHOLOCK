/* ECHOLOCK | Evidence Intelligence — Client State Store & LocalStorage Persistence */

const STORAGE_KEY = "echolock_workspace_state_v1";

function loadPersisted() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

const persisted = loadPersisted();

export const state = {
  apiHealth: "checking", // checking | online | local | offline
  apiConnected: false,
  apiError: "",
  activePage: "overview",

  // Core workspace collections
  cases: Array.isArray(persisted.cases) ? persisted.cases : [],
  activeCase: persisted.activeCase || null, // { id, name, description, created_at } | null
  caseMetrics: {}, // { [invId]: { evidenceCount, eventCount, findingCount, confirmedCount, openCount } }

  evidence: Array.isArray(persisted.evidence) ? persisted.evidence : [],
  timeline: [],
  documents: [],
  findings: Array.isArray(persisted.findings) ? persisted.findings : [],
  rules: [],
  graph: { node_count: 0, edge_count: 0, nodes: [], edges: [] },
  audit: [],
  auditVerify: { valid: true, total_entries: 0, broken_at_id: null },

  ollama: {
    checked: false,
    available: false,
    model_ready: false,
    url: "",
    default_model: "",
    active_model: "",
    installed_models: [],
    error: null,
  },
  selectedModel: "",
  useLlm: true,
  topK: 6,

  // View filters & UI state
  casesFilter: "",

  vaultStatusMsg: "",
  vaultStatusTone: "info",
  vaultFilter: "",
  vaultStatusFilter: "all",
  vaultSourceTz: "",
  vaultEmbed: true,

  timelineTab: "events",
  timelineFilter: "",
  timelineSourceFilter: "",
  timelineUtcFilter: "all",
  timelineExpandedIds: new Set(),
  timelinePage: 1,

  findingsFilter: "",
  findingsSeverity: "all",
  findingsStatus: "all",
  findingExplanation: null,

  graphFilter: "",
  graphViewMode: "graph",
  graphLayoutMode: "structure",
  graphHubLimit: 100,
  graphSelectedItem: null,
  graphPage: 1,

  assistantBusy: false,
  assistantLoadingLabel: "",
  assistantQuery: "",
  assistantResult: null,

  auditFilter: "",
};

export function persistFallbackState() {
  try {
    localStorage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        activeCase: state.activeCase,
        cases: state.cases,
        evidence: state.apiConnected ? [] : state.evidence,
        findings: state.apiConnected ? [] : state.findings,
      })
    );
  } catch {
    // Ignore storage quota errors in restricted environments
  }
}

const listeners = new Set();

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function notify(scope = "all") {
  for (const fn of listeners) {
    try {
      fn(state, scope);
    } catch (err) {
      console.error("State subscriber error:", err);
    }
  }
}

export function getActiveCase() {
  if (!state.activeCase) return null;
  const match = state.cases.find((c) => String(c.id) === String(state.activeCase.id));
  return match || state.activeCase;
}

export function getTimelineSpan() {
  const valid = state.timeline.map((t) => t.timestamp_utc).filter(Boolean);
  if (!valid.length) return "";
  return `${valid[0].slice(0, 19)}Z → ${valid[valid.length - 1].slice(0, 19)}Z`;
}
