/* ECHOLOCK | Evidence Intelligence — SPA Router, API Health Monitor & Workspace Bootstrap */

import {
  bootstrapWorkspace,
  checkApiHealth,
  clearActiveCase,
  navigateTo,
  PAGE_TITLES,
} from "./js/actions.js";
import { api } from "./js/api.js";
import { closeDrawer, openCreateCaseModal } from "./js/components/drawer.js";
import { renderAssistantView } from "./js/components/views/assistantView.js";
import { renderCasesView } from "./js/components/views/casesView.js";
import { renderFindingsView } from "./js/components/views/findingsView.js";
import { destroyGraphController, renderGraphView } from "./js/components/views/graphView.js";
import { renderOverviewView } from "./js/components/views/overviewView.js";
import { renderTimelineView } from "./js/components/views/timelineView.js";
import { renderVaultView } from "./js/components/views/vaultView.js";
import { getActiveCase, state, subscribe } from "./js/state.js";
import { esc } from "./js/utils/format.js";
import { closeModal } from "./js/utils/toast.js";

const PAGE_RENDERERS = {
  overview: renderOverviewView,
  cases: renderCasesView,
  evidence: renderVaultView,
  timeline: renderTimelineView,
  findings: renderFindingsView,
  graph: renderGraphView,
  assistant: renderAssistantView,
};

function updateHeaderAndSidebar() {
  // 1. Active nav button + #pageTitle
  document.querySelectorAll("button.nav[data-page]").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-page") === state.activePage);
  });

  const titleEl = document.getElementById("pageTitle");
  if (titleEl) {
    titleEl.textContent = PAGE_TITLES[state.activePage] || "Investigation overview";
  }

  // 2. #activeCaseBadge.case-pill (hidden by default unless an investigation is selected)
  const badgeEl = document.getElementById("activeCaseBadge");
  const exportWrap = document.getElementById("exportActions");
  const activeCase = getActiveCase();

  if (badgeEl) {
    if (activeCase) {
      badgeEl.hidden = false;
      badgeEl.innerHTML = `
        <span>Case #${activeCase.id} · ${esc(activeCase.name)}</span>
        <button type="button" class="case-pill-clear" id="clearActiveCaseBtn" title="Switch back to global workspace" aria-label="Clear active investigation">×</button>
      `;
      badgeEl.querySelector("#clearActiveCaseBtn")?.addEventListener("click", clearActiveCase);
    } else {
      badgeEl.hidden = true;
      badgeEl.innerHTML = "";
    }
  }

  if (exportWrap) {
    exportWrap.hidden = !(activeCase && state.apiConnected);
  }

  // 3. #apiStatus.secure + #nodeDot + #nodeLabel
  const apiStatusEl = document.getElementById("apiStatus");
  const nodeDotEl = document.getElementById("nodeDot");
  const nodeLabelEl = document.getElementById("nodeLabel");

  if (apiStatusEl) {
    if (state.apiHealth === "online") {
      apiStatusEl.className = "secure online";
      apiStatusEl.innerHTML = `<span class="hw-led online"></span><span>API ONLINE</span>`;
    } else if (state.apiHealth === "local") {
      apiStatusEl.className = "secure local";
      apiStatusEl.innerHTML = `<span class="hw-led local"></span><span>LOCAL MODE</span>`;
    } else if (state.apiHealth === "offline") {
      apiStatusEl.className = "secure offline";
      apiStatusEl.innerHTML = `<span class="hw-led offline"></span><span>API OFFLINE</span>`;
    } else {
      apiStatusEl.className = "secure";
      apiStatusEl.innerHTML = `<span class="hw-led"></span><span>CHECKING API</span>`;
    }
  }

  if (nodeDotEl) {
    nodeDotEl.className = `status-dot ${state.apiHealth === "online" ? "online" : state.apiHealth === "offline" ? "offline" : "local"}`;
  }
  if (nodeLabelEl) {
    nodeLabelEl.textContent = "LOCAL ANALYSIS NODE";
  }
}

function renderActivePage() {
  const outlet = document.getElementById("content");
  if (!outlet) return;
  if (state.activePage !== "graph") {
    destroyGraphController();
  }
  const renderFn = PAGE_RENDERERS[state.activePage] || renderOverviewView;
  renderFn(outlet);
}

function renderApp(_state, scope) {
  updateHeaderAndSidebar();

  if (scope === "health") {
    return;
  }
  if (scope === "ollama" && state.activePage !== "assistant") {
    return;
  }
  if (scope === "ollama" && document.activeElement?.id === "ragQueryInput") {
    return;
  }
  renderActivePage();
}

function bindShellEvents() {
  document.querySelectorAll("button.nav[data-page]").forEach((btn) => {
    btn.addEventListener("click", () => {
      navigateTo(btn.getAttribute("data-page"));
    });
  });

  document.getElementById("newCase")?.addEventListener("click", () => {
    openCreateCaseModal();
  });

  document.getElementById("headerExportCsv")?.addEventListener("click", () => {
    const active = getActiveCase();
    if (active && state.apiConnected) {
      window.open(api.exportUrl(active.id, "export/events.csv"), "_blank");
    }
  });

  document.getElementById("headerExportPdf")?.addEventListener("click", () => {
    const active = getActiveCase();
    if (active && state.apiConnected) {
      window.open(api.exportUrl(active.id, "report.pdf"), "_blank");
    }
  });

  document.getElementById("mobileMenuBtn")?.addEventListener("click", () => {
    document.getElementById("sidebar")?.classList.toggle("open");
    document.getElementById("sidebarBackdrop")?.classList.toggle("open");
  });

  document.getElementById("sidebarBackdrop")?.addEventListener("click", () => {
    document.getElementById("sidebar")?.classList.remove("open");
    document.getElementById("sidebarBackdrop")?.classList.remove("open");
  });

  document.getElementById("drawerBackdrop")?.addEventListener("click", (e) => {
    if (e.target.id === "drawerBackdrop") closeDrawer();
  });

  document.getElementById("modalBackdrop")?.addEventListener("click", (e) => {
    if (e.target.id === "modalBackdrop") closeModal();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeDrawer();
      closeModal();
      document.getElementById("sidebar")?.classList.remove("open");
      document.getElementById("sidebarBackdrop")?.classList.remove("open");
    }
  });
}

subscribe((s, scope) => renderApp(s, scope));
bindShellEvents();
renderApp(state, "all");
bootstrapWorkspace();

// Periodic non-intrusive API health polling (every 20s)
setInterval(() => {
  checkApiHealth(false);
}, 20000);
