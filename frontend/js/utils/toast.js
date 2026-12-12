/* ECHOLOCK | Evidence Intelligence — Global Toast (#toast) & Modal Helpers */

import { esc, icon } from "./format.js";

let toastTimer = null;

export function showToast(message, type = "info") {
  const el = document.getElementById("toast");
  if (!el) return;
  if (toastTimer) clearTimeout(toastTimer);

  el.className = `toast show ${type}`;
  el.innerHTML = `
    <span>${esc(message)}</span>
    <button type="button" class="btn ghost btn-xs" id="toastDismissBtn" aria-label="Dismiss notification">${icon("close", 13)}</button>
  `;
  el.querySelector("#toastDismissBtn")?.addEventListener("click", () => {
    el.classList.remove("show");
  });
  toastTimer = setTimeout(() => {
    el.classList.remove("show");
  }, 4500);
}

export function openModal({ title, bodyHtml, footerHtml = "", onMount = null }) {
  const backdrop = document.getElementById("modalBackdrop");
  const panel = document.getElementById("modalPanel");
  if (!backdrop || !panel) return;
  panel.innerHTML = `
    <div class="overlay-head">
      <h3 class="overlay-title">${esc(title)}</h3>
      <button type="button" class="btn ghost btn-xs" id="modalCloseBtn" aria-label="Close modal">${icon("close", 15)}</button>
    </div>
    <div class="overlay-body">${bodyHtml}</div>
    ${footerHtml ? `<div class="overlay-foot">${footerHtml}</div>` : ""}
  `;
  backdrop.classList.add("open");
  panel.querySelector("#modalCloseBtn")?.addEventListener("click", closeModal);
  if (typeof onMount === "function") onMount(panel);
}

export function closeModal() {
  document.getElementById("modalBackdrop")?.classList.remove("open");
}

export function openConfirmModal({ title, message, confirmLabel = "Confirm", danger = false, onConfirm }) {
  openModal({
    title,
    bodyHtml: `<p style="margin:0; color:var(--text-secondary); line-height:1.55;">${esc(message)}</p>`,
    footerHtml: `
      <button type="button" class="btn secondary btn-sm" id="confirmCancelBtn">Cancel</button>
      <button type="button" class="btn ${danger ? "danger" : "primary"} btn-sm" id="confirmOkBtn">${esc(confirmLabel)}</button>
    `,
    onMount: (panel) => {
      panel.querySelector("#confirmCancelBtn")?.addEventListener("click", closeModal);
      panel.querySelector("#confirmOkBtn")?.addEventListener("click", async () => {
        closeModal();
        await onConfirm();
      });
    },
  });
}
