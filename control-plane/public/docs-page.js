import { jumpToDocSection, renderDocsHub } from "./docs-content.js";

const root = document.querySelector("#docs-hub-root");
const toast = document.querySelector("#toast");

function showToast(msg) {
  if (!toast) return;
  toast.textContent = msg;
  toast.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => toast.classList.add("hidden"), 2600);
}

async function copyText(text, label = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label}: ${text.length > 60 ? `${text.slice(0, 60)}…` : text}`);
  } catch {
    showToast("Could not copy to clipboard");
  }
}

renderDocsHub(root, {
  isInApp: false,
  network: null,
  onCopy: copyText,
});

function handleHash() {
  const hash = location.hash.replace(/^#/, "");
  if (hash) {
    requestAnimationFrame(() => jumpToDocSection(root, hash));
  }
}

const HOSTED_WIREBEAM_HOSTS = new Set(["wirebeam.io", "www.wirebeam.io", "app.wirebeam.io", "dev.wirebeam.io"]);

function initHostedWorkrrAgent() {
  if (!HOSTED_WIREBEAM_HOSTS.has(location.hostname)) return;
  // Reveal direct-link Ask Ava triggers without injecting unpinned third-party JS (no CORS/SRI on embed.js).
  document.querySelectorAll("[data-hosted-ava]").forEach((el) => el.classList.remove("hidden"));
}

window.addEventListener("hashchange", handleHash);
handleHash();
initHostedWorkrrAgent();
