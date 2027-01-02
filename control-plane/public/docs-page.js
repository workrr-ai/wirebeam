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
  document.querySelectorAll("[data-hosted-ava]").forEach((el) => el.classList.remove("hidden"));
}

function sendHostedPageview() {
  if (!HOSTED_WIREBEAM_HOSTS.has(location.hostname)) return;
  try {
    const params = new URLSearchParams(location.search);
    const payload = JSON.stringify({
      path: location.pathname || "/docs",
      referrer: document.referrer || "",
      utm_source: params.get("utm_source") || "",
      ref: params.get("ref") || "",
    });
    if (navigator.sendBeacon) {
      navigator.sendBeacon("/v1/telemetry/pageview", new Blob([payload], { type: "application/json" }));
    } else {
      fetch("/v1/telemetry/pageview", {
        method: "POST",
        keepalive: true,
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: payload,
      }).catch(() => {});
    }
  } catch {
    // Non-fatal analytics beacon.
  }
}

window.addEventListener("hashchange", handleHash);
handleHash();
initHostedWorkrrAgent();
sendHostedPageview();
