import { jumpToDocSection, renderDocsHub } from "./docs-content.js";

const state = {
  authenticated: false,
  user: null,
  timezone: localStorage.getItem("wb_timezone") || "local",
  onboardingCompleted: false,
  onboardingGoals: [],
  subscriptionTier: "free",
  edition: "hosted",
  features: { billing: true, ai_rules: false, unlimited_devices: false },
  networks: [],
  activeNetworkId: localStorage.getItem("wb_network_id") || "",
  activeTab: "devices",
  draftRules: [],
  nodes: [],
  nodesNetworkId: "",
  extraTags: new Set(),
  selectedNodeIds: new Set(),
  deviceFilter: "all",
  deviceSearch: "",
  showAddDevice: false,
  lastReport: null,
  auditSearch: "",
  ws: null,
  wsTimer: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => [...document.querySelectorAll(sel)];

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

function safeHttpUrl(raw) {
  if (typeof raw !== "string" || !raw.trim()) return "";
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "https:") return parsed.toString();
    if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
      return parsed.toString();
    }
    return "";
  } catch {
    return "";
  }
}

function getBrowserTimeZone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

function resolveEffectiveTimeZone(pref) {
  const raw = pref ?? state.timezone ?? "local";
  const tz = !raw || raw === "local" ? getBrowserTimeZone() : raw;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: tz });
    return tz;
  } catch {
    return "UTC";
  }
}

function fmtUtcIso(ms) {
  if (ms === null || ms === undefined || ms === "") return "";
  try {
    return new Date(ms).toISOString();
  } catch {
    return "";
  }
}

function fmtDateTime(ms, pref) {
  if (ms === null || ms === undefined || ms === "") return "—";
  const tz = resolveEffectiveTimeZone(pref);
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz,
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZoneName: "short",
    }).format(new Date(ms));
  } catch {
    return new Date(ms).toLocaleString();
  }
}

function fmtDate(ms, opts, pref) {
  if (ms === null || ms === undefined || ms === "") return "—";
  const tz = resolveEffectiveTimeZone(pref);
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz,
      ...(opts || { year: "numeric", month: "short", day: "numeric" }),
    }).format(new Date(ms));
  } catch {
    return new Date(ms).toLocaleDateString();
  }
}

function fmtTime(ms, pref) {
  if (ms === null || ms === undefined || ms === "") return "—";
  const tz = resolveEffectiveTimeZone(pref);
  try {
    return new Intl.DateTimeFormat(undefined, {
      timeZone: tz,
      hour: "numeric",
      minute: "2-digit",
      second: "2-digit",
      timeZoneName: "short",
    }).format(new Date(ms));
  } catch {
    return new Date(ms).toLocaleTimeString();
  }
}

function fmtBytes(bytes) {
  const n = Math.max(0, Number(bytes || 0));
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(n >= 10 * 1024 ** 3 ? 0 : 1)} GB`;
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(n >= 100 * 1024 ** 2 ? 0 : 1)} MB`;
  if (n >= 1024) return `${Math.round(n / 1024)} KB`;
  return `${Math.round(n)} B`;
}

function fmtRelative(ts) {
  const n = Number(ts || 0);
  if (!n) return "never";
  const diffSec = Math.max(0, Math.floor((Date.now() - n) / 1000));
  if (diffSec < 45) return "just now";
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

function meterSeverityClass(pct) {
  if (pct >= 90) return "danger";
  if (pct >= 75) return "warn";
  return "";
}

function applyRelayMeter(usedBytes, quotaBytes, pctInput) {
  const used = Math.max(0, Number(usedBytes || 0));
  const quota = Math.max(1, Number(quotaBytes || 1));
  const pct = typeof pctInput === "number" ? pctInput : Math.min(100, Math.round((used / quota) * 1000) / 10);
  const sev = meterSeverityClass(pct);

  // Optional sidebar meter elements injected by the hosted Pro plugin (/pro/client.js) into #pro-sidebar-meter-slot.
  const sVal = $("#sidebar-meter-val");
  const sPct = $("#sidebar-meter-pct");
  const sBar = $("#sidebar-meter-bar");
  const sFill = $("#sidebar-meter-bar-fill");
  if (sVal) sVal.textContent = `${fmtBytes(used)} / ${fmtBytes(quota)}`;
  if (sPct) sPct.textContent = `${pct}%`;
  if (sBar) sBar.className = `bar ${sev}`.trim();
  if (sFill) sFill.style.width = `${Math.min(100, Math.max(pct, used > 0 ? 2 : 0))}%`;

  const kpiRelay = $("#kpi-relay");
  const kpiRelaySub = $("#kpi-relay-sub");
  if (kpiRelay) kpiRelay.textContent = fmtBytes(used);
  if (kpiRelaySub) kpiRelaySub.textContent = `of ${fmtBytes(quota)} (${pct}%) · P2P unlimited`;
}

async function copyText(text, label = "Copied") {
  try {
    await navigator.clipboard.writeText(text);
    showToast(`${label}: ${text}`);
  } catch {
    showToast("Could not copy to clipboard");
  }
}

function showToast(msg) {
  const el = $("#toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 3200);
}

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { credentials: "same-origin", ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function activeNetwork() {
  return state.networks.find((n) => n.id === state.activeNetworkId) || state.networks[0] || null;
}

const IS_APP_HOST = location.hostname === "app.wirebeam.io" || location.hostname === "dev.wirebeam.io";
const IS_MARKETING_HOST = location.hostname === "wirebeam.io" || location.hostname === "www.wirebeam.io";
const IS_HOSTED_WIREBEAM = IS_APP_HOST || IS_MARKETING_HOST;

function initHostedWorkrrAgent() {
  if (!IS_HOSTED_WIREBEAM) return;
  document.querySelectorAll("[data-hosted-ava]").forEach((el) => el.classList.remove("hidden"));
}

function sendHostedPageview() {
  if (!IS_HOSTED_WIREBEAM) return;
  try {
    const params = new URLSearchParams(location.search);
    const payload = JSON.stringify({
      path: location.pathname || "/",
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

function showLanding() {
  if (!IS_MARKETING_HOST) {
    $("#landing-view").classList.add("hidden");
    $("#app-view").classList.add("hidden");
    resetAuthModal();
    if (!$("#auth-modal").open) $("#auth-modal").showModal();
    return;
  }
  $("#landing-view").classList.remove("hidden");
  $("#app-view").classList.add("hidden");
}

const __wbProHooks = {
  tabTitles: [],
  onTabActivate: [],
  onNetworkChange: [],
  onSettingsLoad: [],
  onTunnelCreated: [],
};

function loadProPluginOnce() {
  if (window.__WB_PRO_SCRIPT_REQUESTED__ || !state.features?.billing) return;
  window.__WB_PRO_SCRIPT_REQUESTED__ = true;
  const s = document.createElement("script");
  s.src = "/pro/client.js";
  s.defer = true;
  s.onerror = () => {
    // Self-hosted core returns 404 for /pro/client.js — ignore cleanly.
  };
  document.head.appendChild(s);
}

function showDashboard() {
  $("#landing-view").classList.add("hidden");
  $("#app-view").classList.remove("hidden");
  loadProPluginOnce();
}

function parseSafeNextUrl(raw) {
  if (!raw || typeof raw !== "string") return null;
  try {
    const target = new URL(raw, window.location.origin);
    if (target.origin !== window.location.origin) return null;
    if (!target.pathname.startsWith("/oauth/") && !target.pathname.startsWith("/v1/tunnels/auth")) {
      return null;
    }
    return target.toString();
  } catch {
    return null;
  }
}

async function bootstrap() {
  try { localStorage.removeItem("wb_token"); } catch {}

  const hashParams = new URLSearchParams(location.hash.startsWith("#") ? location.hash.slice(1) : "");
  const params = new URLSearchParams(location.search);

  if (IS_MARKETING_HOST) {
    if (hashParams.has("token") || params.has("token")) {
      params.delete("token");
      const qs = params.toString();
      history.replaceState(null, "", location.pathname + (qs ? `?${qs}` : ""));
    }
    showLanding();
    return;
  }

  const nextParam = parseSafeNextUrl(params.get("next"));
  if (nextParam) {
    try { sessionStorage.setItem("wb_next", nextParam); } catch {}
  }

  // Strip any legacy token query/hash parameters without accepting them; auth uses HttpOnly wb_session cookies.
  let shouldReplaceUrl = false;
  if (params.has("token")) {
    params.delete("token");
    shouldReplaceUrl = true;
  }
  if (hashParams.has("token")) {
    shouldReplaceUrl = true;
  }

  const view = params.get("view");
  const docSection = params.get("doc");
  const billingState = params.get("billing");
  if (billingState === "success") showToast("Wirebeam Pro is active.");
  if (billingState === "cancelled") showToast("Checkout cancelled.");
  const aiTopupState = params.get("ai_topup");
  if (aiTopupState === "success") showToast("Wirebeam AI credits added to your wallet.");
  if (aiTopupState === "canceled") showToast("AI credit top-up canceled.");
  if (billingState || aiTopupState) {
    params.delete("billing");
    params.delete("ai_topup");
    shouldReplaceUrl = true;
  }
  if (shouldReplaceUrl) {
    const qs = params.toString();
    const keepHash = !hashParams.has("token") ? location.hash : "";
    history.replaceState(null, "", location.pathname + (qs ? `?${qs}` : "") + keepHash);
  }

  try {
    const me = await api("/v1/me");
    state.authenticated = true;
    let pendingNext = null;
    try { pendingNext = parseSafeNextUrl(sessionStorage.getItem("wb_next")); } catch {}
    pendingNext = pendingNext || parseSafeNextUrl(params.get("next"));
    if (pendingNext) {
      try { sessionStorage.removeItem("wb_next"); } catch {}
      location.replace(pendingNext);
      return;
    }
    state.user = me.user;
    state.timezone = me.user?.timezone || "local";
    state.onboardingCompleted = Boolean(me.user?.onboarding_completed);
    state.onboardingGoals = Array.isArray(me.user?.onboarding_goals) ? me.user.onboarding_goals : [];
    state.subscriptionTier = me.subscription?.tier || "free";
    localStorage.setItem("wb_timezone", state.timezone);
    state.edition = me.edition || "hosted";
    state.features = me.features || { billing: state.edition === "hosted", ai_rules: false, unlimited_devices: state.edition === "selfhosted" };
    $("#user-email").textContent = me.user.email || (me.user.username ? `@${me.user.username}` : me.user.id);

    const billingNav = $(`[data-tab="billing"]`);
    if (billingNav) billingNav.classList.toggle("hidden", !state.features.billing);

    if (!state.features.billing) {
      $("#plan-badge").textContent = "Self-Hosted";
      $("#plan-badge").className = "badge ok";
    } else {
      const tierLabels = { free: "Free", paid: "Pro", fleet: "Fleet Ops", enterprise: "Enterprise" };
      const label = tierLabels[state.subscriptionTier] || "Free";
      $("#plan-badge").textContent = label;
      $("#plan-badge").className = label === "Free" ? "badge" : "badge accent";
    }

    const nets = await api("/v1/networks");
    state.networks = nets.networks || [];
    if (state.networks.length === 0) {
      const created = await api("/v1/networks", { method: "POST", body: JSON.stringify({ name: "personal" }) });
      state.networks = [created.network];
    }
    if (!state.networks.some((n) => n.id === state.activeNetworkId)) {
      state.activeNetworkId = state.networks[0].id;
      localStorage.setItem("wb_network_id", state.activeNetworkId);
    }
    renderNetworkSelect();
    showDashboard();
    connectNetworkStream(state.activeNetworkId);
    const isProView = view === "billing" || view === "reports" || view === "ai" || view === "apps" || view === "fleet";
    if (isProView && state.features.billing) {
      state.pendingProTab = view;
    }
    const initialTab =
      view === "rules" ||
      view === "egress" ||
      view === "tunnels" ||
      view === "dns" ||
      view === "keys" ||
      view === "team" ||
      view === "settings" ||
      view === "docs"
        ? view
        : "devices";
    switchTab(initialTab);
    if (initialTab === "docs" && docSection) {
      requestAnimationFrame(() => jumpToDocSection($("#docs-hub-root"), docSection));
    }
    const activeNet = activeNetwork();
    if (
      !state.onboardingCompleted &&
      state.networks.length <= 1 &&
      activeNet &&
      activeNet.role !== "member" &&
      billingState !== "success" &&
      !docSection
    ) {
      openOnboardingWizard(1);
    }
  } catch {
    state.authenticated = false;
    try { localStorage.removeItem("wb_token"); } catch {}
    showLanding();
    let savedNext = null;
    try { savedNext = parseSafeNextUrl(sessionStorage.getItem("wb_next")); } catch {}
    if (savedNext && $("#auth-modal") && !$("#auth-modal").open) {
      $("#auth-modal").showModal();
    }
  }
}

function renderNetworkSelect() {
  const net = activeNetwork();
  const activeName = $("#network-active-name");
  if (activeName) activeName.textContent = net ? net.name : "No network";
  const navBtn = $("#network-nav-btn");
  if (navBtn) navBtn.title = net ? `${net.name} (*.${net.dns_suffix})` : "";
  const switchModal = $("#switch-network-modal");
  if (switchModal?.open) {
    renderSwitchNetworkList($("#switch-network-search")?.value || "");
  }
}

function renderSwitchNetworkList(filter = "") {
  const list = $("#switch-network-list");
  if (!list) return;
  const search = $("#switch-network-search");
  if (search) search.classList.toggle("hidden", state.networks.length <= 4);
  const q = filter.trim().toLowerCase();
  const matches = q
    ? state.networks.filter(
        (n) =>
          (n.name || "").toLowerCase().includes(q) ||
          (n.dns_suffix || "").toLowerCase().includes(q),
      )
    : state.networks;
  if (matches.length === 0) {
    list.innerHTML = `<div class="muted" style="padding:12px 2px;text-align:center;">No networks match "${esc(filter.trim())}".</div>`;
    return;
  }
  list.innerHTML = matches
    .map((n) => {
      const isActive = n.id === state.activeNetworkId;
      const details = [`*.${n.dns_suffix}`, n.cidr_prefix].filter(Boolean).join(" · ");
      const roleBadge = n.role ? `<span class="badge">${esc(n.role)}</span>` : "";
      const checkIcon = isActive
        ? `<svg class="net-switch-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>`
        : "";
      const renameBtn =
        n.role !== "member"
          ? `<button type="button" class="net-switch-rename-btn" data-rename-network="${esc(n.id)}" aria-label="Rename ${esc(n.name)}" title="Rename network">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z"/></svg>
        </button>`
          : "";
      return `<div class="net-switch-row">
        <button type="button" class="net-switch-item${isActive ? " active" : ""}" role="option" aria-selected="${isActive}" data-network-id="${esc(n.id)}">
          <span class="net-switch-meta">
            <span class="net-switch-name truncate">${esc(n.name)}</span>
            <span class="net-switch-detail truncate">${esc(details)}</span>
          </span>
          <span class="net-switch-right">${roleBadge}${checkIcon}</span>
        </button>
        ${renameBtn}
      </div>`;
    })
    .join("");
}

function openSwitchNetworkModal() {
  const modal = $("#switch-network-modal");
  if (!modal) return;
  const search = $("#switch-network-search");
  if (search) search.value = "";
  renderSwitchNetworkList("");
  modal.showModal();
  if (state.networks.length > 4 && search) search.focus();
}

function openNewNetworkModal() {
  const form = $("#new-network-form");
  form?.reset();
  const modal = $("#network-modal");
  if (!modal) return;
  modal.showModal();
  $("#net-name")?.focus();
}

function slugifyNetworkName(name) {
  return (
    String(name || "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 24) || "mesh"
  );
}

function updateRenameDnsPreview() {
  const networkId = $("#rename-net-id")?.value || "";
  const target = state.networks.find((n) => n.id === networkId);
  const preview = $("#rename-net-dns-preview");
  if (!target || !preview) return;
  const { root } = splitDnsSuffix(target.dns_suffix);
  const slug = slugifyNetworkName($("#rename-net-name")?.value || target.name);
  preview.textContent = `*.${slug}-${target.id.slice(-6)}${root}`;
}

function openRenameNetworkModal(networkId) {
  const target = state.networks.find((n) => n.id === networkId);
  if (!target) return;
  const modal = $("#rename-network-modal");
  const idInput = $("#rename-net-id");
  const nameInput = $("#rename-net-name");
  const dnsCheckbox = $("#rename-net-update-dns");
  if (!modal || !idInput || !nameInput) return;
  idInput.value = target.id;
  nameInput.value = target.name || "";
  if (dnsCheckbox) {
    const { root } = splitDnsSuffix(target.dns_suffix);
    const expectedDefault = `${slugifyNetworkName(target.name)}-${target.id.slice(-6)}${root}`.toLowerCase();
    dnsCheckbox.checked = String(target.dns_suffix || "").toLowerCase() === expectedDefault;
  }
  updateRenameDnsPreview();
  modal.showModal();
  nameInput.focus();
  nameInput.select();
}

function openMoveNodeModal(nodeId, nodeName) {
  const net = activeNetwork();
  if (!net) return;
  const targets = state.networks.filter((n) => n.id !== net.id && n.role !== "member");
  if (!targets.length) {
    showToast("Create or join another network as owner/admin first.");
    return;
  }
  const modal = $("#move-node-modal");
  const idInput = $("#move-node-id");
  const label = $("#move-node-label");
  const select = $("#move-node-target");
  if (!modal || !idInput || !select) return;
  idInput.value = nodeId;
  if (label) label.textContent = nodeName || "device";
  select.innerHTML = targets
    .map((n) => `<option value="${esc(n.id)}">${esc(n.name)} (*.${esc(n.dns_suffix)} · ${esc(n.cidr_prefix)})</option>`)
    .join("");
  modal.showModal();
}

function resetNetworkScopedState() {
  state.nodes = [];
  state.nodesNetworkId = "";
  state.extraTags.clear();
  state.selectedNodeIds.clear();
  refreshAllTagPickers();
}

function selectNetwork(networkId) {
  const modal = $("#switch-network-modal");
  const target = state.networks.find((n) => n.id === networkId);
  if (!target) return;
  if (networkId === state.activeNetworkId) {
    modal?.close();
    return;
  }
  state.activeNetworkId = networkId;
  localStorage.setItem("wb_network_id", state.activeNetworkId);
  resetNetworkScopedState();
  renderNetworkSelect();
  connectNetworkStream(state.activeNetworkId);
  for (const fn of __wbProHooks.onNetworkChange) {
    try { fn(target); } catch {}
  }
  modal?.close();
  switchTab($(".nav-item[data-tab].active")?.dataset.tab || "devices");
  showToast(`Switched to ${target.name}`);
}

function switchTab(tab) {
  state.activeTab = tab;
  $$(".nav-item[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $("#topbar-support-btn")?.classList.toggle("active", tab === "docs");
  $$(".tab-panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tab}`));
  const net = activeNetwork();
  const titles = {
    devices: ["Devices", net ? `Private DNS: *.${net.dns_suffix}` : ""],
    rules: ["Access Rules", "Decide which devices are allowed to talk to each other."],
    egress: ["Static Egress", "Deploy BYO-cloud Linux exit nodes and route specific CIDRs through fixed IPs."],
    tunnels: ["HTTPS Tunnels", "Cloudflare-edge HTTPS URLs for local web apps — private by default with optional public links."],
    dns: ["BeamDNS", "Configure your network's private DNS suffix and local name resolution."],
    keys: ["Setup Keys", "One-line install & join commands for servers and containers."],
    team: ["Team", "Manage who can access this network."],
    settings: ["Settings", "Alert notifications and display timezone."],
    docs: ["Support & Docs", "Interactive guides, CLI reference, networking, ACLs, self-hosting, and troubleshooting."],
  };
  for (const provider of __wbProHooks.tabTitles) {
    try { Object.assign(titles, provider(net) || {}); } catch {}
  }
  const [title, sub] = titles[tab] || ["Wirebeam", ""];
  $("#page-title").textContent = title;
  $("#page-subtitle").textContent = sub;

  const isMember = activeNetwork()?.role === "member";
  [
    "#open-rule-modal-btn",
    "#open-egress-deploy-btn",
    "#open-egress-route-btn",
    "#open-tunnel-form-btn",
    "#open-key-modal-btn",
    "#open-invite-modal-btn",
    "#default-policy-select",
    "#dns-settings-form button[type=\"submit\"]",
    "#settings-alerts-save-btn",
    "#settings-alerts-test-btn",
  ].forEach((sel) => {
    const el = $(sel);
    if (!el) return;
    if (el.tagName === "SELECT") {
      el.disabled = isMember;
    } else {
      el.classList.toggle("hidden", isMember);
    }
  });

  if (tab === "devices") {
    loadDevices();
    refreshFinishSetupChecklist();
  }
  if (tab === "rules") {
    loadRules();
    ensureNetworkNodesLoaded();
  }
  if (tab === "egress") loadEgress();
  if (tab === "tunnels") loadTunnels();
  if (tab === "dns") loadDns();
  if (tab === "keys") {
    loadKeys();
    ensureNetworkNodesLoaded();
  }
  if (tab === "team") loadTeam();
  if (tab === "settings") {
    if ($$(".settings-tab-btn[data-settings-tab].active").length !== 1) {
      switchSettingsSubTab("alerts");
    }
    loadSettings();
  }
  if (tab === "docs") {
    renderDocsHub($("#docs-hub-root"), {
      isInApp: true,
      network: activeNetwork(),
      onNavigateTab: switchTab,
      onCopy: copyText,
    });
  }
  for (const fn of __wbProHooks.onTabActivate) {
    try { fn(tab, net); } catch {}
  }
}

function disconnectNetworkStream() {
  if (state.wsTimer) {
    clearTimeout(state.wsTimer);
    state.wsTimer = null;
  }
  if (state.ws) {
    const old = state.ws;
    state.ws = null;
    old.onclose = null;
    try { old.close(1000, "switch"); } catch {}
  }
}

async function connectNetworkStream(networkId) {
  disconnectNetworkStream();
  if (!state.authenticated || !networkId) return;
  let ticket = "";
  try {
    const res = await api(`/v1/networks/${encodeURIComponent(networkId)}/stream-ticket`, { method: "POST" });
    ticket = res.ticket || "";
  } catch {
    return;
  }
  if (!ticket || state.activeNetworkId !== networkId) return;
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const url = `${proto}//${location.host}/v1/networks/${encodeURIComponent(networkId)}/stream?ticket=${encodeURIComponent(ticket)}`;
  const ws = new WebSocket(url);
  state.ws = ws;
  ws.addEventListener("message", (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === "dashboard.nodes" && Array.isArray(msg.payload?.nodes)) {
        renderDevices(msg.payload.nodes);
      }
    } catch {}
  });
  ws.addEventListener("close", () => {
    if (state.ws !== ws) return;
    state.ws = null;
    if (state.authenticated && state.activeNetworkId === networkId) {
      state.wsTimer = setTimeout(() => connectNetworkStream(networkId), 2000);
    }
  });
}

function renderDevices(nodes) {
  const net = activeNetwork();
  if (!net) return;
  state.nodes = nodes;
  state.nodesNetworkId = net.id;

  const onlineCount = nodes.filter((n) => n.online).length;
  const exitCount = nodes.filter((n) => n.is_exit_node).length;
  const pendingCount = nodes.filter((n) => !n.approved).length;
  const kpiOnline = $("#kpi-online");
  const kpiOnlineSub = $("#kpi-online-sub");
  const kpiExits = $("#kpi-exits");
  const kpiExitsSub = $("#kpi-exits-sub");
  if (kpiOnline) kpiOnline.textContent = `${onlineCount} / ${nodes.length}`;
  if (kpiOnlineSub) kpiOnlineSub.textContent = pendingCount ? `${pendingCount} pending approval` : `${nodes.length ? Math.round((onlineCount / nodes.length) * 100) : 0}% online`;
  if (kpiExits) kpiExits.textContent = String(exitCount);
  if (kpiExitsSub) kpiExitsSub.textContent = exitCount ? "Routing enabled" : "Optional internet routing";

  const onboarding = $("#devices-onboarding");
  const quickJoin = $("#quick-join-cmd");
  if (onboarding) {
    onboarding.classList.toggle("hidden", nodes.length > 0 && !state.showAddDevice);
  }
  if (quickJoin) {
    quickJoin.textContent = "wirebeam up";
  }

  const q = state.deviceSearch.trim().toLowerCase();
  const soonCutoff = Date.now() + 14 * 86_400_000;
  const filtered = nodes.filter((n) => {
    if (state.deviceFilter === "online" && !n.online) return false;
    if (state.deviceFilter === "offline" && n.online) return false;
    if (state.deviceFilter === "pending" && n.approved) return false;
    if (state.deviceFilter === "quarantined" && !n.quarantined) return false;
    if (state.deviceFilter === "expiring") {
      if (n.key_expires_at === null || n.key_expires_at === undefined) return false;
      if (n.key_expires_at > soonCutoff && !n.key_expired) return false;
    }
    if (!q) return true;
    const hay = `${n.name} ${n.ipv4_cidr} ${n.os || ""} ${n.client_version || ""} ${(n.tags || []).join(" ")}`.toLowerCase();
    return hay.includes(q);
  });

  // Drop stale selections for removed nodes
  const validIds = new Set(nodes.map((n) => n.id));
  for (const id of [...state.selectedNodeIds]) {
    if (!validIds.has(id)) state.selectedNodeIds.delete(id);
  }

  // Fleet version distribution strip
  const vStrip = $("#fleet-version-strip");
  if (vStrip) {
    const counts = new Map();
    for (const n of nodes) {
      const v = n.client_version ? `v${n.client_version}` : "unknown";
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    if (nodes.length > 0 && counts.size > 0) {
      const sorted = [...counts.entries()].sort((a, b) => b[1] - a[1]);
      vStrip.innerHTML =
        `<span class="caption" style="margin-right:4px;">Client versions:</span>` +
        sorted
          .map(
            ([ver, cnt]) =>
              `<button type="button" class="version-pill" data-version-filter="${esc(ver === "unknown" ? "" : ver.replace(/^v/, ""))}">${esc(ver)}: <strong>${cnt}</strong></button>`,
          )
          .join("");
      vStrip.classList.remove("hidden");
    } else {
      vStrip.classList.add("hidden");
      vStrip.innerHTML = "";
    }
  }

  // Update bulk action bar and select-all checkbox
  const bulkBar = $("#devices-bulk-bar");
  const bulkCount = $("#bulk-selected-count");
  if (bulkBar && bulkCount) {
    const selCount = state.selectedNodeIds.size;
    bulkBar.classList.toggle("hidden", selCount === 0);
    bulkCount.textContent = `${selCount} selected`;
  }
  const selectAllEl = $("#devices-select-all");
  if (selectAllEl) {
    const allFilteredSelected = filtered.length > 0 && filtered.every((n) => state.selectedNodeIds.has(n.id));
    selectAllEl.checked = allFilteredSelected;
    selectAllEl.indeterminate = !allFilteredSelected && filtered.some((n) => state.selectedNodeIds.has(n.id));
  }

  const tb = $("#devices-tbody");
  if (!tb) return;
  if (!nodes.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted">No devices yet. Follow the two steps above to add your first one.</td></tr>`;
    return;
  }
  if (!filtered.length) {
    tb.innerHTML = `<tr><td colspan="8" class="muted">No devices match your current search or filter.</td></tr>`;
    return;
  }
  tb.innerHTML = filtered
    .map((n) => {
      const ip = n.ipv4_cidr.split("/")[0];
      const fqdn = `${n.name}.${net.dns_suffix}`;
      const metaParts = [n.os || "unknown OS", n.client_version ? `v${n.client_version}` : "", `${n.nat_type || "unknown"} NAT`].filter(Boolean);
      const neverExpires = n.key_expires_at === null || n.key_expires_at === undefined;
      const daysLeft = neverExpires ? null : Math.max(0, Math.ceil((n.key_expires_at - Date.now()) / 86_400_000));
      const keyLabel = n.key_expired
        ? "Key expired"
        : neverExpires
          ? "Key: never expires"
          : `Key: ${daysLeft}d left`;
      const keyBadgeClass = n.key_expired ? "badge danger" : neverExpires ? "badge" : "caption";
      const checked = state.selectedNodeIds.has(n.id);
      const quarantineBadge = n.quarantined ? ` <span class="badge danger" title="Isolated to admin tag peers only">Quarantined</span>` : "";
      const canMove = state.networks.some((other) => other.id !== net.id && other.role !== "member") && net.role !== "member";
      const moveItem = canMove
        ? `<button type="button" class="row-menu-item" role="menuitem" data-move-node="${esc(n.id)}" data-current-name="${esc(n.name)}">Move to network…</button>`
        : "";
      return `
      <tr class="${checked ? "row-selected" : ""}">
        <td class="col-check"><input type="checkbox" class="device-select-cb" data-select-node="${esc(n.id)}" aria-label="Select ${esc(n.name)}" ${checked ? "checked" : ""} /></td>
        <td>
          <div class="device-cell">
            <span class="${n.online ? "dot-live" : "dot-off"}" style="margin-top:7px;"></span>
            <div class="device-cell-body">
              <strong class="device-name">${esc(n.name)}</strong>${quarantineBadge}
              <div><button type="button" class="copy-link device-fqdn" data-copy-text="${esc(fqdn)}" data-copy-label="DNS copied">${esc(fqdn)}</button></div>
              <div class="device-meta-row">
                <span class="caption">${esc(metaParts.join(" · "))}</span>
                <span class="${keyBadgeClass}" data-tip-title="Device Key Expiry" data-tip="${esc(n.key_expired ? "This device key has expired. Open the actions menu and click Renew key (180d) to restore mesh access." : neverExpires ? "Key expiry is disabled for this device (recommended for unattended servers)." : "WireGuard device keys expire after 180 days by default. Renew or disable expiry for servers.")}">${esc(keyLabel)}</span>
              </div>
            </div>
          </div>
        </td>
        <td><button type="button" class="copy-inline" data-copy-text="${esc(ip)}" data-copy-label="IP copied">${esc(ip)}</button></td>
        <td>
          <span class="badge ${n.online ? "ok" : ""}">${n.online ? "Online" : "Offline"}</span>
          <div class="caption" style="margin-top:3px;" ${!n.online && n.last_seen ? `title="${esc(fmtDateTime(n.last_seen))} (${esc(fmtUtcIso(n.last_seen))})"` : ""}>${esc(n.online ? "Active now" : fmtRelative(n.last_seen))}</div>
        </td>
        <td>${(n.tags || []).map((t) => `<span class="badge">${esc(t)}</span>`).join(" ") || '<span class="caption">—</span>'}</td>
        <td><button class="btn sm" data-approve="${esc(n.id)}" data-val="${!n.approved}" data-tip="${esc(n.approved ? "Click to revoke approval and pause this device's mesh access." : "Approve this device so it can exchange encrypted mesh traffic.")}">${n.approved ? "Approved" : "Approve"}</button></td>
        <td><button class="btn sm" data-exit="${esc(n.id)}" data-val="${!n.is_exit_node}" data-tip="${esc(n.is_exit_node ? "Stop allowing other peers to route internet traffic through this device." : "Allow peers to route all internet traffic through this device via `wirebeam exit-node`.")}">${n.is_exit_node ? "On" : "Off"}</button></td>
        <td class="device-actions-cell">
          <div class="row-menu">
            <button type="button" class="btn sm icon-btn row-menu-trigger" aria-haspopup="menu" aria-expanded="false" aria-label="Device actions">⋯</button>
            <div class="row-menu-pop hidden" role="menu">
              <button type="button" class="row-menu-item" role="menuitem" data-rename-node="${esc(n.id)}" data-current-name="${esc(n.name)}">Rename device</button>
              <button type="button" class="row-menu-item" role="menuitem" data-edit-tags="${esc(n.id)}" data-current-tags="${esc((n.tags || []).join(", "))}">Edit tags</button>
              <button type="button" class="row-menu-item" role="menuitem" data-renew-key="${esc(n.id)}">Renew key (180d)</button>
              <button type="button" class="row-menu-item" role="menuitem" data-toggle-key-expiry="${esc(n.id)}" data-disable="${neverExpires ? "false" : "true"}">${neverExpires ? "Enable 180d expiry" : "Disable key expiry"}</button>
              ${moveItem}
              <div class="row-menu-sep"></div>
              <button type="button" class="row-menu-item danger" role="menuitem" data-del-node="${esc(n.id)}">Remove device</button>
            </div>
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

async function loadDevices() {
  const net = activeNetwork();
  if (!net) return;
  const netId = net.id;
  try {
    const data = await api(`/v1/networks/${netId}/nodes`);
    if (state.activeNetworkId !== netId) return;
    renderDevices(data.nodes || []);
    refreshAllTagPickers();
  } catch (err) {
    showToast(err.message);
  }
}

async function ensureNetworkNodesLoaded() {
  const net = activeNetwork();
  if (!net) return;
  const netId = net.id;
  if (state.nodesNetworkId === netId) return;
  try {
    const data = await api(`/v1/networks/${encodeURIComponent(netId)}/nodes`);
    if (state.activeNetworkId !== netId) return;
    state.nodes = data.nodes || [];
    state.nodesNetworkId = netId;
    refreshAllTagPickers();
  } catch {
    // Non-fatal: pickers still show tags loaded from rules/keys or entered inline.
  }
}

function renderBreakdown(elId, rows, total) {
  const el = $(elId);
  if (!el) return;
  if (!rows || !rows.length || rows.every((r) => Number(r.count) === 0)) {
    el.innerHTML = `<div class="muted">No data yet.</div>`;
    return;
  }
  const denom = Math.max(1, Number(total) || rows.reduce((acc, r) => acc + (Number(r.count) || 0), 0));
  el.innerHTML = rows
    .map((r) => {
      const count = Number(r.count) || 0;
      const pct = Math.round((count / denom) * 100);
      return `
        <div class="breakdown-row">
          <div class="breakdown-row-head">
            <strong>${esc(r.label)}</strong>
            <span>${esc(r.count)} (${esc(pct)}%)</span>
          </div>
          <div class="breakdown-bar"><div style="width:${count > 0 ? Math.max(4, Math.min(100, pct)) : 0}%"></div></div>
        </div>`;
    })
    .join("");
}

async function loadRules() {
  const net = activeNetwork();
  if (!net) return;
  const netId = net.id;
  try {
    const data = await api(`/v1/networks/${netId}/rules`);
    if (state.activeNetworkId !== netId) return;
    const policySel = $("#default-policy-select");
    if (policySel) {
      policySel.value = data.default_action === "deny" ? "deny" : "allow";
    }
    const tb = $("#rules-tbody");
    if (!data.rules.length) {
      tb.innerHTML = `<tr><td colspan="6" class="muted">${data.default_action === "deny" ? "Zero-Trust default deny is active. Add an Allow rule above to permit traffic." : "All devices can currently talk to each other. Add a rule above to restrict access."}</td></tr>`;
      return;
    }
    const ruleTags = [];
    for (const r of data.rules || []) {
      if (r.src_tag && r.src_tag !== "*") ruleTags.push(r.src_tag);
      if (r.dst_tag && r.dst_tag !== "*") ruleTags.push(r.dst_tag);
    }
    registerExtraTags(ruleTags);
    const isMember = net.role === "member";
    tb.innerHTML = data.rules
      .map((r) => `
        <tr>
          <td>${esc(r.priority)}</td>
          <td><span class="badge ${r.action === "allow" ? "ok" : "danger"}">${esc(r.action)}</span></td>
          <td><code>${esc(r.src_tag)}</code> → <code>${esc(r.dst_tag)}</code></td>
          <td><code>${esc(r.protocol)}:${esc(r.port_range)}</code></td>
          <td>${esc(r.description)}</td>
          <td style="text-align:right;">${isMember ? "" : `<button class="btn sm danger" data-del-rule="${esc(r.id)}" data-tip="Remove this rule immediately and push the updated ruleset to all connected peers.">Delete</button>`}</td>
        </tr>`)
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

function splitDnsSuffix(suffix) {
  const clean = String(suffix || "").trim().toLowerCase();
  for (const root of [".dev.wirebeam.io", ".wirebeam.io", ".internal", ".lan", ".mesh", ".home.arpa"]) {
    if (clean.endsWith(root)) {
      return { slug: clean.slice(0, -root.length) || "mesh", root };
    }
  }
  return { slug: clean || "mesh", root: ".wirebeam.io" };
}

async function loadDns() {
  const net = activeNetwork();
  if (!net) return;
  const enabled = (net.magic_dns_enabled ?? 1) === 1;
  const toggle = $("#dns-enabled-toggle");
  const slugInput = $("#dns-slug-input");
  const rootSpan = $("#dns-root-suffix");
  const badge = $("#dns-status-badge");
  const preview = $("#dns-preview");
  const { slug, root } = splitDnsSuffix(net.dns_suffix);
  if (toggle) toggle.checked = enabled;
  if (slugInput) slugInput.value = slug;
  if (rootSpan) rootSpan.textContent = root;
  if (badge) {
    badge.textContent = enabled ? "Enabled" : "Disabled";
    badge.className = enabled ? "badge ok" : "badge warn";
  }
  if (preview) preview.textContent = `example-device.${slug}${root}`;

  try {
    const data = await api(`/v1/networks/${net.id}/nodes`);
    const nodes = data.nodes || [];
    const tb = $("#dns-hosts-tbody");
    if (!tb) return;
    if (!nodes.length) {
      tb.innerHTML = `<tr><td colspan="4" class="muted">No devices yet. Add a device to see its BeamDNS hostname here.</td></tr>`;
      return;
    }
    tb.innerHTML = nodes
      .map((n) => {
        const fqdn = `${n.name}.${net.dns_suffix}`;
        const ip = n.ipv4_cidr.split("/")[0];
        return `
          <tr>
            <td><button type="button" class="copy-inline" data-copy-text="${esc(fqdn)}" data-copy-label="Hostname copied">${esc(fqdn)}</button></td>
            <td><button type="button" class="copy-inline" data-copy-text="${esc(ip)}" data-copy-label="IP copied">${esc(ip)}</button></td>
            <td><span class="badge ${n.online ? "ok" : ""}">${n.online ? "Online" : "Offline"}</span></td>
            <td style="text-align:right;">
              <div class="row gap end">
                <button type="button" class="btn sm" data-dns-rename-node="${esc(n.id)}" data-current-name="${esc(n.name)}" data-tip="Change this device's DNS label and push the update live to all peers.">Rename</button>
                <button type="button" class="btn sm" data-copy-text="ssh ${esc(fqdn)}" data-copy-label="SSH command copied" data-tip="Copy ready-to-run SSH command using this BeamDNS hostname.">Copy ssh</button>
              </div>
            </td>
          </tr>`;
      })
      .join("");
  } catch (err) {
    showToast(err.message);
  }
}

async function loadKeys() {
  const net = activeNetwork();
  if (!net) return;
  const netId = net.id;
  const data = await api(`/v1/networks/${netId}/auth-keys`);
  if (state.activeNetworkId !== netId) return;
  const keyTags = [];
  for (const k of data.auth_keys || []) {
    if (Array.isArray(k.tags)) keyTags.push(...k.tags);
  }
  registerExtraTags(keyTags);
  const tb = $("#keys-tbody");
  if (!data.auth_keys.length) {
    tb.innerHTML = `<tr><td colspan="6" class="muted">No setup keys yet.</td></tr>`;
    return;
  }
  const now = Date.now();
  tb.innerHTML = data.auth_keys
    .map((k) => {
      const expiresHtml =
        k.expires_at === null || k.expires_at === undefined
          ? `<span class="caption">Never</span>`
          : k.expires_at <= now
            ? `<span class="badge danger">Expired</span>`
            : `<span class="muted" title="UTC: ${esc(fmtUtcIso(k.expires_at))}">${esc(fmtDateTime(k.expires_at))}</span>`;
      return `
      <tr>
        <td><strong>${esc(k.label)}</strong></td>
        <td>${k.ephemeral ? '<span class="badge accent">ephemeral</span>' : ""} ${k.pre_approved ? '<span class="badge ok">pre-approved</span>' : ""}</td>
        <td>${esc(k.used_count)} / ${k.max_uses ? esc(k.max_uses) : "∞"}</td>
        <td class="muted" title="UTC: ${esc(fmtUtcIso(k.created_at))}">${esc(fmtDate(k.created_at))}</td>
        <td>${expiresHtml}</td>
        <td style="text-align:right;"><button type="button" class="btn sm danger" data-del-key="${esc(k.id)}">Revoke</button></td>
      </tr>`;
    })
    .join("");
}

function formatMemberLabel(entry) {
  if (entry.email) return esc(entry.email);
  if (entry.username) {
    const handle = `@${entry.username}`;
    return entry.display_name ? `${esc(handle)} <span class="caption muted">(${esc(entry.display_name)})</span>` : esc(handle);
  }
  return esc(entry.user_id || entry.id || "unknown");
}

async function loadTeam() {
  const net = activeNetwork();
  if (!net) return;
  const data = await api(`/v1/networks/${net.id}/members`);
  const tb = $("#team-tbody");
  const rows = [
    ...data.members.map((m) => `
      <tr>
        <td>${formatMemberLabel(m)}</td>
        <td><span class="badge">${esc(m.role)}</span></td>
        <td><span class="badge ok">Active</span></td>
        <td style="text-align:right;">${m.role === "owner" ? "" : `<div class="row gap end"><button class="btn sm" data-set-member-role="${esc(m.user_id)}" data-role="${m.role === "admin" ? "member" : "admin"}">${m.role === "admin" ? "Make member" : "Make admin"}</button><button class="btn sm danger" data-remove-member="${esc(m.user_id)}" data-tip="Remove member and immediately disconnect all of their devices from this network.">Remove</button></div>`}</td>
      </tr>`),
    ...data.invites.map((i) => `
      <tr>
        <td>${formatMemberLabel(i)}</td>
        <td><span class="badge">${esc(i.role)}</span></td>
        <td><span class="badge warn">Pending</span></td>
        <td style="text-align:right;"><div class="row gap end" style="align-items:center;"><span class="caption" title="UTC: ${esc(fmtUtcIso(i.expires_at))}">Expires ${esc(fmtDateTime(i.expires_at))}</span><button class="btn sm danger" data-revoke-invite="${esc(i.id)}">Revoke</button></div></td>
      </tr>`),
  ];
  tb.innerHTML = rows.join("") || `<tr><td colspan="4" class="muted">No members yet.</td></tr>`;
}

// Landing & Auth listeners
let pendingAuthEmail = "";
function resetAuthModal() {
  pendingAuthEmail = "";
  $("#auth-form").classList.remove("hidden");
  $("#auth-verify-form").classList.add("hidden");
  $("#auth-msg").classList.add("hidden");
  $("#auth-code").value = "";
  $("#auth-desc").textContent = "We'll email you a one-click sign-in link and 6-digit code. No password needed.";
}

// Forward referral attribution (?ref=...) via URL only without persisting in browser storage.
const WB_REF_RE = /^[a-zA-Z0-9_-]{1,48}$/;
function getStoredRef() {
  try {
    const paramRef = new URLSearchParams(location.search).get("ref")?.trim() || "";
    return WB_REF_RE.test(paramRef) ? paramRef : "";
  } catch {
    return "";
  }
}

$$("[data-open-auth]").forEach((btn) =>
  btn.addEventListener("click", () => {
    if (IS_MARKETING_HOST) {
      const ref = getStoredRef();
      location.href = ref ? `https://app.wirebeam.io/?ref=${encodeURIComponent(ref)}` : "https://app.wirebeam.io/";
      return;
    }
    resetAuthModal();
    $("#auth-modal").showModal();
  }),
);
$("#close-auth-modal").addEventListener("click", () => {
  if (IS_APP_HOST && !state.authenticated) {
    location.href = "https://wirebeam.io";
    return;
  }
  $("#auth-modal").close();
});
$("#auth-modal").addEventListener("cancel", (e) => {
  if (IS_APP_HOST && !state.authenticated) {
    e.preventDefault();
    location.href = "https://wirebeam.io";
  }
});
$("#auth-back-btn")?.addEventListener("click", resetAuthModal);

$("#copy-cli-btn")?.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText("curl -fsSL https://wirebeam.io/install.sh | sh");
    $("#copy-cli-hint").textContent = "Copied";
    setTimeout(() => { $("#copy-cli-hint").textContent = "Copy"; }, 1800);
  } catch {
    $("#copy-cli-hint").textContent = "Copy";
  }
});

// Interactive VPN Seat-Tax Calculator
(function initSeatTaxCalc() {
  const root = $("#seat-tax-calc");
  if (!root) return;
  const rangeEl = $("#calc-users-range");
  const numEl = $("#calc-users-input");
  const legacyMoEl = $("#calc-legacy-mo");
  const legacyYrEl = $("#calc-legacy-yr");
  const ztMoEl = $("#calc-zt-mo");
  const ztYrEl = $("#calc-zt-yr");
  const wbMoEl = $("#calc-wb-mo");
  const wbYrEl = $("#calc-wb-yr");
  const wbLabelEl = $("#calc-wb-label");
  const savingsEl = $("#calc-savings-headline");
  const shareXEl = $("#calc-share-x");
  const copyBtn = $("#calc-copy-btn");
  const presetBtns = $$("[data-calc-preset]");
  const tierBtns = $$("[data-calc-tier]");

  let tier = "pro";
  let lastSummary = "";

  const fmtUsd = (n) => "$" + Math.round(n).toLocaleString("en-US");
  const tierMeta = {
    free: { label: "Wirebeam Free", price: 0 },
    pro: { label: "Wirebeam Pro", price: 20 },
    fleet: { label: "Wirebeam Fleet Ops", price: 99 },
  };

  function clampUsers(raw) {
    const n = Number.parseInt(String(raw), 10);
    if (!Number.isFinite(n) || n < 1) return 1;
    return Math.min(5000, n);
  }

  function render(users) {
    const u = clampUsers(users);
    if (rangeEl) rangeEl.value = String(Math.min(500, u));
    if (numEl && document.activeElement !== numEl) numEl.value = String(u);

    presetBtns.forEach((b) => {
      b.classList.toggle("active", Number(b.dataset.calcPreset) === u);
    });
    tierBtns.forEach((b) => {
      b.classList.toggle("active", b.dataset.calcTier === tier);
    });

    const meta = tierMeta[tier] || tierMeta.pro;
    const legacyMo = u * 8;
    const ztMo = u * 10;
    const wbMo = meta.price;
    const savingsYr = Math.max(0, legacyMo * 12 - wbMo * 12);

    if (legacyMoEl) legacyMoEl.textContent = `${fmtUsd(legacyMo)}/mo`;
    if (legacyYrEl) legacyYrEl.textContent = `${fmtUsd(legacyMo * 12)} / year`;
    if (ztMoEl) ztMoEl.textContent = `${fmtUsd(ztMo)}/mo`;
    if (ztYrEl) ztYrEl.textContent = `${fmtUsd(ztMo * 12)} / year`;
    if (wbLabelEl) wbLabelEl.textContent = meta.label;
    if (wbMoEl) wbMoEl.textContent = `${fmtUsd(wbMo)}/mo`;
    if (wbYrEl) wbYrEl.textContent = `${fmtUsd(wbMo * 12)} / year`;

    if (savingsEl) {
      savingsEl.textContent = savingsYr > 0
        ? `Save ${fmtUsd(savingsYr)}/year vs. legacy mesh VPNs`
        : "Same monthly cost — plus unlimited devices, tunnels & AI";
    }

    const shareText = savingsYr > 0
      ? `For a ${u}-person team, legacy per-seat mesh VPNs cost ${fmtUsd(legacyMo * 12)}/yr. ${meta.label} is ${fmtUsd(wbMo * 12)}/yr flat — saving ${fmtUsd(savingsYr)}/yr with unlimited devices. Calculate yours:`
      : `Comparing Wirebeam (${fmtUsd(wbMo)}/mo flat, unlimited users & devices) against per-seat mesh VPN pricing:`;
    lastSummary = `${shareText} https://wirebeam.io/#seat-tax-calc`;
    if (shareXEl) {
      const tweetUrl = new URL("https://twitter.com/intent/tweet");
      tweetUrl.searchParams.set("text", shareText);
      tweetUrl.searchParams.set("url", "https://wirebeam.io/#seat-tax-calc");
      shareXEl.href = tweetUrl.toString();
    }
  }

  rangeEl?.addEventListener("input", () => {
    if (numEl) numEl.value = rangeEl.value;
    render(rangeEl.value);
  });
  numEl?.addEventListener("input", () => render(numEl.value));
  numEl?.addEventListener("blur", () => {
    const u = clampUsers(numEl.value);
    numEl.value = String(u);
    render(u);
  });
  presetBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const u = clampUsers(btn.dataset.calcPreset);
      if (numEl) numEl.value = String(u);
      render(u);
    });
  });
  tierBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const next = btn.dataset.calcTier;
      if (next && tierMeta[next]) {
        tier = next;
        render(numEl?.value || rangeEl?.value || 25);
      }
    });
  });
  copyBtn?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(lastSummary);
      copyBtn.textContent = "Copied";
      setTimeout(() => { copyBtn.textContent = "Copy summary"; }, 1800);
    } catch {
      copyBtn.textContent = "Copy failed";
      setTimeout(() => { copyBtn.textContent = "Copy summary"; }, 1800);
    }
  });

  render(numEl?.value || 25);
})();

// Marketing landing page: interactive superpower tabs + hash sync + copy buttons
(function initLandingFeatures() {
  const tabBtns = $$("[data-feature-tab]");
  const panels = $$("[data-feature-panel]");
  const hashToTab = {
    mesh: "mesh",
    tunnels: "tunnels",
    "app-gate": "app-gate",
    "mesh-ai": "mesh-ai",
    "static-egress": "fleet-ops",
    "fleet-ops": "fleet-ops",
  };

  function activateTab(tabId, shouldScroll = false) {
    if (!tabId || !tabBtns.length) return;
    tabBtns.forEach((b) => {
      const active = b.dataset.featureTab === tabId;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", active ? "true" : "false");
    });
    panels.forEach((p) => {
      p.classList.toggle("hidden", p.dataset.featurePanel !== tabId);
    });
    if (shouldScroll) {
      $("#features")?.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  tabBtns.forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.featureTab, false));
  });

  function syncFromHash(shouldScroll) {
    const key = String(location.hash || "").replace(/^#/, "");
    const mapped = hashToTab[key];
    if (mapped) activateTab(mapped, shouldScroll);
  }
  window.addEventListener("hashchange", () => syncFromHash(true));
  syncFromHash(false);

  $$("[data-copy-text]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.getAttribute("data-copy-text") || "";
      if (!text) return;
      const orig = btn.textContent;
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove("copied");
        }, 1800);
      } catch {
        btn.textContent = orig;
      }
    });
  });
})();

$("#goto-keys-btn")?.addEventListener("click", () => switchTab("keys"));

$("#auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("#auth-send-btn");
  const box = $("#auth-msg");
  const email = $("#auth-email").value.trim();
  btn.disabled = true;
  btn.textContent = "Sending...";
  box.classList.add("hidden");
  try {
    await api("/v1/auth/magic-link", { method: "POST", body: JSON.stringify({ email }) });
    pendingAuthEmail = email;
    $("#auth-form").classList.add("hidden");
    $("#auth-verify-form").classList.remove("hidden");
    $("#auth-desc").textContent = `Check ${email} — click the sign-in link or enter the 6-digit code below.`;
    $("#auth-code").focus();
  } catch (err) {
    box.textContent = err.message;
    box.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = "Send sign-in link";
  }
});

$("#auth-verify-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const box = $("#auth-msg");
  const code = $("#auth-code").value.replace(/\s+/g, "");
  box.classList.add("hidden");
  try {
    await api("/v1/auth/verify", {
      method: "POST",
      body: JSON.stringify({ email: pendingAuthEmail, code }),
    });
    try { localStorage.removeItem("wb_token"); } catch {}
    $("#auth-modal").close();
    await bootstrap();
  } catch (err) {
    box.textContent = err.message;
    box.classList.remove("hidden");
  }
});

$("#logout-btn").addEventListener("click", async () => {
  await api("/v1/auth/logout", { method: "POST" }).catch(() => {});
  disconnectNetworkStream();
  state.authenticated = false;
  state.user = null;
  resetNetworkScopedState();
  try { localStorage.removeItem("wb_token"); } catch {}
  location.href = "/";
});

$("#network-nav-btn")?.addEventListener("click", openSwitchNetworkModal);
$("#switch-network-btn")?.addEventListener("click", openSwitchNetworkModal);
$("#close-switch-net-modal")?.addEventListener("click", () => $("#switch-network-modal")?.close());
$("#switch-network-search")?.addEventListener("input", (e) => renderSwitchNetworkList(e.target.value));
$("#switch-network-list")?.addEventListener("click", (e) => {
  const renameBtn = e.target.closest("[data-rename-network]");
  if (renameBtn?.dataset.renameNetwork) {
    openRenameNetworkModal(renameBtn.dataset.renameNetwork);
    return;
  }
  const btn = e.target.closest(".net-switch-item");
  if (btn?.dataset.networkId) selectNetwork(btn.dataset.networkId);
});
$("#switch-modal-new-btn")?.addEventListener("click", () => {
  $("#switch-network-modal")?.close();
  openNewNetworkModal();
});
["#switch-network-modal", "#network-modal", "#rename-network-modal", "#move-node-modal", "#rule-modal", "#egress-route-modal", "#device-tags-modal", "#invite-modal"].forEach((sel) => {
  const dlg = $(sel);
  dlg?.addEventListener("click", (e) => {
    if (e.target === dlg) dlg.close();
  });
});

$$("[data-close-modal]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.getElementById(btn.dataset.closeModal)?.close();
  });
});

$("#open-rule-modal-btn")?.addEventListener("click", () => {
  refreshAllTagPickers();
  $("#vr-src")?._wbTagPicker?.setValue("*");
  $("#vr-dst")?._wbTagPicker?.setValue("*");
  $("#rule-modal")?.showModal();
  $("#vr-src")?._wbTagPicker?.focus?.();
});
$("#open-egress-deploy-btn")?.addEventListener("click", () => {
  const panel = $("#egress-deploy-panel");
  if (!panel) return;
  const wasHidden = panel.classList.contains("hidden");
  refreshAllTagPickers();
  if (wasHidden) {
    $("#egress-node-tag")?._wbTagPicker?.setValue("");
  }
  panel.classList.remove("hidden");
  $("#egress-node-label")?.focus();
});
$("#close-egress-deploy-btn")?.addEventListener("click", () => {
  $("#egress-deploy-panel")?.classList.add("hidden");
});
$("#open-egress-route-btn")?.addEventListener("click", () => {
  refreshAllTagPickers();
  $("#egress-route-src-tag")?._wbTagPicker?.setValue("*");
  $("#egress-route-modal")?.showModal();
  $("#egress-route-cidr")?.focus();
});
$("#open-key-modal-btn")?.addEventListener("click", () => {
  $("#new-key-box")?.classList.add("hidden");
  $("#create-key-form")?.reset();
  refreshAllTagPickers();
  $("#key-tags")?._wbTagPicker?.setValues([]);
  $("#key-create-panel")?.classList.remove("hidden");
  $("#key-label")?.focus();
});
$("#close-key-panel-btn")?.addEventListener("click", () => {
  $("#key-create-panel")?.classList.add("hidden");
});
function syncInviteModeUI() {
  const mode = $("#invite-mode")?.value === "username" ? "username" : "email";
  const isUsername = mode === "username";
  $("#invite-email-wrap")?.classList.toggle("hidden", isUsername);
  $("#invite-username-wrap")?.classList.toggle("hidden", !isUsername);
  const emailInput = $("#invite-email");
  const usernameInput = $("#invite-username");
  if (emailInput) emailInput.required = !isUsername;
  if (usernameInput) usernameInput.required = isUsername;
  const submitBtn = $("#invite-submit-btn");
  if (submitBtn) submitBtn.textContent = isUsername ? "Create invite link" : "Send invite";
}

$("#invite-mode")?.addEventListener("change", () => {
  syncInviteModeUI();
  if ($("#invite-mode")?.value === "username") $("#invite-username")?.focus();
  else $("#invite-email")?.focus();
});

$("#open-invite-modal-btn")?.addEventListener("click", () => {
  $("#invite-result")?.classList.add("hidden");
  $("#invite-form")?.reset();
  if ($("#invite-mode")) $("#invite-mode").value = "email";
  syncInviteModeUI();
  $("#invite-modal")?.showModal();
  $("#invite-email")?.focus();
});
$$(".nav-item[data-tab]").forEach((btn) => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
$("#topbar-support-btn")?.addEventListener("click", () => switchTab("docs"));
$("#refresh-devices-btn").addEventListener("click", loadDevices);
$("#toggle-add-device-btn")?.addEventListener("click", () => {
  state.showAddDevice = !state.showAddDevice;
  renderDevices(state.nodes);
});
$("#device-search")?.addEventListener("input", (e) => {
  state.deviceSearch = e.target.value || "";
  renderDevices(state.nodes);
});
$$("[data-device-filter]").forEach((chip) =>
  chip.addEventListener("click", () => {
    state.deviceFilter = chip.dataset.deviceFilter;
    $$("[data-device-filter]").forEach((c) => c.classList.toggle("active", c === chip));
    renderDevices(state.nodes);
  }),
);
$("#fleet-version-strip")?.addEventListener("click", (e) => {
  const pill = e.target.closest("[data-version-filter]");
  if (!pill) return;
  const ver = pill.dataset.versionFilter || "";
  state.deviceSearch = ver;
  const searchEl = $("#device-search");
  if (searchEl) searchEl.value = ver;
  renderDevices(state.nodes);
});
$("#devices-select-all")?.addEventListener("change", (e) => {
  const checked = Boolean(e.target.checked);
  const q = state.deviceSearch.trim().toLowerCase();
  const soonCutoff = Date.now() + 14 * 86_400_000;
  for (const n of state.nodes) {
    if (state.deviceFilter === "online" && !n.online) continue;
    if (state.deviceFilter === "offline" && n.online) continue;
    if (state.deviceFilter === "pending" && n.approved) continue;
    if (state.deviceFilter === "quarantined" && !n.quarantined) continue;
    if (state.deviceFilter === "expiring") {
      if (n.key_expires_at === null || n.key_expires_at === undefined) continue;
      if (n.key_expires_at > soonCutoff && !n.key_expired) continue;
    }
    if (q) {
      const hay = `${n.name} ${n.ipv4_cidr} ${n.os || ""} ${n.client_version || ""} ${(n.tags || []).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) continue;
    }
    if (checked) state.selectedNodeIds.add(n.id);
    else state.selectedNodeIds.delete(n.id);
  }
  renderDevices(state.nodes);
});
$("#bulk-clear-btn")?.addEventListener("click", () => {
  state.selectedNodeIds.clear();
  renderDevices(state.nodes);
});
$("#bulk-export-trigger")?.addEventListener("click", (e) => {
  e.stopPropagation();
  const menu = $("#bulk-export-menu");
  if (!menu) return;
  const willOpen = menu.classList.contains("hidden");
  menu.classList.toggle("hidden", !willOpen);
  e.currentTarget.setAttribute("aria-expanded", String(willOpen));
});
$("#devices-bulk-bar")?.addEventListener("click", async (e) => {
  const net = activeNetwork();
  if (!net) return;
  const exportBtn = e.target.closest("[data-export-format]");
  if (exportBtn) {
    const format = exportBtn.dataset.exportFormat;
    $("#bulk-export-menu")?.classList.add("hidden");
    try {
      const params = new URLSearchParams({ format });
      if (state.deviceFilter === "online" || state.deviceFilter === "offline") params.set("status", state.deviceFilter);
      if (state.deviceFilter === "pending") params.set("approved", "false");
      if (state.deviceFilter === "quarantined") params.set("quarantined", "true");
      if (state.deviceSearch.trim()) params.set("search", state.deviceSearch.trim());
      const res = await fetch(`/v1/networks/${encodeURIComponent(net.id)}/nodes/export?${params}`, { credentials: "same-origin" });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        throw new Error(err.error || `Export failed (${res.status})`);
      }
      const blob = await res.blob();
      const cd = res.headers.get("Content-Disposition") || "";
      const match = cd.match(/filename="([^"]+)"/);
      const filename = match ? match[1] : `wirebeam-devices.${format}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(`Exported ${filename}`);
    } catch (err) {
      showToast(err.message);
    }
    return;
  }
  const btn = e.target.closest("[data-bulk-action]");
  if (!btn) return;
  const action = btn.dataset.bulkAction;
  const node_ids = [...state.selectedNodeIds];
  if (node_ids.length === 0) return;
  const body = { node_ids, action };
  if (action === "tag_add") {
    openDeviceTagsModal({
      title: `Add tags to ${node_ids.length} device(s)`,
      subtitle: "Select existing tags or add new tags to append to the selected devices.",
      initialTags: [],
      onSave: async (tags) => {
        if (!tags.length) {
          showToast("Select or add at least one tag");
          return;
        }
        const res = await api(`/v1/networks/${encodeURIComponent(net.id)}/nodes/bulk`, {
          method: "POST",
          body: JSON.stringify({ node_ids, action: "tag_add", tags }),
        });
        loadDevices();
        showToast(`Updated ${res.count ?? node_ids.length} device(s)`);
      },
    });
    return;
  } else if (action === "delete") {
    if (!confirm(`Permanently delete ${node_ids.length} selected device(s)?`)) return;
  }
  try {
    const res = await api(`/v1/networks/${encodeURIComponent(net.id)}/nodes/bulk`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    if (action === "delete") state.selectedNodeIds.clear();
    loadDevices();
    showToast(`Updated ${res.count ?? node_ids.length} device(s)`);
  } catch (err) {
    showToast(err.message);
  }
});
$("#new-network-btn").addEventListener("click", openNewNetworkModal);
$("#cancel-net-modal").addEventListener("click", () => $("#network-modal").close());
$("#cancel-rename-net-modal")?.addEventListener("click", () => $("#rename-network-modal")?.close());
$("#rename-net-name")?.addEventListener("input", updateRenameDnsPreview);
$("#rename-network-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const networkId = $("#rename-net-id")?.value || "";
  const name = ($("#rename-net-name")?.value || "").trim();
  const updateDns = Boolean($("#rename-net-update-dns")?.checked);
  if (!networkId || !name) return;
  const idx = state.networks.findIndex((n) => n.id === networkId);
  const currentName = idx >= 0 ? state.networks[idx].name : "";
  if (name === currentName && !updateDns) {
    $("#rename-network-modal")?.close();
    return;
  }
  const submitBtn = $("#rename-net-submit-btn");
  if (submitBtn) submitBtn.disabled = true;
  try {
    const res = await api(`/v1/networks/${encodeURIComponent(networkId)}`, {
      method: "PATCH",
      body: JSON.stringify({ name, update_dns_suffix: updateDns }),
    });
    if (idx >= 0 && res.network) {
      state.networks[idx] = { ...state.networks[idx], ...res.network };
    }
    renderNetworkSelect();
    if (networkId === state.activeNetworkId && res.network) {
      const sub = $("#page-subtitle");
      if (sub && state.activeTab === "devices") {
        sub.textContent = `Private DNS: *.${res.network.dns_suffix}`;
      }
      if (updateDns) {
        if (state.activeTab === "devices") loadDevices();
        if (state.activeTab === "dns") loadDns();
      }
    }
    $("#rename-network-modal")?.close();
    showToast(
      updateDns && res.network?.dns_suffix
        ? `Renamed network to ${res.network.name} (*.${res.network.dns_suffix})`
        : `Renamed network to ${res.network?.name || name}`,
    );
  } catch (err) {
    showToast(err.message);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});
$("#cancel-move-node-modal")?.addEventListener("click", () => $("#move-node-modal")?.close());
$("#move-node-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  const nodeId = $("#move-node-id")?.value || "";
  const targetNetworkId = $("#move-node-target")?.value || "";
  if (!net || !nodeId || !targetNetworkId) return;
  const submitBtn = $("#move-node-submit-btn");
  if (submitBtn) submitBtn.disabled = true;
  try {
    const res = await api(`/v1/networks/${encodeURIComponent(net.id)}/nodes/${encodeURIComponent(nodeId)}/move`, {
      method: "POST",
      body: JSON.stringify({ target_network_id: targetNetworkId }),
    });
    $("#move-node-modal")?.close();
    loadDevices();
    const targetName = res.target_network?.name || "destination network";
    showToast(
      res.live_notified
        ? `Moved device to ${targetName} (switching live)`
        : `Moved device to ${targetName} (offline device will switch on reconnect)`,
    );
  } catch (err) {
    showToast(err.message);
  } finally {
    if (submitBtn) submitBtn.disabled = false;
  }
});
$("#new-network-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = { name: $("#net-name").value.trim() };
  const dns = $("#net-dns").value.trim();
  const cidr = ($("#net-cidr")?.value || "").trim();
  if (dns) body.dns_suffix = dns;
  if (cidr) body.cidr_prefix = cidr;
  try {
    const res = await api("/v1/networks", { method: "POST", body: JSON.stringify(body) });
    state.networks.unshift(res.network);
    state.activeNetworkId = res.network.id;
    localStorage.setItem("wb_network_id", res.network.id);
    resetNetworkScopedState();
    renderNetworkSelect();
    connectNetworkStream(state.activeNetworkId);
    $("#network-modal").close();
    switchTab("devices");
    showToast("Network created");
  } catch (err) {
    showToast(err.message);
  }
});

function closeAllRowMenus() {
  $$(".row-menu-pop:not(.hidden)").forEach((pop) => pop.classList.add("hidden"));
  $$(".row-menu-trigger[aria-expanded='true']").forEach((btn) => btn.setAttribute("aria-expanded", "false"));
}

document.addEventListener("click", (e) => {
  if (!e.target.closest(".row-menu")) closeAllRowMenus();
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeAllRowMenus();
});

$("#devices-tbody").addEventListener("click", async (e) => {
  const menuTrigger = e.target.closest(".row-menu-trigger");
  if (menuTrigger) {
    const pop = menuTrigger.nextElementSibling;
    const isOpen = pop && !pop.classList.contains("hidden");
    closeAllRowMenus();
    if (pop && !isOpen) {
      pop.classList.remove("hidden");
      menuTrigger.setAttribute("aria-expanded", "true");
    }
    return;
  }
  if (e.target.closest(".row-menu-item")) {
    closeAllRowMenus();
  }
  const copyEl = e.target.closest("[data-copy-text]");
  if (copyEl) {
    copyText(copyEl.dataset.copyText, copyEl.dataset.copyLabel || "Copied");
    return;
  }
  const selectCb = e.target.closest("[data-select-node]");
  if (selectCb) {
    const id = selectCb.dataset.selectNode;
    if (selectCb.checked) state.selectedNodeIds.add(id);
    else state.selectedNodeIds.delete(id);
    renderDevices(state.nodes);
    return;
  }
  const net = activeNetwork();
  if (!net) return;
  const approve = e.target.closest("[data-approve]");
  const exit = e.target.closest("[data-exit]");
  const renewKey = e.target.closest("[data-renew-key]");
  const toggleExpiry = e.target.closest("[data-toggle-key-expiry]");
  const rename = e.target.closest("[data-rename-node]");
  const editTags = e.target.closest("[data-edit-tags]");
  const moveNode = e.target.closest("[data-move-node]");
  const del = e.target.closest("[data-del-node]");
  try {
    if (moveNode) {
      openMoveNodeModal(moveNode.dataset.moveNode, moveNode.dataset.currentName || "device");
    } else if (renewKey) {
      await api(`/v1/networks/${net.id}/nodes/${renewKey.dataset.renewKey}`, {
        method: "PATCH",
        body: JSON.stringify({ renew_key_days: 180 }),
      });
      loadDevices();
      showToast("Key renewed for 180 days");
    } else if (toggleExpiry) {
      const disable = toggleExpiry.dataset.disable === "true";
      await api(`/v1/networks/${net.id}/nodes/${toggleExpiry.dataset.toggleKeyExpiry}`, {
        method: "PATCH",
        body: JSON.stringify({ disable_key_expiry: disable }),
      });
      loadDevices();
      showToast(disable ? "Key expiry disabled" : "Key expiry enabled (180d)");
    } else if (rename) {
      const current = rename.dataset.currentName || "";
      const raw = prompt("New device name (letters, numbers, hyphens):", current);
      if (raw === null) return;
      const cleaned = raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
      if (!cleaned || cleaned === current) return;
      await api(`/v1/networks/${net.id}/nodes/${rename.dataset.renameNode}`, {
        method: "PATCH",
        body: JSON.stringify({ name: cleaned }),
      });
      loadDevices();
      showToast(`Renamed to ${cleaned}`);
    } else if (editTags) {
      const nodeId = editTags.dataset.editTags;
      const node = state.nodes.find((n) => n.id === nodeId);
      const current = Array.isArray(node?.tags)
        ? node.tags
        : (editTags.dataset.currentTags || "").split(",").map((s) => s.trim()).filter(Boolean);
      openDeviceTagsModal({
        title: "Edit device tags",
        subtitle: "Toggle tags for this device or add a new tag.",
        initialTags: current,
        onSave: async (tags) => {
          await api(`/v1/networks/${net.id}/nodes/${nodeId}`, {
            method: "PATCH",
            body: JSON.stringify({ tags }),
          });
          loadDevices();
          showToast("Tags updated");
        },
      });
      return;
    } else if (approve) {
      await api(`/v1/networks/${net.id}/nodes/${approve.dataset.approve}`, {
        method: "PATCH",
        body: JSON.stringify({ approved: approve.dataset.val === "true" }),
      });
      loadDevices();
    } else if (exit) {
      await api(`/v1/networks/${net.id}/nodes/${exit.dataset.exit}`, {
        method: "PATCH",
        body: JSON.stringify({ is_exit_node: exit.dataset.val === "true" }),
      });
      loadDevices();
    } else if (del) {
      await api(`/v1/networks/${net.id}/nodes/${del.dataset.delNode}`, { method: "DELETE" });
      loadDevices();
    }
  } catch (err) {
    showToast(err.message);
  }
});

$("#visual-rule-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const srcPicker = $("#vr-src")?._wbTagPicker;
  const dstPicker = $("#vr-dst")?._wbTagPicker;
  if (srcPicker && !srcPicker.commitPending()) {
    showToast("Enter a tag name for From tag or choose an existing option.");
    srcPicker.focusNew?.();
    return;
  }
  if (dstPicker && !dstPicker.commitPending()) {
    showToast("Enter a tag name for To tag or choose an existing option.");
    dstPicker.focusNew?.();
    return;
  }
  const src_tag = $("#vr-src").value.trim() || "*";
  const dst_tag = $("#vr-dst").value.trim() || "*";
  const protocol = $("#vr-proto").value;
  const port_range = $("#vr-port").value.trim() || "*";
  const action = $("#vr-action").value;
  const priority = Number($("#vr-priority").value) || 100;
  const description = $("#vr-desc").value.trim() || `${action} ${src_tag} -> ${dst_tag} (${protocol}:${port_range})`;
  try {
    await api(`/v1/networks/${net.id}/rules`, {
      method: "POST",
      body: JSON.stringify({ description, src_tag, dst_tag, protocol, port_range, action, priority }),
    });
    $("#vr-desc").value = "";
    $("#rule-modal")?.close();
    loadRules();
    showToast("Rule added");
  } catch (err) {
    showToast(err.message);
  }
});

$("#default-policy-select")?.addEventListener("change", async (e) => {
  const net = activeNetwork();
  if (!net) return;
  const default_action = e.target.value === "deny" ? "deny" : "allow";
  try {
    await api(`/v1/networks/${net.id}/policy`, {
      method: "PATCH",
      body: JSON.stringify({ default_action }),
    });
    loadRules();
    showToast(`Default policy set to ${default_action}`);
  } catch (err) {
    showToast(err.message);
    loadRules();
  }
});

$("#rules-tbody").addEventListener("click", async (e) => {
  const net = activeNetwork();
  const del = e.target.closest("[data-del-rule]");
  if (!net || !del) return;
  try {
    await api(`/v1/networks/${net.id}/rules/${del.dataset.delRule}`, { method: "DELETE" });
    await loadRules();
    showToast("Rule deleted");
  } catch (err) {
    showToast(err.message);
  }
});

$("#dns-slug-input")?.addEventListener("input", (e) => {
  const cleaned = (e.target.value || "").toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "") || "mesh";
  const root = $("#dns-root-suffix")?.textContent || ".wirebeam.io";
  const preview = $("#dns-preview");
  if (preview) preview.textContent = `example-device.${cleaned}${root}`;
});

$("#dns-settings-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const magic_dns_enabled = Boolean($("#dns-enabled-toggle")?.checked);
  const slug = ($("#dns-slug-input")?.value || "").toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
  const root = $("#dns-root-suffix")?.textContent || ".wirebeam.io";
  if (!slug) {
    showToast("Enter a valid subdomain name");
    return;
  }
  const dns_suffix = `${slug}${root}`;
  try {
    const res = await api(`/v1/networks/${net.id}/dns`, {
      method: "PATCH",
      body: JSON.stringify({ dns_suffix, magic_dns_enabled }),
    });
    const idx = state.networks.findIndex((n) => n.id === net.id);
    if (idx >= 0 && res.network) {
      state.networks[idx] = { ...state.networks[idx], ...res.network };
    }
    renderNetworkSelect();
    const sub = $("#page-subtitle");
    if (sub) sub.textContent = `Private DNS: *.${res.network?.dns_suffix || dns_suffix}`;
    await loadDns();
    showToast("BeamDNS settings saved & pushed to connected devices");
  } catch (err) {
    showToast(err.message);
  }
});

$("#dns-hosts-tbody")?.addEventListener("click", async (e) => {
  const copyEl = e.target.closest("[data-copy-text]");
  if (copyEl) {
    copyText(copyEl.dataset.copyText, copyEl.dataset.copyLabel || "Copied");
    return;
  }
  const rename = e.target.closest("[data-dns-rename-node]");
  const net = activeNetwork();
  if (!net || !rename) return;
  const current = rename.dataset.currentName || "";
  const raw = prompt("New device hostname (letters, numbers, hyphens):", current);
  if (raw === null) return;
  const cleaned = raw.toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
  if (!cleaned || cleaned === current) return;
  try {
    await api(`/v1/networks/${net.id}/nodes/${rename.dataset.dnsRenameNode}`, {
      method: "PATCH",
      body: JSON.stringify({ name: cleaned }),
    });
    await loadDns();
    showToast(`Renamed to ${cleaned}.${net.dns_suffix}`);
  } catch (err) {
    showToast(err.message);
  }
});

$("#create-key-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const tagsPicker = $("#key-tags")?._wbTagPicker;
  tagsPicker?.commitPending?.();
  const tags = tagsPicker?.getValues?.() ?? $("#key-tags").value.split(",").map((s) => s.trim()).filter(Boolean);
  const expiryVal = $("#key-expiry")?.value || "";
  const maxUsesVal = $("#key-max-uses")?.value || "";
  const payload = {
    label: $("#key-label").value.trim(),
    tags,
    ephemeral: $("#key-ephemeral").checked,
    pre_approved: $("#key-approved").checked,
  };
  if (expiryVal) {
    payload.expires_in_seconds = Number(expiryVal);
  }
  if (maxUsesVal) {
    payload.max_uses = Number(maxUsesVal);
  }
  try {
    const res = await api(`/v1/networks/${net.id}/auth-keys`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    const box = $("#new-key-box");
    const installCmd = res.install_command || "";
    const joinCmd = res.join_command || `wirebeam login --network ${net.id} --auth-key ${res.auth_key.raw_key}`;
    box.innerHTML = `
      <div class="stack" style="gap:8px;">
        <strong>Setup key created (shown once)</strong>
        ${installCmd ? `<div class="caption">1-line install &amp; join (macOS / Linux):</div><div class="code-box">${esc(installCmd)}</div>` : ""}
        <div class="caption">Already installed? Run:</div>
        <div class="code-box">${esc(joinCmd)}</div>
        <div class="row wrap gap">
          <button type="button" class="btn sm" id="copy-join-cmd-btn">Copy join command</button>
          ${installCmd ? `<button type="button" class="btn sm" id="copy-install-cmd-btn">Copy 1-line install</button>` : ""}
        </div>
      </div>
    `;
    box.classList.remove("hidden");
    $("#copy-join-cmd-btn")?.addEventListener("click", () => {
      if (!navigator.clipboard?.writeText) {
        showToast("Could not copy to clipboard");
        return;
      }
      navigator.clipboard.writeText(joinCmd).then(
        () => showToast("Join command copied"),
        () => showToast("Could not copy to clipboard"),
      );
    });
    $("#copy-install-cmd-btn")?.addEventListener("click", () => {
      if (!navigator.clipboard?.writeText) {
        showToast("Could not copy to clipboard");
        return;
      }
      navigator.clipboard.writeText(installCmd).then(
        () => showToast("Install command copied"),
        () => showToast("Could not copy to clipboard"),
      );
    });
    $("#key-tags")?._wbTagPicker?.setValues([]);
    loadKeys();
  } catch (err) {
    showToast(err.message);
  }
});

$("#keys-tbody")?.addEventListener("click", async (e) => {
  const net = activeNetwork();
  const del = e.target.closest("[data-del-key]");
  if (!net || !del) return;
  if (!confirm("Revoke this setup key? Already-connected devices will stay online.")) return;
  try {
    await api(`/v1/networks/${net.id}/auth-keys/${del.dataset.delKey}`, { method: "DELETE" });
    await loadKeys();
    showToast("Setup key revoked");
  } catch (err) {
    showToast(err.message);
  }
});

$("#invite-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const box = $("#invite-result");
  const mode = $("#invite-mode")?.value === "username" ? "username" : "email";
  const role = $("#invite-role").value;
  const payload = mode === "username"
    ? {
        username: $("#invite-username").value.trim(),
        display_name: $("#invite-display-name")?.value.trim() || undefined,
        role,
      }
    : {
        email: $("#invite-email").value.trim(),
        role,
      };
  try {
    const res = await api(`/v1/networks/${net.id}/invites`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (res.email_sent) {
      box.innerHTML = "Invite email sent.";
    } else {
      box.innerHTML = `<div class="row between gap wrap" style="align-items:center;"><span>Invite created. Share link: <code>${esc(res.invite_url)}</code></span><button type="button" class="btn sm" data-copy-invite-url="${esc(res.invite_url)}">Copy link</button></div>`;
    }
    box.classList.remove("hidden");
    if ($("#invite-email")) $("#invite-email").value = "";
    if ($("#invite-username")) $("#invite-username").value = "";
    if ($("#invite-display-name")) $("#invite-display-name").value = "";
    loadTeam();
  } catch (err) {
    box.textContent = err.message;
    box.classList.remove("hidden");
  }
});

$("#invite-result")?.addEventListener("click", (e) => {
  const copyBtn = e.target.closest("[data-copy-invite-url]");
  if (copyBtn) copyText(copyBtn.dataset.copyInviteUrl || "", "Invite link copied");
});

$("#team-tbody")?.addEventListener("click", async (e) => {
  const net = activeNetwork();
  if (!net) return;
  const roleBtn = e.target.closest("[data-set-member-role]");
  const revokeInv = e.target.closest("[data-revoke-invite]");
  const rm = e.target.closest("[data-remove-member]");
  try {
    if (roleBtn) {
      const role = roleBtn.dataset.role;
      await api(`/v1/networks/${net.id}/members/${roleBtn.dataset.setMemberRole}`, {
        method: "PATCH",
        body: JSON.stringify({ role }),
      });
      showToast(`Member role updated to ${role}`);
      loadTeam();
    } else if (revokeInv) {
      await api(`/v1/networks/${net.id}/invites/${revokeInv.dataset.revokeInvite}`, { method: "DELETE" });
      showToast("Invite revoked");
      loadTeam();
    } else if (rm) {
      const res = await api(`/v1/networks/${net.id}/members/${rm.dataset.removeMember}`, { method: "DELETE" });
      showToast(`Member removed (${res.revoked_nodes} device(s) revoked)`);
      loadTeam();
    }
  } catch (err) {
    showToast(err.message);
  }
});

// ================= GLOBAL HOVER TOOLTIPS =================
function initTooltips() {
  const tipEl = $("#wb-tooltip");
  if (!tipEl) return;
  let activeTarget = null;

  function hideTip() {
    activeTarget = null;
    tipEl.classList.add("hidden");
  }

  function showTip(target) {
    const text = target.dataset.tip;
    if (!text) return;
    activeTarget = target;
    const title = target.dataset.tipTitle || "";
    const docId = target.dataset.tipDoc || "";
    const isTipBtn = target.classList.contains("tip-btn");

    tipEl.innerHTML =
      (title ? `<div class="wb-tooltip-title">${esc(title)}</div>` : "") +
      `<div class="wb-tooltip-body">${esc(text)}</div>` +
      (docId && isTipBtn ? `<div class="wb-tooltip-foot">Click ? to open docs →</div>` : "");
    tipEl.classList.remove("hidden");

    const rect = target.getBoundingClientRect();
    const tipRect = tipEl.getBoundingClientRect();
    const pad = 8;
    let top = rect.top - tipRect.height - pad;
    if (top < pad) {
      top = rect.bottom + pad;
    }
    let left = rect.left + rect.width / 2 - tipRect.width / 2;
    left = Math.max(pad, Math.min(left, window.innerWidth - tipRect.width - pad));
    tipEl.style.top = `${Math.round(top)}px`;
    tipEl.style.left = `${Math.round(left)}px`;
  }

  document.addEventListener("mouseover", (e) => {
    const target = e.target.closest?.("[data-tip]");
    if (!target) return;
    if (target === activeTarget) return;
    showTip(target);
  });

  document.addEventListener("mouseout", (e) => {
    if (!activeTarget) return;
    const related = e.relatedTarget?.closest?.("[data-tip]");
    if (related === activeTarget) return;
    hideTip();
  });

  document.addEventListener("focusin", (e) => {
    const target = e.target.closest?.("[data-tip]");
    if (target) showTip(target);
  });

  document.addEventListener("focusout", () => {
    hideTip();
  });

  document.addEventListener("scroll", hideTip, { passive: true, capture: true });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") hideTip();
  });

  // Prevent ? buttons inside forms/labels from submitting or toggling checkboxes,
  // and jump directly to the linked Docs section when data-tip-doc is set.
  document.addEventListener("click", (e) => {
    const btn = e.target.closest?.(".tip-btn");
    if (!btn) return;
    e.preventDefault();
    e.stopPropagation();
    const docId = btn.dataset.tipDoc;
    hideTip();
    if (docId) {
      switchTab("docs");
      requestAnimationFrame(() => jumpToDocSection($("#docs-hub-root"), docId));
    }
  });
}

async function loadEgress() {
  const net = activeNetwork();
  if (!net) return;
  const netId = net.id;
  const [nodesData, routesData] = await Promise.all([
    api(`/v1/networks/${netId}/nodes`),
    api(`/v1/networks/${netId}/egress-routes`),
  ]);
  if (state.activeNetworkId !== netId) return;
  const nodes = nodesData.nodes || [];
  state.nodes = nodes;
  state.nodesNetworkId = netId;
  refreshAllTagPickers();
  const exitNodes = nodes.filter((n) => n.is_exit_node);
  const routes = routesData.egress_routes || [];

  const nodesTb = $("#egress-nodes-tbody");
  if (!exitNodes.length) {
    nodesTb.innerHTML = `<tr><td colspan="5" class="muted">No static egress nodes yet. Use the 1-Click Deploy wizard below (or toggle Exit Node on any Linux device in Devices).</td></tr>`;
  } else {
    nodesTb.innerHTML = exitNodes
      .map((n) => {
        const statusBadge = n.online
          ? `<span class="badge ok">Online</span>`
          : `<span class="badge muted">Offline</span>`;
        const ipCell = n.egress_ip
          ? `<span class="row wrap" style="gap:6px;align-items:center;"><code>${esc(n.egress_ip)}</code><button type="button" class="btn sm" data-copy-egress-ip="${esc(n.egress_ip)}">Copy</button>${n.egress_ip_changed ? `<span class="badge danger" title="Public IP changed since enrollment — verify a Static/Elastic IP is attached.">IP Changed</span>` : ""}</span>`
          : `<span class="muted">Pending check-in</span>`;
        const tags = (n.tags || []).map((t) => `<span class="badge muted">${esc(t)}</span>`).join(" ") || `<span class="muted">—</span>`;
        return `
          <tr>
            <td><strong>${esc(n.name)}</strong></td>
            <td>${statusBadge}</td>
            <td>${ipCell}</td>
            <td><code>${esc((n.ipv4_cidr || "").split("/")[0])}</code></td>
            <td>${tags}</td>
          </tr>`;
      })
      .join("");
  }

  const exitSelect = $("#egress-route-exit");
  if (!exitNodes.length) {
    exitSelect.innerHTML = `<option value="">No exit nodes available</option>`;
  } else {
    exitSelect.innerHTML = exitNodes
      .map((n) => `<option value="${esc(n.id)}">${esc(n.name)}${n.egress_ip ? ` (${esc(n.egress_ip)})` : ""}</option>`)
      .join("");
  }

  const byId = new Map(nodes.map((n) => [n.id, n]));
  const routesTb = $("#egress-routes-tbody");
  if (!routes.length) {
    routesTb.innerHTML = `<tr><td colspan="5" class="muted">No scoped egress routes yet. Add a destination CIDR above to send only that traffic through a static IP.</td></tr>`;
  } else {
    routesTb.innerHTML = routes
      .map((r) => {
        const target = byId.get(r.exit_node_id);
        const targetLabel = target
          ? `<strong>${esc(target.name)}</strong>${target.egress_ip ? ` <code>${esc(target.egress_ip)}</code>` : ""}`
          : `<code>${esc(r.exit_node_id)}</code>`;
        return `
          <tr>
            <td><code>${esc(r.cidr)}</code></td>
            <td>${targetLabel}</td>
            <td><code>${esc(r.src_tag)}</code></td>
            <td>${esc(r.label || "—")}</td>
            <td style="text-align:right;"><button type="button" class="btn sm danger" data-del-egress-route="${esc(r.id)}">Delete</button></td>
          </tr>`;
      })
      .join("");
  }
}

$("#egress-nodes-tbody")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-copy-egress-ip]");
  if (!btn) return;
  copyText(btn.dataset.copyEgressIp, "Static IP copied");
});

$("#egress-routes-tbody")?.addEventListener("click", async (e) => {
  const net = activeNetwork();
  const del = e.target.closest("[data-del-egress-route]");
  if (!net || !del) return;
  try {
    await api(`/v1/networks/${net.id}/egress-routes/${del.dataset.delEgressRoute}`, { method: "DELETE" });
    showToast("Scoped egress route removed");
    loadEgress();
  } catch (err) {
    showToast(err.message);
  }
});

$("#egress-route-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const srcTagPicker = $("#egress-route-src-tag")?._wbTagPicker;
  if (srcTagPicker && !srcTagPicker.commitPending()) {
    showToast("Enter a tag name for Source tag or choose an existing option.");
    srcTagPicker.focusNew?.();
    return;
  }
  const cidr = $("#egress-route-cidr").value.trim();
  const exit_node_id = $("#egress-route-exit").value;
  const src_tag = $("#egress-route-src-tag").value.trim() || "*";
  const label = $("#egress-route-label").value.trim();
  if (!exit_node_id) {
    showToast("Deploy or enable a Linux exit node first.");
    return;
  }
  try {
    await api(`/v1/networks/${net.id}/egress-routes`, {
      method: "POST",
      body: JSON.stringify({ cidr, exit_node_id, src_tag, label }),
    });
    $("#egress-route-cidr").value = "";
    $("#egress-route-label").value = "";
    $("#egress-route-modal")?.close();
    showToast("Scoped egress route added");
    loadEgress();
  } catch (err) {
    showToast(err.message);
  }
});

// ---- HTTPS Tunnels ----

let lastTunnelNetworkSuffix = "";

function updateTunnelSlugPreview() {
  const preview = $("#tunnel-slug-preview");
  if (!preview) return;
  const rawSlug = ($("#tunnel-slug")?.value || "").trim().toLowerCase() || "demo";
  const domain = ($("#tunnel-domain-select")?.value || "").trim();
  const suffix = lastTunnelNetworkSuffix || "net";
  const alreadyScoped = rawSlug.endsWith(`-${suffix}`) && rawSlug.length > suffix.length + 1;
  const fullSlug = alreadyScoped ? rawSlug : `${rawSlug}-${suffix}`;
  preview.textContent = domain
    ? `URL will be https://${fullSlug}.${domain}`
    : `Slug will be ${fullSlug}`;
}

async function loadTunnels() {
  const net = activeNetwork();
  if (!net) return;
  const isMember = net.role === "member";
  const [nodesData, tunnelsData] = await Promise.all([
    api(`/v1/networks/${net.id}/nodes`),
    api(`/v1/networks/${net.id}/tunnels`),
  ]);
  const nodes = nodesData.nodes || [];
  const tunnels = tunnelsData.tunnels || [];
  lastTunnelNetworkSuffix = tunnelsData.tunnel_network_suffix || "";
  const domains =
    tunnelsData.tunnel_base_domains ||
    (tunnelsData.tunnel_base_domain ? [tunnelsData.tunnel_base_domain] : []);

  const nodeSelect = $("#tunnel-node-select");
  if (nodeSelect) {
    if (!nodes.length) {
      nodeSelect.innerHTML = `<option value="">No devices in network</option>`;
    } else {
      nodeSelect.innerHTML = nodes
        .map((n) => `<option value="${esc(n.id)}">${esc(n.name)}${n.online ? " (online)" : " (offline)"}</option>`)
        .join("");
    }
  }

  // Custom domain zone loading is handled by the optional Wirebeam Cloud Pro plugin (/pro/client.js).

  const domainSelect = $("#tunnel-domain-select");
  if (domainSelect) {
    if (!domains.length) {
      domainSelect.innerHTML = `<option value="">(unconfigured)</option>`;
    } else {
      const prev = domainSelect.value;
      domainSelect.innerHTML = domains
        .map((d) => `<option value="${esc(d)}">.${esc(d)}</option>`)
        .join("");
      if (prev && domains.includes(prev)) domainSelect.value = prev;
    }
  }
  updateTunnelSlugPreview();

  const tb = $("#tunnels-tbody");
  if (!tb) return;
  if (!tunnels.length) {
    tb.innerHTML = `<tr><td colspan="7" class="muted">No HTTPS tunnels yet. Click <strong>+ New Tunnel</strong> or run <code>wirebeam share 3000</code> on any connected device.</td></tr>`;
    return;
  }

  tb.innerHTML = tunnels
    .map((t) => {
      const displayName = t.label ? esc(t.label) : esc(t.slug);
      const safeBuiltInUrl = safeHttpUrl(t.url);
      const builtInLink = safeBuiltInUrl
        ? `<span class="row wrap" style="gap:6px;align-items:center;"><a href="${esc(safeBuiltInUrl)}" target="_blank" rel="noopener noreferrer"><code>${esc(t.url)}</code></a><button type="button" class="btn sm" data-copy-tunnel-url="${esc(safeBuiltInUrl)}">Copy</button></span>`
        : t.url
          ? `<code>${esc(t.url)}</code>`
          : `<code>${esc(t.slug)}</code> <span class="muted">(set TUNNEL_BASE_DOMAINS)</span>`;
      let dnsBadge = "";
      if (t.custom_hostname) {
        const st = t.cf_dns_status || "";
        const checkedTitle = t.cf_dns_checked_at
          ? ` title="Last checked: ${esc(fmtDateTime(t.cf_dns_checked_at))} (UTC: ${esc(fmtUtcIso(t.cf_dns_checked_at))})"`
          : "";
        if (st === "synced") dnsBadge = `<span class="badge ok"${checkedTitle}>DNS Synced</span>`;
        else if (st === "missing") dnsBadge = `<span class="badge danger"${checkedTitle}>DNS Missing</span>`;
        else if (st === "drifted") dnsBadge = `<span class="badge warn"${checkedTitle}>DNS Drifted</span>`;
        else if (st === "auth_error") dnsBadge = `<span class="badge danger"${checkedTitle}>Token Error</span>`;
        else if (st === "error") dnsBadge = `<span class="badge warn"${checkedTitle}>DNS Error</span>`;
      }
      const safeCustomUrl = safeHttpUrl(t.custom_url);
      const urlCell = t.custom_url
        ? `<div class="stack" style="gap:4px;">
            <span class="row wrap" style="gap:6px;align-items:center;">${safeCustomUrl ? `<a href="${esc(safeCustomUrl)}" target="_blank" rel="noopener noreferrer"><code>${esc(t.custom_url)}</code></a><button type="button" class="btn sm" data-copy-tunnel-url="${esc(safeCustomUrl)}">Copy</button>` : `<code>${esc(t.custom_url)}</code>`}${dnsBadge}</span>
            ${t.url ? `<span class="caption muted">Fallback: <code>${esc(t.url)}</code></span>` : ""}
          </div>`
        : builtInLink;
      const devDot = t.node_online
        ? `<span class="badge ok">${esc(t.node_name || t.node_id)}</span>`
        : `<span class="badge muted">${esc(t.node_name || t.node_id)}</span>`;
      const targetCell = `<code>${esc(t.target_scheme)}://${esc(t.target_host)}:${esc(String(t.target_port))}</code>`;
      const nextAccess = t.access_mode === "private" ? "public" : "private";
      const accessBadge = t.access_mode === "private"
        ? `<span class="badge ok">Private</span>`
        : `<span class="badge warn">Public</span>`;
      const accessCell = isMember
        ? accessBadge
        : `<span class="row" style="gap:6px;align-items:center;">${accessBadge}<button type="button" class="btn ghost sm" data-toggle-tunnel-access="${esc(t.id)}" data-next-access="${nextAccess}">Make ${nextAccess}</button></span>`;
      const statusBadge = t.enabled
        ? `<span class="badge ok">Enabled</span>`
        : `<span class="badge muted">Paused</span>`;
      const needsRepair =
        t.custom_hostname && (t.cf_dns_status === "missing" || t.cf_dns_status === "drifted" || t.cf_dns_status === "error");
      const actionsCell = isMember
        ? ""
        : `<span class="row wrap" style="gap:6px;justify-content:flex-end;">
            ${t.custom_hostname ? `<button type="button" class="btn sm" data-verify-tunnel-dns="${esc(t.id)}">Check DNS</button>` : ""}
            ${needsRepair ? `<button type="button" class="btn primary sm" data-repair-tunnel-dns="${esc(t.id)}">Repair DNS</button>` : ""}
            <button type="button" class="btn sm" data-toggle-tunnel-enabled="${esc(t.id)}" data-next-enabled="${t.enabled ? "0" : "1"}">${t.enabled ? "Pause" : "Resume"}</button>
            <button type="button" class="btn danger sm" data-del-tunnel="${esc(t.id)}">Delete</button>
          </span>`;
      return `
        <tr>
          <td><strong>${displayName}</strong></td>
          <td>${urlCell}</td>
          <td>${devDot}</td>
          <td>${targetCell}</td>
          <td>${accessCell}</td>
          <td>${statusBadge}</td>
          <td>${actionsCell}</td>
        </tr>`;
    })
    .join("");
}

$("#open-tunnel-form-btn")?.addEventListener("click", () => {
  $("#tunnel-create-panel")?.classList.remove("hidden");
  updateTunnelSlugPreview();
});

$("#tunnel-slug")?.addEventListener("input", updateTunnelSlugPreview);
$("#tunnel-domain-select")?.addEventListener("change", updateTunnelSlugPreview);

$("#close-tunnel-form-btn")?.addEventListener("click", () => {
  $("#tunnel-create-panel")?.classList.add("hidden");
});

$("#tunnel-create-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const node_id = $("#tunnel-node-select")?.value;
  const target_port = Number($("#tunnel-target-port")?.value);
  const slug = ($("#tunnel-slug")?.value || "").trim();
  const domain = ($("#tunnel-domain-select")?.value || "").trim();
  const target_host = ($("#tunnel-target-host")?.value || "127.0.0.1").trim();
  const target_scheme = $("#tunnel-target-scheme")?.value || "http";
  const access_mode = $("#tunnel-access-mode")?.value || "private";
  const label = ($("#tunnel-label")?.value || "").trim();
  const body = { node_id, target_port, target_host, target_scheme, access_mode, label };
  if (slug) body.slug = slug;
  if (domain) body.domain = domain;
  try {
    const created = await api(`/v1/networks/${net.id}/tunnels`, {
      method: "POST",
      body: JSON.stringify(body),
    });
    $("#tunnel-target-port").value = "";
    $("#tunnel-slug").value = "";
    $("#tunnel-label").value = "";
    $("#tunnel-create-panel")?.classList.add("hidden");
    showToast("HTTPS tunnel created");
    for (const fn of __wbProHooks.onTunnelCreated) {
      try { await fn(created.tunnel, net); } catch {}
    }
    loadTunnels();
  } catch (err) {
    showToast(err.message);
  }
});

$("#tunnels-tbody")?.addEventListener("click", async (e) => {
  const net = activeNetwork();
  if (!net) return;
  const copyBtn = e.target.closest("[data-copy-tunnel-url]");
  if (copyBtn) {
    copyText(copyBtn.dataset.copyTunnelUrl);
    return;
  }
  const accessBtn = e.target.closest("[data-toggle-tunnel-access]");
  if (accessBtn) {
    try {
      await api(`/v1/networks/${net.id}/tunnels/${accessBtn.dataset.toggleTunnelAccess}`, {
        method: "PATCH",
        body: JSON.stringify({ access_mode: accessBtn.dataset.nextAccess }),
      });
      showToast(`Tunnel set to ${accessBtn.dataset.nextAccess}`);
      loadTunnels();
    } catch (err) {
      showToast(err.message);
    }
    return;
  }
  const enabledBtn = e.target.closest("[data-toggle-tunnel-enabled]");
  if (enabledBtn) {
    const enabled = enabledBtn.dataset.nextEnabled === "1";
    try {
      await api(`/v1/networks/${net.id}/tunnels/${enabledBtn.dataset.toggleTunnelEnabled}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled }),
      });
      showToast(enabled ? "Tunnel resumed" : "Tunnel paused");
      loadTunnels();
    } catch (err) {
      showToast(err.message);
    }
    return;
  }
  const delBtn = e.target.closest("[data-del-tunnel]");
  if (delBtn) {
    try {
      await api(`/v1/networks/${net.id}/tunnels/${delBtn.dataset.delTunnel}`, { method: "DELETE" });
      showToast("Tunnel deleted");
      loadTunnels();
    } catch (err) {
      showToast(err.message);
    }
  }
});

$("#egress-deploy-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const tagPicker = $("#egress-node-tag")?._wbTagPicker;
  if (tagPicker && !tagPicker.commitPending()) {
    showToast("Enter a tag name or choose No tag (optional).");
    tagPicker.focusNew?.();
    return;
  }
  const label = $("#egress-node-label").value.trim();
  const tag = $("#egress-node-tag").value.trim();
  try {
    const res = await api(`/v1/networks/${net.id}/auth-keys`, {
      method: "POST",
      body: JSON.stringify({
        label,
        pre_approved: true,
        is_exit_node: true,
        max_uses: 1,
        expires_in_seconds: 86400,
        tags: tag ? [tag] : [],
      }),
    });
    const baseUrl = window.location.origin;
    const token = res.join_token;
    const exitCmd = res.exit_install_command || `curl -fsSL ${baseUrl}/exit.sh | sudo sh -s -- ${token}`;
    const cfnUrl = `https://console.aws.amazon.com/cloudformation/home#/stacks/quickcreate?templateURL=${encodeURIComponent(`${baseUrl}/cloud/aws-egress-cfn.yaml`)}&stackName=wirebeam-static-egress&param_WirebeamBaseUrl=${encodeURIComponent(baseUrl)}`;
    const cloudInit = `#cloud-config\nwrite_files:\n  - path: /etc/sysctl.d/99-wirebeam-egress.conf\n    permissions: "0644"\n    content: |\n      net.ipv4.ip_forward = 1\nruncmd:\n  - sysctl --system\n  - curl -fsSL ${baseUrl}/exit.sh | sh -s -- ${token}`;
    const dockerCmd = `docker run -d --name wirebeam-egress --restart unless-stopped --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 --device=/dev/net/tun -e WIREBEAM_CONFIG_DIR=/var/lib/wirebeam -v wirebeam-egress:/var/lib/wirebeam ghcr.io/workrr-ai/wirebeam && docker exec wirebeam-egress wirebeam up --key ${token}`;

    const kit = $("#egress-deploy-kit");
    kit.innerHTML = `
      <div class="stack" style="gap:12px;padding-top:12px;border-top:1px solid var(--border);">
        <div class="row wrap between gap">
          <div class="row wrap gap">
            <span class="badge ok">Single-use key ready</span>
            <span class="caption">Shown once · expires in 24h</span>
          </div>
          <div class="subtabs" role="tablist" aria-label="Deployment methods">
            <button type="button" class="subtab active" data-egress-kit-tab="linux">Linux VPS</button>
            <button type="button" class="subtab" data-egress-kit-tab="aws">AWS 1-Click</button>
            <button type="button" class="subtab" data-egress-kit-tab="cloudinit">Cloud-Init</button>
            <button type="button" class="subtab" data-egress-kit-tab="docker">Docker</button>
          </div>
        </div>
        <div data-egress-kit-panel="linux" class="stack" style="gap:8px;">
          <div class="caption">Ubuntu / Debian / RHEL / Amazon Linux 1-liner:</div>
          <div class="code-box">${esc(exitCmd)}</div>
          <div><button type="button" class="btn sm" id="copy-egress-sh">Copy Linux command</button></div>
        </div>
        <div data-egress-kit-panel="aws" class="stack hidden" style="gap:8px;">
          <div class="caption">Launches a t4g.nano instance with a dedicated Elastic IP via AWS CloudFormation. For security, the single-use token is omitted from the URL—copy it below and paste it into the masked <code>WirebeamJoinToken</code> (NoEcho) field in AWS Console.</div>
          <div class="code-box">${esc(token)}</div>
          <div class="row wrap gap">
            <button type="button" class="btn sm" id="copy-egress-token">Copy join token</button>
            <a class="btn sm primary" style="display:inline-flex;" href="${esc(cfnUrl)}" target="_blank" rel="noopener noreferrer">Launch on AWS</a>
          </div>
        </div>
        <div data-egress-kit-panel="cloudinit" class="stack hidden" style="gap:8px;">
          <div class="caption">Paste into user-data on Hetzner, DigitalOcean, Vultr, or Oracle Free Tier:</div>
          <div class="code-box" style="white-space:pre-wrap;">${esc(cloudInit)}</div>
          <div><button type="button" class="btn sm" id="copy-egress-ci">Copy Cloud-Init YAML</button></div>
        </div>
        <div data-egress-kit-panel="docker" class="stack hidden" style="gap:8px;">
          <div class="caption">Run on any Linux host with <code>CAP_NET_ADMIN</code> and <code>/dev/net/tun</code>:</div>
          <div class="code-box">${esc(dockerCmd)}</div>
          <div><button type="button" class="btn sm" id="copy-egress-docker">Copy Docker command</button></div>
        </div>
      </div>
    `;
    kit.classList.remove("hidden");
    kit.querySelectorAll("[data-egress-kit-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.egressKitTab;
        kit.querySelectorAll("[data-egress-kit-tab]").forEach((b) => b.classList.toggle("active", b === btn));
        kit.querySelectorAll("[data-egress-kit-panel]").forEach((p) => p.classList.toggle("hidden", p.dataset.egressKitPanel !== target));
      });
    });
    $("#copy-egress-sh")?.addEventListener("click", () => copyText(exitCmd, "Linux exit command copied"));
    $("#copy-egress-token")?.addEventListener("click", () => copyText(token, "Join token copied"));
    $("#copy-egress-ci")?.addEventListener("click", () => copyText(cloudInit, "Cloud-Init YAML copied"));
    $("#copy-egress-docker")?.addEventListener("click", () => copyText(dockerCmd, "Docker command copied"));
    showToast("Static egress deploy kit generated");
  } catch (err) {
    showToast(err.message);
  }
});

initTooltips();
function applyTheme(theme) {
  const next = theme === "dark" ? "dark" : "light";
  document.documentElement.dataset.theme = next;
  const btn = $("#theme-toggle-btn");
  if (!btn) return;
  const isDark = next === "dark";
  btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
  btn.title = isDark ? "Light mode" : "Dark mode";
  btn.innerHTML = isDark
    ? `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2m-7.07-14.07 1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2m-14.66 6.36-1.41 1.41M19.07 4.93l-1.41 1.41"/></svg>`
    : `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`;
}

function initTheme() {
  let saved = "light";
  try {
    const raw = localStorage.getItem("wb_theme");
    if (raw === "dark" || raw === "light") saved = raw;
  } catch {}
  applyTheme(saved);
  $("#theme-toggle-btn")?.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    try {
      localStorage.setItem("wb_theme", next);
    } catch {}
    applyTheme(next);
  });
}

initTheme();
initHostedWorkrrAgent();
sendHostedPageview();
bootstrap();

// ---- Settings Tab (Cloudflare Integration + Alerts) ----

let lastSettingsAlerts = null;

function switchSettingsSubTab(subtab) {
  const target =
    subtab === "cloudflare"
      ? "cloudflare"
      : subtab === "display"
        ? "display"
        : subtab === "privacy"
          ? "privacy"
          : "alerts";
  $$(".settings-tab-btn[data-settings-tab]").forEach((btn) => {
    const active = btn.dataset.settingsTab === target;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  $("#settings-panel-cloudflare")?.classList.toggle("hidden", target !== "cloudflare");
  $("#settings-panel-alerts")?.classList.toggle("hidden", target !== "alerts");
  $("#settings-panel-display")?.classList.toggle("hidden", target !== "display");
  $("#settings-panel-privacy")?.classList.toggle("hidden", target !== "privacy");
}

$$(".settings-tab-btn[data-settings-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchSettingsSubTab(btn.dataset.settingsTab));
});

function setInlineResult(el, ok, text) {
  if (!el) return;
  el.classList.remove("hidden");
  el.style.color = ok ? "var(--ok, #16a34a)" : "var(--danger, #dc2626)";
  el.textContent = text;
}

function renderSettingsAlerts(alerts) {
  lastSettingsAlerts = alerts || {
    enabled: false,
    email_enabled: false,
    email_recipients: [],
    webhook_enabled: false,
    webhook_url: "",
    webhook_format: "generic",
    events: ["device.pending", "member.joined", "tunnel.public_enabled"],
  };
  const isMember = activeNetwork()?.role === "member";
  const badge = $("#settings-alerts-status-badge");
  if (badge) {
    if (lastSettingsAlerts.enabled && (lastSettingsAlerts.email_enabled || lastSettingsAlerts.webhook_enabled)) {
      badge.textContent = "Active";
      badge.className = "badge ok";
    } else if (lastSettingsAlerts.enabled) {
      badge.textContent = "No channel";
      badge.className = "badge warn";
    } else {
      badge.textContent = "Off";
      badge.className = "badge";
    }
  }

  const enEl = $("#settings-alerts-enabled");
  if (enEl) enEl.checked = Boolean(lastSettingsAlerts.enabled);
  const emEnEl = $("#settings-alerts-email-enabled");
  if (emEnEl) emEnEl.checked = Boolean(lastSettingsAlerts.email_enabled);
  const emListEl = $("#settings-alerts-email-recipients");
  if (emListEl && document.activeElement !== emListEl) {
    emListEl.value = (lastSettingsAlerts.email_recipients || []).join(", ");
  }
  const whEnEl = $("#settings-alerts-webhook-enabled");
  if (whEnEl) whEnEl.checked = Boolean(lastSettingsAlerts.webhook_enabled);
  const whFmtEl = $("#settings-alerts-webhook-format");
  if (whFmtEl) whFmtEl.value = lastSettingsAlerts.webhook_format || "generic";
  const whUrlEl = $("#settings-alerts-webhook-url");
  if (whUrlEl && document.activeElement !== whUrlEl) {
    whUrlEl.value = lastSettingsAlerts.webhook_url || "";
    whUrlEl.placeholder =
      isMember && lastSettingsAlerts.webhook_configured
        ? "Configured (hidden from members)"
        : "https://hooks.slack.com/services/...";
  }

  const selected = new Set(lastSettingsAlerts.events || []);
  $$("#settings-alerts-events input[type=\"checkbox\"]").forEach((cb) => {
    cb.checked = selected.has(cb.value);
    cb.disabled = isMember;
  });
  ["#settings-alerts-enabled", "#settings-alerts-email-enabled", "#settings-alerts-email-recipients", "#settings-alerts-webhook-enabled", "#settings-alerts-webhook-format", "#settings-alerts-webhook-url", "#settings-alerts-save-btn", "#settings-alerts-test-btn"].forEach((sel) => {
    const el = $(sel);
    if (el) el.disabled = isMember;
  });
}

const FALLBACK_TIMEZONES = [
  "America/New_York",
  "America/Chicago",
  "America/Denver",
  "America/Los_Angeles",
  "America/Phoenix",
  "America/Anchorage",
  "Pacific/Honolulu",
  "America/Toronto",
  "America/Vancouver",
  "America/Sao_Paulo",
  "Europe/London",
  "Europe/Dublin",
  "Europe/Paris",
  "Europe/Berlin",
  "Europe/Amsterdam",
  "Europe/Madrid",
  "Europe/Stockholm",
  "Asia/Dubai",
  "Asia/Kolkata",
  "Asia/Singapore",
  "Asia/Tokyo",
  "Asia/Seoul",
  "Asia/Shanghai",
  "Australia/Sydney",
  "Pacific/Auckland",
];

function renderSettingsTimezone() {
  const sel = $("#settings-tz-select");
  if (!sel) return;
  const browserTz = getBrowserTimeZone();
  if (sel.options.length === 0) {
    let zones = FALLBACK_TIMEZONES;
    try {
      if (typeof Intl.supportedValuesOf === "function") {
        const list = Intl.supportedValuesOf("timeZone");
        if (Array.isArray(list) && list.length > 0) zones = list;
      }
    } catch {
      zones = FALLBACK_TIMEZONES;
    }
    const opts = [
      `<option value="local">Local (Browser — ${esc(browserTz)})</option>`,
      `<option value="UTC">UTC (Coordinated Universal Time)</option>`,
      ...zones
        .filter((z) => z !== "UTC")
        .map((z) => `<option value="${esc(z)}">${esc(z)}</option>`),
    ];
    sel.innerHTML = opts.join("");
  }
  const current = state.timezone || "local";
  if (![...sel.options].some((o) => o.value === current)) {
    const opt = document.createElement("option");
    opt.value = current;
    opt.textContent = current;
    sel.appendChild(opt);
  }
  sel.value = current;
  updateSettingsTimezonePreview(current);
}

function updateSettingsTimezonePreview(pref) {
  const now = Date.now();
  const effective = resolveEffectiveTimeZone(pref);
  const badge = $("#settings-tz-status-badge");
  if (badge) {
    badge.textContent = pref === "local" ? `Local (${effective})` : effective;
  }
  const localEl = $("#settings-tz-preview-local");
  if (localEl) localEl.textContent = fmtDateTime(now, pref);
  const utcEl = $("#settings-tz-preview-utc");
  if (utcEl) utcEl.textContent = fmtUtcIso(now);
}

$("#settings-tz-select")?.addEventListener("change", (e) => {
  updateSettingsTimezonePreview(e.target.value);
});

$("#settings-tz-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const tz = $("#settings-tz-select")?.value || "local";
  const btn = $("#settings-tz-save-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await api("/v1/me/preferences", {
      method: "PATCH",
      body: JSON.stringify({ timezone: tz }),
    });
    state.timezone = res.timezone || tz;
    localStorage.setItem("wb_timezone", state.timezone);
    if (state.user) state.user.timezone = state.timezone;
    updateSettingsTimezonePreview(state.timezone);
    showToast(`Timezone saved (${state.timezone === "local" ? getBrowserTimeZone() : state.timezone})`);
  } catch (err) {
    showToast(err.message || "Failed to save timezone");
  } finally {
    if (btn) btn.disabled = false;
  }
});

// ---- Settings: Privacy & Data (GDPR Export & Account Deletion) ----

$("#settings-privacy-export-btn")?.addEventListener("click", async () => {
  const btn = $("#settings-privacy-export-btn");
  const statusEl = $("#settings-privacy-export-status");
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.classList.add("hidden");
  try {
    const data = await api("/v1/me/export");
    const json = JSON.stringify(data, null, 2);
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const dateStamp = new Date().toISOString().slice(0, 10);
    const a = document.createElement("a");
    a.href = url;
    a.download = `wirebeam-data-export-${dateStamp}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setInlineResult(statusEl, true, "Your data export has been downloaded.");
    showToast("Data export downloaded");
  } catch (err) {
    const msg = err.message || "Failed to export data";
    setInlineResult(statusEl, false, msg);
    showToast(msg);
  } finally {
    if (btn) btn.disabled = false;
  }
});

$("#settings-privacy-delete-confirm")?.addEventListener("input", (e) => {
  const btn = $("#settings-privacy-delete-btn");
  if (btn) btn.disabled = e.target.value.trim() !== "DELETE";
});

$("#settings-privacy-delete-btn")?.addEventListener("click", async () => {
  const input = $("#settings-privacy-delete-confirm");
  const btn = $("#settings-privacy-delete-btn");
  const statusEl = $("#settings-privacy-delete-status");
  if (!input || input.value.trim() !== "DELETE") return;
  if (btn) btn.disabled = true;
  if (statusEl) statusEl.classList.add("hidden");
  try {
    await api("/v1/me", { method: "DELETE" });
    disconnectNetworkStream();
    state.authenticated = false;
    state.user = null;
    state.networks = [];
    state.activeNetworkId = "";
    resetNetworkScopedState();
    try {
      localStorage.removeItem("wb_network_id");
      localStorage.removeItem("wb_token");
    } catch {}
    showToast("Your account has been permanently deleted.");
    location.href = IS_APP_HOST ? "https://wirebeam.io" : "/";
  } catch (err) {
    const msg = err.message || "Failed to delete account";
    setInlineResult(statusEl, false, msg);
    showToast(msg);
    if (btn) btn.disabled = input.value.trim() !== "DELETE";
  }
});

async function loadSettings() {
  renderSettingsTimezone();
  const net = activeNetwork();
  if (!net) return;
  try {
    const alertsData = await api(`/v1/networks/${net.id}/alerts`);
    renderSettingsAlerts(alertsData.alerts);
  } catch (err) {
    showToast(err.message || "Failed to load settings");
  }
  for (const fn of __wbProHooks.onSettingsLoad) {
    try { fn(net); } catch {}
  }
}

function collectSettingsAlertsPayload() {
  const rawEmails = ($("#settings-alerts-email-recipients")?.value || "").trim();
  const email_recipients = rawEmails
    ? rawEmails.split(",").map((s) => s.trim()).filter(Boolean)
    : [];
  const events = Array.from($$("#settings-alerts-events input[type=\"checkbox\"]:checked")).map((cb) => cb.value);
  return {
    enabled: Boolean($("#settings-alerts-enabled")?.checked),
    email_enabled: Boolean($("#settings-alerts-email-enabled")?.checked),
    email_recipients,
    webhook_enabled: Boolean($("#settings-alerts-webhook-enabled")?.checked),
    webhook_url: ($("#settings-alerts-webhook-url")?.value || "").trim(),
    webhook_format: $("#settings-alerts-webhook-format")?.value || "generic",
    events,
  };
}

$("#settings-alerts-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const net = activeNetwork();
  if (!net) return;
  const btn = $("#settings-alerts-save-btn");
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/v1/networks/${net.id}/alerts`, {
      method: "PUT",
      body: JSON.stringify(collectSettingsAlertsPayload()),
    });
    renderSettingsAlerts(res.alerts);
    showToast("Alert settings saved");
  } catch (err) {
    showToast(err.message || "Failed to save alert settings");
  } finally {
    if (btn) btn.disabled = false;
  }
});

$("#settings-alerts-test-btn")?.addEventListener("click", async () => {
  const net = activeNetwork();
  if (!net) return;
  const btn = $("#settings-alerts-test-btn");
  const resEl = $("#settings-alerts-test-result");
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/v1/networks/${net.id}/alerts/test`, {
      method: "POST",
      body: JSON.stringify(collectSettingsAlertsPayload()),
    });
    const parts = [];
    if (res.result?.email?.attempted) {
      parts.push(`Email: ${res.result.email.sent}/${res.result.email.attempted} sent${res.result.email.reasons?.length ? ` (${res.result.email.reasons.join(", ")})` : ""}`);
    }
    if (res.result?.webhook?.attempted) {
      parts.push(`Webhook: ${res.result.webhook.ok ? `HTTP ${res.result.webhook.status}` : res.result.webhook.error || "failed"}`);
    }
    setInlineResult(resEl, Boolean(res.ok), parts.join(" · ") || (res.ok ? "Test alert sent." : "Test alert failed."));
  } catch (err) {
    setInlineResult(resEl, false, err.message || "Test alert failed.");
  } finally {
    if (btn) btn.disabled = false;
  }
});

// ---- Onboarding Wizard & Finish Setup Checklist ----

const WIZ_GOALS = [
  { id: "mesh", title: "Private Mesh VPN", desc: "Connect laptops, servers & homelab privately", pro: false },
  { id: "tunnels", title: "HTTPS Tunnels", desc: "Share localhost securely or on your own domain", pro: false },
  { id: "ai", title: "Zero-Key Wirebeam AI", desc: "65 models at ai.<network>.wirebeam.io (mesh-only) with tag spend caps", pro: true },
  { id: "egress", title: "Static Egress & Audit Logs", desc: "Fixed IPs, compliance exports & 100 GB relay", pro: true },
];

const WIZ_PRO_FEATURES = [
  { goal: "ai", text: "Wirebeam AI — zero-key proxy for 65 models + tag budgets" },
  { goal: "tunnels", text: "1-click Cloudflare custom tunnel domains + Repair DNS" },
  { goal: "ai", text: "Connect your own Cloudflare account ($0 Wirebeam AI fees)" },
  { goal: "egress", text: "100 GB/mo fallback TURN relay allowance (20x Free, no overages)" },
  { goal: "egress", text: "Per-device relay analytics, audit logs & CSV/JSON exports" },
];

const wizardState = {
  step: 1,
  goals: new Set(["mesh", "tunnels"]),
  os: "macOS",
  joinToken: "",
  joinNetId: "",
  pollTimer: null,
};

function sanitizeWizSlug(raw) {
  return (raw || "").toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || "my-team";
}

function wizTotalSteps() {
  return state.features.billing && state.subscriptionTier === "free" ? 4 : 3;
}

function stopWizardPolling() {
  if (wizardState.pollTimer) {
    clearInterval(wizardState.pollTimer);
    wizardState.pollTimer = null;
  }
}

function populateWizTimezones() {
  const sel = $("#wiz-tz-select");
  if (!sel) return;
  const browserTz = getBrowserTimeZone();
  if (sel.options.length === 0) {
    let zones = FALLBACK_TIMEZONES;
    try {
      if (typeof Intl.supportedValuesOf === "function") {
        const list = Intl.supportedValuesOf("timeZone");
        if (Array.isArray(list) && list.length > 0) zones = list;
      }
    } catch {
      zones = FALLBACK_TIMEZONES;
    }
    sel.innerHTML = [
      `<option value="local">Local (Browser — ${esc(browserTz)})</option>`,
      `<option value="UTC">UTC (Coordinated Universal Time)</option>`,
      ...zones.filter((z) => z !== "UTC").map((z) => `<option value="${esc(z)}">${esc(z)}</option>`),
    ].join("");
  }
  sel.value = state.timezone || "local";
}

function updateWizPreviews() {
  const slug = sanitizeWizSlug($("#wiz-net-name")?.value || activeNetwork()?.name || "personal");
  if ($("#wiz-preview-dns")) $("#wiz-preview-dns").textContent = `*.${slug}.wirebeam.io`;
  if ($("#wiz-preview-tunnel")) $("#wiz-preview-tunnel").textContent = `https://app-${slug}.wirebeam.app`;
  const tzPref = $("#wiz-tz-select")?.value || state.timezone || "local";
  const now = Date.now();
  if ($("#wiz-preview-local")) $("#wiz-preview-local").textContent = fmtDateTime(now, tzPref);
  if ($("#wiz-preview-utc")) $("#wiz-preview-utc").textContent = fmtUtcIso(now);

  const net = activeNetwork();
  const netSuffix = (net?.dns_suffix || slug).split(".")[0] || slug;
  if ($("#wiz-tunnel-cmd")) {
    $("#wiz-tunnel-cmd").textContent =
      `$ wirebeam share 3000 --slug app\n✓ https://app-${netSuffix}.wirebeam.app\n\n$ wirebeam share 8080 --slug demo --domain wirebeam.dev --public\n✓ https://demo-${netSuffix}.wirebeam.dev`;
  }
  if ($("#wiz-alert-email")) {
    $("#wiz-alert-email").textContent = state.user?.email || (state.user?.username ? `@${state.user.username}` : "your account");
  }
  if ($("#wiz-funnel-net-name")) {
    $("#wiz-funnel-net-name").textContent = net?.name || slug;
  }
  const pickedPro = [];
  if (wizardState.goals.has("ai")) pickedPro.push("Wirebeam AI");
  if (wizardState.goals.has("egress")) pickedPro.push("Static Egress & Audit Logs");
  if (wizardState.goals.has("tunnels")) pickedPro.push("Custom Tunnel Domains");
  if ($("#wiz-pro-banner")) {
    $("#wiz-pro-banner").textContent = pickedPro.length
      ? `Based on your goals, Pro unlocks ${pickedPro.join(", ")} for ${net?.name || slug}.`
      : "Upgrade anytime for zero-fee AI, custom tunnel domains, and 100 GB/mo relay.";
  }
  const listEl = $("#wiz-pro-benefits");
  if (listEl) {
    const sorted = [...WIZ_PRO_FEATURES].sort(
      (a, b) => Number(wizardState.goals.has(b.goal)) - Number(wizardState.goals.has(a.goal)),
    );
    listEl.innerHTML = sorted
      .map((f) => {
        const hi = wizardState.goals.has(f.goal);
        return `<li class="${hi ? "matched" : ""}"><span>&#10003;</span><span>${esc(f.text)}${hi ? ` <span class="caption" style="color:var(--primary,#2563eb);">• matched goal</span>` : ""}</span></li>`;
      })
      .join("");
  }
}

function renderWizStepper() {
  const el = $("#wiz-stepper");
  if (!el) return;
  const total = wizTotalSteps();
  const labels = ["1. Workspace & TZ", "2. First Device", "3. Tunnels & Alerts", "4. Upgrade to Pro"].slice(0, total);
  el.innerHTML = labels
    .map((label, idx) => {
      const s = idx + 1;
      const cls = s === wizardState.step ? "active" : s < wizardState.step ? "done" : "";
      return `<button type="button" class="wizard-step-pill ${cls}" data-wiz-step="${s}">${s < wizardState.step ? "&#10003; " : ""}${esc(label)}</button>`;
    })
    .join("");
}

function renderWizGoals() {
  const grid = $("#wiz-goals-grid");
  if (!grid) return;
  grid.innerHTML = WIZ_GOALS.map((g) => {
    const sel = wizardState.goals.has(g.id);
    return `
      <button type="button" class="wizard-goal-card ${sel ? "selected" : ""}" data-wiz-goal="${g.id}">
        <div class="row between gap">
          <strong style="font-size:0.88rem;">${sel ? "&#10003; " : ""}${esc(g.title)}</strong>
          ${g.pro ? `<span class="badge accent">Pro</span>` : ""}
        </div>
        <span class="caption muted">${esc(g.desc)}</span>
      </button>`;
  }).join("");
}

function getWizOsCommand(os, token) {
  const tok = token || "<wb_join_token>";
  if (os === "macOS") {
    return { label: "macOS (Apple Silicon / Intel)", cmd: `curl -fsSL ${location.origin}/install.sh | sh -s -- ${tok}` };
  }
  if (os === "Linux") {
    return { label: "Linux (systemd / headless server)", cmd: `curl -fsSL ${location.origin}/install.sh | sudo sh -s -- ${tok}` };
  }
  if (os === "Windows") {
    return { label: "Windows (PowerShell as Admin)", cmd: `irm ${location.origin}/install.ps1 | iex; wirebeam up --key ${tok}` };
  }
  return {
    label: "Docker container",
    cmd: `docker run -d --name wirebeam --cap-add=NET_ADMIN --device=/dev/net/tun -e WB_JOIN_TOKEN=${tok} ghcr.io/workrr-ai/wirebeam`,
  };
}

function renderWizOsTabs() {
  const tabs = $("#wiz-os-tabs");
  if (!tabs) return;
  const oss = ["macOS", "Linux", "Windows", "Docker"];
  tabs.innerHTML = oss
    .map((os) => `<button type="button" class="wizard-os-btn ${wizardState.os === os ? "active" : ""}" data-wiz-os="${os}">${os}</button>`)
    .join("");
  const info = getWizOsCommand(wizardState.os, wizardState.joinToken);
  if ($("#wiz-os-label")) $("#wiz-os-label").textContent = info.label;
  if ($("#wiz-os-cmd")) $("#wiz-os-cmd").textContent = info.cmd;
}

async function ensureWizJoinToken() {
  const net = activeNetwork();
  if (!net || net.role === "member") return;
  if (wizardState.joinToken && wizardState.joinNetId === net.id) {
    renderWizOsTabs();
    return;
  }
  try {
    const res = await api(`/v1/networks/${net.id}/auth-keys`, {
      method: "POST",
      body: JSON.stringify({
        label: "onboarding-device",
        pre_approved: true,
        ephemeral: false,
        max_uses: 1,
        expires_in_seconds: 86400,
      }),
    });
    wizardState.joinToken = res.join_token || "";
    wizardState.joinNetId = net.id;
    renderWizOsTabs();
  } catch (err) {
    if ($("#wiz-os-cmd")) $("#wiz-os-cmd").textContent = `Could not generate setup key: ${err.message}`;
  }
}

async function pollWizDeviceStatus() {
  const net = activeNetwork();
  if (!net) return;
  const netId = net.id;
  try {
    const data = await api(`/v1/networks/${netId}/nodes`);
    if (state.activeNetworkId !== netId) return;
    const nodes = data.nodes || [];
    state.nodes = nodes;
    state.nodesNetworkId = netId;
    const dot = $("#wiz-device-dot");
    const title = $("#wiz-device-title");
    const sub = $("#wiz-device-sub");
    if (nodes.length > 0) {
      const first = nodes[0];
      if (dot) dot.className = "wizard-dot ok";
      if (title) title.textContent = `${first.name} connected (${first.ipv4_cidr.split("/")[0]})`;
      if (sub) sub.textContent = `BeamDNS live: ${first.name}.${net.dns_suffix}`;
      stopWizardPolling();
    } else {
      if (dot) dot.className = "wizard-dot";
      if (title) title.textContent = "Waiting for first device to connect...";
      if (sub) sub.textContent = "We check automatically every few seconds. You can also skip and connect later.";
    }
  } catch {
    // Non-fatal polling error
  }
}

function goToWizStep(step) {
  const total = wizTotalSteps();
  wizardState.step = Math.max(1, Math.min(total, step));
  stopWizardPolling();
  for (let i = 1; i <= 4; i++) {
    $(`#wiz-step-${i}`)?.classList.toggle("hidden", i !== wizardState.step);
  }
  const prev = $("#wiz-prev-btn");
  if (prev) prev.disabled = wizardState.step === 1;
  const next = $("#wiz-next-btn");
  if (next) {
    if (wizardState.step === total && total === 3) next.textContent = "Finish Setup";
    else if (wizardState.step === 4) next.classList.add("hidden");
    else {
      next.classList.remove("hidden");
      next.textContent = "Continue →";
    }
  }
  renderWizStepper();
  updateWizPreviews();
  if (wizardState.step === 2) {
    ensureWizJoinToken();
    pollWizDeviceStatus();
    wizardState.pollTimer = setInterval(pollWizDeviceStatus, 4000);
  }
}

function openOnboardingWizard(startStep = 1) {
  const dlg = $("#onboarding-wizard-modal");
  if (!dlg) return;
  wizardState.goals = new Set(
    state.onboardingGoals?.length ? state.onboardingGoals : ["mesh", "tunnels"],
  );
  const net = activeNetwork();
  if ($("#wiz-net-name")) $("#wiz-net-name").value = net?.name || "personal";
  populateWizTimezones();
  renderWizGoals();
  renderWizOsTabs();
  goToWizStep(startStep);
  if (!dlg.open) dlg.showModal();
}

async function completeOnboarding() {
  stopWizardPolling();
  try {
    await api("/v1/me/preferences", {
      method: "PATCH",
      body: JSON.stringify({
        onboarding_completed: true,
        onboarding_goals: Array.from(wizardState.goals),
      }),
    });
    state.onboardingCompleted = true;
    state.onboardingGoals = Array.from(wizardState.goals);
  } catch {
    // Non-fatal
  }
  const dlg = $("#onboarding-wizard-modal");
  if (dlg?.open) dlg.close();
  loadDevices();
  refreshFinishSetupChecklist();
}

$("#wiz-stepper")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-wiz-step]");
  if (btn) goToWizStep(Number(btn.dataset.wizStep));
});
$("#wiz-goals-grid")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-wiz-goal]");
  if (!btn) return;
  const id = btn.dataset.wizGoal;
  if (wizardState.goals.has(id)) wizardState.goals.delete(id);
  else wizardState.goals.add(id);
  renderWizGoals();
  updateWizPreviews();
});
$("#wiz-os-tabs")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-wiz-os]");
  if (!btn) return;
  wizardState.os = btn.dataset.wizOs;
  renderWizOsTabs();
});
$("#wiz-net-name")?.addEventListener("input", updateWizPreviews);
$("#wiz-tz-select")?.addEventListener("change", updateWizPreviews);
$("#wiz-copy-cmd-btn")?.addEventListener("click", () => {
  const cmd = $("#wiz-os-cmd")?.textContent || "";
  if (cmd) copyText(cmd);
});
$("#wiz-prev-btn")?.addEventListener("click", () => goToWizStep(wizardState.step - 1));
$("#wiz-skip-btn")?.addEventListener("click", completeOnboarding);
$("#wiz-close-btn")?.addEventListener("click", completeOnboarding);
$("#wiz-continue-free-btn")?.addEventListener("click", completeOnboarding);
$("#onboarding-wizard-modal")?.addEventListener("close", stopWizardPolling);

$("#wiz-start-pro-btn")?.addEventListener("click", async () => {
  await completeOnboarding();
  if (state.features?.billing && $(`[data-tab="billing"]`)) {
    switchTab("billing");
  } else {
    showToast("Hosted Pro is available on Wirebeam Cloud.");
  }
});

$("#wiz-next-btn")?.addEventListener("click", async () => {
  const total = wizTotalSteps();
  const btn = $("#wiz-next-btn");
  if (wizardState.step === 1) {
    const tz = $("#wiz-tz-select")?.value || "local";
    const goals = Array.from(wizardState.goals);
    const desiredName = ($("#wiz-net-name")?.value || "").trim();
    if (btn) btn.disabled = true;
    try {
      const prefRes = await api("/v1/me/preferences", {
        method: "PATCH",
        body: JSON.stringify({ timezone: tz, onboarding_goals: goals }),
      });
      state.timezone = prefRes.timezone || tz;
      state.onboardingGoals = prefRes.onboarding_goals || goals;
      localStorage.setItem("wb_timezone", state.timezone);

      const cur = activeNetwork();
      if (
        cur &&
        desiredName &&
        desiredName !== cur.name &&
        cur.name === "personal" &&
        (state.nodes || []).length === 0
      ) {
        try {
          const created = await api("/v1/networks", {
            method: "POST",
            body: JSON.stringify({ name: desiredName }),
          });
          if (created.network) {
            state.networks.push(created.network);
            state.activeNetworkId = created.network.id;
            localStorage.setItem("wb_network_id", state.activeNetworkId);
            resetNetworkScopedState();
            renderNetworkSelect();
            connectNetworkStream(state.activeNetworkId);
            wizardState.joinToken = "";
            wizardState.joinNetId = "";
          }
        } catch {
          // Keep current network if creation fails
        }
      }
      goToWizStep(2);
    } catch (err) {
      showToast(err.message || "Failed to save preferences");
    } finally {
      if (btn) btn.disabled = false;
    }
    return;
  }

  if (wizardState.step === 3) {
    const net = activeNetwork();
    if ($("#wiz-optin-alerts")?.checked && net && net.role !== "member" && state.user?.email) {
      try {
        await api(`/v1/networks/${net.id}/alerts`, {
          method: "PUT",
          body: JSON.stringify({
            enabled: true,
            email_enabled: true,
            email_recipients: [state.user.email],
            webhook_enabled: false,
            webhook_url: "",
            webhook_format: "generic",
            events: ["device.pending", "member.joined", "tunnel.public_enabled", "tunnel.dns_drift"],
          }),
        });
      } catch {
        // Non-fatal
      }
    }
    if (total === 3) {
      await completeOnboarding();
      return;
    }
    goToWizStep(4);
    return;
  }

  goToWizStep(wizardState.step + 1);
});

$("#open-wizard-btn")?.addEventListener("click", () => openOnboardingWizard(1));
$("#settings-rerun-wizard-btn")?.addEventListener("click", () => openOnboardingWizard(1));
$("#dismiss-setup-checklist-btn")?.addEventListener("click", () => {
  const net = activeNetwork();
  if (net) localStorage.setItem(`wb_hide_checklist_${net.id}`, "1");
  $("#finish-setup-card")?.classList.add("hidden");
});

async function refreshFinishSetupChecklist() {
  const card = $("#finish-setup-card");
  const net = activeNetwork();
  if (!card || !net || net.role === "member") {
    card?.classList.add("hidden");
    return;
  }
  if (localStorage.getItem(`wb_hide_checklist_${net.id}`) === "1") {
    card.classList.add("hidden");
    return;
  }
  try {
    const [tunData, alertData, memData] = await Promise.all([
      api(`/v1/networks/${net.id}/tunnels`).catch(() => ({ tunnels: [] })),
      api(`/v1/networks/${net.id}/alerts`).catch(() => ({ alerts: {} })),
      api(`/v1/networks/${net.id}/members`).catch(() => ({ members: [], invites: [] })),
    ]);
    const hasDevice = (state.nodes || []).length > 0;
    const hasAlerts = Boolean(alertData.alerts?.enabled && (alertData.alerts?.email_enabled || alertData.alerts?.webhook_enabled));
    const hasTunnel = (tunData.tunnels || []).length > 0;
    const hasTeam = (memData.members || []).length > 1 || (memData.invites || []).length > 0;

    const items = [
      { id: "tz", title: "Workspace & Timezone", done: true, cta: "Settings → Display", tab: "settings", sub: "display" },
      { id: "device", title: "Connect 1st Device", done: hasDevice, cta: "Open Setup Wizard", wizard: true },
      { id: "alerts", title: "Enable Email Alerts", done: hasAlerts, cta: "Settings → Alerts", tab: "settings", sub: "alerts" },
      { id: "tunnel", title: "Create HTTPS Tunnel", done: hasTunnel, cta: "Tunnels → + New", tab: "tunnels" },
      { id: "team", title: "Invite Teammate", done: hasTeam, cta: "Team → Invite", tab: "team" },
    ];
    const doneCount = items.filter((i) => i.done).length;
    if (doneCount === items.length) {
      card.classList.add("hidden");
      return;
    }
    const pct = Math.round((doneCount / items.length) * 100);
    if ($("#setup-net-name")) $("#setup-net-name").textContent = net.name;
    if ($("#setup-progress-badge")) $("#setup-progress-badge").textContent = `${doneCount} of ${items.length} done`;
    if ($("#setup-progress-fill")) $("#setup-progress-fill").style.width = `${pct}%`;
    if ($("#setup-subtitle")) {
      const tzLabel = state.timezone === "local" ? `Local (${getBrowserTimeZone()})` : state.timezone;
      $("#setup-subtitle").textContent = `Timezone: ${tzLabel} · Complete these steps to unlock tunnels, alerts, and Pro features.`;
    }
    const grid = $("#setup-checklist-grid");
    if (grid) {
      grid.innerHTML = items
        .map(
          (i) => `
          <button type="button" class="setup-checklist-tile ${i.done ? "done" : ""}" data-setup-tab="${i.tab || ""}" data-setup-sub="${i.sub || ""}" data-setup-wizard="${i.wizard ? "1" : ""}">
            <span class="caption" style="font-weight:600;color:${i.done ? "var(--ok,#16a34a)" : "var(--ink)"};">${i.done ? "&#10003; " : "&#9675; "}${esc(i.title)}</span>
            <span class="caption muted">${i.done ? "Complete" : esc(i.cta)}</span>
          </button>`,
        )
        .join("");
    }
    card.classList.remove("hidden");
  } catch {
    card.classList.add("hidden");
  }
}

$("#setup-checklist-grid")?.addEventListener("click", (e) => {
  const btn = e.target.closest(".setup-checklist-tile");
  if (!btn) return;
  if (btn.dataset.setupWizard === "1") {
    openOnboardingWizard(2);
    return;
  }
  const tab = btn.dataset.setupTab;
  if (tab) {
    switchTab(tab);
    if (tab === "settings" && btn.dataset.setupSub) {
      switchSettingsSubTab(btn.dataset.setupSub);
    }
  }
});

// Unified Tag Registry & Pickers (select existing network tags or add new inline).
const __wbTagPickers = [];
let __wbTagPickerSeq = 0;
let __wbDeviceTagsCallback = null;

function cleanStoredTag(raw) {
  return String(raw ?? "").trim().slice(0, 32);
}

function normalizeTagValue(raw) {
  return String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_.:-]/g, "")
    .slice(0, 32);
}

function getTagFieldLabel(input, fallback = "Tag") {
  const label = input.closest("label");
  if (!label) return fallback;
  const labelWithTip = label.querySelector(".label-with-tip");
  if (labelWithTip) {
    const clone = labelWithTip.cloneNode(true);
    clone.querySelectorAll(".tip-btn").forEach((el) => el.remove());
    const txt = clone.textContent.replace(/\s+/g, " ").trim();
    if (txt) return txt;
  }
  const span = label.querySelector("span");
  if (span) {
    const txt = span.textContent.replace(/\s+/g, " ").trim();
    if (txt) return txt;
  }
  return fallback;
}

function getNetworkTags() {
  const set = new Set();
  for (const n of state.nodes || []) {
    for (const t of n.tags || []) {
      const clean = cleanStoredTag(t);
      if (clean && clean !== "*") set.add(clean);
    }
  }
  for (const t of state.extraTags || []) {
    const clean = cleanStoredTag(t);
    if (clean && clean !== "*") set.add(clean);
  }
  return [...set].sort();
}

function refreshAllTagPickers() {
  for (const picker of __wbTagPickers) {
    if (picker.el?.isConnected) picker.refresh();
  }
}

function registerExtraTags(tags) {
  let changed = false;
  for (const raw of tags || []) {
    const clean = cleanStoredTag(raw);
    if (clean && clean !== "*" && !state.extraTags.has(clean)) {
      state.extraTags.add(clean);
      changed = true;
    }
  }
  if (changed) refreshAllTagPickers();
}

function enhanceSingleTagInput(target, opts = {}) {
  const input = typeof target === "string" ? $(target) : target;
  if (!input) return null;
  if (input._wbTagPicker) {
    input._wbTagPicker.refresh();
    return input._wbTagPicker;
  }
  const allowWildcard = Boolean(opts.allowWildcard);
  const allowEmpty = Boolean(opts.allowEmpty);
  const emptyLabel = opts.emptyLabel || "None (optional)";
  const defaultVal = opts.defaultValue !== undefined ? opts.defaultValue : (allowWildcard ? "*" : "");
  const fieldLabel = getTagFieldLabel(input, "Tag");
  const baseId = input.id || `wb-tag-${++__wbTagPickerSeq}`;

  input.classList.add("hidden");
  const wrap = document.createElement("div");
  wrap.className = "wb-tag-single";
  const select = document.createElement("select");
  select.id = `${baseId}-select`;
  select.className = "wb-tag-select";
  select.setAttribute("aria-label", fieldLabel);
  const newInput = document.createElement("input");
  newInput.id = `${baseId}-new`;
  newInput.type = "text";
  newInput.className = "wb-tag-new-input hidden";
  newInput.placeholder = "New tag name (e.g. prod)";
  newInput.maxLength = 32;
  newInput.setAttribute("aria-label", `New ${fieldLabel.toLowerCase()}`);
  wrap.append(select, newInput);
  input.insertAdjacentElement("afterend", wrap);
  const parentLabel = input.closest("label");
  if (parentLabel && !parentLabel.htmlFor) parentLabel.htmlFor = select.id;

  function renderOptions(currentVal, renderOpts = {}) {
    const preserveNew = Boolean(renderOpts.preserveNew && select.value === "__new__");
    const tags = getNetworkTags();
    const val = String(currentVal ?? input.value ?? defaultVal).trim();
    const isCustom = Boolean(val && val !== "*" && !tags.includes(val));
    if (isCustom && !preserveNew) {
      tags.push(val);
      tags.sort();
    }
    const parts = [];
    if (allowWildcard) parts.push(`<option value="*">* (All devices)</option>`);
    if (allowEmpty) parts.push(`<option value="">${esc(emptyLabel)}</option>`);
    for (const t of tags) parts.push(`<option value="${esc(t)}">${esc(t)}</option>`);
    parts.push(`<option value="__new__">+ Add new tag…</option>`);
    select.innerHTML = parts.join("");
    if (preserveNew) {
      select.value = "__new__";
      newInput.classList.remove("hidden");
      return;
    }
    if (val === "*" && allowWildcard) {
      select.value = "*";
      input.value = "*";
    } else if (!val && allowEmpty) {
      select.value = "";
      input.value = "";
    } else if (val && tags.includes(val)) {
      select.value = val;
      input.value = val;
    } else if (allowWildcard) {
      select.value = "*";
      input.value = "*";
    } else if (allowEmpty) {
      select.value = "";
      input.value = "";
    } else {
      select.value = tags[0] || "__new__";
      input.value = tags[0] || "";
      newInput.classList.toggle("hidden", select.value !== "__new__");
    }
    if (select.value !== "__new__") {
      newInput.classList.add("hidden");
    }
  }

  function commitPending() {
    if (select.value !== "__new__") return true;
    const clean = normalizeTagValue(newInput.value);
    if (!clean || clean === "*") return false;
    registerExtraTags([clean]);
    input.value = clean;
    newInput.value = "";
    renderOptions(clean);
    return true;
  }

  select.addEventListener("change", () => {
    if (select.value === "__new__") {
      newInput.classList.remove("hidden");
      newInput.value = "";
      newInput.focus();
      input.value = "";
    } else {
      newInput.classList.add("hidden");
      newInput.value = "";
      input.value = select.value;
    }
  });

  newInput.addEventListener("input", () => {
    const clean = normalizeTagValue(newInput.value);
    input.value = clean;
  });

  newInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      const clean = normalizeTagValue(newInput.value);
      if (clean && clean !== "*") {
        ev.preventDefault();
        registerExtraTags([clean]);
        input.value = clean;
        newInput.value = "";
        renderOptions(clean);
        select.focus();
      }
    }
  });

  const picker = {
    el: wrap,
    refresh: () => renderOptions(input.value, { preserveNew: true }),
    commitPending,
    setValue: (v) => {
      const val = cleanStoredTag(v);
      input.value = val;
      newInput.value = "";
      if (val && val !== "*") registerExtraTags([val]);
      renderOptions(val);
    },
    focus: () => select.focus(),
    focusNew: () => newInput.focus(),
  };
  input._wbTagPicker = picker;
  __wbTagPickers.push(picker);
  renderOptions(input.value || defaultVal);
  return picker;
}

function enhanceMultiTagInput(target, opts = {}) {
  const input = typeof target === "string" ? $(target) : target;
  if (!input) return null;
  if (input._wbTagPicker) {
    input._wbTagPicker.refresh();
    return input._wbTagPicker;
  }
  const selected = new Set(
    String(input.value || "")
      .split(",")
      .map(cleanStoredTag)
      .filter((t) => t && t !== "*"),
  );
  if (selected.size) registerExtraTags([...selected]);
  const fieldLabel = getTagFieldLabel(input, "Tags");
  const baseId = input.id || `wb-tags-${++__wbTagPickerSeq}`;

  input.classList.add("hidden");
  const wrap = document.createElement("div");
  wrap.className = "wb-tag-multi";
  const pillsEl = document.createElement("div");
  pillsEl.className = "wb-tag-pills";
  pillsEl.setAttribute("role", "group");
  pillsEl.setAttribute("aria-label", fieldLabel);
  const addRow = document.createElement("div");
  addRow.className = "wb-tag-add-row";
  const newInput = document.createElement("input");
  newInput.id = `${baseId}-new`;
  newInput.type = "text";
  newInput.placeholder = opts.placeholder || "Add new tag…";
  newInput.maxLength = 32;
  newInput.setAttribute("aria-label", `Add ${fieldLabel.toLowerCase()}`);
  const addBtn = document.createElement("button");
  addBtn.type = "button";
  addBtn.className = "btn sm";
  addBtn.textContent = "+ Add";
  addRow.append(newInput, addBtn);
  wrap.append(pillsEl, addRow);
  input.insertAdjacentElement("afterend", wrap);
  const parentLabel = input.closest("label");
  if (parentLabel && !parentLabel.htmlFor) parentLabel.htmlFor = newInput.id;

  function syncBacking() {
    input.value = [...selected].join(", ");
  }

  function renderPills() {
    const tags = new Set([...getNetworkTags(), ...selected]);
    const sorted = [...tags].sort();
    if (!sorted.length) {
      pillsEl.innerHTML = `<span class="wb-tag-empty-hint">No tags yet — add one below.</span>`;
      return;
    }
    pillsEl.innerHTML = sorted
      .map((t) => {
        const active = selected.has(t);
        return `<button type="button" class="wb-tag-pill${active ? " selected" : ""}" data-wb-tag="${esc(t)}" aria-pressed="${active ? "true" : "false"}">${esc(t)}</button>`;
      })
      .join("");
  }

  function addNewTag() {
    const clean = normalizeTagValue(newInput.value);
    if (!clean || clean === "*") return false;
    selected.add(clean);
    newInput.value = "";
    syncBacking();
    registerExtraTags([clean]);
    renderPills();
    return true;
  }

  function commitPending() {
    const added = addNewTag();
    if (!added && newInput.value) newInput.value = "";
    return added;
  }

  pillsEl.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-wb-tag]");
    if (!btn) return;
    const tag = btn.dataset.wbTag;
    if (selected.has(tag)) selected.delete(tag);
    else selected.add(tag);
    syncBacking();
    renderPills();
  });

  addBtn.addEventListener("click", addNewTag);
  newInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      addNewTag();
    }
  });

  const picker = {
    el: wrap,
    refresh: renderPills,
    commitPending,
    clearDraft: () => {
      newInput.value = "";
    },
    setValues: (vals) => {
      selected.clear();
      newInput.value = "";
      for (const v of vals || []) {
        const clean = cleanStoredTag(v);
        if (clean && clean !== "*") selected.add(clean);
      }
      if (selected.size) registerExtraTags([...selected]);
      syncBacking();
      renderPills();
    },
    getValues: () => [...selected],
    focus: () => newInput.focus(),
  };
  input._wbTagPicker = picker;
  __wbTagPickers.push(picker);
  syncBacking();
  renderPills();
  return picker;
}

function openDeviceTagsModal({ title, subtitle, initialTags, onSave }) {
  const modal = $("#device-tags-modal");
  if (!modal) return;
  if ($("#device-tags-title")) $("#device-tags-title").textContent = title || "Edit device tags";
  if ($("#device-tags-subtitle")) $("#device-tags-subtitle").textContent = subtitle || "Select existing tags or add a new tag.";
  const picker = enhanceMultiTagInput("#device-tags-input");
  picker?.setValues(initialTags || []);
  __wbDeviceTagsCallback = onSave;
  modal.showModal();
  picker?.focus?.();
}

$("#device-tags-modal")?.addEventListener("close", () => {
  if (!$("#device-tags-modal")?.open) {
    __wbDeviceTagsCallback = null;
    $("#device-tags-input")?._wbTagPicker?.clearDraft?.();
  }
});

$("#device-tags-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const cb = __wbDeviceTagsCallback;
  const picker = $("#device-tags-input")?._wbTagPicker;
  picker?.commitPending?.();
  const tags = picker?.getValues?.() ??
    String($("#device-tags-input")?.value || "").split(",").map(normalizeTagValue).filter(Boolean);
  $("#device-tags-modal")?.close();
  __wbDeviceTagsCallback = null;
  if (!cb) return;
  try {
    await cb(tags);
  } catch (err) {
    showToast(err.message || "Could not update tags");
  }
});

// Enhance core MIT tag inputs
enhanceSingleTagInput("#vr-src", { allowWildcard: true, defaultValue: "*" });
enhanceSingleTagInput("#vr-dst", { allowWildcard: true, defaultValue: "*" });
enhanceSingleTagInput("#egress-route-src-tag", { allowWildcard: true, defaultValue: "*" });
enhanceSingleTagInput("#egress-node-tag", { allowEmpty: true, emptyLabel: "No tag (optional)" });
enhanceMultiTagInput("#key-tags");
enhanceMultiTagInput("#device-tags-input");

// Public extension shell consumed by optional /pro/client.js plugin (hosted Wirebeam Cloud only).
window.WirebeamShell = {
  api,
  getState: () => state,
  activeNetwork,
  switchTab,
  switchSettingsSubTab,
  showToast,
  esc,
  fmtBytes,
  fmtDateTime,
  fmtDate,
  fmtTime,
  fmtRelative,
  fmtUtcIso,
  meterSeverityClass,
  applyRelayMeter,
  copyText,
  setInlineResult,
  renderBreakdown,
  loadTunnels,
  getNetworkTags,
  registerExtraTags,
  refreshAllTagPickers,
  enhanceSingleTagInput,
  enhanceMultiTagInput,
  registerTabTitles: (fn) => __wbProHooks.tabTitles.push(fn),
  onTabActivate: (fn) => __wbProHooks.onTabActivate.push(fn),
  onNetworkChange: (fn) => __wbProHooks.onNetworkChange.push(fn),
  onSettingsLoad: (fn) => __wbProHooks.onSettingsLoad.push(fn),
  onTunnelCreated: (fn) => __wbProHooks.onTunnelCreated.push(fn),
};

