#!/usr/bin/env node
// Zero-dependency Tailscale -> Wirebeam migration helper (MIT Core API).
// Default mode is --dry-run (read-only discovery + translation plan).
// Pass --apply to create/configure the Wirebeam network, invites, ACL rules, and setup keys.

import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { stdin, stdout, stderr } from "node:process";

const HELP = `Usage: node migrate-from-tailscale.mjs [options]

Options:
  --dry-run                Read-only discovery and translation plan (default)
  --apply                  Create/update the Wirebeam network, invites, rules, and setup keys
  --json                   Emit machine-readable JSON output
  --control-plane <URL>    Wirebeam control-plane URL (default: $WIREBEAM_CONTROL_PLANE or https://api.wirebeam.io)
  --network-name <NAME>    Target Wirebeam network name (default: derived from tailnet or "migrated-tailscale")
  --network-id <ID>        Migrate into an existing Wirebeam network ID instead of creating one
  --tailnet <NAME>         Tailscale tailnet name or "-" for default (default: $TAILSCALE_TAILNET or "-")
  --input-json <PATH>      Read pre-exported fixture JSON ({ status, devices, users, acl, dns, serve })
  --out-keys <PATH>        Write generated wb_join_... setup keys & install commands to a 0600 file
  --show-keys              Print full wb_join_... join tokens to stdout (redacted by default)
  -h, --help               Show this help text

Environment variables:
  TAILSCALE_API_KEY        Optional read-only Tailscale API key (recommended for full tailnet export)
  TAILSCALE_TAILNET        Optional Tailscale tailnet name (default "-")
  WIREBEAM_CONTROL_PLANE   Optional Wirebeam control-plane base URL
  WIREBEAM_TOKEN           Optional Wirebeam user Bearer token (otherwise interactive email OTP on --apply)
`;

function parseArgs(argv) {
  const opts = {
    dryRun: true,
    apply: false,
    json: false,
    controlPlane: (process.env.WIREBEAM_CONTROL_PLANE || "https://api.wirebeam.io").replace(/\/+$/, ""),
    networkName: null,
    networkId: null,
    tailnet: process.env.TAILSCALE_TAILNET || "-",
    inputJson: null,
    outKeys: null,
    showKeys: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case "--dry-run":
        opts.dryRun = true;
        opts.apply = false;
        break;
      case "--apply":
        opts.apply = true;
        opts.dryRun = false;
        break;
      case "--json":
        opts.json = true;
        break;
      case "--control-plane":
        opts.controlPlane = next().replace(/\/+$/, "");
        break;
      case "--network-name":
        opts.networkName = next().trim();
        break;
      case "--network-id":
        opts.networkId = next().trim();
        break;
      case "--tailnet":
        opts.tailnet = next().trim();
        break;
      case "--input-json":
        opts.inputJson = next();
        break;
      case "--out-keys":
        opts.outKeys = next();
        break;
      case "--show-keys":
        opts.showKeys = true;
        break;
      case "-h":
      case "--help":
        opts.help = true;
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

/**
 * Strip HuJSON line comments (//), block comments (/* ... *\/), and trailing commas
 * while preserving quoted strings and escape sequences.
 */
export function stripHujson(input) {
  const src = String(input ?? "");
  let out = "";
  let inString = false;
  let escape = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    const nxt = src[i + 1];

    if (inString) {
      out += ch;
      if (escape) {
        escape = false;
      } else if (ch === "\\") {
        escape = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }

    if (ch === "/" && nxt === "/") {
      i += 2;
      while (i < src.length && src[i] !== "\n") i += 1;
      if (i < src.length && src[i] === "\n") out += "\n";
      continue;
    }

    if (ch === "/" && nxt === "*") {
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i += 1;
      i += 1;
      continue;
    }

    out += ch;
  }

  // Remove trailing commas before } or ] outside strings.
  let cleaned = "";
  inString = false;
  escape = false;
  for (let i = 0; i < out.length; i += 1) {
    const ch = out[i];
    if (inString) {
      cleaned += ch;
      if (escape) escape = false;
      else if (ch === "\\") escape = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < out.length && /\s/.test(out[j])) j += 1;
      if (out[j] === "}" || out[j] === "]") {
        continue;
      }
    }
    cleaned += ch;
  }

  return cleaned.trim();
}

function parseAcl(rawAcl) {
  if (!rawAcl) return null;
  if (typeof rawAcl === "object") return rawAcl;
  const cleaned = stripHujson(String(rawAcl));
  if (!cleaned) return null;
  return JSON.parse(cleaned);
}

function sanitizeTag(raw) {
  const s = String(raw ?? "")
    .trim()
    .toLowerCase()
    .replace(/^tag:/, "")
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+/, "")
    .replace(/[-._]+$/, "")
    .slice(0, 32);
  return s || null;
}

function sanitizeNetworkName(raw) {
  const s = String(raw ?? "")
    .trim()
    .replace(/\.ts\.net$/i, "")
    .replace(/[^a-zA-Z0-9._ -]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  return s || "migrated-tailscale";
}

function normalizeEndpointTag(token, warnings, role) {
  const raw = String(token ?? "").trim();
  if (!raw) return null;
  if (raw === "*" || raw === "autogroup:member" || raw === "autogroup:members") {
    return "*";
  }
  if (raw.startsWith("tag:")) {
    return sanitizeTag(raw);
  }
  if (raw.startsWith("group:")) {
    const mapped = sanitizeTag(`group-${raw.slice("group:".length)}`);
    warnings.add(
      `ACL ${role} "${raw}" mapped to tag "${mapped}". Assign tag "${mapped}" to the corresponding devices (or refine in Wirebeam Access Rules).`,
    );
    return mapped;
  }
  if (raw.startsWith("autogroup:")) {
    warnings.add(`ACL ${role} "${raw}" has no 1:1 Wirebeam autogroup; review manually.`);
    return raw === "autogroup:internet" || raw === "autogroup:self" ? null : "*";
  }
  if (raw.includes("@")) {
    const mapped = sanitizeTag(`user-${raw.split("@")[0]}`);
    warnings.add(
      `ACL ${role} user "${raw}" mapped to tag "${mapped}". Tag that user's devices in Wirebeam or scope by team tags.`,
    );
    return mapped;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(raw) || raw.includes(":")) {
    warnings.add(`ACL ${role} IP/CIDR "${raw}" cannot be mapped 1:1 to a tag rule; review manually.`);
    return null;
  }
  const fallback = sanitizeTag(raw);
  if (fallback) {
    warnings.add(`ACL ${role} "${raw}" mapped to tag "${fallback}"; verify this tag matches your devices.`);
  }
  return fallback;
}

function normalizeProtocol(rawProto) {
  const p = String(rawProto ?? "").trim().toLowerCase();
  if (!p || p === "*" || p === "any") return "any";
  if (p === "tcp" || p === "udp" || p === "icmp") return p;
  return null;
}

function splitDst(dstRaw) {
  const s = String(dstRaw ?? "").trim();
  if (!s) return { target: "", port: "*" };
  // Handle IPv6 [addr]:port if present.
  if (s.startsWith("[")) {
    const idx = s.indexOf("]:");
    if (idx !== -1) return { target: s.slice(1, idx), port: s.slice(idx + 2) || "*" };
    return { target: s, port: "*" };
  }
  // tag:prod:22,443 or group:eng:* or *:443
  const lastColon = s.lastIndexOf(":");
  if (lastColon === -1) return { target: s, port: "*" };
  const after = s.slice(lastColon + 1).trim();
  const before = s.slice(0, lastColon).trim();
  if (/^(\*|\d+(-\d+)?(,\d+(-\d+)?)*)$/.test(after)) {
    return { target: before, port: after };
  }
  return { target: s, port: "*" };
}

function translateAcl(aclObj, warningsSet) {
  if (!aclObj || typeof aclObj !== "object") {
    return {
      default_action: "allow",
      rules: [],
      isOpenAllowAll: true,
    };
  }

  if (Array.isArray(aclObj.ssh) && aclObj.ssh.length > 0) {
    warningsSet.add(
      `Found ${aclObj.ssh.length} Tailscale SSH rule(s). Wirebeam uses standard SSH over WireGuard; recreate access as tag rules on tcp/22.`,
    );
  }
  if (Array.isArray(aclObj.grants) && aclObj.grants.length > 0) {
    warningsSet.add(
      `Found ${aclObj.grants.length} Tailscale grant(s). App-layer capabilities have no 1:1 Wirebeam ACL rule; review manually.`,
    );
  }
  if (aclObj.postures && Object.keys(aclObj.postures).length > 0) {
    warningsSet.add(
      `Found Tailscale device posture rule(s). Review Wirebeam key expiry, device approval, or Fleet Ops hygiene policies.`,
    );
  }
  if (Array.isArray(aclObj.nodeAttrs) && aclObj.nodeAttrs.length > 0) {
    warningsSet.add(
      `Found ${aclObj.nodeAttrs.length} Tailscale nodeAttrs entry/entries (e.g. Funnel/app attrs). Configure HTTPS tunnels with "wirebeam share <port>".`,
    );
  }
  if (aclObj.groups && Object.keys(aclObj.groups).length > 0) {
    warningsSet.add(
      `Found ${Object.keys(aclObj.groups).length} Tailscale group(s) (${Object.keys(aclObj.groups).join(", ")}). Map group members to Wirebeam tags or team invites.`,
    );
  }

  const acls = Array.isArray(aclObj.acls) ? aclObj.acls : [];
  if (acls.length === 0) {
    return {
      default_action: "allow",
      rules: [],
      isOpenAllowAll: true,
    };
  }

  let isOpenAllowAll = false;
  const rules = [];
  const seen = new Set();
  let priority = 100;

  for (const entry of acls) {
    if (!entry || typeof entry !== "object") continue;
    const action = String(entry.action ?? "accept").toLowerCase();
    if (action !== "accept") {
      warningsSet.add(`Skipped ACL entry with unsupported action "${action}".`);
      continue;
    }

    const protoRaw = entry.proto;
    const protocol = normalizeProtocol(protoRaw);
    if (!protocol) {
      warningsSet.add(`Skipped ACL entry with unsupported protocol "${String(protoRaw)}".`);
      continue;
    }

    const srcs = Array.isArray(entry.src) ? entry.src : [];
    const dsts = Array.isArray(entry.dst) ? entry.dst : [];

    for (const srcRaw of srcs) {
      const srcTag = normalizeEndpointTag(srcRaw, warningsSet, "src");
      if (!srcTag) continue;

      for (const dstRaw of dsts) {
        const { target, port } = splitDst(dstRaw);
        const dstTag = normalizeEndpointTag(target, warningsSet, "dst");
        if (!dstTag) continue;

        const portTokens = port === "*" ? ["*"] : port.split(",").map((p) => p.trim()).filter(Boolean);
        for (const portRange of portTokens) {
          if (srcTag === "*" && dstTag === "*" && protocol === "any" && portRange === "*") {
            isOpenAllowAll = true;
          }
          const ruleProto = protocol === "any" && portRange !== "*" ? "tcp" : protocol;
          if (protocol === "any" && portRange !== "*") {
            warningsSet.add(
              `ACL rule ${srcRaw} -> ${dstRaw} had port(s) without explicit proto; defaulted to protocol "tcp". Add a matching "udp" rule if needed.`,
            );
          }
          const safePort = portRange.slice(0, 32);
          const key = `${srcTag}|${dstTag}|${ruleProto}|${safePort}|allow`;
          if (seen.has(key)) continue;
          seen.add(key);

          const desc = `Migrated: ${srcTag} -> ${dstTag} (${ruleProto}/${safePort})`.slice(0, 200);
          rules.push({
            description: desc,
            src_tag: srcTag,
            dst_tag: dstTag,
            protocol: ruleProto,
            port_range: safePort,
            action: "allow",
            enabled: true,
            priority: Math.min(10_000, priority),
          });
          priority += 10;
        }
      }
    }
  }

  return {
    default_action: isOpenAllowAll ? "allow" : "deny",
    rules,
    isOpenAllowAll,
  };
}

function tryExecTailscale(args) {
  try {
    const out = execFileSync("tailscale", args, {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 10_000,
    });
    return JSON.parse(out);
  } catch {
    return null;
  }
}

async function fetchTailscaleApi(apiKey, path) {
  const auth = Buffer.from(`${apiKey}:`).toString("base64");
  const res = await fetch(`https://api.tailscale.com/api/v2${path}`, {
    headers: {
      Authorization: `Basic ${auth}`,
      Accept: path.endsWith("/acl") ? "application/hujson, application/json" : "application/json",
    },
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`Tailscale API ${path} returned HTTP ${res.status}: ${text.slice(0, 240)}`);
  }
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  if (path.endsWith("/acl") && !ct.includes("application/json")) {
    return res.text();
  }
  const raw = await res.text();
  if (path.endsWith("/acl")) return raw;
  return raw ? JSON.parse(raw) : null;
}

async function discoverTailscale(opts) {
  const warnings = new Set();
  const sources = [];
  let status = null;
  let devices = [];
  let users = [];
  let rawAcl = null;
  let dns = null;
  let serve = null;

  if (opts.inputJson) {
    const fixture = JSON.parse(readFileSync(opts.inputJson, "utf8"));
    sources.push(`fixture:${opts.inputJson}`);
    status = fixture.status || null;
    devices = Array.isArray(fixture.devices) ? fixture.devices : [];
    users = Array.isArray(fixture.users) ? fixture.users : [];
    rawAcl = fixture.acl ?? null;
    dns = fixture.dns || null;
    serve = fixture.serve || null;
  } else {
    const apiKey = process.env.TAILSCALE_API_KEY?.trim();
    if (apiKey) {
      const t = encodeURIComponent(opts.tailnet);
      sources.push(`api:${opts.tailnet}`);
      const [devRes, userRes, aclRes, dnsRes] = await Promise.all([
        fetchTailscaleApi(apiKey, `/tailnet/${t}/devices`),
        fetchTailscaleApi(apiKey, `/tailnet/${t}/users`).catch((err) => {
          warnings.add(`Could not fetch Tailscale users (${err.message}); continuing without user invites.`);
          return null;
        }),
        fetchTailscaleApi(apiKey, `/tailnet/${t}/acl`).catch((err) => {
          warnings.add(`Could not fetch Tailscale ACL (${err.message}); defaulting to allow-all plan.`);
          return null;
        }),
        fetchTailscaleApi(apiKey, `/tailnet/${t}/dns/preferences`).catch(() => null),
      ]);
      devices = Array.isArray(devRes?.devices) ? devRes.devices : [];
      users = Array.isArray(userRes?.users) ? userRes.users : [];
      rawAcl = aclRes;
      dns = dnsRes;
    }

    const cliStatus = tryExecTailscale(["status", "--json"]);
    if (cliStatus) {
      sources.push("cli:status");
      status = cliStatus;
    }
    const cliServe = tryExecTailscale(["serve", "status", "--json"]);
    if (cliServe && Object.keys(cliServe).length > 0) {
      sources.push("cli:serve");
      serve = cliServe;
    }
  }

  // Merge CLI status peers into devices if API returned none.
  if (devices.length === 0 && status) {
    const pushNode = (n, isSelf = false) => {
      if (!n) return;
      devices.push({
        name: n.DNSName ? n.DNSName.replace(/\.$/, "") : n.HostName || "device",
        hostname: n.HostName || "device",
        os: n.OS || null,
        addresses: Array.isArray(n.TailscaleIPs) ? n.TailscaleIPs : [],
        tags: Array.isArray(n.Tags) ? n.Tags : [],
        advertisedRoutes: Array.isArray(n.AllowedIPs) ? n.AllowedIPs.filter((ip) => ip === "0.0.0.0/0" || ip === "::/0") : [],
        exitNodeOption: Boolean(n.ExitNodeOption),
        online: isSelf ? true : Boolean(n.Online),
      });
    };
    pushNode(status.Self, true);
    if (status.Peer && typeof status.Peer === "object") {
      for (const peer of Object.values(status.Peer)) pushNode(peer, false);
    }
  }

  if (sources.length === 0) {
    throw new Error(
      "No Tailscale data source found. Set TAILSCALE_API_KEY, run on a host with the tailscale CLI, or pass --input-json <fixture.json>.",
    );
  }

  let derivedTailnet = null;
  if (status?.CurrentTailnet?.MagicDNSSuffix) {
    derivedTailnet = status.CurrentTailnet.MagicDNSSuffix;
  } else if (status?.MagicDNSSuffix) {
    derivedTailnet = status.MagicDNSSuffix;
  } else if (opts.tailnet && opts.tailnet !== "-") {
    derivedTailnet = opts.tailnet;
  }

  const normalizedDevices = devices.map((d) => {
    const rawTags = Array.isArray(d.tags) ? d.tags : [];
    const tags = [...new Set(rawTags.map(sanitizeTag).filter(Boolean))].sort();
    const routes = [
      ...(Array.isArray(d.advertisedRoutes) ? d.advertisedRoutes : []),
      ...(Array.isArray(d.enabledRoutes) ? d.enabledRoutes : []),
    ];
    const uniqueRoutes = [...new Set(routes)];
    const isExitNode =
      Boolean(d.exitNodeOption) ||
      uniqueRoutes.includes("0.0.0.0/0") ||
      uniqueRoutes.includes("::/0");
    const subnetRoutes = uniqueRoutes.filter(
      (r) => r !== "0.0.0.0/0" && r !== "::/0" && !r.endsWith("/32") && !r.endsWith("/128"),
    );
    return {
      hostname: String(d.hostname || d.name || "device").split(".")[0],
      name: String(d.name || d.hostname || "device"),
      os: d.os || null,
      addresses: Array.isArray(d.addresses) ? d.addresses : [],
      tags,
      is_exit_node: isExitNode,
      subnet_routes: subnetRoutes,
    };
  });

  const subnetRoutesPlan = [];
  for (const d of normalizedDevices) {
    for (const cidr of d.subnet_routes) {
      subnetRoutesPlan.push({ device: d.hostname, cidr });
    }
  }
  if (subnetRoutesPlan.length > 0) {
    warnings.add(
      `Found ${subnetRoutesPlan.length} advertised subnet route(s). After the corresponding node joins Wirebeam as an exit node, register them via POST /v1/networks/:id/egress-routes.`,
    );
  }

  if (serve && typeof serve === "object" && Object.keys(serve).length > 0) {
    warnings.add(
      `Found Tailscale Serve/Funnel configuration. Recreate HTTPS endpoints on Wirebeam with "wirebeam share <port>" (private by default, add --public for Funnel equivalent).`,
    );
  }

  const invites = [];
  const seenEmails = new Set();
  for (const u of users) {
    const email = String(u.loginName || u.email || "").trim().toLowerCase();
    if (!email || !email.includes("@") || seenEmails.has(email)) continue;
    seenEmails.add(email);
    const tsRole = String(u.role || "member").toLowerCase();
    const role = tsRole === "owner" || tsRole === "admin" || tsRole === "it-admin" ? "admin" : "member";
    invites.push({ email, role });
  }

  const aclObj = parseAcl(rawAcl);
  const aclPlan = translateAcl(aclObj, warnings);

  // Build setup key plan grouped by distinct tag sets (plus exit nodes).
  const keyGroups = new Map();
  let exitNodeCount = 0;
  for (const d of normalizedDevices) {
    if (d.is_exit_node) {
      exitNodeCount += 1;
      continue;
    }
    const key = d.tags.join(",");
    if (!keyGroups.has(key)) {
      keyGroups.set(key, { tags: d.tags, count: 0, devices: [] });
    }
    const entry = keyGroups.get(key);
    entry.count += 1;
    entry.devices.push(d.hostname);
  }

  const setupKeysPlan = [];
  for (const entry of keyGroups.values()) {
    const label = entry.tags.length > 0 ? `migrated-${entry.tags.join("-")}`.slice(0, 64) : "migrated-devices";
    setupKeysPlan.push({
      label,
      tags: entry.tags,
      is_exit_node: false,
      pre_approved: true,
      max_uses: Math.max(entry.count + 2, 5),
      devices: entry.devices,
    });
  }
  if (exitNodeCount > 0) {
    const exitDevices = normalizedDevices.filter((d) => d.is_exit_node).map((d) => d.hostname);
    setupKeysPlan.push({
      label: "migrated-exit-nodes",
      tags: ["exit"],
      is_exit_node: true,
      pre_approved: true,
      max_uses: Math.max(exitNodeCount + 2, 5),
      devices: exitDevices,
    });
  }
  if (setupKeysPlan.length === 0) {
    setupKeysPlan.push({
      label: "migrated-devices",
      tags: [],
      is_exit_node: false,
      pre_approved: true,
      max_uses: 10,
      devices: [],
    });
  }

  return {
    sources,
    network_name: sanitizeNetworkName(opts.networkName || derivedTailnet || "migrated-tailscale"),
    magic_dns_enabled: dns?.magicDNS !== false,
    devices: normalizedDevices,
    invites,
    acl: aclPlan,
    subnet_routes: subnetRoutesPlan,
    setup_keys_plan: setupKeysPlan,
    has_serve_config: Boolean(serve && typeof serve === "object" && Object.keys(serve).length > 0),
    warnings: [...warnings],
  };
}

async function wirebeamFetch(baseUrl, path, { method = "GET", token = null, body = null } = {}) {
  const headers = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== null) headers["Content-Type"] = "application/json";
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }
  return { ok: res.ok, status: res.status, data };
}

async function obtainWirebeamToken(baseUrl) {
  const envToken = process.env.WIREBEAM_TOKEN?.trim();
  if (envToken) return envToken;

  if (!stdin.isTTY) {
    throw new Error(
      "Missing WIREBEAM_TOKEN for non-interactive --apply. Set WIREBEAM_TOKEN or run interactively to verify via email OTP.",
    );
  }

  const rl = createInterface({ input: stdin, output: stderr });
  try {
    const email = (await rl.question("Wirebeam email for OTP sign-in: ")).trim();
    if (!email) throw new Error("Email is required.");
    const reqRes = await wirebeamFetch(baseUrl, "/v1/auth/magic-link", {
      method: "POST",
      body: { email },
    });
    if (!reqRes.ok) {
      throw new Error(`Failed to request sign-in code (HTTP ${reqRes.status}): ${reqRes.data?.error || "unknown error"}`);
    }
    const code = (await rl.question("Enter the 6-digit code sent to your email: ")).trim();
    const verifyRes = await wirebeamFetch(baseUrl, "/v1/auth/verify", {
      method: "POST",
      body: { email, code },
    });
    if (!verifyRes.ok || !verifyRes.data?.token) {
      throw new Error(`Verification failed (HTTP ${verifyRes.status}): ${verifyRes.data?.error || "unknown error"}`);
    }
    return verifyRes.data.token;
  } finally {
    rl.close();
  }
}

async function applyPlan(opts, plan) {
  const token = await obtainWirebeamToken(opts.controlPlane);
  const meRes = await wirebeamFetch(opts.controlPlane, "/v1/me", { token });
  const ownerEmail = meRes.ok ? String(meRes.data?.user?.email || meRes.data?.email || "").toLowerCase() : "";

  let networkId = opts.networkId;
  let network = null;
  if (!networkId) {
    const createRes = await wirebeamFetch(opts.controlPlane, "/v1/networks", {
      method: "POST",
      token,
      body: { name: plan.network_name },
    });
    if (!createRes.ok || !createRes.data?.network?.id) {
      throw new Error(
        `Failed to create Wirebeam network (HTTP ${createRes.status}): ${createRes.data?.error || "unknown error"}`,
      );
    }
    network = createRes.data.network;
    networkId = network.id;
  }

  // Enable/sync BeamDNS preference.
  await wirebeamFetch(opts.controlPlane, `/v1/networks/${encodeURIComponent(networkId)}/dns`, {
    method: "PATCH",
    token,
    body: { beam_dns_enabled: plan.magic_dns_enabled },
  });

  // Invite team members (skipping current authenticated owner and ignoring 409 duplicates).
  const invited = [];
  const skippedInvites = [];
  for (const inv of plan.invites) {
    if (ownerEmail && inv.email === ownerEmail) {
      skippedInvites.push({ email: inv.email, reason: "already_owner" });
      continue;
    }
    const res = await wirebeamFetch(opts.controlPlane, `/v1/networks/${encodeURIComponent(networkId)}/invites`, {
      method: "POST",
      token,
      body: { email: inv.email, role: inv.role },
    });
    if (res.ok) {
      invited.push({ email: inv.email, role: inv.role });
    } else if (res.status === 409) {
      skippedInvites.push({ email: inv.email, reason: "already_member_or_invited" });
    } else {
      skippedInvites.push({ email: inv.email, reason: `http_${res.status}` });
    }
  }

  // Apply translated ACL rules in batches of up to 50, then set default policy.
  let rulesApplied = 0;
  for (let i = 0; i < plan.acl.rules.length; i += 50) {
    const chunk = plan.acl.rules.slice(i, i + 50);
    const res = await wirebeamFetch(
      opts.controlPlane,
      `/v1/networks/${encodeURIComponent(networkId)}/rules/apply-batch`,
      { method: "POST", token, body: { rules: chunk } },
    );
    if (!res.ok) {
      throw new Error(
        `Failed to apply ACL rules batch (HTTP ${res.status}): ${res.data?.error || "unknown error"}`,
      );
    }
    rulesApplied += Number(res.data?.count ?? chunk.length);
  }

  const policyRes = await wirebeamFetch(opts.controlPlane, `/v1/networks/${encodeURIComponent(networkId)}/policy`, {
    method: "PATCH",
    token,
    body: { default_action: plan.acl.default_action },
  });
  if (!policyRes.ok) {
    throw new Error(
      `Failed to set default policy (HTTP ${policyRes.status}): ${policyRes.data?.error || "unknown error"}`,
    );
  }

  // Mint setup keys for each device tag group + exit nodes.
  const createdKeys = [];
  for (const kp of plan.setup_keys_plan) {
    const res = await wirebeamFetch(
      opts.controlPlane,
      `/v1/networks/${encodeURIComponent(networkId)}/auth-keys`,
      {
        method: "POST",
        token,
        body: {
          label: kp.label,
          pre_approved: kp.pre_approved,
          is_exit_node: kp.is_exit_node,
          tags: kp.tags,
          max_uses: kp.max_uses,
        },
      },
    );
    if (!res.ok || !res.data?.join_token) {
      throw new Error(
        `Failed to create setup key "${kp.label}" (HTTP ${res.status}): ${res.data?.error || "unknown error"}`,
      );
    }
    createdKeys.push({
      label: kp.label,
      tags: kp.tags,
      is_exit_node: kp.is_exit_node,
      devices: kp.devices,
      join_token: res.data.join_token,
      join_command: res.data.join_command,
      install_command: res.data.install_command,
      exit_install_command: res.data.exit_install_command || null,
    });
  }

  if (opts.outKeys) {
    const lines = [
      `# Wirebeam Tailscale Migration Setup Keys`,
      `# Network ID: ${networkId}`,
      `# Control Plane: ${opts.controlPlane}`,
      `# Keep this file private (mode 0600) and delete after devices join.`,
      ``,
    ];
    for (const k of createdKeys) {
      lines.push(`## ${k.label} (tags: ${k.tags.join(", ") || "none"}${k.is_exit_node ? ", exit-node" : ""})`);
      if (k.devices.length > 0) lines.push(`# Devices: ${k.devices.join(", ")}`);
      lines.push(`WIREBEAM_AUTH_KEY='${k.join_token}'`);
      if (k.exit_install_command) {
        lines.push(`# Exit node install (Linux):`);
        lines.push(k.exit_install_command);
      } else {
        lines.push(`# Install + join (macOS/Linux):`);
        lines.push(`curl --proto '=https' --tlsv1.2 -fsSL https://wirebeam.io/install.sh | WIREBEAM_AUTH_KEY='${k.join_token}' sh`);
        lines.push(`# Already installed:`);
        lines.push(`printf '%s\\n' '${k.join_token}' | wirebeam up --key-stdin`);
      }
      lines.push(``);
    }
    writeFileSync(opts.outKeys, lines.join("\n"), { mode: 0o600 });
  }

  return {
    network_id: networkId,
    network_name: network?.name || plan.network_name,
    dns_suffix: network?.dns_suffix || null,
    default_action: plan.acl.default_action,
    rules_applied: rulesApplied,
    invites_sent: invited,
    invites_skipped: skippedInvites,
    keys_file: opts.outKeys || null,
    setup_keys: createdKeys.map((k) =>
      opts.showKeys
        ? k
        : {
            label: k.label,
            tags: k.tags,
            is_exit_node: k.is_exit_node,
            devices: k.devices,
            join_token: "wb_join_***REDACTED***",
            install_command: k.exit_install_command
              ? "curl -fsSL https://wirebeam.io/exit.sh | sudo sh -s -- <REDACTED>"
              : "curl -fsSL https://wirebeam.io/install.sh | WIREBEAM_AUTH_KEY=<REDACTED> sh",
          },
    ),
  };
}

function printHumanPlan(plan, result = null) {
  stdout.write(`\n=== Tailscale -> Wirebeam Migration ${result ? "Complete" : "Dry-Run Plan"} ===\n`);
  stdout.write(`Sources:        ${plan.sources.join(", ")}\n`);
  stdout.write(`Network Name:   ${plan.network_name}\n`);
  stdout.write(`BeamDNS:        ${plan.magic_dns_enabled ? "enabled" : "disabled"}\n`);
  stdout.write(`Devices Found:  ${plan.devices.length}\n`);
  stdout.write(`User Invites:   ${plan.invites.length}\n`);
  stdout.write(`Default Policy: ${plan.acl.default_action}\n`);
  stdout.write(`ACL Rules:      ${plan.acl.rules.length}\n`);
  stdout.write(`Subnet Routes:  ${plan.subnet_routes.length}\n`);
  stdout.write(`Setup Keys:     ${plan.setup_keys_plan.length}\n`);

  if (plan.warnings.length > 0) {
    stdout.write(`\nWarnings / Manual Review:\n`);
    for (const w of plan.warnings) stdout.write(`  - ${w}\n`);
  }

  if (result) {
    stdout.write(`\nApplied Result:\n`);
    stdout.write(`  Network ID:    ${result.network_id}\n`);
    if (result.dns_suffix) stdout.write(`  DNS Suffix:    ${result.dns_suffix}\n`);
    stdout.write(`  Rules Applied: ${result.rules_applied}\n`);
    stdout.write(`  Invites Sent:  ${result.invites_sent.length}\n`);
    if (result.keys_file) stdout.write(`  Setup Keys:    written to ${result.keys_file} (0600)\n`);
    else stdout.write(`  Setup Keys:    created ${result.setup_keys.length} key(s) (pass --out-keys <file> or --show-keys)\n`);
  } else {
    stdout.write(`\nNext step: re-run with --apply --out-keys ./wirebeam-migration-keys.txt\n`);
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    stdout.write(HELP);
    return;
  }

  const plan = await discoverTailscale(opts);
  const result = opts.apply ? await applyPlan(opts, plan) : null;

  if (opts.json) {
    stdout.write(`${JSON.stringify({ mode: opts.apply ? "apply" : "dry-run", control_plane: opts.controlPlane, plan, ...(result ? { result } : {}) }, null, 2)}\n`);
  } else {
    printHumanPlan(plan, result);
  }
}

main().catch((err) => {
  stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
