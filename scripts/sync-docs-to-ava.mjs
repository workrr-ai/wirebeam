import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DOCS_SECTIONS } from "../control-plane/public/docs-content.js";

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dryRun = process.argv.includes("--dry-run");
const secret = process.env.AVA_KB_SYNC_SECRET?.trim();
const syncUrl = (process.env.AVA_KB_SYNC_URL || "https://agents.workrr.ai/webhooks/kb-sync").trim();

if (!dryRun && !secret) {
  console.error("Missing AVA_KB_SYNC_SECRET environment variable.");
  process.exit(1);
}

const ENTITY_MAP = {
  "&amp;": "&",
  "&lt;": "<",
  "&gt;": ">",
  "&quot;": '"',
  "&#39;": "'",
  "&mdash;": "—",
  "&ndash;": "–",
  "&rarr;": "→",
  "&middot;": "·",
  "&nbsp;": " ",
  "&rsquo;": "’",
  "&lsquo;": "‘",
  "&ldquo;": "“",
  "&rdquo;": "”",
  "&hellip;": "…",
};

function htmlToText(html) {
  return String(html ?? "")
    .replace(/<script[\s\S]*?<\/script>/gi, "")
    .replace(/<style[\s\S]*?<\/style>/gi, "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(?:p|div|li|tr|h[1-6]|pre|blockquote|section|article)>/gi, "\n")
    .replace(/<\/(?:td|th)>/gi, " | ")
    .replace(/<[^>]+>/g, "")
    .replace(/&(?:amp|lt|gt|quot|#39|mdash|ndash|rarr|middot|nbsp|rsquo|lsquo|ldquo|rdquo|hellip);/g, (m) => ENTITY_MAP[m] ?? m)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

const sections = [];

for (const sec of DOCS_SECTIONS) {
  const rendered = sec.render({ dnsSuffix: "my-mesh.wirebeam.io", isInApp: false, network: null });
  const text = htmlToText(rendered);
  const parts = [`# Wirebeam Interactive Docs: ${sec.title}`];
  if (sec.summary) parts.push(sec.summary);
  if (sec.keywords) parts.push(`Topics: ${sec.keywords}`);
  if (text) parts.push(text);
  sections.push(parts.join("\n\n"));
}

const readmeRaw = readFileSync(join(rootDir, "README.md"), "utf8").trim();
const readme = readmeRaw.replace(/^<div align="center">[\s\S]*?<\/div>\s*(?:---\s*)?/i, "").trim();
sections.push(`# Wirebeam Overview (README.md)\n\n${readme}`);

const docsDir = join(rootDir, "docs");
const docFiles = readdirSync(docsDir)
  .filter((name) => name.endsWith(".md"))
  .sort((a, b) => a.localeCompare(b));

for (const file of docFiles) {
  const content = readFileSync(join(docsDir, file), "utf8").trim();
  if (!content) continue;
  sections.push(`# Wirebeam Docs: ${file}\n\n${content}`);
}

const body = sections.join("\n\n---\n\n");

if (dryRun) {
  console.log(JSON.stringify({
    sections: sections.length,
    interactiveSections: DOCS_SECTIONS.length,
    bodyLength: body.length,
    hasCenterDiv: body.includes('<div align="center">'),
    hasTagsDoc: /tags/i.test(body) && /Access Control|Access Rules/i.test(body),
    hasAiDocs: /Wirebeam AI/i.test(body) && /65 models/i.test(body),
    hasTunnelsDocs: /HTTPS Tunnels/i.test(body) && /wirebeam share/i.test(body),
    hasSsoDocs: /SSO Apps/i.test(body) && /Device Gate/i.test(body),
    hasSettingsAlertsDocs: /Alerts & Notifications/i.test(body) && /tunnel\.dns_drift/i.test(body),
    hasMultiNetworkDocs: /wirebeam connect/i.test(body),
    hasAgentSelfHostDocs: /AGENT-SELF-HOST\.md/i.test(body),
    hasTailscaleMigrateDocs: /AGENT-MIGRATE-TAILSCALE\.md/i.test(body) && /migrate-tailscale\.mjs/i.test(body),
    hasFleetDocs: /Fleet Ops/i.test(body) && /\$99\/mo/i.test(body),
    hasTagPickerDoc: /Tag Picker/i.test(body),
    hasAskAvaDoc: /Ask Ava/i.test(body),
  }, null, 2));
  process.exit(0);
}

const res = await fetch(syncUrl, {
  method: "POST",
  headers: {
    "content-type": "application/json",
    authorization: `Bearer ${secret}`,
  },
  body: JSON.stringify({
    key: "wirebeam-docs",
    title: "Wirebeam Documentation",
    uri: "https://wirebeam.io/docs",
    body,
  }),
});

const text = await res.text();
if (!res.ok) {
  console.error(`KB sync failed (${res.status}): ${text}`);
  process.exit(1);
}

console.log(text);
