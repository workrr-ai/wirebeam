import { hmacSha256Hex } from "./crypto";
import { sendEmailIfConfigured } from "./email";
import type { AlertEventType, NetworkAlertsConfig } from "./types";

export const ALL_ALERT_EVENTS: readonly AlertEventType[] = [
  "device.pending",
  "device.registered",
  "member.joined",
  "key.created",
  "tunnel.created",
  "tunnel.public_enabled",
  "tunnel.dns_drift",
] as const;

export interface NetworkAlertEvent {
  type: AlertEventType;
  title: string;
  summary: string;
  actor?: string;
  metadata?: Record<string, string | number | boolean | null>;
  ts?: number;
}

export interface AlertDeliveryResult {
  email: {
    attempted: number;
    sent: number;
    failed: number;
    reasons: string[];
  };
  webhook: {
    attempted: boolean;
    ok: boolean;
    status: number | null;
    error: string | null;
  };
}

function parseIpv4Int(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    num = ((num << 8) + n) >>> 0;
  }
  return num >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const val = parseIpv4Int(ip);
  if (val === null) return false;
  const blockedCidrs: Array<[string, number]> = [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10],
    ["127.0.0.0", 8],
    ["169.254.0.0", 16],
    ["172.16.0.0", 12],
    ["192.168.0.0", 16],
    ["224.0.0.0", 4],
    ["240.0.0.0", 4],
  ];
  for (const [net, bits] of blockedCidrs) {
    const netInt = parseIpv4Int(net)!;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    if ((val & mask) >>> 0 === (netInt & mask) >>> 0) return true;
  }
  return false;
}

function collectBlockedDomains(env?: Env): string[] {
  const domains = new Set<string>(["wirebeam.io", "wirebeam.app", "wirebeam.dev"]);
  if (env) {
    const rec = env as unknown as Record<string, unknown>;
    const pubBase = typeof rec.PUBLIC_BASE_URL === "string" ? rec.PUBLIC_BASE_URL.trim() : "";
    if (pubBase) {
      try {
        const h = new URL(pubBase).hostname.toLowerCase().replace(/\.+$/, "");
        if (h) domains.add(h);
      } catch {
        // Ignore malformed PUBLIC_BASE_URL.
      }
    }
    const dnsRoot = typeof rec.DNS_ROOT_DOMAIN === "string" ? rec.DNS_ROOT_DOMAIN.trim().toLowerCase().replace(/^\.+|\.+$/g, "") : "";
    if (dnsRoot) domains.add(dnsRoot);
    const singleTunnel = typeof rec.TUNNEL_BASE_DOMAIN === "string" ? rec.TUNNEL_BASE_DOMAIN.trim().toLowerCase().replace(/^\.+|\.+$/g, "") : "";
    if (singleTunnel) domains.add(singleTunnel);
    const listTunnel = typeof rec.TUNNEL_BASE_DOMAINS === "string" ? rec.TUNNEL_BASE_DOMAINS : "";
    for (const part of listTunnel.split(",")) {
      const cleaned = part.trim().toLowerCase().replace(/^\.+|\.+$/g, "");
      if (cleaned) domains.add(cleaned);
    }
  }
  return Array.from(domains);
}

export function validateAlertWebhookUrl(rawUrl: string, env?: Env): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return "";

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Webhook URL must be a valid https:// URL.");
  }

  if (parsed.protocol !== "https:") {
    throw new Error("Webhook URL must use https://.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Webhook URL must not include embedded credentials.");
  }

  const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!host) {
    throw new Error("Webhook URL must include a hostname.");
  }
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".lan") ||
    host.endsWith(".home.arpa")
  ) {
    throw new Error("Webhook URL cannot target a local, internal, or Wirebeam host.");
  }
  const blockedDomains = collectBlockedDomains(env);
  for (const blocked of blockedDomains) {
    if (host === blocked || host.endsWith(`.${blocked}`)) {
      throw new Error("Webhook URL cannot target a local, internal, or Wirebeam host.");
    }
  }
  // Reject IPv6 literals (bracketed or raw)
  if (host.startsWith("[") || host.includes(":")) {
    throw new Error("Webhook URL cannot use an IPv6 literal address.");
  }
  if (isBlockedIpv4(host)) {
    throw new Error("Webhook URL cannot target a private, loopback, link-local, or reserved IP address.");
  }
  // Note: Workers fetch does not expose resolved IPs before connecting, so DNS-rebinding
  // protection relies on hosted Workers egress controls; self-hosted deployments should
  // enforce outbound egress policy at the network/runtime layer.
  if (!host.includes(".")) {
    throw new Error("Webhook URL must use a fully qualified domain name.");
  }
  const labels = host.split(".");
  if (labels.some((lbl) => lbl.length === 0 || lbl.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(lbl))) {
    throw new Error("Webhook URL hostname is invalid.");
  }

  return parsed.toString();
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch] ?? ch);
}

export function renderAlertEmail(
  networkName: string,
  event: NetworkAlertEvent,
): { subject: string; text: string; html: string } {
  const tsIso = new Date(event.ts ?? Date.now()).toISOString();
  const subject = `[Wirebeam · ${networkName}] ${event.title}`;
  const metaLines: string[] = [];
  if (event.actor) metaLines.push(`Actor: ${event.actor}`);
  metaLines.push(`Event: ${event.type}`);
  metaLines.push(`Time: ${tsIso}`);
  if (event.metadata) {
    for (const [k, v] of Object.entries(event.metadata)) {
      if (v === null || v === undefined || v === "") continue;
      metaLines.push(`${k}: ${String(v)}`);
    }
  }

  const text = [
    `Wirebeam Alert — ${networkName}`,
    "",
    event.title,
    event.summary,
    "",
    ...metaLines,
    "",
    "Manage alert settings in Dashboard -> Settings -> Alerts & Notifications.",
  ].join("\n");

  const metaHtml = metaLines
    .map((line) => {
      const idx = line.indexOf(":");
      const label = idx > 0 ? line.slice(0, idx) : line;
      const val = idx > 0 ? line.slice(idx + 1).trim() : "";
      return `<tr><td style="padding:4px 12px 4px 0;color:#71717a;font-size:12.5px;white-space:nowrap;">${escapeHtml(label)}</td><td style="padding:4px 0;color:#18181b;font-size:12.5px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;">${escapeHtml(val)}</td></tr>`;
    })
    .join("");

  const html = `<!doctype html>
<html>
  <body style="margin:0;padding:32px 16px;background:#fafafa;font-family:-apple-system,BlinkMacSystemFont,'Inter','Segoe UI',sans-serif;color:#09090b;">
    <div style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:14px;padding:28px;">
      <div style="font-weight:700;font-size:14px;color:#52525b;margin-bottom:14px;letter-spacing:-0.01em;">Wirebeam &middot; ${escapeHtml(networkName)}</div>
      <h1 style="font-size:19px;line-height:1.3;margin:0 0 8px;letter-spacing:-0.02em;">${escapeHtml(event.title)}</h1>
      <p style="margin:0 0 18px;color:#3f3f46;font-size:14px;line-height:1.55;">${escapeHtml(event.summary)}</p>
      <div style="background:#f4f4f5;border:1px solid #e4e4e7;border-radius:10px;padding:12px 14px;margin-bottom:20px;">
        <table style="border-collapse:collapse;width:100%;">${metaHtml}</table>
      </div>
      <p style="margin:0;color:#71717a;font-size:12px;line-height:1.5;">You received this because alerts are enabled for <strong>${escapeHtml(networkName)}</strong>. Update recipients or triggers in Dashboard &rarr; Settings.</p>
    </div>
  </body>
</html>`;

  return { subject, text, html };
}

export function formatWebhookBody(
  format: "generic" | "slack" | "discord",
  network: { id: string; name: string },
  event: NetworkAlertEvent,
): Record<string, unknown> {
  const tsIso = new Date(event.ts ?? Date.now()).toISOString();
  const lines = [`**${event.title}** (${network.name})`, event.summary];
  if (event.actor) lines.push(`Actor: \`${event.actor}\``);
  if (event.metadata) {
    for (const [k, v] of Object.entries(event.metadata)) {
      if (v === null || v === undefined || v === "") continue;
      lines.push(`${k}: \`${String(v)}\``);
    }
  }

  if (format === "slack") {
    return {
      text: `[Wirebeam · ${network.name}] ${event.title} — ${event.summary}`,
      blocks: [
        {
          type: "section",
          text: {
            type: "mrkdwn",
            text: `*${event.title}* (${network.name})\n${event.summary}\n\`${event.type}\` · ${tsIso}`,
          },
        },
      ],
    };
  }

  if (format === "discord") {
    return {
      content: `[Wirebeam · ${network.name}] ${event.title}`,
      embeds: [
        {
          title: event.title,
          description: lines.slice(1).join("\n"),
          timestamp: tsIso,
          footer: { text: `Wirebeam · ${network.name} (${event.type})` },
        },
      ],
    };
  }

  return {
    source: "wirebeam",
    event: event.type,
    network: { id: network.id, name: network.name },
    title: event.title,
    summary: event.summary,
    actor: event.actor ?? null,
    metadata: event.metadata ?? {},
    timestamp: tsIso,
  };
}

export async function deliverNetworkAlert(
  env: Env,
  network: { id: string; name: string },
  config: NetworkAlertsConfig,
  event: NetworkAlertEvent,
): Promise<AlertDeliveryResult> {
  const result: AlertDeliveryResult = {
    email: { attempted: 0, sent: 0, failed: 0, reasons: [] },
    webhook: { attempted: false, ok: false, status: null, error: null },
  };

  const tasks: Array<Promise<void>> = [];

  if (config.email_enabled && config.email_recipients.length > 0) {
    const rendered = renderAlertEmail(network.name, event);
    for (const to of config.email_recipients) {
      result.email.attempted += 1;
      tasks.push(
        (async () => {
          const sendRes = await sendEmailIfConfigured(env, {
            to,
            subject: rendered.subject,
            text: rendered.text,
            html: rendered.html,
          });
          if (sendRes.sent) {
            result.email.sent += 1;
          } else {
            result.email.failed += 1;
            if (sendRes.reason && !result.email.reasons.includes(sendRes.reason)) {
              result.email.reasons.push(sendRes.reason);
            }
          }
        })(),
      );
    }
  }

  if (config.webhook_enabled && config.webhook_url) {
    result.webhook.attempted = true;
    tasks.push(
      (async () => {
        let safeUrl: string;
        try {
          safeUrl = validateAlertWebhookUrl(config.webhook_url, env);
        } catch (err) {
          result.webhook.error = err instanceof Error ? err.message : "Invalid webhook URL.";
          return;
        }
        if (!safeUrl) {
          result.webhook.error = "Webhook URL is empty.";
          return;
        }
        try {
          const body = formatWebhookBody(config.webhook_format, network, event);
          const bodyStr = JSON.stringify(body);
          const headers: Record<string, string> = {
            "Content-Type": "application/json",
            "User-Agent": "Wirebeam-Alerts/1.0",
          };
          const webhookSecret = env.ALERT_WEBHOOK_SECRET;
          if (typeof webhookSecret === "string" && webhookSecret.trim().length > 0) {
            const tsSec = Math.floor(Date.now() / 1000);
            const sig = await hmacSha256Hex(webhookSecret.trim(), `${tsSec}.${bodyStr}`);
            headers["X-Wirebeam-Signature"] = `t=${tsSec},v1=${sig}`;
          }
          const resp = await fetch(safeUrl, {
            method: "POST",
            headers,
            body: bodyStr,
            redirect: "manual",
            signal: AbortSignal.timeout(5000),
          });
          result.webhook.status = resp.status;
          if (resp.status >= 300 && resp.status < 400) {
            result.webhook.ok = false;
            result.webhook.error = `Webhook redirect rejected (HTTP ${resp.status}).`;
          } else {
            result.webhook.ok = resp.ok;
            if (!resp.ok) {
              result.webhook.error = `Webhook returned HTTP ${resp.status}`;
            }
          }
          await resp.body?.cancel().catch(() => {});
          if (!result.webhook.ok) {
            console.error(
              JSON.stringify({
                level: "error",
                event: "alert.webhook_failed",
                ts: new Date().toISOString(),
                network_id: network.id,
                alert_type: event.type,
                status: resp.status,
                error: result.webhook.error,
              }),
            );
          }
        } catch (err) {
          const detail = err instanceof Error ? err.message : "unknown_error";
          console.error(
            JSON.stringify({
              level: "error",
              event: "alert.webhook_exception",
              ts: new Date().toISOString(),
              network_id: network.id,
              alert_type: event.type,
              error: detail,
            }),
          );
          result.webhook.error = "Webhook delivery failed.";
        }
      })(),
    );
  }

  if (tasks.length > 0) {
    await Promise.allSettled(tasks);
  }

  return result;
}

export function dispatchNetworkAlert(
  env: Env,
  ctx: { waitUntil(promise: Promise<unknown>): void } | undefined,
  network: { id: string; name: string; do_id: string },
  event: NetworkAlertEvent,
): void {
  const task = (async () => {
    try {
      const stub = env.NETWORK_DO.getByName(network.do_id);
      const config = await stub.getAlertsConfig();
      if (!config.enabled) return;
      if (!config.events.includes(event.type)) return;
      const res = await deliverNetworkAlert(env, { id: network.id, name: network.name }, config, {
        ...event,
        ts: event.ts ?? Date.now(),
      });
      if (res.email.failed > 0 || (res.webhook.attempted && !res.webhook.ok)) {
        console.error(
          JSON.stringify({
            level: "warn",
            event: "alert.delivery_partial_failure",
            ts: new Date().toISOString(),
            network_id: network.id,
            alert_type: event.type,
            email_failed: res.email.failed,
            webhook_ok: res.webhook.ok,
            webhook_status: res.webhook.status,
          }),
        );
      }
    } catch (err) {
      console.error(
        JSON.stringify({
          level: "error",
          event: "alert.dispatch_failed",
          ts: new Date().toISOString(),
          network_id: network.id,
          alert_type: event.type,
          error: err instanceof Error ? err.message : "unknown_error",
        }),
      );
    }
  })();

  if (ctx && typeof ctx.waitUntil === "function") {
    ctx.waitUntil(task);
  }
}
