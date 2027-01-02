export interface AnalyticsEventParams {
  event: string;
  host?: string;
  path?: string;
  country?: string;
  referrerHost?: string;
  utmSource?: string;
  refCode?: string;
  indexKey?: string;
}

const DEFAULT_SELF_HOSTS = new Set([
  "wirebeam.io",
  "www.wirebeam.io",
  "app.wirebeam.io",
  "dev.wirebeam.io",
]);

const TOKEN_RE = /^[a-zA-Z0-9_-]{1,48}$/;
const COUNTRY_RE = /^[A-Z]{2}$/;

export function sanitizePath(raw: string | null | undefined): string {
  if (typeof raw !== "string") return "/";
  const trimmed = raw.trim();
  if (!trimmed) return "/";
  let pathname = trimmed;
  try {
    pathname = new URL(trimmed, "https://wirebeam.io").pathname;
  } catch {
    pathname = trimmed.split(/[?#]/, 1)[0] || "/";
  }
  if (!pathname.startsWith("/")) pathname = `/${pathname}`;
  return pathname.slice(0, 64) || "/";
}

export function sanitizeReferrerHost(
  raw: string | null | undefined,
  selfHosts: Set<string> = DEFAULT_SELF_HOSTS,
): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    const host = parsed.hostname.toLowerCase();
    if (!host || selfHosts.has(host)) return "";
    return host.slice(0, 128);
  } catch {
    return "";
  }
}

export function sanitizeToken(raw: string | null | undefined): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  return TOKEN_RE.test(trimmed) ? trimmed : "";
}

export function extractCountry(request: Request): string {
  const raw = (request as Request & { cf?: { country?: unknown } }).cf?.country;
  if (typeof raw !== "string") return "";
  const upper = raw.trim().toUpperCase();
  return COUNTRY_RE.test(upper) ? upper : "";
}

export function extractHost(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase().slice(0, 128);
  } catch {
    return "";
  }
}

/**
 * Records an aggregate, zero-PII event to Cloudflare Workers Analytics Engine.
 * Never reads or stores IP addresses, User-Agents, cookies, or user IDs.
 */
export function recordAnalyticsEvent(env: Env, params: AnalyticsEventParams): void {
  const analytics = (env as unknown as { ANALYTICS?: AnalyticsEngineDataset }).ANALYTICS;
  if (!analytics || typeof analytics.writeDataPoint !== "function") return;
  try {
    const event = sanitizeToken(params.event.replace(/\./g, "_")) ? params.event.slice(0, 64) : params.event.slice(0, 64);
    analytics.writeDataPoint({
      blobs: [
        event,
        (params.host ?? "").slice(0, 128),
        sanitizePath(params.path),
        (params.country ?? "").slice(0, 2),
        (params.referrerHost ?? "").slice(0, 128),
        sanitizeToken(params.utmSource),
        sanitizeToken(params.refCode),
      ],
      doubles: [1],
      indexes: [(params.indexKey || event).slice(0, 96)],
    });
  } catch {
    // Non-fatal in environments without Analytics Engine.
  }
}
