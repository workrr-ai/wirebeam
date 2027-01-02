import { DurableObject } from "cloudflare:workers";
import { readJwtSecret } from "./auth";
import { randomId, signJwt } from "./crypto";
import { mintTurnCredentials, recordTurnBytes } from "./turn";
import type {
  AccessRuleRecord,
  AiAuthorizeResult,
  AiPolicyRule,
  AiSettleInput,
  AlertEventType,
  BulkNodeAction,
  BulkNodeFilter,
  BulkNodeResult,
  ConnectionEventRecord,
  EgressRouteRecord,
  NatType,
  NetworkAlertsConfig,
  NodeRecord,
  PeerMapPayload,
  PeerSnapshot,
  RegisterNodeInput,
  RulesSyncPayload,
  TunnelHttpProxyInput,
  TunnelHttpProxyResult,
  UpsertRuleInput,
  WsEnvelope,
} from "./types";

const DEFAULT_KEY_EXPIRY_MS = 180 * 24 * 60 * 60 * 1000;
const MAX_RELAY_BYTES_PER_SEC = 10 * 1024 * 1024; // 10 MB/s per-direction sanity ceiling on TURN heartbeat deltas
const RELAY_FLUSH_INTERVAL_MS = 5 * 60_000; // 5 minutes
const RELAY_FLUSH_BYTES_THRESHOLD = 1 * 1024 * 1024; // 1 MiB
const TUNNEL_TIMEOUT_MS = 30_000;
const TUNNEL_WS_CHUNK_BYTES = 256 * 1024; // 256 KiB raw (~341 KiB base64, safely under 1 MiB WS limit)
const TUNNEL_MAX_REQUEST_BYTES = 10 * 1024 * 1024; // 10 MiB
const TUNNEL_MAX_RESPONSE_BYTES = 15 * 1024 * 1024; // 15 MiB
const MAX_TOTAL_TUNNEL_BUFFER_BYTES = 32 * 1024 * 1024; // 32 MiB across all in-flight responses in this DO
const MAX_CONCURRENT_TUNNELS_NETWORK = 32;
const MAX_CONCURRENT_TUNNELS_NODE = 16;
const WS_RATE_WINDOW_MS = 60_000;
const WS_MAX_MESSAGES_PER_MIN = 180;
const WS_MAX_BROADCAST_MUTATIONS_PER_MIN = 12;
const MAX_WS_MESSAGE_BYTES = 512 * 1024; // 512 KiB
const MAX_CONNECTION_EVENTS_RETENTION_MS = 90 * 86_400_000;
const MAX_CONNECTION_EVENTS_ROWS = 10_000;
const EVENTS_PRUNE_EVERY_WRITES = 250;
const BROADCAST_COALESCE_MS = 200;
const EMPTY_BYTES = new Uint8Array(0);
const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

function bytesToBase64(bytes: Uint8Array): string {
  if (bytes.byteLength === 0) return "";
  const chunkSize = 0x8000;
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

type PendingTunnelRequest = {
  nodeId: string;
  status: number;
  headers: Array<[string, string]>;
  chunks: Uint8Array[];
  totalBytes: number;
  bytesTx: number;
  timer: ReturnType<typeof setTimeout>;
  resolve: (res: TunnelHttpProxyResult) => void;
};

export type AiBillingMode = "wallet" | "byoc";

export interface AiByocPublicConfig {
  billing_mode: AiBillingMode;
  configured: boolean;
  account_id: string;
  gateway_id: string;
  token_hint: string;
}

type NodeRow = {
  id: string;
  user_id: string;
  name: string;
  wg_public_key: string;
  ipv4_cidr: string;
  tags_json: string;
  endpoints_json: string;
  nat_type: string;
  online: number;
  last_seen: number;
  approved: number;
  is_exit_node: number;
  ephemeral: number;
  client_version: string | null;
  os: string | null;
  key_expires_at: number | null;
  egress_ip: string | null;
  egress_ip_changed: number;
  quarantined?: number;
};

type EgressRouteRow = {
  id: string;
  cidr: string;
  exit_node_id: string;
  label: string;
  src_tag: string;
  enabled: number;
  created_at: number;
};

function rowToEgressRoute(row: EgressRouteRow): EgressRouteRecord {
  return {
    id: row.id,
    cidr: row.cidr,
    exit_node_id: row.exit_node_id,
    label: row.label,
    src_tag: row.src_tag,
    enabled: row.enabled === 1,
    created_at: row.created_at,
  };
}

function isNodeKeyExpired(node: Pick<NodeRow, "key_expires_at">, now = Date.now()): boolean {
  return node.key_expires_at !== null && node.key_expires_at !== undefined && node.key_expires_at <= now;
}

type RuleRow = {
  id: string;
  description: string;
  src_tag: string;
  dst_tag: string;
  protocol: "any" | "tcp" | "udp" | "icmp";
  port_range: string;
  action: "allow" | "deny";
  enabled: number;
  priority: number;
  created_at: number;
};

function rowToNode(row: NodeRow): NodeRecord {
  return {
    id: row.id,
    user_id: row.user_id,
    name: row.name,
    wg_public_key: row.wg_public_key,
    ipv4_cidr: row.ipv4_cidr,
    tags: safeParseStringArray(row.tags_json),
    endpoints: safeParseStringArray(row.endpoints_json),
    nat_type: normalizeNatType(row.nat_type),
    online: row.online === 1,
    last_seen: row.last_seen,
    approved: row.approved === 1,
    is_exit_node: row.is_exit_node === 1,
    ephemeral: row.ephemeral === 1,
    client_version: row.client_version,
    os: row.os,
    key_expires_at: row.key_expires_at ?? null,
    key_expired: isNodeKeyExpired(row),
    egress_ip: row.egress_ip ?? null,
    egress_ip_changed: row.egress_ip_changed === 1,
    quarantined: row.quarantined === 1,
  };
}

function rowToRule(row: RuleRow): AccessRuleRecord {
  return {
    id: row.id,
    description: row.description,
    src_tag: row.src_tag,
    dst_tag: row.dst_tag,
    protocol: row.protocol,
    port_range: row.port_range,
    action: row.action,
    enabled: row.enabled === 1,
    priority: row.priority,
    created_at: row.created_at,
  };
}

function safeParseStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function normalizeNatType(value: unknown): NatType {
  if (value === "open" || value === "cone" || value === "symmetric" || value === "unknown") {
    return value;
  }
  return "unknown";
}

function ipv4ToInt(ip: string): number {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`Invalid IPv4 address: ${ip}`);
  }
  return (((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!) >>> 0;
}

function intToIpv4(num: number): string {
  return `${(num >>> 24) & 255}.${(num >>> 16) & 255}.${(num >>> 8) & 255}.${num & 255}`;
}

function parseIpv4CidrRange(cidr: string): { network: number; maskBits: number; normalized: string } | null {
  const parts = cidr.trim().split("/");
  if (parts.length !== 2) return null;
  const maskBits = Number(parts[1]);
  if (!Number.isInteger(maskBits) || maskBits < 0 || maskBits > 32) return null;
  let ipInt: number;
  try {
    ipInt = ipv4ToInt(parts[0]!);
  } catch {
    return null;
  }
  const mask = maskBits === 0 ? 0 : ((0xffffffff << (32 - maskBits)) >>> 0);
  const network = (ipInt & mask) >>> 0;
  return { network, maskBits, normalized: `${intToIpv4(network)}/${maskBits}` };
}

function cidrsOverlap(a: { network: number; maskBits: number }, b: { network: number; maskBits: number }): boolean {
  const minMask = Math.min(a.maskBits, b.maskBits);
  const mask = minMask === 0 ? 0 : ((0xffffffff << (32 - minMask)) >>> 0);
  return ((a.network & mask) >>> 0) === ((b.network & mask) >>> 0);
}

function validateScopedEgressCidr(rawCidr: string, meshCidr: string): string {
  const parsed = parseIpv4CidrRange(rawCidr);
  if (!parsed) {
    throw new Error("Invalid IPv4 CIDR (expected format like 203.0.113.0/24).");
  }
  if (parsed.maskBits < 8 || parsed.maskBits > 32) {
    throw new Error("Scoped egress CIDR mask must be between /8 and /32.");
  }
  const loopback = parseIpv4CidrRange("127.0.0.0/8")!;
  if (cidrsOverlap(parsed, loopback)) {
    throw new Error("Scoped egress CIDR must not overlap loopback (127.0.0.0/8).");
  }
  for (const [blockedCidr, label] of [
    ["0.0.0.0/8", "unspecified (0.0.0.0/8)"],
    ["169.254.0.0/16", "link-local (169.254.0.0/16)"],
    ["224.0.0.0/4", "multicast (224.0.0.0/4)"],
  ] as const) {
    if (cidrsOverlap(parsed, parseIpv4CidrRange(blockedCidr)!)) {
      throw new Error(`Scoped egress CIDR must not overlap ${label}.`);
    }
  }
  const mesh = parseIpv4CidrRange(meshCidr);
  if (mesh && cidrsOverlap(parsed, mesh)) {
    throw new Error(`Scoped egress CIDR must not overlap the mesh subnet (${meshCidr}).`);
  }
  return parsed.normalized;
}

export class NetworkDO extends DurableObject<Env> {
  private pendingTunnelRequests = new Map<string, PendingTunnelRequest>();
  private pendingTunnelBufferBytes = 0;
  private wsRateState = new WeakMap<WebSocket, { resetAt: number; count: number; broadcastCount: number }>();
  private lastBroadcastAt = 0;
  private broadcastTimer: ReturnType<typeof setTimeout> | null = null;
  private broadcastPending = false;
  private eventsSincePrune = 0;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS nodes (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL,
          name TEXT NOT NULL UNIQUE,
          wg_public_key TEXT NOT NULL UNIQUE,
          ipv4_cidr TEXT NOT NULL UNIQUE,
          tags_json TEXT NOT NULL DEFAULT '[]',
          endpoints_json TEXT NOT NULL DEFAULT '[]',
          nat_type TEXT NOT NULL DEFAULT 'unknown',
          online INTEGER NOT NULL DEFAULT 0,
          last_seen INTEGER NOT NULL,
          approved INTEGER NOT NULL DEFAULT 0,
          is_exit_node INTEGER NOT NULL DEFAULT 0,
          ephemeral INTEGER NOT NULL DEFAULT 0,
          client_version TEXT,
          os TEXT,
          key_expires_at INTEGER
        );

        CREATE TABLE IF NOT EXISTS access_rules (
          id TEXT PRIMARY KEY,
          description TEXT NOT NULL,
          src_tag TEXT NOT NULL,
          dst_tag TEXT NOT NULL,
          protocol TEXT NOT NULL CHECK (protocol IN ('any', 'tcp', 'udp', 'icmp')),
          port_range TEXT NOT NULL DEFAULT '*',
          action TEXT NOT NULL CHECK (action IN ('allow', 'deny')),
          enabled INTEGER NOT NULL DEFAULT 1,
          priority INTEGER NOT NULL DEFAULT 100,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS connection_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          node_id TEXT NOT NULL,
          peer_id TEXT,
          event_type TEXT NOT NULL,
          detail_json TEXT NOT NULL DEFAULT '{}',
          created_at INTEGER NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_events_time ON connection_events(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_events_node_time ON connection_events(node_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_events_peer_time ON connection_events(peer_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ai_policies (
          tag TEXT PRIMARY KEY,
          allowed_models_json TEXT NOT NULL,
          daily_cap_microcents INTEGER NOT NULL DEFAULT 0,
          monthly_cap_microcents INTEGER NOT NULL DEFAULT 0,
          rpm_limit INTEGER NOT NULL DEFAULT 60,
          model_rpm_limits_json TEXT NOT NULL DEFAULT '{}',
          enabled INTEGER NOT NULL DEFAULT 1,
          updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ai_wallet (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          balance_microcents INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ai_reservations (
          id TEXT PRIMARY KEY,
          node_id TEXT NOT NULL,
          tag TEXT NOT NULL,
          amount_microcents INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ai_spend_counters (
          scope_key TEXT PRIMARY KEY,
          amount_microcents INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL
        );

        DROP TABLE IF EXISTS ai_rpm_windows;

        CREATE TABLE IF NOT EXISTS ai_model_rpm_windows (
          node_id TEXT NOT NULL,
          model_id TEXT NOT NULL,
          minute_bucket INTEGER NOT NULL,
          count INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (node_id, model_id, minute_bucket)
        );

        CREATE TABLE IF NOT EXISTS egress_routes (
          id TEXT PRIMARY KEY,
          cidr TEXT NOT NULL,
          exit_node_id TEXT NOT NULL,
          label TEXT NOT NULL DEFAULT '',
          src_tag TEXT NOT NULL DEFAULT '*',
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at INTEGER NOT NULL
        );
      `);
      try {
        this.ctx.storage.sql.exec("ALTER TABLE nodes ADD COLUMN key_expires_at INTEGER");
      } catch {
        // Column already exists on migrated DOs.
      }
      try {
        this.ctx.storage.sql.exec("ALTER TABLE nodes ADD COLUMN egress_ip TEXT");
      } catch {
        // Column already exists on migrated DOs.
      }
      try {
        this.ctx.storage.sql.exec("ALTER TABLE nodes ADD COLUMN egress_ip_changed INTEGER NOT NULL DEFAULT 0");
      } catch {
        // Column already exists on migrated DOs.
      }
      try {
        this.ctx.storage.sql.exec("ALTER TABLE ai_policies ADD COLUMN model_rpm_limits_json TEXT NOT NULL DEFAULT '{}'");
      } catch {
        // Column already exists on migrated DOs.
      }
      try {
        this.ctx.storage.sql.exec("ALTER TABLE nodes ADD COLUMN quarantined INTEGER NOT NULL DEFAULT 0");
      } catch {
        // Column already exists on migrated DOs.
      }
    });
  }

  private getMeta(key: string): string | null {
    const row = this.ctx.storage.sql
      .exec<{ value: string }>("SELECT value FROM meta WHERE key = ?", key)
      .toArray()[0];
    return row?.value ?? null;
  }

  private getMetaBatch(keys: string[]): Map<string, string> {
    const out = new Map<string, string>();
    if (keys.length === 0) return out;
    const placeholders = keys.map(() => "?").join(",");
    const rows = this.ctx.storage.sql
      .exec<{ key: string; value: string }>(
        `SELECT key, value FROM meta WHERE key IN (${placeholders})`,
        ...keys,
      )
      .toArray();
    for (const row of rows) {
      out.set(row.key, row.value);
    }
    return out;
  }

  private deleteMetaKeys(keys: string[]): void {
    if (keys.length === 0) return;
    const placeholders = keys.map(() => "?").join(",");
    this.ctx.storage.sql.exec(`DELETE FROM meta WHERE key IN (${placeholders})`, ...keys);
  }

  private setMeta(key: string, value: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
      key,
      value,
    );
  }

  private clearNodeTelemetryMeta(nodeId: string): void {
    this.deleteMetaKeys([`tx:${nodeId}`, `rx:${nodeId}`, `hb_ts:${nodeId}`]);
  }

  private async flushPendingRelayBytes(): Promise<void> {
    const MAX_FLUSH_CHUNK_BYTES = 1 * 1024 * 1024 * 1024; // Matches recordTurnBytes 1 GiB/direction cap.
    const meta = this.getMetaBatch([
      "owner_user_id",
      "network_id",
      "pending_relay_tx",
      "pending_relay_rx",
      "pending_relay_at",
      "pending_relay_node_id",
    ]);
    const tx = Math.max(0, Math.floor(Number(meta.get("pending_relay_tx") ?? "0")));
    const rx = Math.max(0, Math.floor(Number(meta.get("pending_relay_rx") ?? "0")));
    if (tx === 0 && rx === 0) return;
    const ownerUserId = meta.get("owner_user_id");
    const networkId = meta.get("network_id");
    const nodeId = meta.get("pending_relay_node_id") || "__network__";
    const originalPendingAt = Number(meta.get("pending_relay_at") ?? "0") || Date.now();
    this.deleteMetaKeys([
      "pending_relay_tx",
      "pending_relay_rx",
      "pending_relay_at",
      "pending_relay_node_id",
    ]);
    if (!ownerUserId || !networkId) return;
    let remainingTx = tx;
    let remainingRx = rx;
    try {
      while (remainingTx > 0 || remainingRx > 0) {
        const chunkTx = Math.min(remainingTx, MAX_FLUSH_CHUNK_BYTES);
        const chunkRx = Math.min(remainingRx, MAX_FLUSH_CHUNK_BYTES);
        await recordTurnBytes(this.env.DB, {
          owner_user_id: ownerUserId,
          network_id: networkId,
          node_id: nodeId,
          tx_delta: chunkTx,
          rx_delta: chunkRx,
        });
        remainingTx -= chunkTx;
        remainingRx -= chunkRx;
      }
    } catch {
      // Do not resurrect pending metadata if the network was concurrently purged.
      const current = this.getMetaBatch([
        "network_id",
        "pending_relay_tx",
        "pending_relay_rx",
        "pending_relay_at",
        "pending_relay_node_id",
      ]);
      if (!current.get("network_id")) return;
      const curTx = Math.max(0, Math.floor(Number(current.get("pending_relay_tx") ?? "0")));
      const curRx = Math.max(0, Math.floor(Number(current.get("pending_relay_rx") ?? "0")));
      this.setMeta("pending_relay_tx", String(curTx + remainingTx));
      this.setMeta("pending_relay_rx", String(curRx + remainingRx));
      const existingAt = Number(current.get("pending_relay_at") ?? "0");
      const restoredPendingAt = existingAt > 0 ? Math.min(existingAt, originalPendingAt) : originalPendingAt;
      this.setMeta("pending_relay_at", String(restoredPendingAt));
      const currentNodeTag = current.get("pending_relay_node_id");
      const restoredNodeTag = !currentNodeTag || currentNodeTag === nodeId ? nodeId : "__network__";
      this.setMeta("pending_relay_node_id", restoredNodeTag);
      await this.scheduleNextAlarm(
        Math.max(Date.now() + 60_000, restoredPendingAt + RELAY_FLUSH_INTERVAL_MS),
      );
    }
  }

  private getDnsSuffix(): string {
    const stored = this.getMeta("dns_suffix");
    if (stored) return stored;
    const configured = (this.env as unknown as Record<string, unknown>).DNS_ROOT_DOMAIN;
    return typeof configured === "string" && configured.trim().length > 0 ? configured.trim() : "wirebeam.io";
  }

  private setDnsSuffix(suffix: string): void {
    this.setMeta("dns_suffix", suffix);
  }

  private getMagicDnsEnabled(): boolean {
    return (this.getMeta("magic_dns_enabled") ?? "1") === "1";
  }

  private getMeshAiEnabledMeta(): boolean {
    return this.getMeta("mesh_ai_enabled") === "1";
  }

  private getDefaultPolicyMeta(): "allow" | "deny" {
    return this.getMeta("default_action") === "deny" ? "deny" : "allow";
  }

  private allocateIpv4(cidrPrefix: string, reservedIps?: Set<string>): string {
    const [baseIpRaw, maskRaw] = cidrPrefix.split("/");
    const baseIp = baseIpRaw || "10.13.0.0";
    const maskBits = Number(maskRaw ?? 16);
    const base = ipv4ToInt(baseIp);
    const size = 2 ** (32 - maskBits);
    // Start at .2 to skip network (.0) and gateway/reserved (.1)
    const start = (base + 2) >>> 0;
    const end = (base + size - 1) >>> 0;

    const used = new Set<string>(
      this.ctx.storage.sql
        .exec<{ ipv4_cidr: string }>("SELECT ipv4_cidr FROM nodes")
        .toArray()
        .map((r) => r.ipv4_cidr.split("/")[0]!),
    );
    if (reservedIps) {
      for (const ip of reservedIps) used.add(ip);
    }

    for (let ip = start; ip < end; ip++) {
      const candidate = intToIpv4(ip);
      if (!used.has(candidate)) {
        return `${candidate}/32`;
      }
    }
    throw new Error("Network CIDR address pool exhausted.");
  }

  private logEvent(nodeId: string, eventType: string, detail: Record<string, unknown> = {}, peerId?: string): void {
    this.ctx.storage.sql.exec(
      "INSERT INTO connection_events (node_id, peer_id, event_type, detail_json, created_at) VALUES (?, ?, ?, ?, ?)",
      nodeId,
      peerId ?? null,
      eventType,
      JSON.stringify(detail),
      Date.now(),
    );
    this.eventsSincePrune += 1;
    if (this.eventsSincePrune >= EVENTS_PRUNE_EVERY_WRITES) {
      this.eventsSincePrune = 0;
      void this.pruneConnectionEvents(Date.now() - MAX_CONNECTION_EVENTS_RETENTION_MS).catch(() => {});
    }
  }

  private makeEnvelope<T>(type: string, payload: T): string {
    const env: WsEnvelope<T> = {
      v: 1,
      type,
      id: randomId("msg"),
      ts: Date.now(),
      payload,
    };
    return JSON.stringify(env);
  }

  private getNodeRow(nodeId: string): NodeRow | null {
    return (
      this.ctx.storage.sql
        .exec<NodeRow>("SELECT * FROM nodes WHERE id = ?", nodeId)
        .toArray()[0] ?? null
    );
  }

  private getQuarantineAdminTag(): string {
    const raw = (this.getMeta("quarantine_admin_tag") ?? "admin").trim();
    return raw.length > 0 ? raw : "admin";
  }

  async setFleetPolicyMeta(
    policy:
      | string
      | {
          quarantine_admin_tag: string;
          stale_prune_days?: number | null;
          ephemeral_prune_minutes?: number | null;
        },
  ): Promise<void> {
    if (typeof policy === "string") {
      this.setMeta("quarantine_admin_tag", policy.trim() || "admin");
    } else {
      this.setMeta("quarantine_admin_tag", policy.quarantine_admin_tag.trim() || "admin");
      if (policy.stale_prune_days !== undefined) {
        this.setMeta("stale_prune_days", policy.stale_prune_days === null ? "" : String(policy.stale_prune_days));
      }
      if (policy.ephemeral_prune_minutes !== undefined) {
        this.setMeta(
          "ephemeral_prune_minutes",
          policy.ephemeral_prune_minutes === null ? "" : String(policy.ephemeral_prune_minutes),
        );
      }
    }
    this.broadcastPeerMap();
  }

  async pruneStaleNodesNow(now = Date.now()): Promise<{ pruned_ids: string[] }> {
    const staleDaysRaw = Number(this.getMeta("stale_prune_days") ?? "");
    const ephMinsRaw = Number(this.getMeta("ephemeral_prune_minutes") ?? "");
    const hasStale = Number.isFinite(staleDaysRaw) && staleDaysRaw > 0;
    const hasEph = Number.isFinite(ephMinsRaw) && ephMinsRaw > 0;
    if (!hasStale && !hasEph) return { pruned_ids: [] };

    const allOffline = this.ctx.storage.sql
      .exec<{ id: string; ephemeral: number; last_seen: number }>(
        "SELECT id, ephemeral, last_seen FROM nodes WHERE online = 0",
      )
      .toArray();
    const staleCutoff = hasStale ? now - staleDaysRaw * 86_400_000 : -1;
    const ephCutoff = hasEph ? now - ephMinsRaw * 60_000 : -1;

    const toPrune = allOffline.filter((r) => {
      if (this.ctx.getWebSockets(r.id).length > 0) return false;
      if (hasEph && r.ephemeral === 1 && r.last_seen <= ephCutoff) return true;
      if (hasStale && r.last_seen <= staleCutoff) return true;
      return false;
    });
    if (toPrune.length === 0) return { pruned_ids: [] };

    const prunedIds = toPrune.map((r) => r.id);
    this.ctx.storage.transactionSync(() => {
      for (const id of prunedIds) {
        this.ctx.storage.sql.exec("DELETE FROM egress_routes WHERE exit_node_id = ?", id);
        this.ctx.storage.sql.exec("DELETE FROM nodes WHERE id = ?", id);
      }
    });
    for (const id of prunedIds) {
      this.clearNodeTelemetryMeta(id);
    }
    this.broadcastPeerMap();
    return { pruned_ids: prunedIds };
  }

  private getBroadcastContext(now = Date.now()): {
    networkName: string;
    dnsSuffix: string;
    magicDnsEnabled: boolean;
    meshAiEnabled: boolean;
    quarantineAdminTag: string;
    egressRoutes: EgressRouteRecord[];
    now: number;
  } {
    const meta = this.getMetaBatch([
      "network_name",
      "dns_suffix",
      "magic_dns_enabled",
      "mesh_ai_enabled",
      "quarantine_admin_tag",
    ]);
    const configuredRoot = (this.env as unknown as Record<string, unknown>).DNS_ROOT_DOMAIN;
    const defaultSuffix =
      typeof configuredRoot === "string" && configuredRoot.trim().length > 0
        ? configuredRoot.trim()
        : "wirebeam.io";
    const egressRoutes = this.ctx.storage.sql
      .exec<EgressRouteRow>("SELECT * FROM egress_routes WHERE enabled = 1 ORDER BY created_at ASC")
      .toArray()
      .map(rowToEgressRoute);
    const rawQTag = (meta.get("quarantine_admin_tag") ?? "admin").trim();
    return {
      networkName: meta.get("network_name") ?? "",
      dnsSuffix: meta.get("dns_suffix") || defaultSuffix,
      magicDnsEnabled: (meta.get("magic_dns_enabled") ?? "1") === "1",
      meshAiEnabled: meta.get("mesh_ai_enabled") === "1",
      quarantineAdminTag: rawQTag.length > 0 ? rawQTag : "admin",
      egressRoutes,
      now,
    };
  }

  private buildPeerMapFromPrepared(
    node: {
      row: NodeRow;
      tags: string[];
      expired: boolean;
      snapshot: PeerSnapshot | null;
    },
    activeSnapshots: PeerSnapshot[],
    activeExitIds: Set<string>,
    ctx: {
      networkName: string;
      dnsSuffix: string;
      magicDnsEnabled: boolean;
      meshAiEnabled: boolean;
      quarantineAdminTag: string;
      egressRoutes: EgressRouteRecord[];
    },
  ): PeerMapPayload {
    const keyExpiresAt = node.row.key_expires_at ?? null;
    const selfQuarantined = node.row.quarantined === 1;
    // Unapproved or key-expired nodes receive an empty peer list and never see active peers.
    if (node.row.approved !== 1 || node.expired) {
      return {
        self_name: node.row.name,
        self_ipv4: node.row.ipv4_cidr,
        self_tags: node.tags,
        self_is_exit_node: node.row.is_exit_node === 1,
        self_quarantined: selfQuarantined,
        network_name: ctx.networkName,
        dns_suffix: ctx.dnsSuffix,
        magic_dns_enabled: ctx.magicDnsEnabled,
        mesh_ai_enabled: false,
        approved: node.row.approved === 1,
        key_expires_at: keyExpiresAt,
        key_expired: node.expired,
        peers: [],
      };
    }

    const qAdminTag = ctx.quarantineAdminTag || "admin";
    if (selfQuarantined) {
      // Quarantined nodes can only communicate with non-quarantined peers holding the admin tag.
      const adminPeers = activeSnapshots.filter(
        (p) => p.id !== node.row.id && !p.quarantined && p.tags.includes(qAdminTag),
      );
      return {
        self_name: node.row.name,
        self_ipv4: node.row.ipv4_cidr,
        self_tags: node.tags,
        self_is_exit_node: false,
        self_quarantined: true,
        network_name: ctx.networkName,
        dns_suffix: ctx.dnsSuffix,
        magic_dns_enabled: ctx.magicDnsEnabled,
        mesh_ai_enabled: false,
        approved: true,
        key_expires_at: keyExpiresAt,
        key_expired: false,
        peers: adminPeers,
        egress_routes: [],
      };
    }

    const isQuarantineAdmin = node.tags.includes(qAdminTag);
    const peers = activeSnapshots.filter(
      (p) => p.id !== node.row.id && (!p.quarantined || isQuarantineAdmin),
    );
    const egressRoutes =
      ctx.egressRoutes.length > 0 && activeExitIds.size > 0
        ? ctx.egressRoutes.filter(
            (r) =>
              r.exit_node_id !== node.row.id &&
              activeExitIds.has(r.exit_node_id) &&
              (r.src_tag === "*" || node.tags.includes(r.src_tag)),
          )
        : [];

    return {
      self_name: node.row.name,
      self_ipv4: node.row.ipv4_cidr,
      self_tags: node.tags,
      self_is_exit_node: node.row.is_exit_node === 1,
      self_quarantined: false,
      network_name: ctx.networkName,
      dns_suffix: ctx.dnsSuffix,
      magic_dns_enabled: ctx.magicDnsEnabled,
      mesh_ai_enabled: ctx.meshAiEnabled,
      approved: true,
      key_expires_at: keyExpiresAt,
      key_expired: false,
      peers,
      egress_routes: egressRoutes,
    };
  }

  private buildRulesPayload(): RulesSyncPayload {
    const rows = this.ctx.storage.sql
      .exec<RuleRow>("SELECT * FROM access_rules ORDER BY priority ASC, created_at ASC")
      .toArray();
    return {
      default_action: this.getDefaultPolicyMeta(),
      rules: rows.map((r) => ({
        id: r.id,
        src_tag: r.src_tag,
        dst_tag: r.dst_tag,
        protocol: r.protocol,
        port_range: r.port_range,
        action: r.action,
        priority: r.priority,
        enabled: r.enabled === 1,
      })),
    };
  }

  private sendPeerMap(ws: WebSocket, nodeId: string, allNodes?: NodeRow[]): void {
    const now = Date.now();
    const nodes =
      allNodes ??
      this.ctx.storage.sql.exec<NodeRow>("SELECT * FROM nodes ORDER BY name ASC").toArray();
    const ctx = this.getBroadcastContext(now);
    const prepared = nodes.map((row) => {
      const tags = safeParseStringArray(row.tags_json);
      const expired = isNodeKeyExpired(row, now);
      const snapshot: PeerSnapshot | null =
        row.approved === 1 && !expired
          ? {
              id: row.id,
              name: row.name,
              wg_public_key: row.wg_public_key,
              ipv4_cidr: row.ipv4_cidr,
              tags,
              endpoints: safeParseStringArray(row.endpoints_json),
              nat_type: normalizeNatType(row.nat_type),
              online: row.online === 1,
              approved: true,
              is_exit_node: row.is_exit_node === 1,
              egress_ip: row.egress_ip ?? null,
              quarantined: row.quarantined === 1,
            }
          : null;
      return { row, tags, expired, snapshot };
    });
    const self = prepared.find((p) => p.row.id === nodeId);
    if (!self) return;
    const activeSnapshots = prepared.map((p) => p.snapshot).filter((s): s is PeerSnapshot => s !== null);
    const activeExitIds = new Set(
      activeSnapshots.filter((p) => p.is_exit_node && !p.quarantined).map((p) => p.id),
    );
    try {
      ws.send(
        this.makeEnvelope(
          "mesh.peer_map",
          this.buildPeerMapFromPrepared(self, activeSnapshots, activeExitIds, ctx),
        ),
      );
    } catch {
      // Socket may already be closing.
    }
  }

  private scheduleBroadcastPeerMap(): void {
    const now = Date.now();
    const elapsed = now - this.lastBroadcastAt;
    if (elapsed >= BROADCAST_COALESCE_MS) {
      this.broadcastPeerMap();
      return;
    }
    this.broadcastPending = true;
    if (this.broadcastTimer === null) {
      const delay = Math.max(10, BROADCAST_COALESCE_MS - elapsed);
      this.broadcastTimer = setTimeout(() => {
        this.broadcastTimer = null;
        if (this.broadcastPending) {
          this.broadcastPending = false;
          this.broadcastPeerMap();
        }
      }, delay);
    }
  }

  private broadcastPeerMap(): void {
    if (this.broadcastTimer !== null) {
      clearTimeout(this.broadcastTimer);
      this.broadcastTimer = null;
    }
    this.broadcastPending = false;
    const now = Date.now();
    this.lastBroadcastAt = now;

    const sockets = this.ctx.getWebSockets();
    if (sockets.length === 0) return;

    const nodes = this.ctx.storage.sql.exec<NodeRow>("SELECT * FROM nodes ORDER BY name ASC").toArray();
    // 5.0: Pre-load egress_routes and meta ONCE, pre-parse node JSON ONCE per broadcast pass.
    const ctx = this.getBroadcastContext(now);
    const prepared = nodes.map((row) => {
      const tags = safeParseStringArray(row.tags_json);
      const endpoints = safeParseStringArray(row.endpoints_json);
      const nat_type = normalizeNatType(row.nat_type);
      const expired = isNodeKeyExpired(row, now);
      const snapshot: PeerSnapshot | null =
        row.approved === 1 && !expired
          ? {
              id: row.id,
              name: row.name,
              wg_public_key: row.wg_public_key,
              ipv4_cidr: row.ipv4_cidr,
              tags,
              endpoints,
              nat_type,
              online: row.online === 1,
              approved: true,
              is_exit_node: row.is_exit_node === 1,
              egress_ip: row.egress_ip ?? null,
              quarantined: row.quarantined === 1,
            }
          : null;
      return { row, tags, endpoints, nat_type, expired, snapshot };
    });

    const preparedById = new Map(prepared.map((p) => [p.row.id, p]));
    const activeSnapshots = prepared.map((p) => p.snapshot).filter((s): s is PeerSnapshot => s !== null);
    const activeExitIds = new Set(
      activeSnapshots.filter((p) => p.is_exit_node && !p.quarantined).map((p) => p.id),
    );

    let viewerMsg: string | null = null;
    for (const ws of sockets) {
      const tags = this.ctx.getTags(ws);
      if (tags.includes("viewer")) {
        if (viewerMsg === null) {
          viewerMsg = this.makeEnvelope("dashboard.nodes", {
            nodes: prepared.map((p) => ({
              id: p.row.id,
              user_id: p.row.user_id,
              name: p.row.name,
              wg_public_key: p.row.wg_public_key,
              ipv4_cidr: p.row.ipv4_cidr,
              tags: p.tags,
              endpoints: p.endpoints,
              nat_type: p.nat_type,
              online: p.row.online === 1,
              last_seen: p.row.last_seen,
              approved: p.row.approved === 1,
              is_exit_node: p.row.is_exit_node === 1,
              ephemeral: p.row.ephemeral === 1,
              client_version: p.row.client_version,
              os: p.row.os,
              key_expires_at: p.row.key_expires_at ?? null,
              key_expired: p.expired,
              egress_ip: p.row.egress_ip ?? null,
              egress_ip_changed: p.row.egress_ip_changed === 1,
              quarantined: p.row.quarantined === 1,
            })),
          });
        }
        try {
          ws.send(viewerMsg);
        } catch {
          // Ignore closed viewer sockets.
        }
        continue;
      }
      const tag = tags[0];
      if (!tag) continue;
      const self = preparedById.get(tag);
      if (!self) continue;
      try {
        ws.send(
          this.makeEnvelope(
            "mesh.peer_map",
            this.buildPeerMapFromPrepared(self, activeSnapshots, activeExitIds, ctx),
          ),
        );
      } catch {
        // Socket may already be closing.
      }
    }
  }

  private broadcastDashboardNodes(): void {
    const viewers = this.ctx.getWebSockets("viewer");
    if (viewers.length === 0) return;
    const nodes = this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes ORDER BY name ASC")
      .toArray()
      .map(rowToNode);
    const viewerMsg = this.makeEnvelope("dashboard.nodes", { nodes });
    for (const ws of viewers) {
      try {
        ws.send(viewerMsg);
      } catch {
        // Ignore closed viewer sockets.
      }
    }
  }

  private broadcastRulesSync(): void {
    const msg = this.makeEnvelope("mesh.rules_sync", this.buildRulesPayload());
    for (const ws of this.ctx.getWebSockets()) {
      if (this.ctx.getTags(ws).includes("viewer")) continue;
      try {
        ws.send(msg);
      } catch {
        // Ignore closed sockets.
      }
    }
  }

  // ---- HTTP / WebSocket Hibernation ----

  override async fetch(request: Request): Promise<Response> {
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket upgrade", { status: 426 });
    }

    if (request.headers.get("x-wirebeam-viewer") === "1") {
      const viewerUserId = request.headers.get("x-wirebeam-viewer-user-id")?.trim() || "";
      const tags = viewerUserId ? ["viewer", `viewer:${viewerUserId}`] : ["viewer"];
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
      this.ctx.acceptWebSocket(server, tags);
      try {
        server.send(this.makeEnvelope("dashboard.nodes", { nodes: await this.listNodes() }));
      } catch {
        // Ignore closed viewer sockets.
      }
      return new Response(null, { status: 101, webSocket: client });
    }

    const nodeId = request.headers.get("x-wirebeam-node-id");
    const dnsSuffix = request.headers.get("x-wirebeam-network-dns");
    const networkId = request.headers.get("x-wirebeam-network-id");
    const networkName = request.headers.get("x-wirebeam-network-name");
    const cidrPrefix = request.headers.get("x-wirebeam-network-cidr");
    const ownerUserId = request.headers.get("x-wirebeam-owner-id");
    if (!nodeId) {
      return new Response("Missing node identity", { status: 400 });
    }
    if (dnsSuffix) this.setDnsSuffix(dnsSuffix);
    if (networkId) this.setMeta("network_id", networkId);
    if (networkName) this.setMeta("network_name", networkName);
    if (cidrPrefix) this.setMeta("cidr_prefix", cidrPrefix);
    if (ownerUserId) this.setMeta("owner_user_id", ownerUserId);

    const node = this.getNodeRow(nodeId);
    if (!node) {
      return new Response("Node not found", { status: 404 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    this.ctx.acceptWebSocket(server, [nodeId]);

    const clientIp =
      request.headers.get("x-wirebeam-client-ip") || request.headers.get("cf-connecting-ip") || null;
    if (clientIp) {
      if (node.is_exit_node === 1 && node.egress_ip && node.egress_ip !== clientIp) {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET online = 1, last_seen = ?, egress_ip = ?, egress_ip_changed = 1 WHERE id = ?",
          Date.now(),
          clientIp,
          nodeId,
        );
        this.logEvent(nodeId, "egress_ip_changed", {
          previous_ip: node.egress_ip,
          new_ip: clientIp,
        });
        this.broadcastPeerMap();
      } else {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET online = 1, last_seen = ?, egress_ip = ? WHERE id = ?",
          Date.now(),
          clientIp,
          nodeId,
        );
      }
    } else {
      this.ctx.storage.sql.exec(
        "UPDATE nodes SET online = 1, last_seen = ? WHERE id = ?",
        Date.now(),
        nodeId,
      );
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const tags = this.ctx.getTags(ws);
    if (tags.includes("viewer")) return;
    const nodeId = tags[0];
    if (!nodeId) {
      ws.close(1008, "Missing node tag");
      return;
    }

    const now = Date.now();
    // 0.19: Per-socket message throttling to prevent CPU/fan-out amplification.
    let rate = this.wsRateState.get(ws);
    if (!rate || now >= rate.resetAt) {
      rate = { resetAt: now + WS_RATE_WINDOW_MS, count: 0, broadcastCount: 0 };
      this.wsRateState.set(ws, rate);
    }
    rate.count += 1;
    if (rate.count > WS_MAX_MESSAGES_PER_MIN) {
      ws.send(this.makeEnvelope("error", { message: "Rate limit exceeded." }));
      return;
    }

    // 5.21: Enforce explicit max WebSocket message byte size (512 KiB) before JSON parsing.
    let raw: string;
    if (typeof message === "string") {
      if (
        message.length > MAX_WS_MESSAGE_BYTES ||
        (message.length > MAX_WS_MESSAGE_BYTES / 3 && utf8Encoder.encode(message).byteLength > MAX_WS_MESSAGE_BYTES)
      ) {
        ws.send(this.makeEnvelope("error", { message: "Message exceeds 512 KiB limit." }));
        return;
      }
      raw = message;
    } else {
      if (message.byteLength > MAX_WS_MESSAGE_BYTES) {
        ws.send(this.makeEnvelope("error", { message: "Message exceeds 512 KiB limit." }));
        return;
      }
      raw = utf8Decoder.decode(message);
    }
    let envelope: WsEnvelope<Record<string, unknown>>;
    try {
      envelope = JSON.parse(raw) as WsEnvelope<Record<string, unknown>>;
      if (envelope.v !== 1 || typeof envelope.type !== "string") {
        throw new Error("Invalid envelope");
      }
    } catch {
      ws.send(this.makeEnvelope("error", { message: "Invalid message envelope" }));
      return;
    }

    const payload = (envelope.payload ?? {}) as Record<string, unknown>;

    switch (envelope.type) {
      case "node.register": {
        const existing = this.getNodeRow(nodeId);
        if (!existing) {
          ws.send(this.makeEnvelope("error", { message: "Node not registered" }));
          ws.close(1008, "Unknown node");
          return;
        }
        const os = typeof payload.os === "string" ? payload.os.slice(0, 32) : existing.os;
        const clientVersion =
          typeof payload.client_version === "string"
            ? payload.client_version.slice(0, 32)
            : existing.client_version;

        // Security: never allow device WebSocket messages to mutate wg_public_key or ACL tags.
        this.ctx.storage.sql.exec(
          `UPDATE nodes
           SET os = ?, client_version = ?, online = 1, last_seen = ?
           WHERE id = ?`,
          os,
          clientVersion,
          now,
          nodeId,
        );
        this.logEvent(nodeId, "join", { os, client_version: clientVersion });

        // Send initial rules sync to this node.
        ws.send(this.makeEnvelope("mesh.rules_sync", this.buildRulesPayload()));
        if (existing.approved === 1 && !isNodeKeyExpired(existing, now)) {
          rate.broadcastCount += 1;
          if (rate.broadcastCount <= WS_MAX_BROADCAST_MUTATIONS_PER_MIN) {
            this.broadcastPeerMap();
          }
        } else {
          this.sendPeerMap(ws, nodeId);
          this.broadcastDashboardNodes();
        }
        return;
      }

      case "node.endpoint_update": {
        const existing = this.getNodeRow(nodeId);
        if (!existing) return;
        const endpointRe = /^(relay:)?(\[[0-9a-fA-F:]+\]|[0-9.]+):[0-9]{1,5}$/;
        const endpoints = Array.isArray(payload.endpoints)
          ? payload.endpoints
              .filter((e): e is string => typeof e === "string" && e.length <= 128 && endpointRe.test(e))
              .slice(0, 16)
          : [];
        const natType = normalizeNatType(payload.nat_type);
        const nextEndpointsJson = JSON.stringify(endpoints);
        const changed =
          nextEndpointsJson !== existing.endpoints_json ||
          natType !== normalizeNatType(existing.nat_type);
        if (changed) {
          this.ctx.storage.sql.exec(
            "UPDATE nodes SET endpoints_json = ?, nat_type = ?, online = 1, last_seen = ? WHERE id = ?",
            nextEndpointsJson,
            natType,
            now,
            nodeId,
          );
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE nodes SET online = 1, last_seen = ? WHERE id = ?",
            now,
            nodeId,
          );
        }
        // 0.19 / 5.0: Skip fan-out when endpoints/nat_type are unchanged, unapproved, expired, or flooding.
        if (changed && existing.approved === 1 && !isNodeKeyExpired(existing, now)) {
          rate.broadcastCount += 1;
          if (rate.broadcastCount <= WS_MAX_BROADCAST_MUTATIONS_PER_MIN) {
            this.scheduleBroadcastPeerMap();
          }
        }
        return;
      }

      case "node.heartbeat": {
        const natType = payload.nat_type !== undefined ? normalizeNatType(payload.nat_type) : undefined;
        if (natType) {
          this.ctx.storage.sql.exec(
            "UPDATE nodes SET nat_type = ?, online = 1, last_seen = ? WHERE id = ?",
            natType,
            now,
            nodeId,
          );
        } else {
          this.ctx.storage.sql.exec(
            "UPDATE nodes SET online = 1, last_seen = ? WHERE id = ?",
            now,
            nodeId,
          );
        }

        const txBytes = typeof payload.tx_bytes === "number" && Number.isFinite(payload.tx_bytes) ? Math.max(0, Math.floor(payload.tx_bytes)) : 0;
        const rxBytes = typeof payload.rx_bytes === "number" && Number.isFinite(payload.rx_bytes) ? Math.max(0, Math.floor(payload.rx_bytes)) : 0;
        // QC-06 / 5.12: Batch relay byte deltas in meta and fetch all heartbeat meta keys in one query.
        if (txBytes > 0 || rxBytes > 0) {
          const meta = this.getMetaBatch([
            "owner_user_id",
            "network_id",
            `tx:${nodeId}`,
            `rx:${nodeId}`,
            `hb_ts:${nodeId}`,
            "pending_relay_tx",
            "pending_relay_rx",
            "pending_relay_at",
            "pending_relay_node_id",
          ]);
          const prevTx = Number(meta.get(`tx:${nodeId}`) ?? "0");
          const prevRx = Number(meta.get(`rx:${nodeId}`) ?? "0");
          const prevTs = Number(meta.get(`hb_ts:${nodeId}`) ?? "0");
          const elapsedSec = Math.max(1, Math.min(300, prevTs > 0 ? (now - prevTs) / 1000 : 60));
          const maxDelta = Math.floor(MAX_RELAY_BYTES_PER_SEC * elapsedSec);
          const rawTxDelta = txBytes >= prevTx ? txBytes - prevTx : txBytes;
          const rawRxDelta = rxBytes >= prevRx ? rxBytes - prevRx : rxBytes;
          // SC-02: Clamp per-heartbeat TURN byte deltas to a sane bandwidth × elapsed ceiling.
          const txDelta = Math.min(rawTxDelta, maxDelta);
          const rxDelta = Math.min(rawRxDelta, maxDelta);
          const nextStoredTx = txBytes >= prevTx ? prevTx + txDelta : txDelta;
          const nextStoredRx = rxBytes >= prevRx ? prevRx + rxDelta : rxDelta;
          this.setMeta(`tx:${nodeId}`, String(nextStoredTx));
          this.setMeta(`rx:${nodeId}`, String(nextStoredRx));
          this.setMeta(`hb_ts:${nodeId}`, String(now));
          const ownerUserId = meta.get("owner_user_id");
          const networkId = meta.get("network_id");
          if (ownerUserId && networkId && (txDelta > 0 || rxDelta > 0)) {
            const pendingTx = Math.max(0, Math.floor(Number(meta.get("pending_relay_tx") ?? "0"))) + txDelta;
            const pendingRx = Math.max(0, Math.floor(Number(meta.get("pending_relay_rx") ?? "0"))) + rxDelta;
            const pendingAt = Number(meta.get("pending_relay_at") ?? "0") || now;
            const existingNodeTag = meta.get("pending_relay_node_id");
            const nextNodeTag = !existingNodeTag || existingNodeTag === nodeId ? nodeId : "__network__";
            this.setMeta("pending_relay_tx", String(pendingTx));
            this.setMeta("pending_relay_rx", String(pendingRx));
            this.setMeta("pending_relay_at", String(pendingAt));
            this.setMeta("pending_relay_node_id", nextNodeTag);
            if (
              pendingTx + pendingRx >= RELAY_FLUSH_BYTES_THRESHOLD ||
              now - pendingAt >= RELAY_FLUSH_INTERVAL_MS
            ) {
              await this.flushPendingRelayBytes();
            } else {
              await this.scheduleNextAlarm(pendingAt + RELAY_FLUSH_INTERVAL_MS);
            }
          }
        }
        const hbNode = this.getNodeRow(nodeId);
        if (hbNode && isNodeKeyExpired(hbNode, now)) {
          this.sendPeerMap(ws, nodeId);
        }
        return;
      }

      case "turn.request_creds": {
        const node = this.getNodeRow(nodeId);
        if (!node || node.approved !== 1) {
          ws.send(
            this.makeEnvelope("turn.creds_response", {
              ok: false,
              code: "node_not_approved",
              message: "Node must be approved before requesting TURN relay credentials.",
            }),
          );
          return;
        }
        if (isNodeKeyExpired(node, now)) {
          const msg = "Device key expired. Renew or disable key expiry in the Wirebeam dashboard.";
          ws.send(
            this.makeEnvelope("turn.creds_response", {
              ok: false,
              code: "key_expired",
              error: msg,
              message: msg,
            }),
          );
          return;
        }
        const ownerUserId = this.getMeta("owner_user_id") ?? node.user_id;
        const networkId = this.getMeta("network_id") ?? "unknown";
        const reason = typeof payload.reason === "string" ? payload.reason : "handshake_timeout";
        const peerId = typeof payload.peer_id === "string" ? payload.peer_id : null;

        const minted = await mintTurnCredentials(this.env, {
          owner_user_id: ownerUserId,
          network_id: networkId,
          node_id: nodeId,
          reason,
          peer_id: peerId,
        });
        if (minted.ok) {
          this.logEvent(nodeId, "relay", { reason }, peerId ?? undefined);
        }
        ws.send(this.makeEnvelope("turn.creds_response", minted));
        return;
      }

      case "attest.request": {
        const challenge = typeof payload.challenge === "string" ? payload.challenge.trim() : "";
        if (!challenge || challenge.length > 2048) {
          ws.send(
            this.makeEnvelope("attest.response", {
              ok: false,
              challenge,
              error: "invalid_challenge",
              tags: [],
            }),
          );
          return;
        }
        const node = this.getNodeRow(nodeId);
        if (!node) {
          ws.send(
            this.makeEnvelope("attest.response", {
              ok: false,
              challenge,
              error: "node_not_found",
              tags: [],
            }),
          );
          return;
        }
        if (node.approved !== 1) {
          ws.send(
            this.makeEnvelope("attest.response", {
              ok: false,
              challenge,
              error: "node_not_approved",
              node_id: node.id,
              name: node.name,
              tags: safeParseStringArray(node.tags_json),
            }),
          );
          return;
        }
        if (isNodeKeyExpired(node, now)) {
          ws.send(
            this.makeEnvelope("attest.response", {
              ok: false,
              challenge,
              error: "key_expired",
              node_id: node.id,
              name: node.name,
              tags: safeParseStringArray(node.tags_json),
            }),
          );
          return;
        }
        const tags = safeParseStringArray(node.tags_json);
        const networkId = this.getMeta("network_id") ?? "";
        const attestation = await signJwt(
          {
            type: "wb_attest" as const,
            net: networkId,
            user_id: node.user_id,
            node_id: node.id,
            name: node.name,
            tags,
            challenge,
          },
          readJwtSecret(this.env),
          60,
        );
        this.logEvent(nodeId, "attestation", { network_id: networkId });
        ws.send(
          this.makeEnvelope("attest.response", {
            ok: true,
            challenge,
            attestation,
            node_id: node.id,
            name: node.name,
            tags,
          }),
        );
        return;
      }

      case "relay.packet": {
        ws.send(
          this.makeEnvelope("error", {
            message: "Legacy WebSocket relay is disabled; use Cloudflare TURN.",
          }),
        );
        return;
      }

      case "tunnel.http_response_start": {
        const reqId = typeof payload.req_id === "string" ? payload.req_id : "";
        const pending = this.pendingTunnelRequests.get(reqId);
        if (!pending || pending.nodeId !== nodeId) return;
        const rawStatus = Number(payload.status);
        pending.status = Number.isInteger(rawStatus) && rawStatus >= 100 && rawStatus <= 599 ? rawStatus : 200;
        if (Array.isArray(payload.headers)) {
          pending.headers = payload.headers
            .filter(
              (h): h is [string, string] =>
                Array.isArray(h) && h.length === 2 && typeof h[0] === "string" && typeof h[1] === "string",
            )
            .slice(0, 128);
        }
        return;
      }

      case "tunnel.http_response_chunk": {
        const reqId = typeof payload.req_id === "string" ? payload.req_id : "";
        const pending = this.pendingTunnelRequests.get(reqId);
        if (!pending || pending.nodeId !== nodeId) return;
        const dataB64 = typeof payload.data_b64 === "string" ? payload.data_b64 : "";
        // 0.12: Pre-check base64 string length before decoding to prevent DO OOM spikes.
        const remainingAllowedBytes = TUNNEL_MAX_RESPONSE_BYTES - pending.totalBytes;
        const maxAllowedB64Len = Math.ceil((Math.max(0, remainingAllowedBytes) * 4) / 3) + 4;
        if (dataB64.length > maxAllowedB64Len) {
          this.settlePendingTunnel(reqId, {
            ok: false,
            status: 502,
            headers: [],
            body: EMPTY_BYTES,
            bytes_tx: pending.bytesTx,
            bytes_rx: pending.totalBytes,
            error: "Response exceeded 15 MB tunnel limit.",
          });
          return;
        }
        let chunk: Uint8Array;
        try {
          chunk = base64ToBytes(dataB64);
        } catch {
          this.settlePendingTunnel(reqId, {
            ok: false,
            status: 502,
            headers: [],
            body: EMPTY_BYTES,
            bytes_tx: pending.bytesTx,
            bytes_rx: pending.totalBytes,
            error: "Invalid base64 chunk from tunnel device.",
          });
          return;
        }
        if (pending.totalBytes + chunk.byteLength > TUNNEL_MAX_RESPONSE_BYTES) {
          this.settlePendingTunnel(reqId, {
            ok: false,
            status: 502,
            headers: [],
            body: EMPTY_BYTES,
            bytes_tx: pending.bytesTx,
            bytes_rx: pending.totalBytes,
            error: "Response exceeded 15 MB tunnel limit.",
          });
          return;
        }
        if (this.pendingTunnelBufferBytes + chunk.byteLength > MAX_TOTAL_TUNNEL_BUFFER_BYTES) {
          this.settlePendingTunnel(reqId, {
            ok: false,
            status: 503,
            headers: [],
            body: EMPTY_BYTES,
            bytes_tx: pending.bytesTx,
            bytes_rx: pending.totalBytes,
            error: "Tunnel buffer saturated; please retry.",
          });
          return;
        }
        if (chunk.byteLength > 0) {
          pending.chunks.push(chunk);
          pending.totalBytes += chunk.byteLength;
          this.pendingTunnelBufferBytes += chunk.byteLength;
        }
        if (payload.done === true) {
          let body: Uint8Array;
          if (pending.totalBytes === 0) {
            body = EMPTY_BYTES;
          } else if (pending.chunks.length === 1) {
            body = pending.chunks[0]!;
          } else {
            body = new Uint8Array(pending.totalBytes);
            let offset = 0;
            for (const c of pending.chunks) {
              body.set(c, offset);
              offset += c.byteLength;
            }
          }
          this.settlePendingTunnel(reqId, {
            ok: true,
            status: pending.status,
            headers: pending.headers,
            body,
            bytes_tx: pending.bytesTx,
            bytes_rx: pending.totalBytes,
          });
        }
        return;
      }

      case "tunnel.http_response_error": {
        const reqId = typeof payload.req_id === "string" ? payload.req_id : "";
        const pending = this.pendingTunnelRequests.get(reqId);
        if (!pending || pending.nodeId !== nodeId) return;
        const rawStatus = Number(payload.status);
        const status = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus <= 599 ? rawStatus : 502;
        const message = typeof payload.message === "string" && payload.message.length > 0
          ? payload.message.slice(0, 256)
          : "Upstream tunnel error.";
        this.settlePendingTunnel(reqId, {
          ok: false,
          status,
          headers: [],
          body: EMPTY_BYTES,
          bytes_tx: pending.bytesTx,
          bytes_rx: 0,
          error: message,
        });
        return;
      }

      default:
        ws.send(this.makeEnvelope("error", { message: `Unknown message type: ${envelope.type}` }));
    }
  }

  private settlePendingTunnel(reqId: string, result: TunnelHttpProxyResult): void {
    const pending = this.pendingTunnelRequests.get(reqId);
    if (!pending) return;
    clearTimeout(pending.timer);
    this.pendingTunnelRequests.delete(reqId);
    this.pendingTunnelBufferBytes = Math.max(0, this.pendingTunnelBufferBytes - pending.totalBytes);
    pending.resolve(result);
  }

  private async handleDisconnect(ws: WebSocket): Promise<void> {
    this.wsRateState.delete(ws);
    const tags = this.ctx.getTags(ws);
    if (tags.includes("viewer")) return;
    const nodeId = tags[0];
    if (!nodeId) return;

    // Only mark offline if no other active socket remains for the same node.
    const remaining = this.ctx.getWebSockets(nodeId).filter((s) => s !== ws);
    if (remaining.length > 0) return;

    // Fail any in-flight tunnel requests targeting the disconnected node.
    for (const [reqId, pending] of this.pendingTunnelRequests.entries()) {
      if (pending.nodeId === nodeId) {
        this.settlePendingTunnel(reqId, {
          ok: false,
          status: 502,
          headers: [],
          body: EMPTY_BYTES,
          bytes_tx: pending.bytesTx,
          bytes_rx: pending.totalBytes,
          error: "Target device disconnected during request.",
        });
      }
    }

    // 5.12: Flush any pending heartbeat relay byte deltas on disconnect.
    await this.flushPendingRelayBytes();

    const existing = this.getNodeRow(nodeId);
    if (!existing) return;

    this.logEvent(nodeId, "leave", { ephemeral: existing.ephemeral === 1 });
    if (existing.ephemeral === 1) {
      this.ctx.storage.sql.exec("DELETE FROM nodes WHERE id = ?", nodeId);
      this.clearNodeTelemetryMeta(nodeId);
    } else {
      this.ctx.storage.sql.exec(
        "UPDATE nodes SET online = 0, last_seen = ? WHERE id = ?",
        Date.now(),
        nodeId,
      );
    }
    this.broadcastPeerMap();
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    await this.handleDisconnect(ws);
    try {
      ws.close(code, reason);
    } catch {
      // Already closed.
    }
  }

  override async webSocketError(ws: WebSocket): Promise<void> {
    await this.handleDisconnect(ws);
  }

  // ---- RPC Methods (called by Worker) ----

  async countNodes(): Promise<number> {
    const row = this.ctx.storage.sql
      .exec<{ count: number }>("SELECT COUNT(*) AS count FROM nodes")
      .one();
    return Number(row.count);
  }

  async getNode(nodeId: string): Promise<NodeRecord | null> {
    const row = this.getNodeRow(nodeId);
    return row ? rowToNode(row) : null;
  }

  async listNodes(opts?: { limit?: number; offset?: number }): Promise<NodeRecord[]> {
    const limit = Math.max(1, Math.min(5000, Math.floor(opts?.limit ?? 1000)));
    const offset = Math.max(0, Math.floor(opts?.offset ?? 0));
    return this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes ORDER BY name ASC LIMIT ? OFFSET ?", limit, offset)
      .toArray()
      .map(rowToNode);
  }

  async listNodeIdsForUser(userId: string): Promise<string[]> {
    return this.ctx.storage.sql
      .exec<{ id: string }>("SELECT id FROM nodes WHERE user_id = ?", userId)
      .toArray()
      .map((r) => r.id);
  }

  async getNodeByPublicKey(wgPublicKey: string): Promise<NodeRecord | null> {
    const row = this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes WHERE wg_public_key = ? LIMIT 1", wgPublicKey)
      .toArray()[0];
    return row ? rowToNode(row) : null;
  }

  async getNodePosture(nodeId: string): Promise<{
    found: boolean;
    online: boolean;
    approved: boolean;
    key_expired: boolean;
    name: string | null;
    tags: string[];
  }> {
    const row = this.getNodeRow(nodeId);
    if (!row) {
      return { found: false, online: false, approved: false, key_expired: false, name: null, tags: [] };
    }
    const activeSockets = this.ctx.getWebSockets(nodeId).length;
    return {
      found: true,
      online: activeSockets > 0 || row.online === 1,
      approved: row.approved === 1,
      key_expired: isNodeKeyExpired(row),
      name: row.name,
      tags: safeParseStringArray(row.tags_json),
    };
  }

  async getUserOnlineDeviceStatus(userId: string): Promise<{
    total_devices: number;
    online_approved_devices: number;
    online_device_names: string[];
  }> {
    const rows = this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes WHERE user_id = ?", userId)
      .toArray();
    const onlineNames: string[] = [];
    for (const row of rows) {
      const activeSockets = this.ctx.getWebSockets(row.id).length;
      const isOnline = activeSockets > 0 || row.online === 1;
      if (isOnline && row.approved === 1 && !isNodeKeyExpired(row)) {
        onlineNames.push(row.name);
      }
    }
    return {
      total_devices: rows.length,
      online_approved_devices: onlineNames.length,
      online_device_names: onlineNames,
    };
  }

  private async scheduleNextAlarm(extraTs?: number): Promise<void> {
    const now = Date.now();
    const row = this.ctx.storage.sql
      .exec<{ next_exp: number | null }>(
        "SELECT MIN(key_expires_at) AS next_exp FROM nodes WHERE key_expires_at IS NOT NULL AND key_expires_at > ?",
        now,
      )
      .toArray()[0];
    let target: number | null =
      row && typeof row.next_exp === "number" ? row.next_exp : null;
    if (typeof extraTs === "number" && extraTs > now) {
      target = target === null ? extraTs : Math.min(target, extraTs);
    }
    if (target !== null) {
      try {
        await this.ctx.storage.setAlarm(target);
      } catch {
        // Ignore alarm scheduling errors in restricted test environments.
      }
    }
  }

  private async scheduleNextExpiryAlarm(): Promise<void> {
    await this.scheduleNextAlarm();
  }

  override async alarm(): Promise<void> {
    const now = Date.now();
    await this.flushPendingRelayBytes();
    const expired = this.ctx.storage.sql
      .exec<{ id: string }>(
        "SELECT id FROM nodes WHERE key_expires_at IS NOT NULL AND key_expires_at <= ?",
        now,
      )
      .toArray();
    for (const row of expired) {
      for (const ws of this.ctx.getWebSockets(row.id)) {
        try {
          ws.close(1008, "Device key expired");
        } catch {
          // Ignore already-closed sockets.
        }
      }
    }
    if (expired.length > 0) {
      this.broadcastPeerMap();
    }
    await this.pruneStaleNodesNow(now);
    // 5.9 / 6.10: Keep per-DO connection_events table bounded.
    await this.pruneConnectionEvents(now - MAX_CONNECTION_EVENTS_RETENTION_MS);
    await this.scheduleNextExpiryAlarm();
  }

  async pruneConnectionEvents(cutoffMs: number, maxRows = MAX_CONNECTION_EVENTS_ROWS): Promise<void> {
    this.ctx.storage.sql.exec("DELETE FROM connection_events WHERE created_at < ?", cutoffMs);
    this.ctx.storage.sql.exec(
      "DELETE FROM connection_events WHERE id NOT IN (SELECT id FROM connection_events ORDER BY created_at DESC LIMIT ?)",
      Math.max(100, Math.floor(maxRows)),
    );
  }

  async disconnectViewer(userId: string): Promise<number> {
    const sockets = this.ctx.getWebSockets(`viewer:${userId}`);
    for (const ws of sockets) {
      try {
        ws.close(1008, "Session revoked");
      } catch {
        // Ignore close errors.
      }
    }
    return sockets.length;
  }

  async registerNode(input: RegisterNodeInput): Promise<NodeRecord> {
    this.setDnsSuffix(input.dns_suffix);
    if (input.network_name) this.setMeta("network_name", input.network_name);
    if (input.cidr_prefix) this.setMeta("cidr_prefix", input.cidr_prefix);
    const now = Date.now();

    const existing = this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes WHERE wg_public_key = ? LIMIT 1", input.wg_public_key)
      .toArray()[0];
    if (existing) {
      // SC-01: Prevent wg_public_key hijack or privilege escalation on re-registration.
      if (existing.user_id !== input.user_id && !input.caller_is_admin) {
        throw new Error("UNIQUE: wg_public_key is already registered to another user.");
      }
      const nextTags =
        input.caller_is_admin && input.tags && input.tags.length > 0
          ? JSON.stringify(input.tags)
          : existing.tags_json;
      // QC-16: Properly check CIDR membership instead of 2-octet string prefix.
      const existingRange = parseIpv4CidrRange(existing.ipv4_cidr);
      const targetRange = parseIpv4CidrRange(input.cidr_prefix);
      const inTargetCidr =
        existingRange !== null &&
        targetRange !== null &&
        existingRange.maskBits >= targetRange.maskBits &&
        cidrsOverlap(existingRange, targetRange);
      const nextIpv4 = inTargetCidr ? existing.ipv4_cidr : this.allocateIpv4(input.cidr_prefix);
      const nextApproved = input.caller_is_admin && input.approved ? 1 : existing.approved;
      const nextIsExit = input.caller_is_admin && input.is_exit_node ? 1 : existing.is_exit_node;
      const ipChanged =
        nextIsExit === 1 &&
        input.egress_ip &&
        existing.egress_ip &&
        existing.egress_ip !== input.egress_ip
          ? 1
          : existing.egress_ip_changed;
      this.ctx.storage.sql.exec(
        `UPDATE nodes
         SET last_seen = ?,
             ipv4_cidr = ?,
             os = COALESCE(?, os),
             client_version = COALESCE(?, client_version),
             approved = ?,
             is_exit_node = ?,
             tags_json = ?,
             egress_ip = COALESCE(?, egress_ip),
             egress_ip_changed = ?
         WHERE id = ?`,
        now,
        nextIpv4,
        input.os ?? null,
        input.client_version ?? null,
        nextApproved,
        nextIsExit,
        nextTags,
        input.egress_ip ?? null,
        ipChanged,
        existing.id,
      );
      if (ipChanged === 1 && existing.egress_ip_changed === 0 && input.egress_ip) {
        this.logEvent(existing.id, "egress_ip_changed", {
          previous_ip: existing.egress_ip,
          new_ip: input.egress_ip,
        });
      }
      this.broadcastPeerMap();
      return rowToNode(this.getNodeRow(existing.id)!);
    }

    let finalName = input.name;
    const collisionPolicy = input.collision_policy ?? "suffix";
    const nameCollision = this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes WHERE name = ? LIMIT 1", finalName)
      .toArray()[0];
    if (nameCollision) {
      if (collisionPolicy === "reject") {
        throw new Error("UNIQUE: Device name already in use.");
      }
      if (collisionPolicy === "replace") {
        for (const ws of this.ctx.getWebSockets(nameCollision.id)) {
          try {
            ws.close(1008, "Device replaced by re-enrollment");
          } catch {
            // Ignore close errors.
          }
        }
        const keyExpiresAt =
          input.key_expires_at !== undefined ? input.key_expires_at : now + DEFAULT_KEY_EXPIRY_MS;
        this.ctx.storage.sql.exec(
          `UPDATE nodes
           SET user_id = ?,
               wg_public_key = ?,
               tags_json = ?,
               endpoints_json = ?,
               online = 0,
               last_seen = ?,
               approved = ?,
               is_exit_node = ?,
               ephemeral = ?,
               client_version = ?,
               os = ?,
               key_expires_at = ?,
               egress_ip = COALESCE(?, egress_ip)
           WHERE id = ?`,
          input.user_id,
          input.wg_public_key,
          JSON.stringify(input.tags ?? []),
          JSON.stringify(input.endpoints ?? []),
          now,
          input.approved ? 1 : 0,
          input.is_exit_node ? 1 : 0,
          input.ephemeral ? 1 : 0,
          input.client_version ?? null,
          input.os ?? null,
          keyExpiresAt,
          input.egress_ip ?? null,
          nameCollision.id,
        );
        this.broadcastPeerMap();
        await this.scheduleNextExpiryAlarm();
        return rowToNode(this.getNodeRow(nameCollision.id)!);
      }
      const suffix = input.id.slice(-4).toLowerCase();
      finalName = `${finalName.slice(0, 27).replace(/-+$/, "")}-${suffix}`;
    }

    const reservedSet = new Set<string>(input.reserved_ips ?? []);
    let ipv4Cidr: string;
    if (input.preferred_ipv4) {
      const prefRange = parseIpv4CidrRange(`${input.preferred_ipv4}/32`);
      const netRange = parseIpv4CidrRange(input.cidr_prefix);
      const alreadyUsed = this.ctx.storage.sql
        .exec<{ present: number }>(
          "SELECT 1 AS present FROM nodes WHERE ipv4_cidr = ? LIMIT 1",
          `${input.preferred_ipv4}/32`,
        )
        .toArray()[0];
      if (prefRange && netRange && cidrsOverlap(prefRange, netRange) && !alreadyUsed) {
        ipv4Cidr = `${input.preferred_ipv4}/32`;
      } else {
        ipv4Cidr = this.allocateIpv4(input.pool_cidr || input.cidr_prefix, reservedSet);
      }
    } else if (input.pool_cidr) {
      try {
        ipv4Cidr = this.allocateIpv4(input.pool_cidr, reservedSet);
      } catch {
        ipv4Cidr = this.allocateIpv4(input.cidr_prefix, reservedSet);
      }
    } else {
      ipv4Cidr = this.allocateIpv4(input.cidr_prefix, reservedSet);
    }
    const keyExpiresAt =
      input.key_expires_at !== undefined ? input.key_expires_at : now + DEFAULT_KEY_EXPIRY_MS;

    this.ctx.storage.sql.exec(
      `INSERT INTO nodes (
         id, user_id, name, wg_public_key, ipv4_cidr, tags_json, endpoints_json,
         nat_type, online, last_seen, approved, is_exit_node, ephemeral, client_version, os, key_expires_at, egress_ip, egress_ip_changed
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'unknown', 0, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
      input.id,
      input.user_id,
      finalName,
      input.wg_public_key,
      ipv4Cidr,
      JSON.stringify(input.tags ?? []),
      JSON.stringify(input.endpoints ?? []),
      now,
      input.approved ? 1 : 0,
      input.is_exit_node ? 1 : 0,
      input.ephemeral ? 1 : 0,
      input.client_version ?? null,
      input.os ?? null,
      keyExpiresAt,
      input.egress_ip ?? null,
    );

    const created = this.getNodeRow(input.id)!;
    this.broadcastPeerMap();
    await this.scheduleNextExpiryAlarm();
    return rowToNode(created);
  }

  async setNodeApproval(nodeId: string, approved: boolean): Promise<NodeRecord | null> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return null;

    this.ctx.storage.sql.exec(
      "UPDATE nodes SET approved = ? WHERE id = ?",
      approved ? 1 : 0,
      nodeId,
    );
    this.broadcastPeerMap();
    return rowToNode(this.getNodeRow(nodeId)!);
  }

  async renameNode(nodeId: string, name: string): Promise<NodeRecord | null> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return null;

    const conflict = this.ctx.storage.sql
      .exec<{ present: number }>(
        "SELECT 1 AS present FROM nodes WHERE name = ? AND id != ? LIMIT 1",
        name,
        nodeId,
      )
      .toArray()[0];
    if (conflict) {
      throw new Error("Device name already in use.");
    }

    this.ctx.storage.sql.exec("UPDATE nodes SET name = ? WHERE id = ?", name, nodeId);
    this.broadcastPeerMap();
    return rowToNode(this.getNodeRow(nodeId)!);
  }

  async setExitNode(nodeId: string, isExitNode: boolean): Promise<NodeRecord | null> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return null;

    this.ctx.storage.sql.exec(
      "UPDATE nodes SET is_exit_node = ? WHERE id = ?",
      isExitNode ? 1 : 0,
      nodeId,
    );
    if (!isExitNode) {
      // QC-03: Remove dangling egress routes when a node stops being an exit node.
      this.ctx.storage.sql.exec("DELETE FROM egress_routes WHERE exit_node_id = ?", nodeId);
    }
    this.broadcastPeerMap();
    return rowToNode(this.getNodeRow(nodeId)!);
  }

  async setNodeTags(nodeId: string, tags: string[]): Promise<NodeRecord | null> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return null;

    this.ctx.storage.sql.exec(
      "UPDATE nodes SET tags_json = ? WHERE id = ?",
      JSON.stringify(tags),
      nodeId,
    );
    this.broadcastPeerMap();
    return rowToNode(this.getNodeRow(nodeId)!);
  }

  async setNodeKeyExpiry(nodeId: string, keyExpiresAt: number | null): Promise<NodeRecord | null> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return null;

    this.ctx.storage.sql.exec(
      "UPDATE nodes SET key_expires_at = ? WHERE id = ?",
      keyExpiresAt,
      nodeId,
    );
    this.broadcastPeerMap();
    await this.scheduleNextExpiryAlarm();
    return rowToNode(this.getNodeRow(nodeId)!);
  }

  async updateNode(
    nodeId: string,
    patch: {
      name?: string;
      approved?: boolean;
      is_exit_node?: boolean;
      quarantined?: boolean;
      tags?: string[];
      key_expires_at?: number | null;
    },
  ): Promise<{ node: NodeRecord | null; changed: string[] }> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return { node: null, changed: [] };
    const changed: string[] = [];

    this.ctx.storage.transactionSync(() => {
      if (typeof patch.name === "string") {
        const conflict = this.ctx.storage.sql
          .exec<{ present: number }>(
            "SELECT 1 AS present FROM nodes WHERE name = ? AND id != ? LIMIT 1",
            patch.name,
            nodeId,
          )
          .toArray()[0];
        if (conflict) {
          throw new Error("Device name already in use.");
        }
        this.ctx.storage.sql.exec("UPDATE nodes SET name = ? WHERE id = ?", patch.name, nodeId);
        changed.push("name");
      }
      if (typeof patch.approved === "boolean") {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET approved = ? WHERE id = ?",
          patch.approved ? 1 : 0,
          nodeId,
        );
        changed.push("approved");
      }
      if (typeof patch.is_exit_node === "boolean") {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET is_exit_node = ? WHERE id = ?",
          patch.is_exit_node ? 1 : 0,
          nodeId,
        );
        if (!patch.is_exit_node) {
          this.ctx.storage.sql.exec("DELETE FROM egress_routes WHERE exit_node_id = ?", nodeId);
        }
        changed.push("is_exit_node");
      }
      if (typeof patch.quarantined === "boolean") {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET quarantined = ? WHERE id = ?",
          patch.quarantined ? 1 : 0,
          nodeId,
        );
        changed.push("quarantined");
      }
      if (Array.isArray(patch.tags)) {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET tags_json = ? WHERE id = ?",
          JSON.stringify(patch.tags),
          nodeId,
        );
        changed.push("tags");
      }
      if (patch.key_expires_at !== undefined) {
        this.ctx.storage.sql.exec(
          "UPDATE nodes SET key_expires_at = ? WHERE id = ?",
          patch.key_expires_at,
          nodeId,
        );
        changed.push("key_expires_at");
      }
    });

    if (changed.length > 0) {
      this.broadcastPeerMap();
    }
    if (patch.key_expires_at !== undefined) {
      await this.scheduleNextExpiryAlarm();
    }
    return { node: rowToNode(this.getNodeRow(nodeId)!), changed };
  }

  async deleteNode(nodeId: string): Promise<boolean> {
    const existing = this.getNodeRow(nodeId);
    if (!existing) return false;

    for (const ws of this.ctx.getWebSockets(nodeId)) {
      try {
        ws.close(1000, "Node deleted");
      } catch {
        // Ignore close errors.
      }
    }
    await this.flushPendingRelayBytes();
    this.ctx.storage.sql.exec("DELETE FROM egress_routes WHERE exit_node_id = ?", nodeId);
    this.ctx.storage.sql.exec("DELETE FROM nodes WHERE id = ?", nodeId);
    this.clearNodeTelemetryMeta(nodeId);
    this.broadcastPeerMap();
    return true;
  }

  async bulkOperateNodes(input: {
    node_ids?: string[];
    filter?: BulkNodeFilter;
    action: BulkNodeAction;
    tags?: string[];
    key_expires_at?: number | null;
  }): Promise<BulkNodeResult> {
    const allRows = this.ctx.storage.sql
      .exec<NodeRow>("SELECT * FROM nodes ORDER BY name ASC")
      .toArray();

    let targets: NodeRow[];
    if (Array.isArray(input.node_ids) && input.node_ids.length > 0) {
      const idSet = new Set(input.node_ids);
      targets = allRows.filter((r) => idSet.has(r.id));
    } else if (input.filter) {
      const f = input.filter;
      const q = (f.search ?? "").trim().toLowerCase();
      const tagMatch = (f.tag ?? "").trim();
      const osMatch = (f.os ?? "").trim().toLowerCase();
      targets = allRows.filter((r) => {
        if (f.status === "online" && r.online !== 1) return false;
        if (f.status === "offline" && r.online === 1) return false;
        if (typeof f.approved === "boolean" && (r.approved === 1) !== f.approved) return false;
        if (typeof f.quarantined === "boolean" && (r.quarantined === 1) !== f.quarantined) return false;
        const tags = safeParseStringArray(r.tags_json);
        if (tagMatch && !tags.includes(tagMatch)) return false;
        if (osMatch && (r.os ?? "").toLowerCase() !== osMatch) return false;
        if (q) {
          const hay = `${r.name} ${r.ipv4_cidr} ${r.os ?? ""} ${r.client_version ?? ""} ${tags.join(" ")}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    } else {
      return { count: 0, affected_ids: [], skipped_ids: [], deleted_ids: [] };
    }

    const foundSet = new Set(targets.map((r) => r.id));
    const skipped_ids = Array.isArray(input.node_ids)
      ? input.node_ids.filter((id) => !foundSet.has(id))
      : [];
    const affected_ids: string[] = [];
    const deleted_ids: string[] = [];

    if (targets.length === 0) {
      return { count: 0, affected_ids, skipped_ids, deleted_ids };
    }

    const action = input.action;
    if (action === "delete") {
      for (const row of targets) {
        for (const ws of this.ctx.getWebSockets(row.id)) {
          try {
            ws.close(1000, "Node deleted");
          } catch {
            // Ignore close errors.
          }
        }
      }
      await this.flushPendingRelayBytes();
      this.ctx.storage.transactionSync(() => {
        for (const row of targets) {
          this.ctx.storage.sql.exec("DELETE FROM egress_routes WHERE exit_node_id = ?", row.id);
          this.ctx.storage.sql.exec("DELETE FROM nodes WHERE id = ?", row.id);
          affected_ids.push(row.id);
          deleted_ids.push(row.id);
        }
      });
      for (const id of deleted_ids) {
        this.clearNodeTelemetryMeta(id);
      }
      if (deleted_ids.length > 0) {
        this.broadcastPeerMap();
      }
      return { count: affected_ids.length, affected_ids, skipped_ids, deleted_ids };
    }

    const cleanTags = Array.isArray(input.tags)
      ? [...new Set(input.tags.map((t) => t.trim()).filter((t) => t.length > 0 && t.length <= 32))].slice(0, 16)
      : [];
    const expiresAt =
      input.action === "disable_key_expiry"
        ? null
        : typeof input.key_expires_at === "number"
          ? input.key_expires_at
          : Date.now() + DEFAULT_KEY_EXPIRY_MS;

    this.ctx.storage.transactionSync(() => {
      for (const row of targets) {
        switch (action) {
          case "approve":
            this.ctx.storage.sql.exec("UPDATE nodes SET approved = 1 WHERE id = ?", row.id);
            affected_ids.push(row.id);
            break;
          case "revoke":
            this.ctx.storage.sql.exec("UPDATE nodes SET approved = 0 WHERE id = ?", row.id);
            affected_ids.push(row.id);
            break;
          case "quarantine":
            this.ctx.storage.sql.exec("UPDATE nodes SET quarantined = 1 WHERE id = ?", row.id);
            affected_ids.push(row.id);
            break;
          case "unquarantine":
            this.ctx.storage.sql.exec("UPDATE nodes SET quarantined = 0 WHERE id = ?", row.id);
            affected_ids.push(row.id);
            break;
          case "tag_add": {
            const cur = safeParseStringArray(row.tags_json);
            const merged = [...new Set([...cur, ...cleanTags])].slice(0, 16);
            this.ctx.storage.sql.exec("UPDATE nodes SET tags_json = ? WHERE id = ?", JSON.stringify(merged), row.id);
            affected_ids.push(row.id);
            break;
          }
          case "tag_remove": {
            const removeSet = new Set(cleanTags);
            const cur = safeParseStringArray(row.tags_json);
            const kept = cur.filter((t) => !removeSet.has(t));
            this.ctx.storage.sql.exec("UPDATE nodes SET tags_json = ? WHERE id = ?", JSON.stringify(kept), row.id);
            affected_ids.push(row.id);
            break;
          }
          case "tag_replace":
            this.ctx.storage.sql.exec("UPDATE nodes SET tags_json = ? WHERE id = ?", JSON.stringify(cleanTags), row.id);
            affected_ids.push(row.id);
            break;
          case "extend_key":
          case "disable_key_expiry":
            this.ctx.storage.sql.exec("UPDATE nodes SET key_expires_at = ? WHERE id = ?", expiresAt, row.id);
            affected_ids.push(row.id);
            break;
        }
      }
    });

    if (affected_ids.length > 0) {
      this.broadcastPeerMap();
    }
    if (action === "extend_key" || action === "disable_key_expiry") {
      await this.scheduleNextExpiryAlarm();
    }
    return { count: affected_ids.length, affected_ids, skipped_ids, deleted_ids };
  }

  async listEgressRoutes(opts?: { limit?: number; offset?: number }): Promise<EgressRouteRecord[]> {
    const limit = Math.max(1, Math.min(5000, Math.floor(opts?.limit ?? 1000)));
    const offset = Math.max(0, Math.floor(opts?.offset ?? 0));
    return this.ctx.storage.sql
      .exec<EgressRouteRow>(
        "SELECT * FROM egress_routes ORDER BY created_at ASC LIMIT ? OFFSET ?",
        limit,
        offset,
      )
      .toArray()
      .map(rowToEgressRoute);
  }

  async upsertEgressRoute(input: {
    id?: string;
    cidr: string;
    exit_node_id: string;
    label?: string;
    src_tag?: string;
    enabled?: boolean;
    mesh_cidr?: string;
  }): Promise<EgressRouteRecord> {
    const exitNode = this.getNodeRow(input.exit_node_id);
    if (!exitNode || exitNode.is_exit_node !== 1) {
      throw new Error("Target node must exist and have exit-node enabled.");
    }
    const meshCidr = input.mesh_cidr || this.getMeta("cidr_prefix") || "10.13.0.0/16";
    const normalizedCidr = validateScopedEgressCidr(input.cidr, meshCidr);
    const id = input.id?.trim() || randomId("egr");
    const label = (input.label ?? "").trim().slice(0, 64);
    const srcTag = (input.src_tag ?? "*").trim() || "*";
    const enabled = input.enabled === false ? 0 : 1;
    const now = Date.now();

    // QC-13: Reject duplicate (cidr, src_tag) egress routes.
    const dup = this.ctx.storage.sql
      .exec<{ present: number }>(
        "SELECT 1 AS present FROM egress_routes WHERE cidr = ? AND src_tag = ? AND id != ? LIMIT 1",
        normalizedCidr,
        srcTag,
        id,
      )
      .toArray()[0];
    if (dup) {
      throw new Error(`A scoped egress route for ${normalizedCidr} (src_tag '${srcTag}') already exists.`);
    }

    this.ctx.storage.sql.exec(
      `INSERT INTO egress_routes (id, cidr, exit_node_id, label, src_tag, enabled, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         cidr = excluded.cidr,
         exit_node_id = excluded.exit_node_id,
         label = excluded.label,
         src_tag = excluded.src_tag,
         enabled = excluded.enabled`,
      id,
      normalizedCidr,
      input.exit_node_id,
      label,
      srcTag,
      enabled,
      now,
    );
    this.broadcastPeerMap();
    const row = this.ctx.storage.sql
      .exec<EgressRouteRow>("SELECT * FROM egress_routes WHERE id = ?", id)
      .toArray()[0]!;
    return rowToEgressRoute(row);
  }

  async deleteEgressRoute(routeId: string): Promise<boolean> {
    const res = this.ctx.storage.sql
      .exec("DELETE FROM egress_routes WHERE id = ?", routeId);
    if (res.rowsWritten === 0) return false;
    this.broadcastPeerMap();
    return true;
  }

  async deleteNodesForUser(userId: string): Promise<number> {
    // 6.0: Immediately terminate removed member's dashboard viewer WebSockets too.
    await this.disconnectViewer(userId);
    await this.flushPendingRelayBytes();
    const rows = this.ctx.storage.sql
      .exec<{ id: string }>("SELECT id FROM nodes WHERE user_id = ?", userId)
      .toArray();
    for (const r of rows) {
      for (const ws of this.ctx.getWebSockets(r.id)) {
        try {
          ws.close(1008, "Member removed from network");
        } catch {
          // Ignore close errors.
        }
      }
      // QC-03: Remove dangling egress routes referencing removed member's nodes.
      this.ctx.storage.sql.exec("DELETE FROM egress_routes WHERE exit_node_id = ?", r.id);
      this.clearNodeTelemetryMeta(r.id);
    }
    this.ctx.storage.sql.exec("DELETE FROM nodes WHERE user_id = ?", userId);
    if (rows.length > 0) this.broadcastPeerMap();
    return rows.length;
  }

  async listRules(opts?: { limit?: number; offset?: number }): Promise<AccessRuleRecord[]> {
    const limit = Math.max(1, Math.min(5000, Math.floor(opts?.limit ?? 1000)));
    const offset = Math.max(0, Math.floor(opts?.offset ?? 0));
    return this.ctx.storage.sql
      .exec<RuleRow>(
        "SELECT * FROM access_rules ORDER BY priority ASC, created_at ASC LIMIT ? OFFSET ?",
        limit,
        offset,
      )
      .toArray()
      .map(rowToRule);
  }

  async replaceAllRules(
    defaultAction: "allow" | "deny",
    inputs: UpsertRuleInput[],
  ): Promise<AccessRuleRecord[]> {
    const now = Date.now();
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec("DELETE FROM access_rules");
      this.setMeta("default_action", defaultAction === "deny" ? "deny" : "allow");
      for (const input of inputs) {
        const id = input.id ?? randomId("rule");
        this.ctx.storage.sql.exec(
          `INSERT INTO access_rules (
             id, description, src_tag, dst_tag, protocol, port_range, action, enabled, priority, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          id,
          input.description,
          input.src_tag,
          input.dst_tag,
          input.protocol,
          input.port_range ?? "*",
          input.action,
          input.enabled === false ? 0 : 1,
          input.priority ?? 100,
          now,
        );
      }
    });
    this.broadcastRulesSync();
    return this.ctx.storage.sql
      .exec<RuleRow>("SELECT * FROM access_rules ORDER BY priority ASC, created_at ASC")
      .toArray()
      .map(rowToRule);
  }

  async upsertRulesBatch(inputs: UpsertRuleInput[]): Promise<AccessRuleRecord[]> {
    if (inputs.length === 0) return [];
    const now = Date.now();
    const ids: string[] = [];
    this.ctx.storage.transactionSync(() => {
      for (const input of inputs) {
        const id = input.id ?? randomId("rule");
        ids.push(id);
        this.ctx.storage.sql.exec(
          `INSERT INTO access_rules (
             id, description, src_tag, dst_tag, protocol, port_range, action, enabled, priority, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET
             description = excluded.description,
             src_tag = excluded.src_tag,
             dst_tag = excluded.dst_tag,
             protocol = excluded.protocol,
             port_range = excluded.port_range,
             action = excluded.action,
             enabled = excluded.enabled,
             priority = excluded.priority`,
          id,
          input.description,
          input.src_tag,
          input.dst_tag,
          input.protocol,
          input.port_range ?? "*",
          input.action,
          input.enabled === false ? 0 : 1,
          input.priority ?? 100,
          now,
        );
      }
    });
    this.broadcastRulesSync();
    const placeholders = ids.map(() => "?").join(",");
    const rows = this.ctx.storage.sql
      .exec<RuleRow>(`SELECT * FROM access_rules WHERE id IN (${placeholders})`, ...ids)
      .toArray();
    const byId = new Map(rows.map((r) => [r.id, rowToRule(r)]));
    return ids.map((id) => byId.get(id)!).filter(Boolean);
  }

  async upsertRule(input: UpsertRuleInput): Promise<AccessRuleRecord> {
    const id = input.id ?? randomId("rule");
    const now = Date.now();
    this.ctx.storage.sql.exec(
      `INSERT INTO access_rules (
         id, description, src_tag, dst_tag, protocol, port_range, action, enabled, priority, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         description = excluded.description,
         src_tag = excluded.src_tag,
         dst_tag = excluded.dst_tag,
         protocol = excluded.protocol,
         port_range = excluded.port_range,
         action = excluded.action,
         enabled = excluded.enabled,
         priority = excluded.priority`,
      id,
      input.description,
      input.src_tag,
      input.dst_tag,
      input.protocol,
      input.port_range ?? "*",
      input.action,
      input.enabled === false ? 0 : 1,
      input.priority ?? 100,
      now,
    );
    this.broadcastRulesSync();
    const row = this.ctx.storage.sql
      .exec<RuleRow>("SELECT * FROM access_rules WHERE id = ?", id)
      .one();
    return rowToRule(row);
  }

  async deleteRule(ruleId: string): Promise<boolean> {
    const existing = this.ctx.storage.sql
      .exec<RuleRow>("SELECT * FROM access_rules WHERE id = ?", ruleId)
      .toArray()[0];
    if (!existing) return false;

    this.ctx.storage.sql.exec("DELETE FROM access_rules WHERE id = ?", ruleId);
    this.broadcastRulesSync();
    return true;
  }

  async updateDnsConfig(dnsSuffix: string, magicDnsEnabled: boolean): Promise<void> {
    this.setDnsSuffix(dnsSuffix);
    this.setMeta("magic_dns_enabled", magicDnsEnabled ? "1" : "0");
    this.broadcastPeerMap();
  }

  async setNetworkName(name: string): Promise<void> {
    this.setMeta("network_name", name);
    this.broadcastPeerMap();
  }

  async notifyNodeMoved(
    nodeId: string,
    payload: {
      target_network_id: string;
      target_network_name: string;
      node_id: string;
      node_name: string;
      dns_suffix: string;
      cidr_prefix: string;
      ipv4_cidr: string;
      device_token: string;
    },
  ): Promise<boolean> {
    const sockets = this.ctx.getWebSockets(nodeId);
    if (sockets.length === 0) return false;
    const msg = this.makeEnvelope("node.moved", payload);
    let sent = false;
    for (const ws of sockets) {
      try {
        ws.send(msg);
        sent = true;
      } catch {
        // Socket may already be closing.
      }
    }
    return sent;
  }

  async getDefaultPolicy(): Promise<"allow" | "deny"> {
    return this.getDefaultPolicyMeta();
  }

  async setDefaultPolicy(action: "allow" | "deny"): Promise<"allow" | "deny"> {
    const normalized = action === "deny" ? "deny" : "allow";
    this.setMeta("default_action", normalized);
    this.broadcastRulesSync();
    return normalized;
  }

  // ---- Mesh AI Binding: Policies, RPM windows & Prepaid Microcent Ledger ----

  private safeParseModelRpmLimits(json: string | null | undefined): Record<string, number> {
    if (!json) return {};
    try {
      const parsed = JSON.parse(json) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
      const out: Record<string, number> = {};
      for (const [rawKey, rawVal] of Object.entries(parsed as Record<string, unknown>)) {
        const key = rawKey.trim().toLowerCase();
        const num = Math.floor(Number(rawVal));
        if (key && Number.isFinite(num) && num >= 1 && num <= 10_000) {
          out[key] = num;
        }
      }
      return out;
    } catch {
      return {};
    }
  }

  private rowToAiPolicy(row: {
    tag: string;
    allowed_models_json: string;
    daily_cap_microcents: number;
    monthly_cap_microcents: number;
    rpm_limit: number;
    model_rpm_limits_json?: string | null;
    enabled: number;
    updated_at: number;
  }): AiPolicyRule {
    return {
      tag: row.tag,
      allowed_models: safeParseStringArray(row.allowed_models_json),
      daily_cap_microcents: Number(row.daily_cap_microcents || 0),
      monthly_cap_microcents: Number(row.monthly_cap_microcents || 0),
      rpm_limit: Number(row.rpm_limit || 0),
      model_rpm_limits: this.safeParseModelRpmLimits(row.model_rpm_limits_json),
      enabled: row.enabled === 1,
      updated_at: Number(row.updated_at || 0),
    };
  }

  private ensureAiWalletRow(now = Date.now()): { balance_microcents: number; updated_at: number } {
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO ai_wallet (id, balance_microcents, updated_at) VALUES (1, 0, ?)",
      now,
    );
    return this.ctx.storage.sql
      .exec<{ balance_microcents: number; updated_at: number }>(
        "SELECT balance_microcents, updated_at FROM ai_wallet WHERE id = 1",
      )
      .one();
  }

  private cleanupAiEphemeralState(now = Date.now()): void {
    const staleCutoff = now - 5 * 60_000;
    this.ctx.storage.sql.exec("DELETE FROM ai_reservations WHERE created_at < ?", staleCutoff);
    const currentMinute = Math.floor(now / 60_000);
    this.ctx.storage.sql.exec("DELETE FROM ai_model_rpm_windows WHERE minute_bucket < ?", currentMinute - 2);
    // 5.9: Prune expired ai_spend_counters (day: >35d, month: >13mo).
    const dayCutoff = `day:${new Date(now - 35 * 86_400_000).toISOString().slice(0, 10)}`;
    const monthCutoff = `month:${new Date(now - 400 * 86_400_000).toISOString().slice(0, 7)}`;
    this.ctx.storage.sql.exec(
      "DELETE FROM ai_spend_counters WHERE (scope_key LIKE 'day:%' AND scope_key < ?) OR (scope_key LIKE 'month:%' AND scope_key < ?)",
      dayCutoff,
      monthCutoff,
    );
  }

  private utcDateKeys(now = Date.now()): { dayKey: string; monthKey: string } {
    const iso = new Date(now).toISOString();
    return {
      dayKey: iso.slice(0, 10),
      monthKey: iso.slice(0, 7),
    };
  }

  private matchAiPoliciesForNode(nodeTags: string[]): AiPolicyRule[] {
    const rows = this.ctx.storage.sql
      .exec<{
        tag: string;
        allowed_models_json: string;
        daily_cap_microcents: number;
        monthly_cap_microcents: number;
        rpm_limit: number;
        model_rpm_limits_json: string;
        enabled: number;
        updated_at: number;
      }>("SELECT * FROM ai_policies WHERE enabled = 1")
      .toArray()
      .map((r) => this.rowToAiPolicy(r));

    const tagSet = new Set(nodeTags.map((t) => t.trim().toLowerCase()).filter(Boolean));
    const specific = rows.filter((p) => p.tag !== "*" && tagSet.has(p.tag.toLowerCase()));
    const wildcard = rows.filter((p) => p.tag === "*");
    return [...specific, ...wildcard];
  }

  private policyAllowsModel(policy: AiPolicyRule, requestedModel: string, resolvedModel: string): boolean {
    const reqLower = requestedModel.trim().toLowerCase();
    const resLower = resolvedModel.trim().toLowerCase();
    return policy.allowed_models.some((m) => {
      const ml = m.trim().toLowerCase();
      return ml === "*" || ml === reqLower || ml === resLower;
    });
  }

  async getMeshAiEnabled(): Promise<boolean> {
    return this.getMeshAiEnabledMeta();
  }

  async setMeshAiEnabled(enabled: boolean): Promise<boolean> {
    const prev = this.getMeshAiEnabledMeta();
    this.setMeta("mesh_ai_enabled", enabled ? "1" : "0");
    if (prev !== enabled) {
      this.broadcastPeerMap();
    }
    return enabled;
  }

  async listAiPolicies(): Promise<AiPolicyRule[]> {
    return this.ctx.storage.sql
      .exec<{
        tag: string;
        allowed_models_json: string;
        daily_cap_microcents: number;
        monthly_cap_microcents: number;
        rpm_limit: number;
        model_rpm_limits_json: string;
        enabled: number;
        updated_at: number;
      }>("SELECT * FROM ai_policies ORDER BY CASE WHEN tag = '*' THEN 1 ELSE 0 END, tag ASC")
      .toArray()
      .map((r) => this.rowToAiPolicy(r));
  }

  async upsertAiPolicy(input: Omit<AiPolicyRule, "updated_at">): Promise<AiPolicyRule> {
    const tag = input.tag.trim().toLowerCase();
    if (!tag || tag.length > 64) {
      throw new Error("Invalid policy tag.");
    }
    const allowedModels = Array.isArray(input.allowed_models)
      ? input.allowed_models.map((m) => m.trim()).filter(Boolean)
      : [];
    const dailyCap = Math.max(0, Math.floor(Number(input.daily_cap_microcents || 0)));
    const monthlyCap = Math.max(0, Math.floor(Number(input.monthly_cap_microcents || 0)));
    const rpmLimit = Math.max(1, Math.min(10000, Math.floor(Number(input.rpm_limit || 60))));
    const modelRpmLimits: Record<string, number> = {};
    if (input.model_rpm_limits && typeof input.model_rpm_limits === "object") {
      for (const [rawKey, rawVal] of Object.entries(input.model_rpm_limits)) {
        const key = rawKey.trim().toLowerCase();
        const num = Math.floor(Number(rawVal));
        if (key && Number.isFinite(num) && num >= 1 && num <= 10_000) {
          modelRpmLimits[key] = num;
        }
      }
    }
    const enabled = input.enabled === false ? 0 : 1;
    const now = Date.now();

    this.ctx.storage.sql.exec(
      `INSERT INTO ai_policies (
         tag, allowed_models_json, daily_cap_microcents, monthly_cap_microcents, rpm_limit, model_rpm_limits_json, enabled, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(tag) DO UPDATE SET
         allowed_models_json = excluded.allowed_models_json,
         daily_cap_microcents = excluded.daily_cap_microcents,
         monthly_cap_microcents = excluded.monthly_cap_microcents,
         rpm_limit = excluded.rpm_limit,
         model_rpm_limits_json = excluded.model_rpm_limits_json,
         enabled = excluded.enabled,
         updated_at = excluded.updated_at`,
      tag,
      JSON.stringify(allowedModels),
      dailyCap,
      monthlyCap,
      rpmLimit,
      JSON.stringify(modelRpmLimits),
      enabled,
      now,
    );
    const row = this.ctx.storage.sql
      .exec<{
        tag: string;
        allowed_models_json: string;
        daily_cap_microcents: number;
        monthly_cap_microcents: number;
        rpm_limit: number;
        model_rpm_limits_json: string;
        enabled: number;
        updated_at: number;
      }>("SELECT * FROM ai_policies WHERE tag = ?", tag)
      .one();
    return this.rowToAiPolicy(row);
  }

  async deleteAiPolicy(tag: string): Promise<boolean> {
    const normalized = tag.trim().toLowerCase();
    const existing = this.ctx.storage.sql
      .exec<{ tag: string }>("SELECT tag FROM ai_policies WHERE tag = ?", normalized)
      .toArray()[0];
    if (!existing) return false;
    this.ctx.storage.sql.exec("DELETE FROM ai_policies WHERE tag = ?", normalized);
    return true;
  }

  async getAiWallet(): Promise<{
    mesh_ai_enabled: boolean;
    balance_microcents: number;
    reserved_microcents: number;
    updated_at: number;
  }> {
    const now = Date.now();
    this.cleanupAiEphemeralState(now);
    const wallet = this.ensureAiWalletRow(now);
    const reservedRow = this.ctx.storage.sql
      .exec<{ total: number | null }>("SELECT SUM(amount_microcents) AS total FROM ai_reservations")
      .toArray()[0];
    return {
      mesh_ai_enabled: this.getMeshAiEnabledMeta(),
      balance_microcents: Number(wallet.balance_microcents || 0),
      reserved_microcents: Number(reservedRow?.total || 0),
      updated_at: Number(wallet.updated_at || now),
    };
  }

  async creditAiWallet(amountMicrocents: number): Promise<number> {
    const delta = Math.floor(Number(amountMicrocents));
    if (!Number.isFinite(delta) || delta <= 0) {
      throw new Error("Credit amount must be a positive integer (microcents).");
    }
    const now = Date.now();
    this.cleanupAiEphemeralState(now);
    const wallet = this.ensureAiWalletRow(now);
    const nextBalance = Math.max(0, Number(wallet.balance_microcents || 0) + delta);
    this.ctx.storage.sql.exec(
      "UPDATE ai_wallet SET balance_microcents = ?, updated_at = ? WHERE id = 1",
      nextBalance,
      now,
    );
    return nextBalance;
  }

  async listAllowedModelsForNode(nodeId: string, allModelIds: string[]): Promise<string[]> {
    if (!this.getMeshAiEnabledMeta()) return [];
    const node = this.getNodeRow(nodeId);
    if (!node || node.approved !== 1 || isNodeKeyExpired(node)) return [];
    const matching = this.matchAiPoliciesForNode(safeParseStringArray(node.tags_json));
    if (matching.length === 0) return [];
    return allModelIds.filter((id) => matching.some((p) => this.policyAllowsModel(p, id, id)));
  }

  async authorizeAiCall(input: {
    node_id: string;
    model: string;
    resolved_model: string;
    estimated_microcents: number;
    require_wallet: boolean;
  }): Promise<AiAuthorizeResult> {
    if (!this.getMeshAiEnabledMeta()) {
      return {
        ok: false,
        status: 403,
        code: "mesh_ai_disabled",
        error: "Mesh AI Binding is not enabled on this network.",
      };
    }

    const now = Date.now();
    const node = this.getNodeRow(input.node_id);
    if (!node || node.approved !== 1) {
      return {
        ok: false,
        status: 403,
        code: "node_not_approved",
        error: "This device is not approved on the network.",
      };
    }
    if (isNodeKeyExpired(node, now)) {
      return {
        ok: false,
        status: 403,
        code: "key_expired",
        error: "This device key has expired.",
      };
    }

    this.cleanupAiEphemeralState(now);

    const nodeTags = safeParseStringArray(node.tags_json);
    const matching = this.matchAiPoliciesForNode(nodeTags).filter((p) =>
      this.policyAllowsModel(p, input.model, input.resolved_model),
    );
    if (matching.length === 0) {
      return {
        ok: false,
        status: 403,
        code: "model_not_allowed",
        error: `Model '${input.model}' is not permitted by any enabled AI policy for this device's tags.`,
      };
    }

    // Prefer highest allowed daily cap (0 = unlimited wins), tie-breaking to specific tag before '*'.
    const policy = [...matching].sort((a, b) => {
      const aUnl = a.daily_cap_microcents === 0 ? 1 : 0;
      const bUnl = b.daily_cap_microcents === 0 ? 1 : 0;
      if (aUnl !== bUnl) return bUnl - aUnl;
      if (a.daily_cap_microcents !== b.daily_cap_microcents) {
        return b.daily_cap_microcents - a.daily_cap_microcents;
      }
      if (a.tag === "*" && b.tag !== "*") return 1;
      if (a.tag !== "*" && b.tag === "*") return -1;
      return 0;
    })[0]!;

    const currentMinute = Math.floor(now / 60_000);
    const resolvedLower = input.resolved_model.trim().toLowerCase();
    const requestedLower = input.model.trim().toLowerCase();
    const effectiveRpm =
      policy.model_rpm_limits?.[resolvedLower] ??
      policy.model_rpm_limits?.[requestedLower] ??
      policy.rpm_limit;
    const rpmRow = this.ctx.storage.sql
      .exec<{ count: number }>(
        "SELECT count FROM ai_model_rpm_windows WHERE node_id = ? AND model_id = ? AND minute_bucket = ?",
        node.id,
        resolvedLower,
        currentMinute,
      )
      .toArray()[0];
    const currentRpm = Number(rpmRow?.count || 0);
    if (effectiveRpm > 0 && currentRpm >= effectiveRpm) {
      return {
        ok: false,
        status: 429,
        code: "rpm_limit_exceeded",
        error: `Rate limit exceeded (${effectiveRpm} requests/min for model '${input.resolved_model}' under tag '${policy.tag}').`,
      };
    }

    const estCost = Math.max(0, Math.floor(Number(input.estimated_microcents || 0)));
    if (input.require_wallet) {
      const wallet = this.ensureAiWalletRow(now);
      const reservedRow = this.ctx.storage.sql
        .exec<{ total: number | null }>("SELECT SUM(amount_microcents) AS total FROM ai_reservations")
        .toArray()[0];
      const available = Number(wallet.balance_microcents || 0) - Number(reservedRow?.total || 0);
      if (available <= 0 || available < estCost) {
        return {
          ok: false,
          status: 402,
          code: "insufficient_credits",
          error: "Network AI credit balance is insufficient. Top up credits in the Wirebeam dashboard.",
        };
      }

      const { dayKey, monthKey } = this.utcDateKeys(now);
      const dayScope = `day:${dayKey}:${policy.tag}:${node.id}`;
      const monthScope = `month:${monthKey}:${policy.tag}:${node.id}`;

      const activeForNodeTagRow = this.ctx.storage.sql
        .exec<{ total: number | null }>(
          "SELECT SUM(amount_microcents) AS total FROM ai_reservations WHERE node_id = ? AND tag = ?",
          node.id,
          policy.tag,
        )
        .toArray()[0];
      const activeForNodeTag = Number(activeForNodeTagRow?.total || 0);

      if (policy.daily_cap_microcents > 0) {
        const dayRow = this.ctx.storage.sql
          .exec<{ amount_microcents: number }>(
            "SELECT amount_microcents FROM ai_spend_counters WHERE scope_key = ?",
            dayScope,
          )
          .toArray()[0];
        const daySpent = Number(dayRow?.amount_microcents || 0);
        if (daySpent + activeForNodeTag + estCost > policy.daily_cap_microcents) {
          return {
            ok: false,
            status: 402,
            code: "budget_cap_exceeded",
            error: `Daily AI spend cap reached for tag '${policy.tag}'.`,
          };
        }
      }

      if (policy.monthly_cap_microcents > 0) {
        const monthRow = this.ctx.storage.sql
          .exec<{ amount_microcents: number }>(
            "SELECT amount_microcents FROM ai_spend_counters WHERE scope_key = ?",
            monthScope,
          )
          .toArray()[0];
        const monthSpent = Number(monthRow?.amount_microcents || 0);
        if (monthSpent + activeForNodeTag + estCost > policy.monthly_cap_microcents) {
          return {
            ok: false,
            status: 402,
            code: "budget_cap_exceeded",
            error: `Monthly AI spend cap reached for tag '${policy.tag}'.`,
          };
        }
      }
    }

    const reservationId = randomId("air");
    this.ctx.storage.sql.exec(
      `INSERT INTO ai_model_rpm_windows (node_id, model_id, minute_bucket, count) VALUES (?, ?, ?, 1)
       ON CONFLICT(node_id, model_id, minute_bucket) DO UPDATE SET count = count + 1`,
      node.id,
      resolvedLower,
      currentMinute,
    );
    if (input.require_wallet && estCost > 0) {
      this.ctx.storage.sql.exec(
        "INSERT INTO ai_reservations (id, node_id, tag, amount_microcents, created_at) VALUES (?, ?, ?, ?, ?)",
        reservationId,
        node.id,
        policy.tag,
        estCost,
        now,
      );
    }

    return {
      ok: true,
      reservation_id: reservationId,
      matched_tag: policy.tag,
      node_name: node.name,
    };
  }

  async settleAiCall(input: AiSettleInput): Promise<{ balance_microcents: number }> {
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM ai_reservations WHERE id = ?", input.reservation_id);
    const wallet = this.ensureAiWalletRow(now);
    const actual = Math.max(0, Math.floor(Number(input.actual_microcents || 0)));

    if (!input.require_wallet || actual <= 0) {
      return { balance_microcents: Number(wallet.balance_microcents || 0) };
    }

    const nextBalance = Math.max(0, Number(wallet.balance_microcents || 0) - actual);
    this.ctx.storage.sql.exec(
      "UPDATE ai_wallet SET balance_microcents = ?, updated_at = ? WHERE id = 1",
      nextBalance,
      now,
    );

    const { dayKey, monthKey } = this.utcDateKeys(now);
    const dayScope = `day:${dayKey}:${input.matched_tag}:${input.node_id}`;
    const monthScope = `month:${monthKey}:${input.matched_tag}:${input.node_id}`;
    for (const scopeKey of [dayScope, monthScope]) {
      this.ctx.storage.sql.exec(
        `INSERT INTO ai_spend_counters (scope_key, amount_microcents, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(scope_key) DO UPDATE SET amount_microcents = amount_microcents + excluded.amount_microcents, updated_at = excluded.updated_at`,
        scopeKey,
        actual,
        now,
      );
    }

    return { balance_microcents: nextBalance };
  }

  async getAiByocConfig(): Promise<AiByocPublicConfig> {
    const rawMode = this.getMeta("ai_billing_mode");
    const accountId = this.getMeta("ai_byoc_account_id") ?? "";
    const gatewayId = this.getMeta("ai_byoc_gateway_id") ?? "";
    const tokenEnc = this.getMeta("ai_byoc_token_enc") ?? "";
    const tokenHint = this.getMeta("ai_byoc_token_hint") ?? "";
    const configured = Boolean(accountId && tokenEnc);
    const billingMode: AiBillingMode = rawMode === "byoc" && configured ? "byoc" : "wallet";
    return {
      billing_mode: billingMode,
      configured,
      account_id: accountId,
      gateway_id: gatewayId,
      token_hint: tokenHint,
    };
  }

  async getAiByocCredentials(): Promise<{
    billing_mode: AiBillingMode;
    account_id: string;
    gateway_id: string;
    token_enc: string;
  }> {
    const rawMode = this.getMeta("ai_billing_mode");
    const accountId = this.getMeta("ai_byoc_account_id") ?? "";
    const gatewayId = this.getMeta("ai_byoc_gateway_id") ?? "";
    const tokenEnc = this.getMeta("ai_byoc_token_enc") ?? "";
    const configured = Boolean(accountId && tokenEnc);
    return {
      billing_mode: rawMode === "byoc" && configured ? "byoc" : "wallet",
      account_id: accountId,
      gateway_id: gatewayId,
      token_enc: tokenEnc,
    };
  }

  async setAiBillingMode(mode: AiBillingMode): Promise<AiByocPublicConfig> {
    if (mode === "byoc") {
      const accountId = this.getMeta("ai_byoc_account_id") ?? "";
      const tokenEnc = this.getMeta("ai_byoc_token_enc") ?? "";
      if (!accountId || !tokenEnc) {
        throw new Error("Configure your Cloudflare Account ID and API Token before switching to BYO Cloudflare.");
      }
      this.setMeta("ai_billing_mode", "byoc");
    } else {
      this.setMeta("ai_billing_mode", "wallet");
    }
    return this.getAiByocConfig();
  }

  async saveAiByocConfig(input: {
    account_id: string;
    gateway_id?: string;
    token_enc?: string;
    token_hint?: string;
    activate?: boolean;
  }): Promise<AiByocPublicConfig> {
    const accountId = input.account_id.trim().toLowerCase();
    if (!/^[a-f0-9]{32}$/.test(accountId)) {
      throw new Error("Cloudflare Account ID must be a 32-character hex string.");
    }
    const gatewayId = (input.gateway_id ?? "").trim();
    if (gatewayId && !/^[a-z0-9][a-z0-9_-]{0,63}$/i.test(gatewayId)) {
      throw new Error("Gateway ID must be 1–64 chars (letters, numbers, hyphens, underscores).");
    }
    const existingToken = this.getMeta("ai_byoc_token_enc") ?? "";
    const tokenEnc = input.token_enc?.trim() || existingToken;
    if (!tokenEnc) {
      throw new Error("Cloudflare API Token is required.");
    }

    this.setMeta("ai_byoc_account_id", accountId);
    this.setMeta("ai_byoc_gateway_id", gatewayId);
    if (input.token_enc?.trim()) {
      this.setMeta("ai_byoc_token_enc", input.token_enc.trim());
      this.setMeta("ai_byoc_token_hint", input.token_hint ?? "");
    }
    if (input.activate !== false) {
      this.setMeta("ai_billing_mode", "byoc");
    }
    return this.getAiByocConfig();
  }

  async clearAiByocConfig(): Promise<AiByocPublicConfig> {
    for (const key of [
      "ai_byoc_account_id",
      "ai_byoc_gateway_id",
      "ai_byoc_token_enc",
      "ai_byoc_token_hint",
    ]) {
      this.ctx.storage.sql.exec("DELETE FROM meta WHERE key = ?", key);
    }
    this.setMeta("ai_billing_mode", "wallet");
    return this.getAiByocConfig();
  }

  async getAlertsConfig(): Promise<NetworkAlertsConfig> {
    const fallback: NetworkAlertsConfig = {
      enabled: false,
      email_enabled: false,
      email_recipients: [],
      webhook_enabled: false,
      webhook_url: "",
      webhook_format: "generic",
      events: ["device.pending", "member.joined", "tunnel.public_enabled"],
      updated_at: 0,
    };
    const raw = this.getMeta("network_alerts_config");
    if (!raw) return fallback;
    try {
      const parsed = JSON.parse(raw) as Partial<NetworkAlertsConfig>;
      const validFormat =
        parsed.webhook_format === "slack" ||
        parsed.webhook_format === "discord" ||
        parsed.webhook_format === "generic"
          ? parsed.webhook_format
          : "generic";
      return {
        enabled: Boolean(parsed.enabled),
        email_enabled: Boolean(parsed.email_enabled),
        email_recipients: Array.isArray(parsed.email_recipients)
          ? parsed.email_recipients.filter((x): x is string => typeof x === "string")
          : [],
        webhook_enabled: Boolean(parsed.webhook_enabled),
        webhook_url: typeof parsed.webhook_url === "string" ? parsed.webhook_url : "",
        webhook_format: validFormat,
        events: Array.isArray(parsed.events)
          ? parsed.events.filter((x): x is AlertEventType => typeof x === "string")
          : fallback.events,
        updated_at: typeof parsed.updated_at === "number" ? parsed.updated_at : 0,
      };
    } catch {
      return fallback;
    }
  }

  async saveAlertsConfig(config: Omit<NetworkAlertsConfig, "updated_at">): Promise<NetworkAlertsConfig> {
    const next: NetworkAlertsConfig = {
      enabled: Boolean(config.enabled),
      email_enabled: Boolean(config.email_enabled),
      email_recipients: config.email_recipients,
      webhook_enabled: Boolean(config.webhook_enabled),
      webhook_url: config.webhook_url,
      webhook_format: config.webhook_format,
      events: config.events,
      updated_at: Date.now(),
    };
    this.setMeta("network_alerts_config", JSON.stringify(next));
    return next;
  }

  async purgeNetwork(): Promise<void> {
    if (this.broadcastTimer !== null) {
      clearTimeout(this.broadcastTimer);
      this.broadcastTimer = null;
    }
    this.broadcastPending = false;
    for (const reqId of Array.from(this.pendingTunnelRequests.keys())) {
      this.settlePendingTunnel(reqId, {
        ok: false,
        status: 502,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Network deleted.",
      });
    }
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(1000, "Network deleted");
      } catch {
        // Ignore already-closed sockets.
      }
    }
    this.ctx.storage.sql.exec("DELETE FROM egress_routes");
    this.ctx.storage.sql.exec("DELETE FROM nodes");
    this.ctx.storage.sql.exec("DELETE FROM access_rules");
    this.ctx.storage.sql.exec("DELETE FROM connection_events");
    this.ctx.storage.sql.exec("DELETE FROM meta");
    this.ctx.storage.sql.exec("DELETE FROM ai_policies");
    this.ctx.storage.sql.exec("DELETE FROM ai_wallet");
    this.ctx.storage.sql.exec("DELETE FROM ai_reservations");
    this.ctx.storage.sql.exec("DELETE FROM ai_spend_counters");
    this.ctx.storage.sql.exec("DELETE FROM ai_model_rpm_windows");
    try {
      await this.ctx.storage.deleteAlarm();
    } catch {
      // Ignore in test environments without alarm support.
    }
  }

  async getRecentEvents(nodeId?: string, limit = 50): Promise<ConnectionEventRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    if (nodeId) {
      return this.ctx.storage.sql
        .exec<ConnectionEventRecord>(
          "SELECT * FROM connection_events WHERE node_id = ? OR peer_id = ? ORDER BY created_at DESC LIMIT ?",
          nodeId,
          nodeId,
          safeLimit,
        )
        .toArray();
    }
    return this.ctx.storage.sql
      .exec<ConnectionEventRecord>(
        "SELECT * FROM connection_events ORDER BY created_at DESC LIMIT ?",
        safeLimit,
      )
      .toArray();
  }

  async proxyTunnelHttp(input: TunnelHttpProxyInput): Promise<TunnelHttpProxyResult> {
    const node = this.getNodeRow(input.node_id);
    if (!node || node.approved !== 1 || isNodeKeyExpired(node)) {
      return {
        ok: false,
        status: 502,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Target device is not approved or key expired.",
      };
    }

    const sockets = this.ctx.getWebSockets(input.node_id);
    const ws = sockets[sockets.length - 1];
    if (!ws) {
      return {
        ok: false,
        status: 502,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Target device is offline.",
      };
    }

    // 0.12 / 5.1: Cap concurrent in-flight tunnel proxy requests and total buffered response bytes.
    if (this.pendingTunnelBufferBytes >= MAX_TOTAL_TUNNEL_BUFFER_BYTES) {
      return {
        ok: false,
        status: 503,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Tunnel buffer saturated; please retry.",
      };
    }
    if (this.pendingTunnelRequests.size >= MAX_CONCURRENT_TUNNELS_NETWORK) {
      return {
        ok: false,
        status: 429,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Too many concurrent tunnel requests on this network.",
      };
    }
    let nodePending = 0;
    for (const pending of this.pendingTunnelRequests.values()) {
      if (pending.nodeId === input.node_id) nodePending += 1;
    }
    if (nodePending >= MAX_CONCURRENT_TUNNELS_NODE) {
      return {
        ok: false,
        status: 429,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Too many concurrent tunnel requests to this device.",
      };
    }

    let bodyBytes: Uint8Array;
    if (input.body instanceof Uint8Array) {
      bodyBytes = input.body;
    } else if (typeof input.body_b64 === "string") {
      try {
        bodyBytes = base64ToBytes(input.body_b64);
      } catch {
        return {
          ok: false,
          status: 400,
          headers: [],
          body: EMPTY_BYTES,
          bytes_tx: 0,
          bytes_rx: 0,
          error: "Invalid request body encoding.",
        };
      }
    } else {
      bodyBytes = EMPTY_BYTES;
    }

    if (bodyBytes.byteLength > TUNNEL_MAX_REQUEST_BYTES) {
      return {
        ok: false,
        status: 413,
        headers: [],
        body: EMPTY_BYTES,
        bytes_tx: 0,
        bytes_rx: 0,
        error: "Request body exceeds the 10 MB tunnel limit.",
      };
    }

    const bytesTx = bodyBytes.byteLength;
    const reqId = randomId("treq");
    const chunkedBody = bodyBytes.byteLength > TUNNEL_WS_CHUNK_BYTES;

    return new Promise<TunnelHttpProxyResult>((resolve) => {
      const timer = setTimeout(() => {
        this.settlePendingTunnel(reqId, {
          ok: false,
          status: 504,
          headers: [],
          body: EMPTY_BYTES,
          bytes_tx: bytesTx,
          bytes_rx: 0,
          error: "Tunnel request timed out.",
        });
      }, TUNNEL_TIMEOUT_MS);

      this.pendingTunnelRequests.set(reqId, {
        nodeId: input.node_id,
        status: 200,
        headers: [],
        chunks: [],
        totalBytes: 0,
        bytesTx,
        timer,
        resolve,
      });

      try {
        ws.send(
          this.makeEnvelope("tunnel.http_request", {
            req_id: reqId,
            tunnel_id: input.tunnel_id,
            target_scheme: input.target_scheme,
            target_host: input.target_host,
            target_port: input.target_port,
            method: input.method,
            path: input.path,
            headers: input.headers,
            body_b64: chunkedBody ? "" : bytesToBase64(bodyBytes),
            body_chunks_following: chunkedBody,
          }),
        );

        if (chunkedBody) {
          let seq = 0;
          for (let offset = 0; offset < bodyBytes.byteLength; offset += TUNNEL_WS_CHUNK_BYTES) {
            const end = Math.min(offset + TUNNEL_WS_CHUNK_BYTES, bodyBytes.byteLength);
            const slice = bodyBytes.subarray(offset, end);
            const done = end >= bodyBytes.byteLength;
            ws.send(
              this.makeEnvelope("tunnel.http_req_chunk", {
                req_id: reqId,
                seq,
                data_b64: bytesToBase64(slice),
                done,
              }),
            );
            seq += 1;
          }
        }
      } catch {
        this.settlePendingTunnel(reqId, {
          ok: false,
          status: 502,
          headers: [],
          body: EMPTY_BYTES,
          bytes_tx: bytesTx,
          bytes_rx: 0,
          error: "Failed to send request to target device.",
        });
      }
    });
  }
}
