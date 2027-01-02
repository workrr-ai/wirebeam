import { resolveEdition } from "./edition";
import { FREE_LIMITS, type SubscriptionRecord } from "./types";

const TURN_TTL_SECONDS = 3600;
const ESTIMATED_BYTES_PER_CRED = 50 * 1024 * 1024; // 50 MB conservative session reservation
const DEFAULT_MAX_GLOBAL_TURN_BYTES = 900 * 1024 * 1024 * 1024; // 900 GB/mo safety cap inside 1,000 GB free allowance
const MAX_SINGLE_REPORT_DIR_BYTES = 1 * 1024 * 1024 * 1024; // 1 GB defense-in-depth cap per heartbeat report direction

async function refundTurnReservation(
  db: D1Database,
  userId: string,
  monthKey: string,
  bytes = ESTIMATED_BYTES_PER_CRED,
): Promise<void> {
  await db
    .prepare(
      `UPDATE turn_usage
       SET credentials_issued = MAX(0, credentials_issued - 1),
           estimated_bytes = MAX(0, estimated_bytes - ?),
           updated_at = ?
       WHERE user_id = ? AND month_key = ?`,
    )
    .bind(bytes, Date.now(), userId, monthKey)
    .run();
}

export function currentMonthKey(now = new Date()): string {
  const y = now.getUTCFullYear();
  const m = String(now.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

function readEnvString(env: object, key: string): string | undefined {
  const val = (env as Record<string, unknown>)[key];
  return typeof val === "string" && val.length > 0 ? val : undefined;
}

export type TurnMintResult =
  | {
      ok: true;
      urls: string[];
      username: string;
      credential: string;
      ttl_seconds: number;
      quota_remaining_bytes: number;
    }
  | {
      ok: false;
      code: "quota_exceeded" | "turn_not_configured" | "turn_upstream_error" | "account_suspended";
      message: string;
      quota_remaining_bytes?: number;
      upgrade_url?: string;
    };

export async function getMonthlyTurnUsage(
  db: D1Database,
  userId: string,
  monthKey = currentMonthKey(),
): Promise<{ credentials_issued: number; estimated_bytes: number }> {
  const row = await db
    .prepare("SELECT credentials_issued, estimated_bytes FROM turn_usage WHERE user_id = ? AND month_key = ?")
    .bind(userId, monthKey)
    .first<{ credentials_issued: number; estimated_bytes: number }>();
  return row ?? { credentials_issued: 0, estimated_bytes: 0 };
}

export async function mintTurnCredentials(
  env: Env,
  params: {
    owner_user_id: string;
    network_id: string;
    node_id: string;
    reason?: string;
    peer_id?: string | null;
  },
): Promise<TurnMintResult> {
  const publicBase = readEnvString(env, "PUBLIC_BASE_URL") ?? "https://wirebeam.io";
  const monthKey = currentMonthKey();
  const { edition } = resolveEdition(env);

  const sub = await env.DB.prepare("SELECT * FROM subscriptions WHERE user_id = ?")
    .bind(params.owner_user_id)
    .first<SubscriptionRecord>();
  if (sub?.status === "suspended") {
    return {
      ok: false,
      code: "account_suspended",
      message: "Account is suspended. Relay credentials cannot be issued.",
      quota_remaining_bytes: 0,
    };
  }
  const quotaBytes = sub?.turn_quota_bytes ?? FREE_LIMITS.turn_quota_bytes;
  const usage = await getMonthlyTurnUsage(env.DB, params.owner_user_id, monthKey);
  const remaining = Math.max(0, quotaBytes - usage.estimated_bytes);

  if (edition === "hosted") {
    if (usage.estimated_bytes >= quotaBytes) {
      return {
        ok: false,
        code: "quota_exceeded",
        message: "Monthly relay fallback cap reached (direct P2P WireGuard still works).",
        quota_remaining_bytes: 0,
        upgrade_url: `${publicBase}/?view=billing`,
      };
    }

    const rawGlobalCap = readEnvString(env, "MAX_GLOBAL_TURN_BYTES");
    const parsedGlobalCap = rawGlobalCap ? Number(rawGlobalCap) : NaN;
    const maxGlobalBytes =
      Number.isFinite(parsedGlobalCap) && parsedGlobalCap > 0 ? parsedGlobalCap : DEFAULT_MAX_GLOBAL_TURN_BYTES;
    const globalRow = await env.DB.prepare(
      "SELECT COALESCE(SUM(estimated_bytes), 0) AS total FROM turn_usage WHERE month_key = ?",
    )
      .bind(monthKey)
      .first<{ total: number }>();
    if (Number(globalRow?.total ?? 0) >= maxGlobalBytes) {
      return {
        ok: false,
        code: "quota_exceeded",
        message: "Global relay safety cap reached for this month (direct P2P WireGuard still works).",
        quota_remaining_bytes: 0,
        upgrade_url: `${publicBase}/?view=billing`,
      };
    }
  }

  const keyId = readEnvString(env, "TURN_KEY_ID");
  const apiToken = readEnvString(env, "TURN_API_TOKEN");
  if (!keyId || !apiToken) {
    return {
      ok: false,
      code: "turn_not_configured",
      message: "Cloudflare Realtime TURN secrets (TURN_KEY_ID / TURN_API_TOKEN) are not configured yet.",
      quota_remaining_bytes: remaining,
    };
  }

  // SC-07: Atomically reserve ESTIMATED_BYTES_PER_CRED in D1 before calling Cloudflare TURN API.
  const now = Date.now();
  if (edition === "hosted") {
    const reserveRes = await env.DB.prepare(
      `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
       VALUES (?, ?, 1, ?, ?)
       ON CONFLICT(user_id, month_key) DO UPDATE SET
         credentials_issued = turn_usage.credentials_issued + 1,
         estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
         updated_at = excluded.updated_at
       WHERE turn_usage.estimated_bytes + excluded.estimated_bytes <= ?`,
    )
      .bind(params.owner_user_id, monthKey, ESTIMATED_BYTES_PER_CRED, now, quotaBytes)
      .run();
    if (!reserveRes.meta.changes) {
      return {
        ok: false,
        code: "quota_exceeded",
        message: "Monthly relay fallback cap reached (direct P2P WireGuard still works).",
        quota_remaining_bytes: 0,
        upgrade_url: `${publicBase}/?view=billing`,
      };
    }
  } else {
    await env.DB.prepare(
      `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
       VALUES (?, ?, 1, ?, ?)
       ON CONFLICT(user_id, month_key) DO UPDATE SET
         credentials_issued = turn_usage.credentials_issued + 1,
         estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
         updated_at = excluded.updated_at`,
    )
      .bind(params.owner_user_id, monthKey, ESTIMATED_BYTES_PER_CRED, now)
      .run();
  }

  const url = `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`;
  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ttl: TURN_TTL_SECONDS }),
      signal: AbortSignal.timeout(10_000),
    });
  } catch (err) {
    await refundTurnReservation(env.DB, params.owner_user_id, monthKey).catch(() => {});
    return {
      ok: false,
      code: "turn_upstream_error",
      message: err instanceof Error ? err.message : "Failed to reach Cloudflare Realtime TURN API.",
      quota_remaining_bytes: remaining,
    };
  }

  if (!response.ok) {
    await refundTurnReservation(env.DB, params.owner_user_id, monthKey).catch(() => {});
    return {
      ok: false,
      code: "turn_upstream_error",
      message: `Realtime TURN API returned HTTP ${response.status}.`,
      quota_remaining_bytes: remaining,
    };
  }

  const body = (await response.json()) as {
    iceServers?:
      | { urls?: string[] | string; username?: string; credential?: string }
      | Array<{ urls?: string[] | string; username?: string; credential?: string }>;
  };

  const serverObj = Array.isArray(body.iceServers)
    ? body.iceServers.find((s) => s.username && s.credential) ?? body.iceServers[0]
    : body.iceServers;

  const urls = Array.isArray(serverObj?.urls)
    ? serverObj.urls
    : typeof serverObj?.urls === "string"
      ? [serverObj.urls]
      : [];

  if (!serverObj?.username || !serverObj?.credential || urls.length === 0) {
    await refundTurnReservation(env.DB, params.owner_user_id, monthKey).catch(() => {});
    return {
      ok: false,
      code: "turn_upstream_error",
      message: "Realtime TURN API returned incomplete ICE server credentials.",
      quota_remaining_bytes: remaining,
    };
  }

  const analytics = (env as unknown as { ANALYTICS?: AnalyticsEngineDataset }).ANALYTICS;
  try {
    analytics?.writeDataPoint({
      blobs: ["turn.mint", params.network_id, params.node_id, params.reason ?? "unspecified", sub?.tier ?? "free"],
      doubles: [1, ESTIMATED_BYTES_PER_CRED],
      indexes: [params.owner_user_id],
    });
  } catch {
    // Non-fatal in environments without Analytics Engine.
  }

  return {
    ok: true,
    urls,
    username: serverObj.username,
    credential: serverObj.credential,
    ttl_seconds: TURN_TTL_SECONDS,
    quota_remaining_bytes: Math.max(0, remaining - ESTIMATED_BYTES_PER_CRED),
  };
}

/** Records actual daemon-reported relayed byte deltas into D1 `turn_usage` & `turn_byte_reports`. */
export async function recordTurnBytes(
  db: D1Database,
  params: {
    owner_user_id: string;
    network_id: string;
    node_id: string;
    tx_delta: number;
    rx_delta: number;
  },
): Promise<void> {
  const safeTx = Number.isFinite(params.tx_delta)
    ? Math.min(MAX_SINGLE_REPORT_DIR_BYTES, Math.max(0, Math.floor(params.tx_delta)))
    : 0;
  const safeRx = Number.isFinite(params.rx_delta)
    ? Math.min(MAX_SINGLE_REPORT_DIR_BYTES, Math.max(0, Math.floor(params.rx_delta)))
    : 0;
  const totalDelta = safeTx + safeRx;
  if (totalDelta === 0) return;

  const monthKey = currentMonthKey();
  const now = Date.now();
  const id = `tbr_${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;

  await db.batch([
    db
      .prepare(
        `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
         VALUES (?, ?, 0, ?, ?)
         ON CONFLICT(user_id, month_key) DO UPDATE SET
           estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
           updated_at = excluded.updated_at`,
      )
      .bind(params.owner_user_id, monthKey, totalDelta, now),
    db
      .prepare(
        `INSERT INTO turn_byte_reports (id, user_id, network_id, node_id, month_key, tx_bytes, rx_bytes, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        params.owner_user_id,
        params.network_id,
        params.node_id,
        monthKey,
        safeTx,
        safeRx,
        now,
      ),
  ]);
}
