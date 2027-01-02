import { resolveEdition } from "./edition";
import { FREE_LIMITS, type SubscriptionRecord } from "./types";

const TURN_TTL_SECONDS = 900; // 15 minutes
const GLOBAL_TURN_USER_ID = "__global__";
const ESTIMATED_BYTES_PER_CRED = 50 * 1024 * 1024; // 50 MB conservative session reservation
const DEFAULT_MAX_GLOBAL_TURN_BYTES = 900 * 1024 * 1024 * 1024; // 900 GB/mo safety cap inside 1,000 GB free allowance
const MAX_SINGLE_REPORT_DIR_BYTES = 1 * 1024 * 1024 * 1024; // 1 GB defense-in-depth cap per heartbeat report direction

async function refundTurnReservation(
  db: D1Database,
  userId: string,
  monthKey: string,
  bytes = ESTIMATED_BYTES_PER_CRED,
  includeGlobal = true,
): Promise<void> {
  const now = Date.now();
  const stmts = [
    db
      .prepare(
        `UPDATE turn_usage
         SET credentials_issued = MAX(0, credentials_issued - 1),
             estimated_bytes = MAX(0, estimated_bytes - ?),
             updated_at = ?
         WHERE user_id = ? AND month_key = ?`,
      )
      .bind(bytes, now, userId, monthKey),
  ];
  if (includeGlobal) {
    stmts.push(
      db
        .prepare(
          `UPDATE turn_usage
           SET credentials_issued = MAX(0, credentials_issued - 1),
               estimated_bytes = MAX(0, estimated_bytes - ?),
               updated_at = ?
           WHERE user_id = ? AND month_key = ?`,
        )
        .bind(bytes, now, GLOBAL_TURN_USER_ID, monthKey),
    );
  }
  await db.batch(stmts);
}

async function safeRefundTurnReservation(
  db: D1Database,
  params: { owner_user_id: string; network_id: string; node_id: string; month_key: string; include_global?: boolean },
): Promise<void> {
  try {
    await refundTurnReservation(
      db,
      params.owner_user_id,
      params.month_key,
      ESTIMATED_BYTES_PER_CRED,
      params.include_global ?? true,
    );
  } catch (err) {
    console.error(
      JSON.stringify({
        level: "error",
        event: "turn.refund_failed",
        ts: new Date().toISOString(),
        owner_user_id: params.owner_user_id,
        network_id: params.network_id,
        node_id: params.node_id,
        month_key: params.month_key,
        include_global: params.include_global ?? true,
        error: err instanceof Error ? err.message : "unknown_error",
      }),
    );
  }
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
      code: "quota_exceeded" | "turn_not_configured" | "turn_upstream_error" | "account_suspended" | "rate_limited";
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
  const dnsRoot = readEnvString(env, "DNS_ROOT_DOMAIN");
  const publicBase = (readEnvString(env, "PUBLIC_BASE_URL") ?? (dnsRoot ? `https://${dnsRoot}` : "https://wirebeam.io")).replace(/\/+$/, "");
  const monthKey = currentMonthKey();
  const { edition } = resolveEdition(env);

  // Prefer dedicated TURN_LIMITER (higher per-owner budget so multi-device TURN fallback isn't starved
  // by the 20/min AUTH_LIMITER). When only AUTH_LIMITER is bound, throttle per-device only.
  const rateEnv = env as unknown as {
    TURN_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> };
    AUTH_LIMITER?: { limit: (opts: { key: string }) => Promise<{ success: boolean }> };
  };
  if (rateEnv.TURN_LIMITER && typeof rateEnv.TURN_LIMITER.limit === "function") {
    const [devLim, usrLim] = await Promise.all([
      rateEnv.TURN_LIMITER.limit({ key: `turn:${params.node_id}` }),
      rateEnv.TURN_LIMITER.limit({ key: `turn-user:${params.owner_user_id}` }),
    ]);
    if (!devLim.success || !usrLim.success) {
      return {
        ok: false,
        code: "rate_limited",
        message: "Too many relay credential requests. Please wait a minute.",
      };
    }
  } else if (rateEnv.AUTH_LIMITER && typeof rateEnv.AUTH_LIMITER.limit === "function") {
    const devLim = await rateEnv.AUTH_LIMITER.limit({ key: `turn:${params.node_id}` });
    if (!devLim.success) {
      return {
        ok: false,
        code: "rate_limited",
        message: "Too many relay credential requests. Please wait a minute.",
      };
    }
  }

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

  let maxGlobalBytes = DEFAULT_MAX_GLOBAL_TURN_BYTES;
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
    maxGlobalBytes =
      Number.isFinite(parsedGlobalCap) && parsedGlobalCap > 0 ? parsedGlobalCap : DEFAULT_MAX_GLOBAL_TURN_BYTES;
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

  // SC-07 / 5.3: Atomically reserve ESTIMATED_BYTES_PER_CRED for both user and __global__ row in D1.
  const now = Date.now();
  if (edition === "hosted") {
    const reserveRes = await env.DB.prepare(
      `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
       SELECT ?, ?, 1, ?, ?
       WHERE ? <= ?
       ON CONFLICT(user_id, month_key) DO UPDATE SET
         credentials_issued = turn_usage.credentials_issued + 1,
         estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
         updated_at = excluded.updated_at
       WHERE turn_usage.estimated_bytes + excluded.estimated_bytes <= ?`,
    )
      .bind(
        params.owner_user_id,
        monthKey,
        ESTIMATED_BYTES_PER_CRED,
        now,
        ESTIMATED_BYTES_PER_CRED,
        quotaBytes,
        quotaBytes,
      )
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

    const globalReserveRes = await env.DB.prepare(
      `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
       SELECT ?, ?, 1, ?, ?
       WHERE ? <= ?
       ON CONFLICT(user_id, month_key) DO UPDATE SET
         credentials_issued = turn_usage.credentials_issued + 1,
         estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
         updated_at = excluded.updated_at
       WHERE turn_usage.estimated_bytes + excluded.estimated_bytes <= ?`,
    )
      .bind(
        GLOBAL_TURN_USER_ID,
        monthKey,
        ESTIMATED_BYTES_PER_CRED,
        now,
        ESTIMATED_BYTES_PER_CRED,
        maxGlobalBytes,
        maxGlobalBytes,
      )
      .run();
    if (!globalReserveRes.meta.changes) {
      await safeRefundTurnReservation(env.DB, {
        owner_user_id: params.owner_user_id,
        network_id: params.network_id,
        node_id: params.node_id,
        month_key: monthKey,
        include_global: false,
      });
      return {
        ok: false,
        code: "quota_exceeded",
        message: "Global relay safety cap reached for this month (direct P2P WireGuard still works).",
        quota_remaining_bytes: 0,
        upgrade_url: `${publicBase}/?view=billing`,
      };
    }
  } else {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
         VALUES (?, ?, 1, ?, ?)
         ON CONFLICT(user_id, month_key) DO UPDATE SET
           credentials_issued = turn_usage.credentials_issued + 1,
           estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
           updated_at = excluded.updated_at`,
      ).bind(params.owner_user_id, monthKey, ESTIMATED_BYTES_PER_CRED, now),
      env.DB.prepare(
        `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
         VALUES (?, ?, 1, ?, ?)
         ON CONFLICT(user_id, month_key) DO UPDATE SET
           credentials_issued = turn_usage.credentials_issued + 1,
           estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
           updated_at = excluded.updated_at`,
      ).bind(GLOBAL_TURN_USER_ID, monthKey, ESTIMATED_BYTES_PER_CRED, now),
    ]);
  }

  const url = `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`;
  let body: {
    iceServers?:
      | { urls?: string[] | string; username?: string; credential?: string }
      | Array<{ urls?: string[] | string; username?: string; credential?: string }>;
  };
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ttl: TURN_TTL_SECONDS }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      await safeRefundTurnReservation(env.DB, {
        owner_user_id: params.owner_user_id,
        network_id: params.network_id,
        node_id: params.node_id,
        month_key: monthKey,
      });
      return {
        ok: false,
        code: "turn_upstream_error",
        message: `Realtime TURN API returned HTTP ${response.status}.`,
        quota_remaining_bytes: remaining,
      };
    }
    body = (await response.json()) as typeof body;
  } catch (err) {
    await safeRefundTurnReservation(env.DB, {
      owner_user_id: params.owner_user_id,
      network_id: params.network_id,
      node_id: params.node_id,
      month_key: monthKey,
    });
    console.error(
      JSON.stringify({
        level: "error",
        event: "turn.upstream_exception",
        ts: new Date().toISOString(),
        network_id: params.network_id,
        node_id: params.node_id,
        error: err instanceof Error ? err.message : "unknown_error",
      }),
    );
    return {
      ok: false,
      code: "turn_upstream_error",
      message: "Failed to reach relay credential service.",
      quota_remaining_bytes: remaining,
    };
  }

  const serverObj = Array.isArray(body.iceServers)
    ? body.iceServers.find((s) => s.username && s.credential) ?? body.iceServers[0]
    : body.iceServers;

  const urls = Array.isArray(serverObj?.urls)
    ? serverObj.urls
    : typeof serverObj?.urls === "string"
      ? [serverObj.urls]
      : [];

  if (!serverObj?.username || !serverObj?.credential || urls.length === 0) {
    await safeRefundTurnReservation(env.DB, {
      owner_user_id: params.owner_user_id,
      network_id: params.network_id,
      node_id: params.node_id,
      month_key: monthKey,
    });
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
        `INSERT INTO turn_usage (user_id, month_key, credentials_issued, estimated_bytes, updated_at)
         VALUES (?, ?, 0, ?, ?)
         ON CONFLICT(user_id, month_key) DO UPDATE SET
           estimated_bytes = turn_usage.estimated_bytes + excluded.estimated_bytes,
           updated_at = excluded.updated_at`,
      )
      .bind(GLOBAL_TURN_USER_ID, monthKey, totalDelta, now),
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
