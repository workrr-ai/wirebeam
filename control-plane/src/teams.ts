import {
  isUserSuspended,
  normalizeUsername,
} from "./auth";
import { randomId, randomToken, sha256Hex } from "./crypto";
import { sendEmailIfConfigured } from "./email";
import { FREE_LIMITS, type SubscriptionRecord } from "./types";

export interface TeamMemberRow {
  network_id: string;
  user_id: string;
  email: string | null;
  username: string | null;
  display_name: string | null;
  role: string;
  joined_at: number;
}

export interface PendingInviteRow {
  id: string;
  network_id: string;
  email: string | null;
  username: string | null;
  display_name: string | null;
  role: "admin" | "member";
  expires_at: number;
  accepted_at: number | null;
  created_at: number;
}

export async function listNetworkMembersAndInvites(
  db: D1Database,
  networkId: string,
  opts?: { limit?: number; offset?: number },
): Promise<{ members: TeamMemberRow[]; invites: PendingInviteRow[] }> {
  const limit = Math.max(1, Math.min(500, Math.floor(opts?.limit ?? 200)));
  const offset = Math.max(0, Math.floor(opts?.offset ?? 0));
  const [members, invites] = await Promise.all([
    db
      .prepare(
        `SELECT m.network_id, m.user_id, u.email, u.username, u.display_name, m.role, m.joined_at
         FROM network_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.network_id = ?
         ORDER BY m.joined_at ASC
         LIMIT ? OFFSET ?`,
      )
      .bind(networkId, limit, offset)
      .all<TeamMemberRow>(),
    db
      .prepare(
        `SELECT id, network_id, email, username, display_name, role, expires_at, accepted_at, created_at
         FROM network_invites
         WHERE network_id = ? AND accepted_at IS NULL AND expires_at > ?
         ORDER BY created_at DESC
         LIMIT ? OFFSET ?`,
      )
      .bind(networkId, Date.now(), limit, offset)
      .all<PendingInviteRow>(),
  ]);

  return { members: members.results, invites: invites.results };
}

export async function createNetworkInvite(
  env: Env,
  params: {
    network_id: string;
    network_name: string;
    owner_user_id: string;
    invited_by: string;
    email?: string;
    username?: string;
    display_name?: string;
    role: "admin" | "member";
    base_url: string;
    enforce_user_limit?: boolean;
  },
): Promise<
  | {
      ok: true;
      invite_id: string;
      invite_url: string | null;
      raw_token: string;
      email_sent: boolean;
      invite_kind: "email" | "username";
    }
  | { ok: false; code: "user_limit_exceeded"; user_limit: number; current_seats: number }
  | { ok: false; code: "username_unavailable" }
> {
  if (params.enforce_user_limit === true) {
    const sub = await env.DB.prepare("SELECT * FROM subscriptions WHERE user_id = ?")
      .bind(params.owner_user_id)
      .first<SubscriptionRecord>();
    const userLimit = sub?.user_limit ?? 0;
    if (userLimit > 0) {
      const memberCount = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM network_members WHERE network_id = ?",
      )
        .bind(params.network_id)
        .first<{ cnt: number }>();

      const pendingCount = await env.DB.prepare(
        "SELECT COUNT(*) AS cnt FROM network_invites WHERE network_id = ? AND accepted_at IS NULL AND expires_at > ?",
      )
        .bind(params.network_id, Date.now())
        .first<{ cnt: number }>();

      const usedSeats = Number(memberCount?.cnt ?? 1) + Number(pendingCount?.cnt ?? 0);
      if (usedSeats >= userLimit) {
        return {
          ok: false,
          code: "user_limit_exceeded",
          user_limit: userLimit,
          current_seats: usedSeats,
        };
      }
    }
  }

  const normalizedEmail = params.email?.trim().toLowerCase() || null;
  const normalizedUsername = !normalizedEmail && params.username ? normalizeUsername(params.username) : null;
  const normalizedDisplayName = params.display_name?.trim() || null;
  if (!normalizedEmail && !normalizedUsername) {
    throw new Error("Either email or username is required to create an invite.");
  }

  // 0.0: Never issue a username invite link that targets a pre-existing global account.
  if (normalizedUsername) {
    const existingUsername = await env.DB.prepare("SELECT id FROM users WHERE username = ?")
      .bind(normalizedUsername)
      .first<{ id: string }>();
    if (existingUsername) {
      return { ok: false, code: "username_unavailable" };
    }
  }

  const inviteId = randomId("inv");
  const rawToken = randomToken("wb_inv", 24);
  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();
  const expiresAt = now + 7 * 24 * 60 * 60 * 1000;

  await env.DB.prepare(
    `INSERT INTO network_invites (id, network_id, email, username, display_name, role, token_hash, invited_by, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      inviteId,
      params.network_id,
      normalizedEmail,
      normalizedUsername,
      normalizedDisplayName,
      params.role,
      tokenHash,
      params.invited_by,
      expiresAt,
      now,
    )
    .run();

  await env.DB.prepare(
    `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
     VALUES (?, ?, ?, 'member.invited', 'invite', ?, ?, ?)`,
  )
    .bind(
      randomId("aud"),
      params.network_id,
      params.invited_by,
      inviteId,
      JSON.stringify({ email: normalizedEmail, username: normalizedUsername, role: params.role }),
      now,
    )
    .run();

  const inviteUrl = `${params.base_url.replace(/\/+$/, "")}/invites/accept?token=${encodeURIComponent(rawToken)}`;
  let emailSent = false;
  if (normalizedEmail) {
    const emailRes = await sendEmailIfConfigured(env, {
      to: normalizedEmail,
      subject: `You're invited to join "${params.network_name}" on Wirebeam`,
      text: `Click the link below to join "${params.network_name}" as ${params.role}:\n\n${inviteUrl}\n\nThis invite expires in 7 days.`,
    });
    emailSent = emailRes.sent;
  }

  const exposeInviteUrl = Boolean(normalizedUsername) || env.ALLOW_DEV_AUTH === "true";
  return {
    ok: true,
    invite_id: inviteId,
    invite_url: exposeInviteUrl ? inviteUrl : null,
    raw_token: rawToken,
    email_sent: emailSent,
    invite_kind: normalizedEmail ? "email" : "username",
  };
}

export async function acceptNetworkInvite(
  db: D1Database,
  rawToken: string,
  opts?: { authenticatedUserId?: string | null },
): Promise<
  | {
      ok: true;
      network_id: string;
      user_id: string;
      email: string | null;
      username: string | null;
      role: string;
      session_allowed: boolean;
    }
  | {
      ok: false;
      error: string;
      code?: "account_suspended" | "auth_required" | "identity_mismatch" | "invalid_invite";
    }
> {
  const tokenHash = await sha256Hex(rawToken);
  const invite = await db
    .prepare(
      `SELECT id, network_id, email, username, display_name, role, invited_by, expires_at, accepted_at
       FROM network_invites WHERE token_hash = ?`,
    )
    .bind(tokenHash)
    .first<{
      id: string;
      network_id: string;
      email: string | null;
      username: string | null;
      display_name: string | null;
      role: string;
      invited_by: string | null;
      expires_at: number;
      accepted_at: number | null;
    }>();

  if (!invite) return { ok: false, error: "Invite not found.", code: "invalid_invite" };
  if (invite.accepted_at !== null) return { ok: false, error: "Invite already accepted.", code: "invalid_invite" };
  if (invite.expires_at <= Date.now()) return { ok: false, error: "Invite expired.", code: "invalid_invite" };

  const authUserId = opts?.authenticatedUserId ?? null;
  let targetUserId: string;
  let targetEmail: string | null = null;
  let targetUsername: string | null = null;
  let sessionAllowed = false;
  const now = Date.now();

  if (invite.email) {
    // 0.0: Email invites require an authenticated session whose verified email matches invite.email.
    // Never mint a session JWT solely from an email invite token.
    if (!authUserId) {
      return {
        ok: false,
        code: "auth_required",
        error: "Please sign in with the invited email address via magic link to accept this invite.",
      };
    }
    const authUser = await db
      .prepare("SELECT id, email, username FROM users WHERE id = ?")
      .bind(authUserId)
      .first<{ id: string; email: string | null; username: string | null }>();
    if (!authUser || !authUser.email || authUser.email.toLowerCase() !== invite.email.toLowerCase()) {
      return {
        ok: false,
        code: "identity_mismatch",
        error: "Signed-in account does not match the invited email address.",
      };
    }
    if (await isUserSuspended(db, authUser.id)) {
      return { ok: false, error: "Account suspended.", code: "account_suspended" };
    }
    targetUserId = authUser.id;
    targetEmail = authUser.email;
    targetUsername = authUser.username;

    const claimed = await db
      .prepare(
        `UPDATE network_invites
         SET accepted_at = ?
         WHERE id = ? AND accepted_at IS NULL AND expires_at > ?
         RETURNING id, network_id, role, invited_by`,
      )
      .bind(now, invite.id, now)
      .first<{ id: string; network_id: string; role: string; invited_by: string | null }>();
    if (!claimed) {
      return { ok: false, error: "Invite already accepted or expired.", code: "invalid_invite" };
    }

    await db.batch([
      db
        .prepare(
          `INSERT INTO network_members (network_id, user_id, role, invited_by, joined_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(network_id, user_id) DO UPDATE SET
             role = CASE WHEN network_members.role = 'owner' THEN 'owner' ELSE excluded.role END`,
        )
        .bind(claimed.network_id, targetUserId, claimed.role, claimed.invited_by, now),
      db
        .prepare(
          `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
           VALUES (?, ?, ?, 'member.joined', 'user', ?, ?, ?)`,
        )
        .bind(randomId("aud"), claimed.network_id, targetUserId, targetUserId, JSON.stringify({ role: claimed.role }), now),
    ]);

    return {
      ok: true,
      network_id: claimed.network_id,
      user_id: targetUserId,
      email: targetEmail,
      username: targetUsername,
      role: claimed.role,
      session_allowed: false,
    };
  }

  if (!invite.username) {
    return { ok: false, error: "Invite is missing target identity.", code: "invalid_invite" };
  }

  const existingUsername = await db
    .prepare("SELECT id, email, username FROM users WHERE username = ?")
    .bind(invite.username)
    .first<{ id: string; email: string | null; username: string | null }>();

  if (existingUsername) {
    // 0.0: Never mint a session JWT for a pre-existing username account from an invite token.
    if (!authUserId || authUserId !== existingUsername.id) {
      return {
        ok: false,
        code: "auth_required",
        error: "This username already exists. Sign in as that account to accept the invite.",
      };
    }
    if (await isUserSuspended(db, existingUsername.id)) {
      return { ok: false, error: "Account suspended.", code: "account_suspended" };
    }
    targetUserId = existingUsername.id;
    targetUsername = existingUsername.username;
    targetEmail = existingUsername.email;
    sessionAllowed = false;
  } else {
    targetUserId = randomId("usr");
    targetUsername = invite.username;
    sessionAllowed = true;
  }

  // SC-09: Atomically claim invite before creating user / adding membership.
  const claimed = await db
    .prepare(
      `UPDATE network_invites
       SET accepted_at = ?
       WHERE id = ? AND accepted_at IS NULL AND expires_at > ?
       RETURNING id, network_id, username, display_name, role, invited_by`,
    )
    .bind(now, invite.id, now)
    .first<{
      id: string;
      network_id: string;
      username: string | null;
      display_name: string | null;
      role: string;
      invited_by: string | null;
    }>();

  if (!claimed) {
    return { ok: false, error: "Invite already accepted or expired.", code: "invalid_invite" };
  }

  if (sessionAllowed) {
    const inserted = await db
      .prepare(
        "INSERT OR IGNORE INTO users (id, email, username, display_name, created_at, updated_at) VALUES (?, NULL, ?, ?, ?, ?)",
      )
      .bind(targetUserId, targetUsername, claimed.display_name?.trim() || null, now, now)
      .run();
    if (!inserted.meta.changes) {
      // Another request concurrently created this username row; never mint a session for it.
      return {
        ok: false,
        code: "auth_required",
        error: "This username already exists. Sign in as that account to accept the invite.",
      };
    }
    await db
      .prepare(
        `INSERT OR IGNORE INTO subscriptions (user_id, tier, status, device_limit, user_limit, turn_quota_bytes, updated_at)
         VALUES (?, 'free', 'active', ?, ?, ?, ?)`,
      )
      .bind(targetUserId, FREE_LIMITS.device_limit, FREE_LIMITS.user_limit, FREE_LIMITS.turn_quota_bytes, now)
      .run();
  }

  await db.batch([
    db
      .prepare(
        `INSERT INTO network_members (network_id, user_id, role, invited_by, joined_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(network_id, user_id) DO UPDATE SET
           role = CASE WHEN network_members.role = 'owner' THEN 'owner' ELSE excluded.role END`,
      )
      .bind(claimed.network_id, targetUserId, claimed.role, claimed.invited_by, now),
    db
      .prepare(
        `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
         VALUES (?, ?, ?, 'member.joined', 'user', ?, ?, ?)`,
      )
      .bind(randomId("aud"), claimed.network_id, targetUserId, targetUserId, JSON.stringify({ role: claimed.role }), now),
  ]);

  return {
    ok: true,
    network_id: claimed.network_id,
    user_id: targetUserId,
    email: targetEmail,
    username: targetUsername,
    role: claimed.role,
    session_allowed: sessionAllowed,
  };
}
