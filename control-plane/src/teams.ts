import {
  ensureUserByUsernameWithFreeSubscription,
  ensureUserWithFreeSubscription,
  isUserSuspended,
  normalizeUsername,
} from "./auth";
import { randomId, randomToken, sha256Hex } from "./crypto";
import { sendEmailIfConfigured } from "./email";
import type { SubscriptionRecord } from "./types";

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
): Promise<{ members: TeamMemberRow[]; invites: PendingInviteRow[] }> {
  const [members, invites] = await Promise.all([
    db
      .prepare(
        `SELECT m.network_id, m.user_id, u.email, u.username, u.display_name, m.role, m.joined_at
         FROM network_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.network_id = ?
         ORDER BY m.joined_at ASC`,
      )
      .bind(networkId)
      .all<TeamMemberRow>(),
    db
      .prepare(
        `SELECT id, network_id, email, username, display_name, role, expires_at, accepted_at, created_at
         FROM network_invites
         WHERE network_id = ? AND accepted_at IS NULL AND expires_at > ?
         ORDER BY created_at DESC`,
      )
      .bind(networkId, Date.now())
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
  | { ok: true; invite_id: string; invite_url: string; raw_token: string; email_sent: boolean }
  | { ok: false; code: "user_limit_exceeded"; user_limit: number; current_seats: number }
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

  return {
    ok: true,
    invite_id: inviteId,
    invite_url: inviteUrl,
    raw_token: rawToken,
    email_sent: emailSent,
  };
}

export async function acceptNetworkInvite(
  db: D1Database,
  rawToken: string,
): Promise<
  | {
      ok: true;
      network_id: string;
      user_id: string;
      email: string | null;
      username: string | null;
      role: string;
    }
  | { ok: false; error: string; code?: "account_suspended" }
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
      invited_by: string;
      expires_at: number;
      accepted_at: number | null;
    }>();

  if (!invite) return { ok: false, error: "Invite not found." };
  if (invite.accepted_at !== null) return { ok: false, error: "Invite already accepted." };
  if (invite.expires_at <= Date.now()) return { ok: false, error: "Invite expired." };

  const user = invite.email
    ? await ensureUserWithFreeSubscription(db, invite.email, invite.display_name ?? undefined)
    : invite.username
      ? await ensureUserByUsernameWithFreeSubscription(db, invite.username, invite.display_name)
      : null;
  if (!user) return { ok: false, error: "Invite is missing target identity." };

  if (await isUserSuspended(db, user.user_id)) {
    return { ok: false, error: "Account suspended.", code: "account_suspended" };
  }

  const now = Date.now();
  // SC-09: Atomically claim invite before adding membership so concurrent requests cannot race.
  const claimed = await db
    .prepare(
      `UPDATE network_invites
       SET accepted_at = ?
       WHERE id = ? AND accepted_at IS NULL AND expires_at > ?
       RETURNING id, network_id, email, username, role, invited_by`,
    )
    .bind(now, invite.id, now)
    .first<{
      id: string;
      network_id: string;
      email: string | null;
      username: string | null;
      role: string;
      invited_by: string;
    }>();

  if (!claimed) {
    return { ok: false, error: "Invite already accepted or expired." };
  }

  await db.batch([
    db
      .prepare(
        `INSERT INTO network_members (network_id, user_id, role, invited_by, joined_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(network_id, user_id) DO UPDATE SET
           role = CASE WHEN network_members.role = 'owner' THEN 'owner' ELSE excluded.role END`,
      )
      .bind(claimed.network_id, user.user_id, claimed.role, claimed.invited_by, now),
    db
      .prepare(
        `INSERT INTO audit_logs (id, network_id, actor_user_id, action, target_type, target_id, metadata_json, created_at)
         VALUES (?, ?, ?, 'member.joined', 'user', ?, ?, ?)`,
      )
      .bind(randomId("aud"), claimed.network_id, user.user_id, user.user_id, JSON.stringify({ role: claimed.role }), now),
  ]);

  return {
    ok: true,
    network_id: claimed.network_id,
    user_id: user.user_id,
    email: user.email,
    username: user.username,
    role: claimed.role,
  };
}
