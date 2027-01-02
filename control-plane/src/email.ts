export interface EmailPayload {
  to: string;
  subject: string;
  text: string;
  html?: string;
}

function readEnvString(env: Env | undefined, key: string): string | undefined {
  if (!env) return undefined;
  const val = (env as unknown as Record<string, unknown>)[key];
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : undefined;
}

function resolveEmailConfig(env?: Env): {
  from: { email: string; name: string };
  replyTo: { email: string; name: string };
  brandUrl: string;
  brandHost: string;
} {
  const fromEmail = readEnvString(env, "EMAIL_FROM") ?? "login@wirebeam.io";
  const fromName = readEnvString(env, "EMAIL_FROM_NAME") ?? "Wirebeam";
  const replyToEmail = readEnvString(env, "EMAIL_REPLY_TO") ?? "support@wirebeam.io";
  const replyToName = readEnvString(env, "EMAIL_REPLY_TO_NAME") ?? "Wirebeam Support";
  const rawBase = readEnvString(env, "PUBLIC_BASE_URL");
  const rootDom = readEnvString(env, "DNS_ROOT_DOMAIN");
  const brandUrl = (rawBase ?? (rootDom ? `https://${rootDom}` : "https://wirebeam.io")).replace(/\/+$/, "");
  let brandHost = "wirebeam.io";
  try {
    brandHost = new URL(brandUrl).hostname;
  } catch {
    brandHost = rootDom ?? "wirebeam.io";
  }
  return {
    from: { email: fromEmail, name: fromName },
    replyTo: { email: replyToEmail, name: replyToName },
    brandUrl,
    brandHost,
  };
}

/**
 * Sends a transactional email via Cloudflare Email Sending when the `EMAIL` binding
 * is configured. Safely no-ops (returns `{ sent: false }`) in local unit tests.
 */
export async function sendEmailIfConfigured(
  env: Env,
  payload: EmailPayload,
): Promise<{ sent: boolean; reason?: string }> {
  const emailBinding = (env as unknown as {
    EMAIL?: {
      send?: (msg: {
        from: string | { email: string; name?: string };
        to: string | string[];
        replyTo?: string | { email: string; name?: string };
        subject: string;
        text?: string;
        html?: string;
      }) => Promise<void>;
    };
  }).EMAIL;

  if (!emailBinding || typeof emailBinding.send !== "function") {
    return { sent: false, reason: "email_binding_not_configured" };
  }

  const cfg = resolveEmailConfig(env);
  try {
    await emailBinding.send({
      from: cfg.from,
      to: payload.to,
      replyTo: cfg.replyTo,
      subject: payload.subject,
      text: payload.text,
      html: payload.html,
    });
    return { sent: true };
  } catch (err) {
    const reason = err instanceof Error ? err.message : "email_send_failed";
    console.error(
      JSON.stringify({
        level: "error",
        event: "email.send_failed",
        ts: new Date().toISOString(),
        error: reason,
      }),
    );
    return {
      sent: false,
      reason: "email_send_failed",
    };
  }
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch] ?? ch);
}

export function renderLoginEmail(callbackUrl: string, code: string, env?: Env): { subject: string; text: string; html: string } {
  const cfg = resolveEmailConfig(env);
  const formatted = `${code.slice(0, 3)} ${code.slice(3)}`;
  const safeCallbackUrl = escapeHtml(callbackUrl);
  const safeCode = escapeHtml(code);
  const safeBrandUrl = escapeHtml(cfg.brandUrl);
  const safeBrandHost = escapeHtml(cfg.brandHost);
  const safeReplyTo = escapeHtml(cfg.replyTo.email);
  const subject = `Your Wirebeam sign-in code: ${formatted}`;
  const text = [
    "Sign in to Wirebeam",
    "",
    `Your one-time sign-in code: ${code}`,
    "",
    "Or open this one-click sign-in link in your browser:",
    callbackUrl,
    "",
    "Both expire in 15 minutes and can only be used once. If you didn't request this, you can safely ignore this email.",
    "",
    `Wirebeam — ${cfg.brandUrl} (Questions? Reply to ${cfg.replyTo.email})`,
  ].join("\n");

  const html = `<!doctype html>
<html>
  <body style="margin:0;padding:32px 16px;background:#fafafa;font-family:-apple-system,BlinkMacSystemFont,'Inter','Segoe UI',sans-serif;color:#09090b;">
    <div style="max-width:460px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:14px;padding:32px;">
      <div style="font-weight:700;font-size:16px;margin-bottom:20px;letter-spacing:-0.02em;">Wirebeam</div>
      <h1 style="font-size:21px;line-height:1.25;margin:0 0 10px;letter-spacing:-0.02em;">Sign in to your account</h1>
      <p style="margin:0 0 22px;color:#52525b;font-size:14.5px;line-height:1.55;">Click the button below to sign in on the web, or enter this 6-digit code in the Wirebeam app:</p>
      <div style="background:#f4f4f5;border:1px solid #e4e4e7;border-radius:10px;padding:14px;text-align:center;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:26px;font-weight:700;letter-spacing:0.18em;color:#09090b;margin-bottom:22px;">${safeCode}</div>
      <p style="margin:0 0 24px;text-align:center;">
        <a href="${safeCallbackUrl}" style="display:inline-block;background:#09090b;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:8px;font-weight:600;font-size:14px;">Sign in to Wirebeam</a>
      </p>
      <p style="margin:0;color:#71717a;font-size:12.5px;line-height:1.5;">Expires in 15 minutes and works once. If you didn't request this email, you can ignore it.</p>
      <hr style="border:none;border-top:1px solid #e4e4e7;margin:24px 0 16px;" />
      <p style="margin:0;color:#a1a1aa;font-size:12px;line-height:1.5;">Wirebeam &middot; <a href="${safeBrandUrl}" style="color:#71717a;text-decoration:none;">${safeBrandHost}</a> &middot; Questions? Reply to <a href="mailto:${safeReplyTo}" style="color:#71717a;text-decoration:none;">${safeReplyTo}</a></p>
    </div>
  </body>
</html>`;

  return { subject, text, html };
}
