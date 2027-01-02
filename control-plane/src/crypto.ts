const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function randomId(prefix: string): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return `${prefix}_${hex}`;
}

export function randomToken(prefix: string, byteLength = 24): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return `${prefix}_${base64UrlEncode(bytes)}`;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const binary = atob(normalized + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export async function signJwt<T extends object>(
  payload: T,
  secret: string,
  expiresInSeconds: number,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  const header = { alg: "HS256", typ: "JWT" };
  const fullPayload = {
    ...payload,
    iat: nowSeconds,
    exp: nowSeconds + expiresInSeconds,
  };
  const headerB64 = base64UrlEncode(encoder.encode(JSON.stringify(header)));
  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(fullPayload)));
  const signingInput = `${headerB64}.${payloadB64}`;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput)));
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export async function verifyJwt<T extends { exp?: number }>(
  token: string,
  secret: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<T | null> {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64 || !sigB64) return null;

  try {
    const header = JSON.parse(decoder.decode(base64UrlDecode(headerB64))) as { alg?: string };
    if (header.alg !== "HS256") return null;

    const signingInput = `${headerB64}.${payloadB64}`;
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const expectedSig = base64UrlEncode(
      new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(signingInput))),
    );
    if (!constantTimeEqual(expectedSig, sigB64)) return null;

    const payload = JSON.parse(decoder.decode(base64UrlDecode(payloadB64))) as T;
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= nowSeconds) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

async function deriveAesKey(secret: string, version: "v1" | "v2"): Promise<CryptoKey> {
  const keyBytes = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`wirebeam-byoc-${version}:${secret}`),
  );
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export function readByocEncryptionKey(env: object): string {
  const dedicated = (env as { BYOC_ENCRYPTION_KEY?: unknown }).BYOC_ENCRYPTION_KEY;
  if (typeof dedicated === "string" && dedicated.trim().length >= 16) {
    return dedicated.trim();
  }
  const fallback = (env as { JWT_SECRET?: unknown }).JWT_SECRET;
  if (typeof fallback === "string" && fallback.trim().length >= 16) {
    return fallback.trim();
  }
  throw new Error("Neither BYOC_ENCRYPTION_KEY nor JWT_SECRET is configured.");
}

export async function encryptSecret(plaintext: string, secret: string, aad?: string): Promise<string> {
  const useV2 = typeof aad === "string" && aad.length > 0;
  const key = await deriveAesKey(secret, useV2 ? "v2" : "v1");
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt(
    useV2 ? { name: "AES-GCM", iv, additionalData: encoder.encode(aad) } : { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext),
  );
  return `${useV2 ? "v2" : "v1"}:${base64UrlEncode(iv)}.${base64UrlEncode(new Uint8Array(ct))}`;
}

export async function decryptSecret(ciphertext: string, secret: string, aad?: string): Promise<string | null> {
  const isV2 = ciphertext?.startsWith("v2:");
  const isV1 = ciphertext?.startsWith("v1:");
  if (!ciphertext || (!isV1 && !isV2)) return null;
  if (isV2 && (!aad || aad.length === 0)) return null;
  const rest = ciphertext.slice(3);
  const dot = rest.indexOf(".");
  if (dot <= 0 || dot === rest.length - 1) return null;
  try {
    const iv = base64UrlDecode(rest.slice(0, dot));
    const ct = base64UrlDecode(rest.slice(dot + 1));
    const key = await deriveAesKey(secret, isV2 ? "v2" : "v1");
    const pt = await crypto.subtle.decrypt(
      isV2
        ? { name: "AES-GCM", iv: iv as BufferSource, additionalData: encoder.encode(aad!) }
        : { name: "AES-GCM", iv: iv as BufferSource },
      key,
      ct as BufferSource,
    );
    return decoder.decode(pt);
  } catch {
    return null;
  }
}

/**
 * SC-11: Decrypts a BYOC token trying dedicated BYOC_ENCRYPTION_KEY first, then falling
 * back to JWT_SECRET so legacy v1 ciphertexts remain readable across key rollout.
 */
export async function decryptByocSecret(ciphertext: string, env: object, aad: string): Promise<string | null> {
  const dedicated = (env as { BYOC_ENCRYPTION_KEY?: unknown }).BYOC_ENCRYPTION_KEY;
  if (typeof dedicated === "string" && dedicated.trim().length >= 16) {
    const res = await decryptSecret(ciphertext, dedicated.trim(), aad);
    if (res !== null) return res;
  }
  const jwtSecret = (env as { JWT_SECRET?: unknown }).JWT_SECRET;
  if (typeof jwtSecret === "string" && jwtSecret.trim().length >= 16) {
    return decryptSecret(ciphertext, jwtSecret.trim(), aad);
  }
  return null;
}
