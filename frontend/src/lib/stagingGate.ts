export const STAGING_GATE_COOKIE_NAME = "sentinel_staging_gate";
export const STAGING_GATE_TTL_MS = 12 * 60 * 60 * 1000;

export function constantTimeEqual(a: string, b: string): boolean {
  const maxLen = Math.max(a.length, b.length);
  let mismatch = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    mismatch |= ca ^ cb;
  }
  return mismatch === 0;
}

export function deriveStagingGateSecret(
  expectedUser: string,
  expectedPass: string,
  stagingToken = ""
): string {
  return `${expectedUser}\0${expectedPass}\0${stagingToken}`;
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function createStagingGateCookieValue(
  secret: string,
  nowMs = Date.now()
): Promise<string> {
  const exp = String(nowMs + STAGING_GATE_TTL_MS);
  const sig = await hmacSha256Hex(secret, exp);
  return `${exp}.${sig}`;
}

export async function verifyStagingGateCookieValue(
  cookieValue: string | undefined | null,
  secret: string,
  nowMs = Date.now()
): Promise<boolean> {
  if (!cookieValue || !secret) {
    return false;
  }
  const dotIdx = cookieValue.indexOf(".");
  if (dotIdx <= 0) {
    return false;
  }
  const expStr = cookieValue.slice(0, dotIdx);
  const providedSig = cookieValue.slice(dotIdx + 1);
  if (!/^\d+$/.test(expStr) || !/^[0-9a-f]{64}$/.test(providedSig)) {
    return false;
  }
  const expMs = Number(expStr);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    return false;
  }
  const expectedSig = await hmacSha256Hex(secret, expStr);
  return constantTimeEqual(providedSig, expectedSig);
}

export function verifyBasicAuthHeader(
  authHeader: string | undefined | null,
  expectedUser: string,
  expectedPass: string
): boolean {
  if (!authHeader || !authHeader.startsWith("Basic ")) {
    return false;
  }
  try {
    const decoded = atob(authHeader.slice(6).trim());
    const separator = decoded.indexOf(":");
    if (separator === -1) {
      return false;
    }
    const user = decoded.slice(0, separator);
    const pass = decoded.slice(separator + 1);
    return constantTimeEqual(user, expectedUser) && constantTimeEqual(pass, expectedPass);
  } catch {
    return false;
  }
}

export interface StagingAccessInput {
  authHeader?: string | null;
  cookieValue?: string | null;
  protectionEnabled: boolean;
  expectedUser: string;
  expectedPass: string;
  stagingToken?: string;
  nowMs?: number;
}

export interface StagingAccessResult {
  allowed: boolean;
  setGateCookie: boolean;
  misconfigured: boolean;
}

export async function evaluateStagingAccess(
  input: StagingAccessInput
): Promise<StagingAccessResult> {
  if (!input.protectionEnabled) {
    return { allowed: true, setGateCookie: false, misconfigured: false };
  }
  if (!input.expectedUser || !input.expectedPass) {
    return { allowed: false, setGateCookie: false, misconfigured: true };
  }
  if (verifyBasicAuthHeader(input.authHeader, input.expectedUser, input.expectedPass)) {
    return { allowed: true, setGateCookie: true, misconfigured: false };
  }
  const secret = deriveStagingGateSecret(
    input.expectedUser,
    input.expectedPass,
    input.stagingToken || ""
  );
  const validCookie = await verifyStagingGateCookieValue(
    input.cookieValue,
    secret,
    input.nowMs
  );
  return { allowed: validCookie, setGateCookie: false, misconfigured: false };
}
