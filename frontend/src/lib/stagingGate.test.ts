import test from "node:test";
import assert from "node:assert/strict";
import type * as StagingGate from "./stagingGate";

const moduleSpecifier = "./stagingGate.ts";
const loadStagingGate = (): Promise<typeof StagingGate> =>
  import(moduleSpecifier) as Promise<typeof StagingGate>;

function basicHeader(user: string, pass: string): string {
  return `Basic ${btoa(`${user}:${pass}`)}`;
}

test("staging gate rejects unauthenticated requests and arbitrary Bearer headers", async () => {
  const { evaluateStagingAccess } = await loadStagingGate();

  const noCreds = await evaluateStagingAccess({
    authHeader: null,
    cookieValue: null,
    protectionEnabled: true,
    expectedUser: "staging_user",
    expectedPass: "staging_pass_123456",
    stagingToken: "token-0123456789abcdef012345",
  });
  assert.deepEqual(noCreds, { allowed: false, setGateCookie: false, misconfigured: false });

  // Must NEVER accept an unauthenticated request merely because it sends Bearer
  const bearerOnly = await evaluateStagingAccess({
    authHeader: "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.fake.sig",
    cookieValue: null,
    protectionEnabled: true,
    expectedUser: "staging_user",
    expectedPass: "staging_pass_123456",
    stagingToken: "token-0123456789abcdef012345",
  });
  assert.deepEqual(bearerOnly, { allowed: false, setGateCookie: false, misconfigured: false });
});

test("staging gate allows valid Basic Auth and mints signed cookie for subsequent Bearer BFF calls", async () => {
  const {
    evaluateStagingAccess,
    deriveStagingGateSecret,
    createStagingGateCookieValue,
  } = await loadStagingGate();

  const now = 1_700_000_000_000;
  const user = "staging_user";
  const pass = "staging_pass_123456";
  const token = "token-0123456789abcdef012345";

  const basicDecision = await evaluateStagingAccess({
    authHeader: basicHeader(user, pass),
    cookieValue: null,
    protectionEnabled: true,
    expectedUser: user,
    expectedPass: pass,
    stagingToken: token,
    nowMs: now,
  });
  assert.deepEqual(basicDecision, { allowed: true, setGateCookie: true, misconfigured: false });

  const secret = deriveStagingGateSecret(user, pass, token);
  const cookieVal = await createStagingGateCookieValue(secret, now);

  // Subsequent BFF /api/v1/* call sends Authorization: Bearer <jwt> + signed staging gate cookie
  const bffDecision = await evaluateStagingAccess({
    authHeader: "Bearer valid.app.jwt",
    cookieValue: cookieVal,
    protectionEnabled: true,
    expectedUser: user,
    expectedPass: pass,
    stagingToken: token,
    nowMs: now + 60_000,
  });
  assert.deepEqual(bffDecision, { allowed: true, setGateCookie: false, misconfigured: false });
});

test("staging gate rejects invalid Basic credentials, tampered cookies, expired cookies, and misconfiguration", async () => {
  const {
    evaluateStagingAccess,
    deriveStagingGateSecret,
    createStagingGateCookieValue,
    STAGING_GATE_TTL_MS,
  } = await loadStagingGate();

  const now = 1_700_000_000_000;
  const user = "staging_user";
  const pass = "staging_pass_123456";
  const token = "token-0123456789abcdef012345";
  const secret = deriveStagingGateSecret(user, pass, token);
  const cookieVal = await createStagingGateCookieValue(secret, now);

  const wrongBasic = await evaluateStagingAccess({
    authHeader: basicHeader(user, "wrong_pass"),
    cookieValue: null,
    protectionEnabled: true,
    expectedUser: user,
    expectedPass: pass,
    stagingToken: token,
    nowMs: now,
  });
  assert.equal(wrongBasic.allowed, false);

  const tamperedCookie = await evaluateStagingAccess({
    authHeader: "Bearer valid.app.jwt",
    cookieValue: `${cookieVal.slice(0, -1)}${cookieVal.endsWith("0") ? "1" : "0"}`,
    protectionEnabled: true,
    expectedUser: user,
    expectedPass: pass,
    stagingToken: token,
    nowMs: now + 1000,
  });
  assert.equal(tamperedCookie.allowed, false);

  const expiredCookie = await evaluateStagingAccess({
    authHeader: "Bearer valid.app.jwt",
    cookieValue: cookieVal,
    protectionEnabled: true,
    expectedUser: user,
    expectedPass: pass,
    stagingToken: token,
    nowMs: now + STAGING_GATE_TTL_MS + 1,
  });
  assert.equal(expiredCookie.allowed, false);

  const rotatedSecret = await evaluateStagingAccess({
    authHeader: "Bearer valid.app.jwt",
    cookieValue: cookieVal,
    protectionEnabled: true,
    expectedUser: user,
    expectedPass: "rotated_pass_123456",
    stagingToken: token,
    nowMs: now + 1000,
  });
  assert.equal(rotatedSecret.allowed, false);

  const misconfigured = await evaluateStagingAccess({
    authHeader: basicHeader(user, pass),
    cookieValue: null,
    protectionEnabled: true,
    expectedUser: "",
    expectedPass: "",
    stagingToken: token,
  });
  assert.deepEqual(misconfigured, { allowed: false, setGateCookie: false, misconfigured: true });
});

test("staging gate preserves production-mode behavior when protection is disabled", async () => {
  const { evaluateStagingAccess } = await loadStagingGate();

  const prodDecision = await evaluateStagingAccess({
    authHeader: null,
    cookieValue: null,
    protectionEnabled: false,
    expectedUser: "",
    expectedPass: "",
    stagingToken: "",
  });
  assert.deepEqual(prodDecision, { allowed: true, setGateCookie: false, misconfigured: false });
});
