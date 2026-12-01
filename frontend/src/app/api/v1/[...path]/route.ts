import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ALLOWED_API_PREFIXES = new Set([
  "admin",
  "ai-analyst",
  "ai-helpdesk",
  "assets",
  "auth",
  "aws",
  "dashboard",
  "demo-mode",
  "detections",
  "events",
  "incidents",
  "ip-intelligence",
  "network",
  "notifications",
  "organizations",
  "posture",
  "privacy",
  "public-demo",
  "reports",
  "response",
  "secrets",
  "sensors",
  "simulation",
  "vulnerabilities",
]);

const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._-]+$/;

const FORWARDED_REQUEST_HEADERS = [
  "authorization",
  "content-type",
  "x-organization-id",
  "accept",
  "accept-language",
  "cache-control",
  "pragma",
];

const FORWARDED_RESPONSE_HEADERS = [
  "content-type",
  "x-total-count",
  "x-limit",
  "x-offset",
  "x-has-more",
  "retry-after",
];

function parseAllowedBackendBase(rawBase: string): URL | null {
  if (!rawBase) return null;
  try {
    const parsed = new URL(rawBase.replace(/\/+$/, ""));
    const isLocal = parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
      return null;
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      return null;
    }
    if (!parsed.pathname.endsWith("/api/v1")) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function proxyToBackend(
  request: NextRequest,
  context: { params: Promise<{ path: string[] }> }
): Promise<NextResponse> {
  const backendBase = (process.env.STAGING_BACKEND_URL || "").trim();
  const stagingToken = (process.env.STAGING_ACCESS_TOKEN || "").trim();
  const protectionEnabled = process.env.STAGING_ACCESS_PROTECTION_ENABLED === "true";

  const parsedBase = parseAllowedBackendBase(backendBase);
  if (!parsedBase || (protectionEnabled && !stagingToken)) {
    return NextResponse.json(
      { detail: "Staging backend proxy is not configured." },
      { status: 503, headers: { "Cache-Control": "no-store" } }
    );
  }

  const { path } = await context.params;
  const segments = path || [];
  if (segments.length === 0) {
    return NextResponse.json(
      { detail: "Invalid API path." },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !SAFE_SEGMENT_RE.test(seg)) {
      return NextResponse.json(
        { detail: "Invalid API path segment." },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }
  }

  if (!ALLOWED_API_PREFIXES.has(segments[0])) {
    return NextResponse.json(
      { detail: "API path is not permitted." },
      { status: 403, headers: { "Cache-Control": "no-store" } }
    );
  }

  const joinedPath = segments.join("/");
  const baseWithSlash = `${parsedBase.origin}${parsedBase.pathname}/`;
  const targetUrl = new URL(joinedPath, baseWithSlash);
  targetUrl.search = request.nextUrl.search || "";

  if (
    targetUrl.origin !== parsedBase.origin ||
    !targetUrl.pathname.startsWith(`${parsedBase.pathname}/`)
  ) {
    return NextResponse.json(
      { detail: "Blocked invalid upstream target." },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  const upstreamHeaders = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const val = request.headers.get(name);
    if (val) {
      upstreamHeaders.set(name, val);
    }
  }
  if (stagingToken) {
    upstreamHeaders.set("X-Staging-Access-Key", stagingToken);
  }

  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  const body = hasBody ? await request.arrayBuffer() : undefined;

  try {
    const upstreamRes = await fetch(targetUrl.toString(), {
      method: request.method,
      headers: upstreamHeaders,
      body,
      cache: "no-store",
      redirect: "manual",
    });

    const responseHeaders = new Headers({ "Cache-Control": "no-store" });
    for (const name of FORWARDED_RESPONSE_HEADERS) {
      const val = upstreamRes.headers.get(name);
      if (val) {
        responseHeaders.set(name, val);
      }
    }

    const resBody = await upstreamRes.arrayBuffer();
    return new NextResponse(resBody, {
      status: upstreamRes.status,
      headers: responseHeaders,
    });
  } catch {
    return NextResponse.json(
      { detail: "Upstream backend unavailable." },
      { status: 502, headers: { "Cache-Control": "no-store" } }
    );
  }
}

export const GET = proxyToBackend;
export const POST = proxyToBackend;
export const PUT = proxyToBackend;
export const PATCH = proxyToBackend;
export const DELETE = proxyToBackend;
export const OPTIONS = proxyToBackend;
