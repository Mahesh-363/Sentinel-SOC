import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";

function constantTimeEqual(a: string, b: string): boolean {
  const maxLen = Math.max(a.length, b.length);
  let mismatch = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    const ca = i < a.length ? a.charCodeAt(i) : 0;
    const cb = i < b.length ? b.charCodeAt(i) : 0;
    mismatch |= ca ^ cb;
  }
  return mismatch === 0;
}

function unauthorizedResponse(): NextResponse {
  return new NextResponse("Authentication required for private staging.", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Sentinel SOC Private Staging", charset="UTF-8"',
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

export function middleware(request: NextRequest) {
  if (process.env.STAGING_ACCESS_PROTECTION_ENABLED !== "true") {
    return NextResponse.next();
  }

  const expectedUser = process.env.STAGING_BASIC_AUTH_USER || "";
  const expectedPass = process.env.STAGING_BASIC_AUTH_PASSWORD || "";
  if (!expectedUser || !expectedPass) {
    return new NextResponse("Staging access protection is misconfigured.", {
      status: 503,
      headers: { "Cache-Control": "no-store" },
    });
  }

  const authHeader = request.headers.get("authorization") || "";
  if (!authHeader.startsWith("Basic ")) {
    return unauthorizedResponse();
  }

  try {
    const decoded = atob(authHeader.slice(6).trim());
    const separator = decoded.indexOf(":");
    if (separator === -1) {
      return unauthorizedResponse();
    }
    const user = decoded.slice(0, separator);
    const pass = decoded.slice(separator + 1);
    if (!constantTimeEqual(user, expectedUser) || !constantTimeEqual(pass, expectedPass)) {
      return unauthorizedResponse();
    }
  } catch {
    return unauthorizedResponse();
  }

  return NextResponse.next();
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|icon.svg|icon.png|apple-icon.png).*)",
  ],
};
