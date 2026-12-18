import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import {
  STAGING_GATE_COOKIE_NAME,
  STAGING_GATE_TTL_MS,
  createStagingGateCookieValue,
  deriveStagingGateSecret,
  evaluateStagingAccess,
} from "@/lib/stagingGate";

function unauthorizedResponse(isApiRoute: boolean): NextResponse {
  if (isApiRoute) {
    return NextResponse.json(
      { detail: "Authentication required for private staging." },
      {
        status: 401,
        headers: {
          "Cache-Control": "no-store",
          "X-Robots-Tag": "noindex, nofollow",
        },
      }
    );
  }
  return new NextResponse("Authentication required for private staging.", {
    status: 401,
    headers: {
      "WWW-Authenticate": 'Basic realm="Sentinel SOC Private Staging", charset="UTF-8"',
      "Cache-Control": "no-store",
      "X-Robots-Tag": "noindex, nofollow",
    },
  });
}

export async function middleware(request: NextRequest) {
  const protectionEnabled = process.env.STAGING_ACCESS_PROTECTION_ENABLED === "true";
  if (!protectionEnabled) {
    return NextResponse.next();
  }

  const expectedUser = process.env.STAGING_BASIC_AUTH_USER || "";
  const expectedPass = process.env.STAGING_BASIC_AUTH_PASSWORD || "";
  const stagingToken = process.env.STAGING_ACCESS_TOKEN || "";
  const isApiRoute = request.nextUrl.pathname.startsWith("/api/v1/");

  const decision = await evaluateStagingAccess({
    authHeader: request.headers.get("authorization"),
    cookieValue: request.cookies.get(STAGING_GATE_COOKIE_NAME)?.value,
    protectionEnabled,
    expectedUser,
    expectedPass,
    stagingToken,
  });

  if (decision.misconfigured) {
    return new NextResponse("Staging access protection is misconfigured.", {
      status: 503,
      headers: { "Cache-Control": "no-store" },
    });
  }

  if (!decision.allowed) {
    return unauthorizedResponse(isApiRoute);
  }

  const response = NextResponse.next();
  if (decision.setGateCookie) {
    const secret = deriveStagingGateSecret(expectedUser, expectedPass, stagingToken);
    const cookieVal = await createStagingGateCookieValue(secret);
    response.cookies.set({
      name: STAGING_GATE_COOKIE_NAME,
      value: cookieVal,
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      secure: request.nextUrl.protocol === "https:",
      maxAge: Math.floor(STAGING_GATE_TTL_MS / 1000),
    });
  }

  return response;
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico|icon.svg|icon.png|apple-icon.png).*)",
  ],
};
