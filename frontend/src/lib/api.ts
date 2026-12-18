export const API_BASE = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000/api/v1").replace(/\/+$/, "");

export interface ApiResponse<T = any> {
  data?: T;
  error?: string;
  status: number;
}

export interface ApiRequestOptions extends RequestInit {
  skipUnauthorizedEvent?: boolean;
}

const UNAUTHENTICATED_ENDPOINTS = [
  "/auth/login",
  "/auth/register",
  "/auth/token",
  "/auth/mfa/verify-login",
  "/auth/recovery/",
  "/public-demo",
];

function isUnauthenticatedEndpoint(endpoint: string): boolean {
  const normalized = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  return UNAUTHENTICATED_ENDPOINTS.some((prefix) => normalized.startsWith(prefix));
}

function dispatchUnauthorized(endpoint: string, detail: string) {
  if (typeof window !== "undefined") {
    window.dispatchEvent(
      new CustomEvent("sentinel:unauthorized", {
        detail: { endpoint, detail },
      })
    );
  }
}

export async function fetchApi<T = any>(
  endpoint: string,
  options: ApiRequestOptions = {},
  orgId?: string
): Promise<T> {
  const { skipUnauthorizedEvent, ...fetchOptions } = options;
  const unauthenticated = isUnauthenticatedEndpoint(endpoint);
  const token =
    !unauthenticated && typeof window !== "undefined"
      ? localStorage.getItem("sentinel_token")
      : null;
  const activeOrg =
    !unauthenticated
      ? orgId ||
        (typeof window !== "undefined" ? localStorage.getItem("sentinel_active_org") : null)
      : null;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "Cache-Control": "no-cache, no-store",
    Pragma: "no-cache",
    ...(fetchOptions.headers as Record<string, string>),
  };

  if (token && !headers["Authorization"]) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  if (activeOrg && !headers["X-Organization-Id"]) {
    headers["X-Organization-Id"] = activeOrg;
  }

  const url = `${API_BASE}${endpoint.startsWith("/") ? endpoint : `/${endpoint}`}`;

  const res = await fetch(url, {
    cache: "no-store",
    credentials: "same-origin",
    ...fetchOptions,
    headers,
  });

  if (!res.ok) {
    let errorDetail = `HTTP ${res.status}`;
    try {
      const errorJson = await res.json();
      errorDetail = errorJson.detail || errorJson.message || JSON.stringify(errorJson);
    } catch {
      errorDetail = await res.text();
    }
    if (res.status === 401 && !unauthenticated && !skipUnauthorizedEvent) {
      dispatchUnauthorized(endpoint, errorDetail);
    }
    const error = new Error(errorDetail);
    (error as any).status = res.status;
    (error as any).endpoint = endpoint;
    throw error;
  }

  return res.json();
}

export interface PaginatedResult<T = any> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  hasMore: boolean;
}

export async function fetchPaginatedApi<T = any>(
  endpoint: string,
  options: ApiRequestOptions = {},
  orgId?: string
): Promise<PaginatedResult<T>> {
  const { skipUnauthorizedEvent, ...fetchOptions } = options;
  const unauthenticated = isUnauthenticatedEndpoint(endpoint);
  const token =
    !unauthenticated && typeof window !== "undefined"
      ? localStorage.getItem("sentinel_token")
      : null;
  const activeOrg =
    !unauthenticated
      ? orgId ||
        (typeof window !== "undefined" ? localStorage.getItem("sentinel_active_org") : null)
      : null;

  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "Cache-Control": "no-cache, no-store",
    Pragma: "no-cache",
    ...(fetchOptions.headers as Record<string, string>),
  };
  if (token && !headers["Authorization"]) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (activeOrg && !headers["X-Organization-Id"]) {
    headers["X-Organization-Id"] = activeOrg;
  }

  const url = `${API_BASE}${endpoint.startsWith("/") ? endpoint : `/${endpoint}`}`;
  const res = await fetch(url, { cache: "no-store", ...fetchOptions, headers });

  if (!res.ok) {
    let errorDetail = `HTTP ${res.status}`;
    try {
      const errorJson = await res.json();
      errorDetail = errorJson.detail || errorJson.message || JSON.stringify(errorJson);
    } catch {
      errorDetail = await res.text();
    }
    if (res.status === 401 && !unauthenticated && !skipUnauthorizedEvent) {
      dispatchUnauthorized(endpoint, errorDetail);
    }
    const error = new Error(errorDetail);
    (error as any).status = res.status;
    (error as any).endpoint = endpoint;
    throw error;
  }

  const items: T[] = await res.json();
  const totalHeader = res.headers.get("X-Total-Count");
  const limitHeader = res.headers.get("X-Limit");
  const offsetHeader = res.headers.get("X-Offset");
  const hasMoreHeader = res.headers.get("X-Has-More");
  const total = totalHeader !== null ? parseInt(totalHeader, 10) : items.length;
  const limit = limitHeader !== null ? parseInt(limitHeader, 10) : 50;
  const offset = offsetHeader !== null ? parseInt(offsetHeader, 10) : 0;
  const hasMore = hasMoreHeader !== null ? hasMoreHeader === "true" : offset + items.length < total;
  return { items, total: Number.isNaN(total) ? items.length : total, limit, offset, hasMore };
}
