import type { ApiErrorBody, AuthPayload } from "./types";

const API_BASE = (process.env.NEXT_PUBLIC_API_URL || "/api/v1").replace(/\/$/, "");

// Access token lives strictly in JS memory (never localStorage or sessionStorage).
let memoryAccessToken: string | null = null;
let memoryOrgId: string | null = null;
let refreshInFlight: Promise<AuthPayload | null> | null = null;
let onAuthCleared: (() => void) | null = null;

export function setAccessToken(token: string | null) {
  memoryAccessToken = token;
}

export function getAccessToken(): string | null {
  return memoryAccessToken;
}

export function setActiveOrgId(orgId: string | null) {
  memoryOrgId = orgId;
}

export function getActiveOrgId(): string | null {
  return memoryOrgId;
}

export function registerAuthClearedHandler(fn: (() => void) | null) {
  onAuthCleared = fn;
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function parseError(response: Response): Promise<ApiClientError> {
  try {
    const body = (await response.json()) as Partial<ApiErrorBody>;
    if (body?.error?.code && body?.error?.message) {
      return new ApiClientError(response.status, body.error.code, body.error.message, body.error.details);
    }
  } catch {
    // Non-JSON error response
  }
  return new ApiClientError(response.status, "http_error", response.statusText || "Request failed");
}

export async function refreshSession(): Promise<AuthPayload | null> {
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        const res = await fetch(`${API_BASE}/auth/refresh`, {
          method: "POST",
          credentials: "include",
          headers: { Accept: "application/json" },
        });
        if (!res.ok) {
          setAccessToken(null);
          return null;
        }
        const payload = (await res.json()) as AuthPayload;
        setAccessToken(payload.access_token);
        return payload;
      } catch {
        setAccessToken(null);
        return null;
      } finally {
        refreshInFlight = null;
      }
    })();
  }
  return refreshInFlight;
}

export interface RequestOptions extends Omit<RequestInit, "body"> {
  body?: unknown;
  orgScoped?: boolean;
  skipAuth?: boolean;
  skipRefresh?: boolean;
}

async function rawFetch(path: string, options: RequestOptions = {}): Promise<Response> {
  const { body, orgScoped = true, skipAuth = false, headers: customHeaders, ...rest } = options;
  const headers = new Headers(customHeaders);
  headers.set("Accept", headers.get("Accept") || "application/json");

  if (!skipAuth && memoryAccessToken) {
    headers.set("Authorization", `Bearer ${memoryAccessToken}`);
  }
  if (orgScoped && memoryOrgId && !headers.has("X-Organization-Id")) {
    headers.set("X-Organization-Id", memoryOrgId);
  }

  let encodedBody: BodyInit | undefined;
  if (body instanceof FormData) {
    encodedBody = body;
  } else if (body !== undefined) {
    headers.set("Content-Type", "application/json");
    encodedBody = JSON.stringify(body);
  }

  return fetch(`${API_BASE}${path.startsWith("/") ? path : `/${path}`}`, {
    ...rest,
    headers,
    body: encodedBody,
    credentials: "include",
    cache: "no-store",
  });
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  let response = await rawFetch(path, options);

  if (response.status === 401 && !options.skipAuth && !options.skipRefresh) {
    const refreshed = await refreshSession();
    if (refreshed) {
      response = await rawFetch(path, options);
    } else {
      onAuthCleared?.();
    }
  }

  if (!response.ok) {
    throw await parseError(response);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

export async function apiDownloadBlob(
  path: string,
  options: Omit<RequestOptions, "body"> = {},
): Promise<{ blob: Blob; filename: string | null; sha256: string | null }> {
  let response = await rawFetch(path, { ...options, headers: { Accept: "*/*", ...options.headers } });
  if (response.status === 401 && !options.skipAuth && !options.skipRefresh) {
    const refreshed = await refreshSession();
    if (refreshed) {
      response = await rawFetch(path, { ...options, headers: { Accept: "*/*", ...options.headers } });
    } else {
      onAuthCleared?.();
    }
  }
  if (!response.ok) {
    throw await parseError(response);
  }
  const disposition = response.headers.get("Content-Disposition") || "";
  const match = disposition.match(/filename="?([^"]+)"?/i);
  const sha256 = response.headers.get("X-Report-SHA256");
  return {
    blob: await response.blob(),
    filename: match ? match[1] : null,
    sha256,
  };
}
