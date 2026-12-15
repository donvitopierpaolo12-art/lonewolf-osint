import type { ProblemDetail } from "@/types/api";

export class ApiError extends Error {
  status: number;
  type: string;
  detail: string;

  constructor(status: number, problem: ProblemDetail) {
    super(problem.detail ?? problem.title ?? `Request failed (${status})`);
    this.name = "ApiError";
    this.status = status;
    this.type = problem.type ?? "about:blank";
    this.detail = problem.detail ?? problem.title ?? "";
  }
}

const state: { access: string | null; csrf: string | null } = {
  access: null,
  csrf: null,
};

export const authTokens = {
  get access() {
    return state.access;
  },
  set access(value: string | null) {
    state.access = value;
  },
  get csrf() {
    return state.csrf;
  },
  set csrf(value: string | null) {
    state.csrf = value;
  },
};

async function parseProblem(response: Response): Promise<ProblemDetail> {
  try {
    return (await response.json()) as ProblemDetail;
  } catch {
    return {};
  }
}

async function refreshAccessToken(): Promise<boolean> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const csrf = state.csrf ?? readCsrfCookie();
  if (csrf) headers["X-CSRF-Token"] = csrf;
  const response = await fetch("/api/v1/auth/refresh", {
    method: "POST",
    credentials: "include",
    headers,
  });
  if (!response.ok) return false;
  const body = (await response.json()) as { access_token: string };
  state.access = body.access_token;
  const refreshedCsrf = readCsrfCookie();
  if (refreshedCsrf) state.csrf = refreshedCsrf;
  return true;
}

export async function api<T>(
  path: string,
  options: { method?: string; body?: unknown } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };
  if (state.access) headers.Authorization = `Bearer ${state.access}`;
  if (options.body !== undefined) headers["Content-Type"] = "application/json";
  if (state.csrf && method !== "GET") headers["X-CSRF-Token"] = state.csrf;

  let response = await fetch(`/api/v1${path}`, {
    method,
    credentials: "include",
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });

  if (response.status === 401 && path !== "/auth/refresh") {
    const refreshed = await refreshAccessToken();
    if (refreshed) {
      headers.Authorization = `Bearer ${state.access}`;
      response = await fetch(`/api/v1${path}`, {
        method,
        credentials: "include",
        headers,
        body:
          options.body === undefined ? undefined : JSON.stringify(options.body),
      });
    }
  }

  if (!response.ok) {
    throw new ApiError(response.status, await parseProblem(response));
  }
  return (await response.json()) as T;
}

export function readCsrfCookie(): string | null {
  const match = document.cookie
    .split("; ")
    .find((row) => row.startsWith("lw_csrf="));
  return match ? decodeURIComponent(match.split("=")[1]!) : null;
}
