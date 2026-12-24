/** The only place that talks to the server. */

import type { Job } from "./types";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
    readonly requestId: string,
  ) {
    super(message);
  }
}

let csrf = "";
let onSignedOut: () => void = () => {};

export function setCsrf(token: string): void {
  csrf = token;
}

/** Called when a request finds that the session is over. */
export function setSignedOutHandler(handler: () => void): void {
  onSignedOut = handler;
}

export type Params = Record<string, string | number | boolean | null | undefined>;

export function url(path: string, params: Params = {}): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== "" && value !== null && value !== undefined) query.set(key, String(value));
  }
  const text = query.toString();
  return `/api/v1${path}${text ? `?${text}` : ""}`;
}

async function request<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = {};
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
      credentials: "same-origin",
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError("The server cannot be reached. Check that it is running, then try again.", 0, "offline", "");
  }
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new ApiError(`The server sent an unreadable answer (HTTP ${response.status}).`, response.status, "bad_answer", "");
  }
  if (!response.ok) {
    const error = (data as { error?: { code: string; message: string; request_id: string } }).error;
    if (response.status === 401 && error?.code === "unauthenticated") onSignedOut();
    throw new ApiError(error?.message ?? `HTTP ${response.status}`, response.status, error?.code ?? "", error?.request_id ?? "");
  }
  return data as T;
}

export const get = <T>(path: string, params?: Params, signal?: AbortSignal) =>
  request<T>("GET", url(path, params), undefined, signal);
export const post = <T>(path: string, body: unknown = {}) => request<T>("POST", url(path), body);
export const patch = <T>(path: string, body: unknown) => request<T>("PATCH", url(path), body);

export const isOpen = (job: Job | null | undefined): boolean => job?.state === "queued" || job?.state === "running";

/** Waits for work that the server does in the background, asking less and less often. A failed job is an error. */
export async function finished(job: Job | null): Promise<Job | null> {
  let current = job;
  for (let pause = 250; current && isOpen(current); pause = Math.min(pause * 1.5, 5000)) {
    await new Promise((resolve) => setTimeout(resolve, pause));
    current = await get<Job>(`/jobs/${current.id}`);
  }
  if (current?.state === "failed") throw new ApiError(current.error, 0, "job_failed", "");
  return current;
}
