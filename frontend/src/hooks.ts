import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ApiError, get, type Params } from "./api";
import type { Meta, Origin, Role, User } from "./types";

export interface Loaded<T> {
  data: T | undefined;
  error: ApiError | undefined;
  loading: boolean;
  reload: () => void;
}

/** GET with cancellation. Old data stays visible while the same resource is loaded again. */
export function useApi<T>(path: string | null, params?: Params): Loaded<T> {
  const key = path === null ? null : JSON.stringify([path, params ?? {}]);
  const [state, setState] = useState<{ key: string | null; data?: T; error?: ApiError; loading: boolean }>({
    key: null,
    loading: path !== null,
  });
  const [turn, setTurn] = useState(0);
  const reload = useCallback(() => setTurn((n) => n + 1), []);
  useEffect(() => {
    if (key === null) return;
    const [target, query] = JSON.parse(key) as [string, Params];
    const abort = new AbortController();
    setState((old) => (old.key === key ? { ...old, loading: true } : { key, data: old.data, loading: true }));
    get<T>(target, query, abort.signal).then(
      (data) => {
        if (!abort.signal.aborted) setState({ key, data, loading: false });
      },
      (error: unknown) => {
        if (abort.signal.aborted) return;
        setState({ key, error: asApiError(error), loading: false });
      },
    );
    return () => abort.abort();
  }, [key, turn]);
  return { data: key === null ? undefined : state.data, error: state.error, loading: key !== null && state.loading, reload };
}

/** Loads the resource again as long as something is still going on there. */
export function usePolling(active: boolean, reload: () => void, seconds: number): void {
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(reload, seconds * 1000);
    return () => clearInterval(timer);
  }, [active, reload, seconds]);
}

export function asApiError(error: unknown): ApiError {
  return error instanceof ApiError ? error : new ApiError(String(error), 0, "client", "");
}

/** A button's action: busy flag, error for display, no double submission. */
export function useAction<A extends unknown[]>(action: (...args: A) => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ApiError>();
  const running = useRef(false);
  const latest = useRef(action);
  latest.current = action;
  const run = useCallback(async (...args: A) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    setError(undefined);
    try {
      await latest.current(...args);
    } catch (caught) {
      setError(asApiError(caught));
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, []);
  return { run, busy, error, clear: () => setError(undefined) };
}

/** A filter that lives in the address, so that lists can be linked and the back button works. */
export function useParam(name: string, fallback = ""): [string, (value: string) => void] {
  const [params, setParams] = useSearchParams();
  const set = useCallback(
    (value: string) =>
      setParams(
        (old) => {
          const next = new URLSearchParams(old);
          if (value === fallback) next.delete(name);
          else next.set(name, value);
          if (name !== "offset") next.delete("offset");
          return next;
        },
        { replace: true },
      ),
    [name, fallback, setParams],
  );
  return [params.get(name) ?? fallback, set];
}

export interface App {
  user: User;
  meta: Meta | undefined;
  origin: Origin;
  setOrigin: (origin: Origin) => void;
  notify: (text: string) => void;
}
export const AppContext = createContext<App | null>(null);

export function useApp(): App {
  const app = useContext(AppContext);
  if (!app) throw new Error("AppContext is missing");
  return app;
}

const ORDER: Role[] = ["viewer", "analyst", "admin"];
export function useRole(needed: Role): boolean {
  return ORDER.indexOf(useApp().user.role) >= ORDER.indexOf(needed);
}

export function useTitle(title: string): void {
  useEffect(() => {
    document.title = `${title} | Purple Team Validation`;
  }, [title]);
}
