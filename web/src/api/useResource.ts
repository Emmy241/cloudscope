import { useCallback, useEffect, useState } from "react";
import { api } from "./client";

export type Load<T> =
  { kind: "loading" } | { kind: "error"; error: unknown } | { kind: "ok"; data: T };

/** Fetches `path`. A result is tagged with the path it belongs to, so navigating to another
 * path shows "loading" (never the previous resource's data), while a reload of the same path
 * keeps showing current data until fresh data arrives. */
export function useResource<T>(path: `/api/${string}`) {
  const [result, setResult] = useState<{ path: string; value: Load<T> } | null>(null);
  const [version, setVersion] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    api
      .get<T>(path, controller.signal)
      .then((data) => setResult({ path, value: { kind: "ok", data } }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setResult({ path, value: { kind: "error", error } });
      });
    return () => controller.abort();
  }, [path, version]);
  const reload = useCallback(() => setVersion((v) => v + 1), []);
  const state: Load<T> = result?.path === path ? result.value : { kind: "loading" };
  return [state, reload] as const;
}
