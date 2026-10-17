import { useCallback, useEffect, useState } from "react";
import { errorMessage, get } from "./api";

interface State<T> {
  key: string | null;
  data?: T;
  error?: string;
}

export interface Query<T> {
  data: T | undefined;
  error: string | undefined;
  loading: boolean;
  reload: () => void;
}

/**
 * GET `path` and keep it fresh. Pass null to skip. Stale data from a previous path is never returned, requests are
 * aborted on unmount or path change, and refreshing pauses while the tab is hidden.
 */
export function useQuery<T>(path: string | null, refreshMs = 0): Query<T> {
  const [state, setState] = useState<State<T>>({ key: null });
  const [tick, setTick] = useState(0);

  useEffect(() => {
    if (!path) return;
    const ctl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;

    const run = async () => {
      if (typeof document !== "undefined" && document.hidden && state.key === path) {
        timer = setTimeout(run, refreshMs || 1000);
        return;
      }
      try {
        const data = await get<T>(path, { signal: ctl.signal });
        if (!ctl.signal.aborted) setState({ key: path, data });
      } catch (e) {
        if (ctl.signal.aborted) return;
        setState((s) => ({ key: path, data: s.key === path ? s.data : undefined, error: errorMessage(e) }));
      }
      if (refreshMs > 0 && !ctl.signal.aborted) timer = setTimeout(run, refreshMs);
    };
    void run();
    return () => {
      ctl.abort();
      if (timer) clearTimeout(timer);
    };
    // state.key is read only to decide whether to skip a background refresh; it must not restart the effect.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, refreshMs, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const current = state.key === path;
  const data = current ? state.data : undefined;
  const error = current ? state.error : undefined;
  return { data, error, loading: path !== null && data === undefined && error === undefined, reload };
}
