import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, errorMessage, get, post, setCsrf, setUnauthenticatedHandler } from "./api";
import type { Me, Role } from "./types";

type Status = "loading" | "anonymous" | "authenticated";

interface SessionValue {
  status: Status;
  me: Me | null;
  /** Set when /v1/me failed for a reason other than being signed out (server down, etc.). */
  problem: string | null;
  refresh: () => Promise<void>;
  /** Called with the csrf_token returned by login, register and other session-rotating responses. */
  adopt: (csrf: string) => Promise<void>;
  logout: () => Promise<void>;
  can: (min: Role) => boolean;
}

const rank: Record<Role, number> = { viewer: 0, member: 1, admin: 2, owner: 3 };

const Ctx = createContext<SessionValue | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<Status>("loading");
  const [me, setMe] = useState<Me | null>(null);
  const [problem, setProblem] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const m = await get<Me>("/v1/me", { quiet: true });
      setCsrf(m.csrf_token);
      setMe(m);
      setProblem(null);
      setStatus("authenticated");
    } catch (e) {
      setCsrf("");
      setMe(null);
      if (e instanceof ApiError && e.status === 401) {
        setProblem(null);
        setStatus("anonymous");
      } else {
        setProblem(errorMessage(e));
        setStatus("anonymous");
      }
    }
  }, []);

  useEffect(() => {
    setUnauthenticatedHandler(() => {
      setCsrf("");
      setMe(null);
      setStatus("anonymous");
    });
    // Initial load: fetching on mount is the intended use of an effect; state is set after the request resolves.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void refresh();
    return () => setUnauthenticatedHandler(null);
  }, [refresh]);

  const adopt = useCallback(
    async (csrf: string) => {
      setCsrf(csrf);
      await refresh();
    },
    [refresh],
  );

  const logout = useCallback(async () => {
    try {
      await post("/v1/auth/logout", {}, { quiet: true });
    } catch {
      // Even if the server is unreachable we drop local state; the cookie expires on its own.
    }
    setCsrf("");
    setMe(null);
    setStatus("anonymous");
  }, []);

  const value = useMemo<SessionValue>(
    () => ({ status, me, problem, refresh, adopt, logout, can: (min) => !!me && rank[me.role] >= rank[min] }),
    [status, me, problem, refresh, adopt, logout],
  );
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession must be used inside SessionProvider");
  return v;
}
