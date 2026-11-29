import {
  createContext,
  use,
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  ApiError,
  setCsrfToken,
  setUnauthenticatedHandler,
  type SessionInfo,
  type User,
} from "../../api/client";

type AuthState =
  | { status: "loading" }
  | { status: "anonymous"; reason?: "expired" | "signed_out" }
  | { status: "authenticated"; user: User };

interface AuthContextValue {
  state: AuthState;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>({ status: "loading" });

  const adopt = useCallback((session: SessionInfo) => {
    setCsrfToken(session.csrf_token);
    setState({ status: "authenticated", user: session.user });
  }, []);

  useEffect(() => {
    setUnauthenticatedHandler(() => {
      setCsrfToken(null);
      setState({ status: "anonymous", reason: "expired" });
    });
    const controller = new AbortController();
    api
      .raw<SessionInfo>("GET", "/api/auth/session", undefined, {
        signal: controller.signal,
        skipAuthHandler: true,
      })
      .then(adopt)
      .catch(() => {
        if (!controller.signal.aborted) setState({ status: "anonymous" });
      });
    return () => {
      controller.abort();
      setUnauthenticatedHandler(null);
    };
  }, [adopt]);

  const login = useCallback(
    async (email: string, password: string) => {
      const session = await api.raw<SessionInfo>(
        "POST",
        "/api/auth/login",
        { email, password },
        { skipAuthHandler: true },
      );
      adopt(session);
    },
    [adopt],
  );

  const logout = useCallback(async () => {
    try {
      await api.post("/api/auth/logout");
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) throw err;
    } finally {
      setCsrfToken(null);
      setState({ status: "anonymous", reason: "signed_out" });
    }
  }, []);

  const value = useMemo(() => ({ state, login, logout }), [state, login, logout]);
  return <AuthContext value={value}>{children}</AuthContext>;
}

export function useAuth(): AuthContextValue {
  const ctx = use(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
