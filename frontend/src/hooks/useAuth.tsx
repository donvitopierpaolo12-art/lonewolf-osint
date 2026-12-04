import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { api, authTokens, readCsrfCookie } from "@/lib/api";
import type { AccessOut, MeOut } from "@/types/api";

type AuthStatus = "loading" | "authenticated" | "anonymous";

interface AuthContextValue {
  status: AuthStatus;
  user: MeOut | null;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  logoutAll: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [user, setUser] = useState<MeOut | null>(null);

  useEffect(() => {
    let cancelled = false;
    api<MeOut>("/auth/me")
      .then((me) => {
        if (cancelled) return;
        setUser(me);
        setStatus("authenticated");
      })
      .catch(() => {
        if (cancelled) return;
        setStatus("anonymous");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const login = useCallback(async (email: string, password: string) => {
    const access = await api<AccessOut>("/auth/login", {
      method: "POST",
      body: { email, password },
    });
    authTokens.access = access.access_token;
    const csrf = await api<{ csrf_token: string }>("/auth/csrf", {
      method: "POST",
    });
    authTokens.csrf = csrf.csrf_token ?? readCsrfCookie();
    const me = await api<MeOut>("/auth/me");
    setUser(me);
    setStatus("authenticated");
  }, []);

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } finally {
      authTokens.access = null;
      authTokens.csrf = null;
      setUser(null);
      setStatus("anonymous");
    }
  }, []);

  const logoutAll = useCallback(async () => {
    try {
      await api("/auth/logout-all", { method: "POST" });
    } finally {
      authTokens.access = null;
      authTokens.csrf = null;
      setUser(null);
      setStatus("anonymous");
    }
  }, []);

  const value = useMemo(
    () => ({ status, user, login, logout, logoutAll }),
    [status, user, login, logout, logoutAll],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
