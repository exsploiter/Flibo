import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import type { User } from "@supabase/supabase-js";
import { authEnabled, getSupabase } from "./supabase";
import { resetStore } from "./store";

export type AuthStatus = "loading" | "signed-in" | "signed-out" | "disabled";

interface AuthState {
  status: AuthStatus;
  user: User | null;
  signInAsGuest: () => Promise<void>;
  signInWithGitHub: () => Promise<void>;
  signInWithEmail: (email: string) => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

function fail(error: { message: string } | null) {
  if (error) throw new Error(error.message);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>(authEnabled() ? "loading" : "disabled");
  const [user, setUser] = useState<User | null>(null);

  useEffect(() => {
    const sb = getSupabase();
    if (!sb) {
      setStatus("disabled");
      return;
    }
    let lastUserId: string | null | undefined;
    const apply = (u: User | null) => {
      if (lastUserId !== undefined && lastUserId !== (u?.id ?? null)) resetStore();
      lastUserId = u?.id ?? null;
      setUser(u);
      setStatus(u ? "signed-in" : "signed-out");
    };
    void sb.auth.getSession().then(({ data }) => apply(data.session?.user ?? null));
    const { data: sub } = sb.auth.onAuthStateChange((_event, session) =>
      apply(session?.user ?? null),
    );
    return () => sub.subscription.unsubscribe();
  }, []);

  const value = useMemo<AuthState>(
    () => ({
      status,
      user,
      async signInAsGuest() {
        const sb = getSupabase();
        if (sb) fail((await sb.auth.signInAnonymously()).error);
      },
      async signInWithGitHub() {
        const sb = getSupabase();
        if (sb) {
          fail(
            (
              await sb.auth.signInWithOAuth({
                provider: "github",
                options: { redirectTo: window.location.origin },
              })
            ).error,
          );
        }
      },
      async signInWithEmail(email: string) {
        const sb = getSupabase();
        if (sb) {
          fail(
            (
              await sb.auth.signInWithOtp({
                email,
                options: { emailRedirectTo: window.location.origin },
              })
            ).error,
          );
        }
      },
      async signOut() {
        const sb = getSupabase();
        if (sb) await sb.auth.signOut();
        resetStore();
      },
    }),
    [status, user],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}
