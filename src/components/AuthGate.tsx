import { useState, type FormEvent, type ReactNode } from "react";
import { Github, Loader2, Mail, ShieldCheck, UserRound } from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/lib/auth";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * Renders children once the visitor has a session. In local mode (no Supabase
 * configured) it renders children straight away.
 */
export function AuthGate({ children }: { children: ReactNode }) {
  const { status } = useAuth();
  if (status === "disabled" || status === "signed-in") return <>{children}</>;
  if (status === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Loader2 className="size-6 animate-spin text-primary" aria-label="Loading" />
      </div>
    );
  }
  return <SignInScreen />;
}

function SignInScreen() {
  const { signInAsGuest, signInWithGitHub, signInWithEmail } = useAuth();
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState<null | "guest" | "github" | "email">(null);
  const [sent, setSent] = useState(false);

  async function run(kind: "guest" | "github" | "email", fn: () => Promise<void>) {
    setBusy(kind);
    try {
      await fn();
      if (kind === "email") setSent(true);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setBusy(null);
    }
  }

  function onEmail(e: FormEvent) {
    e.preventDefault();
    if (email.trim()) void run("email", () => signInWithEmail(email.trim()));
  }

  return (
    <div className="ambient-grid flex min-h-screen items-center justify-center px-4 py-12">
      <div className="w-full max-w-md">
        <div className="mb-8 flex items-center gap-3">
          <div className="glow-primary flex size-11 items-center justify-center rounded-2xl bg-primary text-xl leading-none select-none">
            <span role="img" aria-label="Joker">
              🃏
            </span>
          </div>
          <div>
            <div className="font-mono text-lg font-bold leading-none tracking-tight">FLIBO</div>
            <div className="mt-1 font-mono text-[10px] uppercase tracking-[0.2em] text-muted-foreground">
              attack surface recon
            </div>
          </div>
        </div>

        <section className="rounded-3xl border border-border/60 bg-card p-6 shadow-panel">
          <h1 className="text-xl font-bold tracking-tight">Map an attack surface in minutes</h1>
          <p className="mt-2 text-sm text-muted-foreground">
            Flibo runs real reconnaissance (ports, DNS, TLS, web content, CVEs) and turns the
            results into ranked attack paths. Sign in to start scanning.
          </p>

          <div className="mt-6 space-y-2.5">
            <Button
              variant="hero"
              size="lg"
              className="w-full rounded-2xl"
              disabled={!!busy}
              onClick={() => void run("guest", signInAsGuest)}
            >
              {busy === "guest" ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (
                <UserRound className="size-4" />
              )}
              Try it as a guest
            </Button>
            <Button
              variant="outline"
              size="lg"
              className="w-full rounded-2xl"
              disabled={!!busy}
              onClick={() => void run("github", signInWithGitHub)}
            >
              {busy === "github" ? (
                <Loader2 className="size-4 animate-spin" />
              ) : (
                <Github className="size-4" />
              )}
              Continue with GitHub
            </Button>
          </div>

          <div className="my-5 flex items-center gap-3 text-[11px] uppercase tracking-wider text-muted-foreground/70">
            <span className="h-px flex-1 bg-border" /> or email{" "}
            <span className="h-px flex-1 bg-border" />
          </div>

          {sent ? (
            <p className="rounded-2xl border border-border/50 bg-muted/40 px-4 py-3 text-sm">
              Check <span className="font-medium">{email}</span> for a sign-in link.
            </p>
          ) : (
            <form onSubmit={onEmail} className="flex gap-2">
              <label htmlFor="signin-email" className="sr-only">
                Email address
              </label>
              <Input
                id="signin-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="rounded-xl"
              />
              <Button type="submit" variant="outline" className="rounded-xl" disabled={!!busy}>
                {busy === "email" ? (
                  <Loader2 className="size-4 animate-spin" />
                ) : (
                  <Mail className="size-4" />
                )}
                Send link
              </Button>
            </form>
          )}
        </section>

        <p className="mt-5 flex gap-2 text-xs leading-relaxed text-muted-foreground">
          <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary" />
          Only scan systems you're authorized to test. The public demo is limited to hosts that
          invite scanning and to domains you prove you own with a DNS record.
        </p>
      </div>
    </div>
  );
}
