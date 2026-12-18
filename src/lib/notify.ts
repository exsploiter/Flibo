import { toast } from "sonner";

/** Run a server action and surface any failure as a toast instead of an unhandled rejection. */
export function attempt(p: Promise<unknown>, title = "Action failed"): void {
  p.catch((err: unknown) => {
    toast.error(title, { description: err instanceof Error ? err.message : String(err) });
  });
}
