import { loadEnv, type Plugin } from "vite";
import { handleNodeApi } from "./api";

export function fliboApiPlugin(): Plugin {
  return {
    name: "flibo-api-plugin",
    configureServer(server) {
      // Vite only exposes .env to client code; the dev API reads process.env,
      // so copy server-side variables (SUPABASE_*, FLIBO_*) across. Real env wins.
      const fileEnv = loadEnv(server.config.mode, server.config.root, "");
      for (const [k, v] of Object.entries(fileEnv)) {
        if (process.env[k] === undefined) process.env[k] = v;
      }

      // Scheduler for monitors while the dev server runs (Vercel uses /api/internal/cron).
      const tick = () => {
        const addr = server.httpServer?.address();
        const port = addr && typeof addr === "object" ? addr.port : 3000;
        void import("./monitors")
          .then((m) => m.runDueMonitors(`http://localhost:${port}`))
          .then((r) => {
            if (r.launched || r.failed) console.log(`[monitors] launched ${r.launched}, failed ${r.failed}`);
          })
          .catch((err) => console.error("[monitors] tick failed:", err));
      };
      const first = setTimeout(tick, 5_000);
      const timer = setInterval(tick, 60_000);
      first.unref();
      timer.unref();
      server.httpServer?.on("close", () => {
        clearTimeout(first);
        clearInterval(timer);
      });

      server.middlewares.use((req, res, next) => {
        if (req.url && (req.url.startsWith("/api/") || req.url === "/api")) {
          handleNodeApi(req, res);
        } else {
          next();
        }
      });
    },
  };
}
