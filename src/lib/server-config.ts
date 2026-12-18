import { useEffect, useState } from "react";
import { api, type ServerConfig } from "./api";

let cached: ServerConfig | null = null;
let pending: Promise<ServerConfig> | null = null;

function load(): Promise<ServerConfig> {
  if (cached) return Promise.resolve(cached);
  pending ??= api
    .getConfig()
    .then((c) => (cached = c))
    .finally(() => (pending = null));
  return pending;
}

/** Server mode, demo targets and limits (null until loaded). */
export function useServerConfig(): ServerConfig | null {
  const [config, setConfig] = useState<ServerConfig | null>(cached);
  useEffect(() => {
    if (!config)
      void load()
        .then(setConfig)
        .catch(() => {});
  }, [config]);
  return config;
}
