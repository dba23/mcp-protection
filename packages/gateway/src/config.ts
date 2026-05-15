import { readFileSync, existsSync } from "fs";
import { resolve } from "path";
import type { Policy } from "@mcp-shield/core";

export interface GatewayConfig {
  target: string;
  policy: Policy;
  transport: "stdio" | "http";
  httpPort: number;
}

const DEFAULT_CONFIG: GatewayConfig = {
  target: "http://localhost:3001",
  policy: {},
  transport: "stdio",
  httpPort: 3000,
};

function loadConfigFile(path: string): Partial<GatewayConfig> {
  if (!existsSync(path)) return {};
  const raw = readFileSync(path, "utf-8");
  return JSON.parse(raw) as Partial<GatewayConfig>;
}

export function loadConfig(configPath?: string): GatewayConfig {
  const filePath = configPath ?? resolve(process.cwd(), "mcp-shield.config.json");
  const fileConfig = loadConfigFile(filePath);

  // Environment variable overrides
  const envTarget = process.env["MCPSHIELD_TARGET"];
  const envWebhook = process.env["MCPSHIELD_WEBHOOK"];
  const envWebhookSecret = process.env["MCPSHIELD_WEBHOOK_SECRET"];
  const envTransport = process.env["MCPSHIELD_TRANSPORT"] as
    | "stdio"
    | "http"
    | undefined;
  const envPort = process.env["MCPSHIELD_PORT"]
    ? parseInt(process.env["MCPSHIELD_PORT"], 10)
    : undefined;

  const policy: Policy = {
    ...DEFAULT_CONFIG.policy,
    ...fileConfig.policy,
    ...(envWebhook ? { alertWebhook: envWebhook } : {}),
    ...(envWebhookSecret ? { webhookSecret: envWebhookSecret } : {}),
  };

  return {
    target: envTarget ?? fileConfig.target ?? DEFAULT_CONFIG.target,
    policy,
    transport: envTransport ?? fileConfig.transport ?? DEFAULT_CONFIG.transport,
    httpPort: envPort ?? fileConfig.httpPort ?? DEFAULT_CONFIG.httpPort,
  };
}
