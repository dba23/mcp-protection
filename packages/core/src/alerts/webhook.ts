import { createHmac } from "crypto";
import type { Alert } from "../types.js";

const MAX_ATTEMPTS = 3;
const BASE_DELAY_MS = 500;

export async function dispatchWebhook(
  webhookUrl: string,
  alert: Alert,
  secret?: string
): Promise<void> {
  const body = JSON.stringify(alert);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "User-Agent": "mcp-shield/1.0",
  };

  if (secret) {
    const sig = createHmac("sha256", secret).update(body).digest("hex");
    headers["X-MCP-Shield-Signature"] = `sha256=${sig}`;
  }

  let lastError: Error | undefined;

  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      const res = await fetch(webhookUrl, {
        method: "POST",
        headers,
        body,
      });

      if (res.ok) return;

      lastError = new Error(
        `Webhook returned HTTP ${res.status}: ${res.statusText}`
      );
    } catch (err) {
      lastError = err instanceof Error ? err : new Error(String(err));
    }

    if (attempt < MAX_ATTEMPTS) {
      await sleep(BASE_DELAY_MS * 2 ** (attempt - 1));
    }
  }

  // Non-fatal: log and continue rather than crashing the proxy
  console.error(
    `[mcp-shield] Failed to deliver webhook after ${MAX_ATTEMPTS} attempts:`,
    lastError?.message
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
