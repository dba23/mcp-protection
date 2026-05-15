import type { Policy } from "../types.js";

export class AllowlistEngine {
  private allowedServers: Set<string> | null;
  private allowedTools: Map<string, Set<string>>;

  constructor(policy: Policy) {
    this.allowedServers = policy.allowedServers
      ? new Set(policy.allowedServers.map(normalizeUrl))
      : null;

    // allowedTools can be bare tool names (global) or "serverUrl::toolName" (per-server)
    this.allowedTools = new Map();
    if (policy.allowedTools) {
      const globalAllowed = new Set<string>();
      for (const entry of policy.allowedTools) {
        if (entry.includes("::")) {
          const [server, tool] = entry.split("::", 2);
          const key = normalizeUrl(server);
          if (!this.allowedTools.has(key)) {
            this.allowedTools.set(key, new Set());
          }
          (this.allowedTools.get(key) as Set<string>).add(tool);
        } else {
          globalAllowed.add(entry);
        }
      }
      if (globalAllowed.size > 0) {
        this.allowedTools.set("*", globalAllowed);
      }
    }
  }

  isServerAllowed(serverUrl: string): boolean {
    if (this.allowedServers === null) return true; // no restriction
    return this.allowedServers.has(normalizeUrl(serverUrl));
  }

  isToolAllowed(serverUrl: string, toolName: string): boolean {
    // If no tool allowlist configured, allow everything
    if (this.allowedTools.size === 0) return true;

    const serverKey = normalizeUrl(serverUrl);
    const perServer = this.allowedTools.get(serverKey);
    if (perServer !== undefined) {
      return perServer.has(toolName);
    }

    const global = this.allowedTools.get("*");
    if (global !== undefined) {
      return global.has(toolName);
    }

    // Allowlist defined but no matching entry — deny
    return false;
  }
}

function normalizeUrl(url: string): string {
  try {
    const parsed = new URL(url);
    // Remove trailing slash for consistent comparison
    return parsed.origin + parsed.pathname.replace(/\/+$/, "");
  } catch {
    return url.trim().toLowerCase();
  }
}
