import { appendFileSync, existsSync, readFileSync } from "fs";
import { randomUUID } from "crypto";
import type { ThreatResult } from "@mcp-shield/core";

export interface ThreatEntry {
  id: string;
  timestamp: string;
  clientId: string;
  method: string;
  tool: string;
  threatType: string;
  threatLevel: string;
  description: string;
  blocked: boolean;
  detector: "regex" | "semantic" | "tool-scan" | "rate-limit" | "allowlist";
  argsPreview: string | null;
}

export interface LogRecord {
  clientId: string;
  method: string;
  tool: string;
  threats: ThreatResult[];
  blocked: boolean;
  detector: ThreatEntry["detector"];
  argsPreview?: string;
}

export interface QueryOptions {
  limit?: number;
  blocked?: boolean;
  tool?: string;
  since?: string; // ISO timestamp
}

export class ThreatLog {
  private readonly path: string;

  constructor(logPath = "./mcp-shield-threats.ndjson") {
    this.path = logPath;
    console.error(`[mcp-shield] Threat log: ${logPath}`);
  }

  record(entry: LogRecord): void {
    if (entry.threats.length === 0) return;
    const top = entry.threats.reduce((a, b) =>
      levelOrder(b.level) > levelOrder(a.level) ? b : a
    );
    const row: ThreatEntry = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      clientId: entry.clientId,
      method: entry.method,
      tool: entry.tool,
      threatType: top.type,
      threatLevel: top.level,
      description: top.description,
      blocked: entry.blocked,
      detector: entry.detector,
      argsPreview: entry.argsPreview?.slice(0, 500) ?? null,
    };
    appendFileSync(this.path, JSON.stringify(row) + "\n", "utf-8");
  }

  query(opts: QueryOptions = {}): ThreatEntry[] {
    const { limit = 100, blocked, tool, since } = opts;
    const all = this.readAll();
    return all
      .filter((e) => {
        if (blocked !== undefined && e.blocked !== blocked) return false;
        if (tool && e.tool !== tool) return false;
        if (since && e.timestamp < since) return false;
        return true;
      })
      .slice(-limit)
      .reverse();
  }

  stats(): { total: number; blocked: number; lastHour: number } {
    const all = this.readAll();
    const hourAgo = new Date(Date.now() - 3_600_000).toISOString();
    return {
      total: all.length,
      blocked: all.filter((e) => e.blocked).length,
      lastHour: all.filter((e) => e.timestamp >= hourAgo).length,
    };
  }

  private readAll(): ThreatEntry[] {
    if (!existsSync(this.path)) return [];
    return readFileSync(this.path, "utf-8")
      .split("\n")
      .filter(Boolean)
      .map((line) => {
        try { return JSON.parse(line) as ThreatEntry; }
        catch { return null; }
      })
      .filter((e): e is ThreatEntry => e !== null);
  }

  close(): void { /* no-op for file-based log */ }
}

const LEVELS: Record<string, number> = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
function levelOrder(l: string): number { return LEVELS[l] ?? 0; }
