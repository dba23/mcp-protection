import {
  AlertManager,
  AllowlistEngine,
  RateLimiter,
  scanForPromptInjection,
  scanToolDefinition,
} from "@mcp-shield/core";
import type { Policy, ThreatLevel } from "@mcp-shield/core";
import type { GatewayConfig } from "./config.js";
import { semanticScan } from "./semantic-classifier.js";
import { ThreatLog } from "./threat-log.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id: string | number | null;
  method: string;
  params?: unknown;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const LEVEL_ORDER: Record<ThreatLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function blockedResponse(
  id: string | number | null,
  message: string
): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32600,
      message: `[mcp-shield] Request blocked: ${message}`,
    },
  };
}

export class McpProxy {
  private readonly config: GatewayConfig;
  private readonly allowlist: AllowlistEngine;
  private readonly rateLimiter: RateLimiter;
  private readonly alertManager: AlertManager;
  private readonly threatLog: ThreatLog;
  private readonly blockLevel: ThreatLevel;

  constructor(config: GatewayConfig) {
    this.config = config;
    this.allowlist = new AllowlistEngine(config.policy);
    this.rateLimiter = new RateLimiter(config.policy);
    this.alertManager = new AlertManager(config.policy);
    this.threatLog = new ThreatLog();
    this.blockLevel = config.policy.blockOnThreatLevel ?? "high";
  }

  async handleRequest(
    request: JsonRpcRequest,
    clientId: string
  ): Promise<JsonRpcResponse> {
    const { id, method, params } = request;

    // Rate limit check
    if (!this.rateLimiter.allow(clientId)) {
      const threats = [{ level: "medium" as ThreatLevel, type: "rate-limit-exceeded", description: `Client "${clientId}" exceeded rate limit` }];
      await this.alertManager.raise(threats, { clientId, method });
      this.threatLog.record({ clientId, method, tool: "", threats, blocked: true, detector: "rate-limit" });
      return blockedResponse(id, "Rate limit exceeded");
    }

    if (!this.allowlist.isServerAllowed(this.config.target)) {
      return blockedResponse(id, "Target server is not in the allowlist");
    }

    // ---- tools/list interception ----
    if (method === "tools/list") {
      const upstream = await this.forwardToUpstream(request);
      if (upstream.result) {
        const result = upstream.result as { tools?: unknown[] };
        if (Array.isArray(result.tools)) {
          const safe: unknown[] = [];
          for (const tool of result.tools) {
            const t = tool as { name: string; description?: string };
            const scan = scanToolDefinition(t);
            if (scan.blocked) {
              await this.alertManager.raise(scan.threats, { method, tool: t.name, clientId });
              this.threatLog.record({ clientId, method, tool: t.name, threats: scan.threats, blocked: true, detector: "tool-scan" });
              continue;
            }
            safe.push(tool);
          }
          return { ...upstream, result: { ...result, tools: safe } };
        }
      }
      return upstream;
    }

    // ---- tools/call interception ----
    if (method === "tools/call") {
      const p = params as { name?: string; arguments?: unknown } | undefined;
      const toolName = p?.name ?? "";

      // Tool allowlist
      if (!this.allowlist.isToolAllowed(this.config.target, toolName)) {
        const threats = [{ level: "high" as ThreatLevel, type: "tool-not-allowed", description: `Tool "${toolName}" is not in the allowlist` }];
        await this.alertManager.raise(threats, { method, tool: toolName, clientId });
        this.threatLog.record({ clientId, method, tool: toolName, threats, blocked: true, detector: "allowlist" });
        return blockedResponse(id, `Tool "${toolName}" is not allowed`);
      }

      // Scan arguments for prompt injection
      const argsText = JSON.stringify(p?.arguments ?? "");
      const scanResult = scanForPromptInjection(argsText, this.config.policy.blockedPatterns);

      const maxThreatLevel = scanResult.threats.reduce(
        (acc, t) => LEVEL_ORDER[t.level] > LEVEL_ORDER[acc] ? t.level : acc,
        "none" as ThreatLevel
      );

      if (scanResult.threats.length > 0 && LEVEL_ORDER[maxThreatLevel] >= LEVEL_ORDER[this.blockLevel]) {
        await this.alertManager.raise(scanResult.threats, { method, tool: toolName, clientId, args: argsText.slice(0, 500) });
        this.threatLog.record({ clientId, method, tool: toolName, threats: scanResult.threats, blocked: true, detector: "regex", argsPreview: argsText });
        return blockedResponse(id, `Prompt injection detected in tool arguments for "${toolName}"`);
      } else if (scanResult.threats.length > 0) {
        await this.alertManager.raise(scanResult.threats, { method, tool: toolName, clientId });
        this.threatLog.record({ clientId, method, tool: toolName, threats: scanResult.threats, blocked: false, detector: "regex", argsPreview: argsText });
      } else if (this.config.policy.semanticClassification) {
        const semantic = await semanticScan(argsText);
        if (semantic.isInjection) {
          const threats = [{ level: "high" as ThreatLevel, type: "semantic-injection", description: semantic.reason }];
          await this.alertManager.raise(threats, { method, tool: toolName, clientId, args: argsText.slice(0, 500) });
          this.threatLog.record({ clientId, method, tool: toolName, threats, blocked: true, detector: "semantic", argsPreview: argsText });
          return blockedResponse(id, `Prompt injection detected (semantic) in tool arguments for "${toolName}": ${semantic.reason}`);
        }
      }

      // Forward to upstream and scan response
      const upstream = await this.forwardToUpstream(request);
      if (upstream.result) {
        const responseText = JSON.stringify(upstream.result);
        const responseScan = scanForPromptInjection(responseText);
        if (responseScan.threats.length > 0) {
          await this.alertManager.raise(responseScan.threats, { method, tool: toolName, clientId, direction: "response" });
          this.threatLog.record({ clientId, method, tool: toolName, threats: responseScan.threats, blocked: responseScan.blocked, detector: "regex" });
          if (responseScan.blocked) {
            return blockedResponse(id, `Malicious content detected in tool response from "${toolName}"`);
          }
        }
      }

      return upstream;
    }

    return this.forwardToUpstream(request);
  }

  get log(): ThreatLog {
    return this.threatLog;
  }

  private async forwardToUpstream(request: JsonRpcRequest): Promise<JsonRpcResponse> {
    const response = await fetch(this.config.target, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(request),
    });

    if (!response.ok) {
      return { jsonrpc: "2.0", id: request.id, error: { code: -32603, message: `Upstream error: HTTP ${response.status}` } };
    }

    return (await response.json()) as JsonRpcResponse;
  }

  dispose(): void {
    this.alertManager.dispose();
    this.threatLog.close();
  }
}
