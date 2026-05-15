import {
  AlertManager,
  AllowlistEngine,
  RateLimiter,
  scanForPromptInjection,
  scanToolDefinition,
} from "@mcp-shield/core";
import type { Policy, ThreatLevel } from "@mcp-shield/core";

const LEVEL_ORDER: Record<ThreatLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface ShieldContext {
  toolName: string;
  clientId?: string;
}

export interface ShieldedHandler<TInput, TOutput> {
  (input: TInput, context: ShieldContext): Promise<TOutput>;
}

export class McpShieldError extends Error {
  constructor(
    message: string,
    public readonly threats: import("@mcp-shield/core").ThreatResult[]
  ) {
    super(message);
    this.name = "McpShieldError";
  }
}

export class McpShield {
  private readonly policy: Policy;
  private readonly allowlist: AllowlistEngine;
  private readonly rateLimiter: RateLimiter;
  private readonly alertManager: AlertManager;
  private readonly blockLevel: ThreatLevel;

  constructor(policy: Policy = {}) {
    this.policy = policy;
    this.allowlist = new AllowlistEngine(policy);
    this.rateLimiter = new RateLimiter(policy);
    this.alertManager = new AlertManager(policy);
    this.blockLevel = policy.blockOnThreatLevel ?? "high";
  }

  /**
   * Wrap a tool handler with MCP Shield protection.
   *
   * @example
   * const shield = createMcpShield({ alertWebhook: "https://..." });
   * server.tool("read_file", schema, shield.wrap("read_file", async (args) => { ... }));
   */
  wrap<TInput extends Record<string, unknown>, TOutput>(
    toolName: string,
    handler: (input: TInput) => Promise<TOutput>
  ): (input: TInput) => Promise<TOutput> {
    return async (input: TInput): Promise<TOutput> => {
      const clientId = "sdk-client";

      // Rate limit
      if (!this.rateLimiter.allow(clientId)) {
        await this.alertManager.raise(
          [
            {
              level: "medium",
              type: "rate-limit-exceeded",
              description: `Rate limit exceeded for tool "${toolName}"`,
            },
          ],
          { tool: toolName, clientId }
        );
        throw new McpShieldError(`Rate limit exceeded for tool "${toolName}"`, []);
      }

      // Tool allowlist
      if (!this.allowlist.isToolAllowed("*", toolName)) {
        await this.alertManager.raise(
          [
            {
              level: "high",
              type: "tool-not-allowed",
              description: `Tool "${toolName}" is not in the allowlist`,
            },
          ],
          { tool: toolName, clientId }
        );
        throw new McpShieldError(
          `Tool "${toolName}" is not allowed by policy`,
          []
        );
      }

      // Scan input for prompt injection
      const inputText = JSON.stringify(input);
      const inputScan = scanForPromptInjection(
        inputText,
        this.policy.blockedPatterns
      );

      if (inputScan.threats.length > 0) {
        await this.alertManager.raise(inputScan.threats, {
          tool: toolName,
          direction: "input",
        });

        const maxLevel = inputScan.threats.reduce<ThreatLevel>(
          (acc, t) =>
            LEVEL_ORDER[t.level] > LEVEL_ORDER[acc] ? t.level : acc,
          "none"
        );

        if (LEVEL_ORDER[maxLevel] >= LEVEL_ORDER[this.blockLevel]) {
          throw new McpShieldError(
            `Prompt injection detected in input for tool "${toolName}"`,
            inputScan.threats
          );
        }
      }

      // Call the real handler
      const output = await handler(input);

      // Scan output
      const outputText = JSON.stringify(output);
      const outputScan = scanForPromptInjection(outputText);

      if (outputScan.threats.length > 0) {
        await this.alertManager.raise(outputScan.threats, {
          tool: toolName,
          direction: "output",
        });

        const maxLevel = outputScan.threats.reduce<ThreatLevel>(
          (acc, t) =>
            LEVEL_ORDER[t.level] > LEVEL_ORDER[acc] ? t.level : acc,
          "none"
        );

        if (LEVEL_ORDER[maxLevel] >= LEVEL_ORDER[this.blockLevel]) {
          throw new McpShieldError(
            `Malicious content detected in output from tool "${toolName}"`,
            outputScan.threats
          );
        }
      }

      return output;
    };
  }

  /**
   * Validate a tool definition before registering it.
   * Throws McpShieldError if the tool description appears poisoned.
   */
  validateTool(tool: { name: string; description?: string }): void {
    const scan = scanToolDefinition(tool);
    if (scan.blocked) {
      throw new McpShieldError(
        `Tool definition "${tool.name}" failed security scan`,
        scan.threats
      );
    }
  }

  dispose(): void {
    this.alertManager.dispose();
  }
}

/**
 * Factory function for quick setup.
 *
 * @example
 * const shield = createMcpShield({ alertWebhook: "https://hooks.example.com/mcp" });
 */
export function createMcpShield(policy: Policy = {}): McpShield {
  return new McpShield(policy);
}
