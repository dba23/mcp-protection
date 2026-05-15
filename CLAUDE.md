# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
# Install all workspace dependencies
npm install

# Build all packages (core → gateway + sdk)
npm run build

# Type-check without emitting
npm run typecheck

# Build a single package
npm run build --workspace=packages/core
npm run build --workspace=packages/gateway
npm run build --workspace=packages/sdk

# Clean all dist/ folders
npm run clean

# Run the gateway (after build)
node packages/gateway/dist/server.js [config-path]
# or via bin alias after npm link:
mcp-shield-gateway [config-path]
```

There are no tests yet. TypeScript is the primary correctness tool — run `npm run typecheck` to verify.

## Architecture

Three npm workspace packages with a strict dependency order: **core ← gateway, sdk**.

### `@mcp-shield/core` (`packages/core`)
Pure detection + policy engine. No I/O, no network. Exports:

- **`scanForPromptInjection(text, customPatterns?)`** — runs regex rule sets (override patterns, fake system prompts, exfiltration URLs, Unicode tricks) against arbitrary text. Returns `ScanResult { threats, blocked }`. `blocked` is true when max threat level ≥ `high`.
- **`scanToolDefinition(tool)` / `scanToolsList(tools[])`** — checks tool `name`/`description`/`inputSchema.properties[*].description` for invisible chars, code execution patterns, injected system tokens, suspicious length/density ratios.
- **`AllowlistEngine`** — server URL + tool name allowlists. Per-server tool syntax: `"https://server::toolName"`. Stored as `Map<string, Set<string>>`.
- **`RateLimiter`** — token bucket per `clientId`, configurable via `policy.rateLimit.requestsPerMinute`. Unlimited when unset.
- **`AlertManager`** — deduplicates alerts by SHA-256 fingerprint of `{severity, type, tool}` within a 60 s window, logs to stderr, dispatches to webhook (HMAC-SHA256 signed).

### `@mcp-shield/gateway` (`packages/gateway`)
Standalone proxy binary. Intercepts JSON-RPC 2.0 traffic between MCP clients and a single upstream MCP server.

- **`McpProxy`** (`proxy.ts`) — intercepts `tools/list` (scans + filters poisoned tools from response) and `tools/call` (checks allowlist, scans arguments, scans upstream response). All other methods pass through.
- **`server.ts`** — entrypoint; selects transport:
  - **stdio** (default): reads newline-delimited JSON-RPC from stdin, writes to stdout. Intended for Claude Desktop.
  - **http**: listens on `httpPort` (default 3000), accepts `POST /`, exposes `GET /health`. Client ID taken from `x-client-id` header or remote IP.
- **`loadConfig`** (`config.ts`) — reads `mcp-shield.config.json` (path from argv[1] or CWD), then applies env var overrides.

### `@mcp-shield/sdk` (`packages/sdk`)
Embeddable middleware for MCP servers written with `@modelcontextprotocol/sdk`.

- **`McpShield`** / **`createMcpShield(policy)`** — wraps tool handlers via `shield.wrap(toolName, handler)`. Applies rate limiting → tool allowlist → input injection scan → handler call → output injection scan. Throws `McpShieldError` (carries `threats[]`) on block.
- **`validateTool(tool)`** — call before registering a tool to reject poisoned definitions.

## Config

`mcp-shield.config.json` shape (all fields optional):
```json
{
  "target": "http://localhost:3001",
  "transport": "stdio",
  "httpPort": 3000,
  "policy": {
    "allowedServers": ["http://localhost:3001"],
    "allowedTools": ["read_file", "http://localhost:3001::write_file"],
    "blockedPatterns": ["custom-regex"],
    "rateLimit": { "requestsPerMinute": 60 },
    "alertWebhook": "https://hooks.example.com/mcp",
    "webhookSecret": "...",
    "blockOnThreatLevel": "high"
  }
}
```

Env overrides: `MCPSHIELD_TARGET`, `MCPSHIELD_TRANSPORT`, `MCPSHIELD_PORT`, `MCPSHIELD_WEBHOOK`, `MCPSHIELD_WEBHOOK_SECRET`.

## TypeScript Notes

- All packages use `"module": "Node16"` — imports must use `.js` extensions even for `.ts` source files.
- `core/tsconfig.json` must have `"composite": true` because gateway and sdk use TypeScript project references (`"references": [{ "path": "../core" }]`).
- `tsconfig.base.json` at root defines shared compiler options; each package tsconfig extends it.
- `AllowlistEngine` uses `Map<string, Set<string>>` — not `Set<string> | null` (strict null checks enforced).
