#!/usr/bin/env node
import { createServer } from "http";
import { createInterface } from "readline";
import { loadConfig } from "./config.js";
import { McpProxy } from "./proxy.js";

interface JsonRpcMessage {
  jsonrpc: "2.0";
  id: string | number | null;
  method: string;
  params?: unknown;
}

const config = loadConfig(process.argv[2]);
const proxy = new McpProxy(config);

if (config.transport === "http") {
  startHttpServer();
} else {
  startStdioServer();
}

// ── HTTP / SSE Transport ────────────────────────────────────────────────────

function startHttpServer(): void {
  const port = config.httpPort;

  const server = createServer(async (req, res) => {
    if (req.method === "POST" && req.url === "/") {
      let body = "";
      req.on("data", (chunk: Buffer) => {
        body += chunk.toString();
      });
      req.on("end", async () => {
        try {
          const message = JSON.parse(body) as JsonRpcMessage;
          const clientId =
            (req.headers["x-client-id"] as string | undefined) ??
            req.socket.remoteAddress ??
            "unknown";
          const response = await proxy.handleRequest(message, clientId);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(response));
        } catch {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: null,
              error: { code: -32700, message: "Parse error" },
            })
          );
        }
      });
      return;
    }

    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ status: "ok", target: config.target }));
      return;
    }

    // Threat log query — GET /threats?limit=50&blocked=true&tool=echo&since=2024-01-01T00:00:00Z
    if (req.method === "GET" && req.url?.startsWith("/threats")) {
      const url = new URL(req.url, `http://localhost`);
      const qs = url.searchParams;
      const opts = {
        limit: qs.has("limit") ? parseInt(qs.get("limit")!) : 100,
        blocked: qs.has("blocked") ? qs.get("blocked") === "true" : undefined,
        tool: qs.get("tool") ?? undefined,
        since: qs.get("since") ?? undefined,
      };
      const entries = proxy.log.query(opts);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ count: entries.length, threats: entries }));
      return;
    }

    // Threat stats — GET /stats
    if (req.method === "GET" && req.url === "/stats") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(proxy.log.stats()));
      return;
    }

    res.writeHead(404);
    res.end();
  });

  server.listen(port, () => {
    console.error(`[mcp-shield] Gateway listening on http://localhost:${port}`);
    console.error(`[mcp-shield] Proxying to: ${config.target}`);
  });

  process.on("SIGTERM", () => {
    server.close();
    proxy.dispose();
    process.exit(0);
  });
}

// ── Stdio Transport (for Claude Desktop) ───────────────────────────────────

function startStdioServer(): void {
  console.error("[mcp-shield] Gateway started (stdio transport)");
  console.error(`[mcp-shield] Proxying to: ${config.target}`);

  const rl = createInterface({ input: process.stdin });

  rl.on("line", async (line) => {
    if (!line.trim()) return;
    let message: JsonRpcMessage;
    try {
      message = JSON.parse(line) as JsonRpcMessage;
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        }) + "\n"
      );
      return;
    }

    const clientId = "stdio-client";
    const response = await proxy.handleRequest(message, clientId);
    process.stdout.write(JSON.stringify(response) + "\n");
  });

  rl.on("close", () => {
    proxy.dispose();
    process.exit(0);
  });
}
