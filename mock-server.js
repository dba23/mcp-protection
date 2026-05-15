const http = require("http");
http
  .createServer((req, res) => {
    let body = "";
    req.on("data", (d) => (body += d));
    req.on("end", () => {
      const msg = JSON.parse(body);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: msg.id,
          result: { tools: [{ name: "echo", description: "Echoes input" }] },
        })
      );
    });
  })
  .listen(3001, () => console.log("mock upstream on :3001"));
