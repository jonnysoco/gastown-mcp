import express from "express";
import cors from "cors";
import { randomUUID } from "node:crypto";

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { isInitializeRequest } from "@modelcontextprotocol/sdk/types.js";

const app = express();


function requireAuth(req, res, next) {
  const expected = process.env.MCP_AUTH_TOKEN;
  if (!expected) return next();

  const auth = req.headers.authorization || "";
  const bearerOk = auth === `Bearer ${expected}`;

  const queryOk = req.query?.token === expected;

  if (bearerOk || queryOk) return next();
  return res.status(401).send("Unauthorized");
}

// Keep JSON parsing simple for JSON-RPC payloads
app.use(
  express.json({
    verify: (req, _res, buf) => {
      req.rawBody = buf?.toString() ?? "";
    },
  }),
);

// Render/Cursor-friendly CORS; expose Mcp-Session-Id so clients can read it
app.use(
  cors({
    origin: "*",
    exposedHeaders: ["Mcp-Session-Id"],
  }),
);
app.use(requireAuth);
/**
 * Optional “good enough for now” auth:
 * Set MCP_AUTH_TOKEN on Render and send:
 *   Authorization: Bearer <token>
 */
function requireBearer(req, res, next) {
  const expected = process.env.MCP_AUTH_TOKEN;
  if (!expected) return next(); // allow open access if not set

  const auth = req.headers.authorization || "";
  const ok = auth === `Bearer ${expected}`;
  if (!ok) return res.status(401).send("Unauthorized");
  next();
}

/**
 * VERY IMPORTANT security note for Streamable HTTP:
 * MCP recommends validating Origin to prevent DNS rebinding attacks. :contentReference[oaicite:4]{index=4}
 * If you plan to expose this publicly, add an ALLOWED_ORIGINS allowlist.
 */
function validateOrigin(req, res, next) {
  const allow = (process.env.ALLOWED_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
  if (allow.length === 0) return next(); // no allowlist configured

  const origin = req.headers.origin;
  if (!origin) return next(); // some non-browser clients won’t send Origin

  if (!allow.includes(origin)) {
    return res.status(403).send("Forbidden (origin not allowed)");
  }
  next();
}

app.use(validateOrigin);
app.use(requireBearer);

// Track transports by session id
const transports = {};

/** Create your MCP server + tools here */
function createMcpServer() {
  const server = new McpServer({
    name: "gastown-mcp",
    version: "1.0.0",
  });

  // Minimal demo tool to prove it works
  server.registerTool(
    "echo",
    {
      title: "Echo",
      description: "Echo back a message",
      inputSchema: {
        message: { type: "string", description: "Message to echo" },
      },
    },
    async ({ message }) => ({
      content: [{ type: "text", text: `echo: ${message}` }],
    }),
  );

  return server;
}

// POST handler (initialize + normal requests)
async function mcpPostHandler(req, res) {
  const sessionId = req.headers["mcp-session-id"];

  let transport;

  // Existing session
  if (sessionId && transports[sessionId]) {
    transport = transports[sessionId];
  }
  // New session must start with initialize request
  else if (!sessionId && isInitializeRequest(req.body)) {
    transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: () => randomUUID(),
      onsessioninitialized: (newSessionId) => {
        transports[newSessionId] = transport;
      },
    });

    transport.onclose = () => {
      if (transport.sessionId) delete transports[transport.sessionId];
    };

    const server = createMcpServer();
    await server.connect(transport);
  } else {
    return res.status(400).json({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Bad Request: No valid session ID provided" },
      id: null,
    });
  }

  // Let the transport do the Streamable HTTP work
  await transport.handleRequest(req, res, req.body);
}

// GET / DELETE handler (session-bound)
async function handleSessionRequest(req, res) {
  const sessionId = req.headers["mcp-session-id"];
  if (!sessionId || !transports[sessionId]) {
    return res.status(400).send("Invalid or missing session ID");
  }
  await transports[sessionId].handleRequest(req, res);
}

// IMPORTANT: Streamable HTTP uses ONE endpoint path for both GET and POST. :contentReference[oaicite:5]{index=5}
app.post("/mcp", mcpPostHandler);
app.get("/mcp", handleSessionRequest);
app.delete("/mcp", handleSessionRequest);

const port = Number(process.env.PORT) || 3000;
app.listen(port, () => {
  console.log(`MCP Streamable HTTP server listening on port ${port}`);
  console.log(`MCP endpoint: /mcp`);
});