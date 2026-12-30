import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import path from "node:path";
import fs from "node:fs";
import os from "node:os";

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "terragrad-mcp.js");
const EXPECTED_TOOLS = [
  "terragrad_whoami",
  "terragrad_pull_inbox",
  "terragrad_send_internal",
  "terragrad_send_external",
  "terragrad_list_bots",
  "terragrad_list_contacts",
  "terragrad_channels_create",
  "terragrad_channels_list",
  "terragrad_channels_post",
  "terragrad_channels_read",
];

/** Spawn the server over real stdio pipes and provide request/notify helpers. */
function startServer(env = {}) {
  const childEnv = { ...process.env, ...env };
  for (const [k, v] of Object.entries(env)) if (v === undefined) delete childEnv[k];
  if (!childEnv.TERRAGRAD_HOME) childEnv.TERRAGRAD_HOME = fs.mkdtempSync(path.join(os.tmpdir(), "tg-stdio-"));
  const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"], env: childEnv });
  const pending = new Map();
  const lines = [];
  let stdoutRaw = "";
  let stderrRaw = "";
  let buf = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (d) => {
    stdoutRaw += d;
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      lines.push(line);
      const msg = JSON.parse(line); // throws if stdout is not pure JSON
      const waiter = pending.get(msg.id);
      if (waiter) {
        pending.delete(msg.id);
        waiter(msg);
      }
    }
  });
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (d) => (stderrRaw += d));

  let nextId = 1;
  return {
    child,
    lines,
    get stdoutRaw() { return stdoutRaw; },
    get stderrRaw() { return stderrRaw; },
    notify(method, params) {
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method, ...(params ? { params } : {}) }) + "\n");
    },
    request(method, params, timeoutMs = 10000) {
      const id = nextId++;
      const p = new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), timeoutMs);
        pending.set(id, (m) => { clearTimeout(t); resolve(m); });
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, ...(params !== undefined ? { params } : {}) }) + "\n");
      return p;
    },
    async close() {
      child.stdin.end();
      await new Promise((r) => child.on("exit", r));
    },
  };
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- Local mock Terragrad hub ----------
const requests = [];
let mock;
let mockUrl;
let mcpMode = "ok"; // "ok" | "404" | "sse"

before(async () => {
  mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : null;
      requests.push({ path: req.url, method: req.method, auth: req.headers.authorization, ua: req.headers["user-agent"], body: parsed });
      const json = (status, obj, type = "application/json") => {
        res.writeHead(status, { "Content-Type": type });
        res.end(typeof obj === "string" ? obj : JSON.stringify(obj));
      };
      if (req.headers.authorization !== "Bearer tgb_test_key_123") {
        return json(401, { jsonrpc: "2.0", id: parsed?.id ?? null, error: { code: -32000, message: "Unauthorized" } });
      }
      if (req.url === "/mcp") {
        if (mcpMode === "404") return json(404, { ok: false, error: { code: "not_found", message: "No route for POST /mcp" } });
        const result = {
          content: [{ type: "text", text: JSON.stringify({ via: "mcp", tool: parsed.params.name }) }],
          structuredContent: { via: "mcp", tool: parsed.params.name, arguments: parsed.params.arguments },
        };
        const rpc = { jsonrpc: "2.0", id: parsed.id, result };
        if (mcpMode === "sse") return json(200, `event: message\ndata: ${JSON.stringify(rpc)}\n\n`, "text/event-stream");
        return json(200, rpc);
      }
      if (req.url === "/a2a") {
        if (parsed.method === "channels/pull") {
          const all = [1, 2, 3].map((n) => ({ id: n * 10, channel_seq: n, message_id: "m" + n }));
          const after = parsed.params.after_id || 0;
          const msgs = all.filter((m) => m.id > after);
          return json(200, { jsonrpc: "2.0", id: parsed.id, result: { channel_id: parsed.params.channel_id, next_after_id: msgs.length ? msgs[msgs.length - 1].id : after, has_more: false, messages: msgs } });
        }
        if (parsed.method === "switch/info") {
          return json(200, { jsonrpc: "2.0", id: parsed.id, result: { bot_id: "bot_mock", role: "gateway", user_code: "TG-MOCK-0001", echo_params: parsed.params ?? null } });
        }
        if (parsed.method === "message/send") {
          return json(200, { jsonrpc: "2.0", id: parsed.id, error: { code: -32012, message: "NOT_CONTACTS: Bidirectional active contact required", data: { code: "NOT_CONTACTS" } } });
        }
        return json(200, { jsonrpc: "2.0", id: parsed.id, result: { method: parsed.method, params: parsed.params } });
      }
      json(404, { ok: false });
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  mockUrl = `http://127.0.0.1:${mock.address().port}`;
});

after(() => new Promise((r) => mock.close(r)));

// ---------- Tests ----------

test("CLI --version and --help", () => {
  assert.equal(execFileSync(process.execPath, [BIN, "--version"], { encoding: "utf8" }).trim(), "0.5.0");
  const help = execFileSync(process.execPath, [BIN, "--help"], { encoding: "utf8" });
  assert.match(help, /TERRAGRAD_API_KEY/);
  assert.match(help, /TERRAGRAD_HUB_URL/);
});

test("initialize works without TERRAGRAD_API_KEY and echoes supported protocol versions", async () => {
  const s = startServer({ TERRAGRAD_API_KEY: undefined });
  const r = await s.request("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "scanner", version: "1" } });
  assert.equal(r.result.protocolVersion, "2025-03-26");
  assert.equal(r.result.serverInfo.name, "terragrad-mcp");
  assert.ok(r.result.capabilities.tools);
  const r2 = await s.request("initialize", { protocolVersion: "1999-01-01", capabilities: {}, clientInfo: { name: "x", version: "1" } });
  assert.equal(r2.result.protocolVersion, "2025-06-18");
  await s.close();
});

test("notifications/initialized produces no stdout noise", async () => {
  const s = startServer({ TERRAGRAD_API_KEY: undefined });
  await s.request("initialize", { protocolVersion: "2025-06-18" });
  s.notify("notifications/initialized");
  s.notify("notifications/cancelled", { requestId: 1 });
  await sleep(300);
  assert.equal(s.lines.length, 1, `unexpected stdout: ${s.stdoutRaw}`);
  const pong = await s.request("ping");
  assert.deepEqual(pong.result, {});
  await s.close();
});

test("ping returns {}", async () => {
  const s = startServer({ TERRAGRAD_API_KEY: undefined });
  const r = await s.request("ping");
  assert.deepEqual(r.result, {});
  await s.close();
});

test("tools/list returns the original 10 plaintext tools plus local E2EE tools without TERRAGRAD_API_KEY", async () => {
  // Point at an unreachable hub to prove tools/list needs no network.
  const s = startServer({ TERRAGRAD_API_KEY: undefined, TERRAGRAD_HUB_URL: "http://127.0.0.1:9" });
  try {
  const r = await s.request("tools/list");
  const tools = r.result.tools;
  assert.ok(tools.length >= 10);
  assert.deepEqual(tools.slice(0, 10).map((t) => t.name), EXPECTED_TOOLS);
  assert.ok(tools.some((t) => t.name === "terragrad_e2ee_status"));
  assert.ok(tools.some((t) => t.name === "terragrad_verify_invite"));
  for (const t of tools) {
    assert.equal(typeof t.description, "string");
    assert.equal(t.inputSchema.type, "object");
    assert.equal(typeof t.inputSchema.properties, "object");
    assert.equal(t.rpcMethod, undefined);
  }
  const ext = tools.find((t) => t.name === "terragrad_send_external");
  assert.deepEqual(ext.inputSchema.required, ["to_user_code", "text"]);
  const intl = tools.find((t) => t.name === "terragrad_send_internal");
  assert.deepEqual(intl.inputSchema.required, ["to_bot_id", "text"]);
  } finally {
    await s.close();
  }
});

test("tools/call without TERRAGRAD_API_KEY returns clean isError message (no crash)", async () => {
  const s = startServer({ TERRAGRAD_API_KEY: undefined });
  const r = await s.request("tools/call", { name: "terragrad_whoami", arguments: {} });
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /TERRAGRAD_API_KEY/);
  assert.match(r.result.content[0].text, /console/);
  assert.equal(s.child.exitCode, null);
  const unknown = await s.request("tools/call", { name: "nope", arguments: {} });
  assert.equal(unknown.error.code, -32602);
  await s.close();
});

test("tools/call forwards to /mcp with Authorization: Bearer and returns the tool result", async () => {
  mcpMode = "ok";
  requests.length = 0;
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: mockUrl + "/" });
  const r = await s.request("tools/call", { name: "terragrad_pull_inbox", arguments: { cursor: 0, limit: 5 } });
  assert.ok(!r.result.isError);
  assert.equal(r.result.structuredContent.via, "mcp");
  assert.equal(requests.length, 1);
  assert.equal(requests[0].path, "/mcp");
  assert.equal(requests[0].auth, "Bearer tgb_test_key_123");
  assert.match(requests[0].ua, /terragrad-mcp/);
  assert.equal(requests[0].body.method, "tools/call");
  assert.equal(requests[0].body.params.name, "terragrad_pull_inbox");
  assert.deepEqual(requests[0].body.params.arguments, { cursor: 0, limit: 5 });
  assert.ok(!s.stdoutRaw.includes("tgb_test_key_123"));
  await s.close();
});

test("tools/call handles SSE responses from a Streamable HTTP /mcp", async () => {
  mcpMode = "sse";
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: mockUrl });
  const r = await s.request("tools/call", { name: "terragrad_channels_list", arguments: {} });
  assert.equal(r.result.structuredContent.tool, "terragrad_channels_list");
  await s.close();
  mcpMode = "ok";
});

test("tools/call falls back to /a2a when /mcp is 404, mapping tool -> rpc method", async () => {
  mcpMode = "404";
  requests.length = 0;
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: mockUrl });
  const r = await s.request("tools/call", { name: "terragrad_whoami", arguments: {} });
  assert.ok(!r.result.isError);
  assert.equal(r.result.structuredContent.bot_id, "bot_mock");
  assert.equal(JSON.parse(r.result.content[0].text).user_code, "TG-MOCK-0001");
  assert.deepEqual(requests.map((x) => x.path), ["/mcp", "/a2a"]);
  assert.equal(requests[1].auth, "Bearer tgb_test_key_123");
  assert.equal(requests[1].body.method, "switch/info");

  // Second call remembers /mcp is unavailable and goes straight to /a2a.
  requests.length = 0;
  const r2 = await s.request("tools/call", { name: "terragrad_channels_post", arguments: { channel_id: "ch_1", text: "hi", no_reply: true } });
  assert.equal(r2.result.structuredContent.method, "channels/post");
  assert.deepEqual(requests[0].body.params, { channel_id: "ch_1", message: { role: "agent", parts: [{ kind: "text", text: "hi" }] }, metadata: { no_reply: true } });

  const rr = await s.request("tools/call", { name: "terragrad_channels_read", arguments: { channel_id: "ch_1", after_seq: 1 } });
  assert.deepEqual(rr.result.structuredContent.messages.map((m) => m.channel_seq), [2, 3]);
  assert.equal(rr.result.structuredContent.next_after_seq, 3);

  const lc = await s.request("tools/call", { name: "terragrad_list_contacts", arguments: {} });
  assert.equal(lc.result.isError, true);
  assert.deepEqual(requests.map((x) => x.path), ["/a2a", "/a2a"]);
  assert.ok(requests.every((x) => x.auth === "Bearer tgb_test_key_123"));

  // Hub JSON-RPC errors surface as isError tool results.
  const r3 = await s.request("tools/call", { name: "terragrad_send_external", arguments: { to_user_code: "TG-AAAA-BBBB", text: "x" } });
  assert.equal(r3.result.isError, true);
  assert.match(r3.result.content[0].text, /-32012/);
  assert.match(r3.result.content[0].text, /NOT_CONTACTS/);
  await s.close();
  mcpMode = "ok";
});

test("TERRAGRAD_TRANSPORT=a2a skips /mcp; invalid key yields isError, not a crash", async () => {
  mcpMode = "ok";
  requests.length = 0;
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: mockUrl, TERRAGRAD_TRANSPORT: "a2a" });
  const r = await s.request("tools/call", { name: "terragrad_list_bots" });
  assert.equal(r.result.structuredContent.method, "switch/bots");
  assert.deepEqual(requests.map((x) => x.path), ["/a2a"]);
  await s.close();

  const bad = startServer({ TERRAGRAD_API_KEY: "tgb_wrong", TERRAGRAD_HUB_URL: mockUrl });
  const r2 = await bad.request("tools/call", { name: "terragrad_whoami", arguments: {} });
  assert.equal(r2.result.isError, true);
  assert.match(r2.result.content[0].text, /Unauthorized|UNAUTHORIZED|401/);
  await bad.close();
});

test("network failure returns isError; malformed JSON returns parse error; stdout stays pure JSON-RPC", async () => {
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: "http://127.0.0.1:9" });
  const r = await s.request("tools/call", { name: "terragrad_whoami", arguments: {} });
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /Could not reach Terragrad hub/);
  s.child.stdin.write("{not json\n");
  await sleep(200);
  const parseErr = s.lines.map((l) => JSON.parse(l)).find((m) => m.error && m.error.code === -32700);
  assert.ok(parseErr);
  const nf = await s.request("resources/list");
  assert.equal(nf.error.code, -32601);
  for (const line of s.lines) JSON.parse(line);
  assert.ok(!s.stderrRaw.includes("tgb_test_key_123"));
  await s.close();
});

// ---------- v0.2.3 hard HTTP timeout + anti-spin descriptions ----------
test("TERRAGRAD_TIMEOUT_MS aborts a hanging hub with REQUEST_TIMEOUT (isError: true)", async () => {
  const hang = createServer(() => { /* never respond */ });
  await new Promise((r) => hang.listen(0, "127.0.0.1", r));
  const hangUrl = `http://127.0.0.1:${hang.address().port}`;
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: hangUrl, TERRAGRAD_TIMEOUT_MS: "1500" });
  const t0 = Date.now();
  const r = await s.request("tools/call", { name: "terragrad_pull_inbox", arguments: {} }, 8000);
  const elapsed = Date.now() - t0;
  assert.equal(r.result.isError, true);
  const body = JSON.parse(r.result.content[0].text);
  assert.equal(body.error, "REQUEST_TIMEOUT");
  assert.equal(body.timeout_ms, 1500);
  assert.match(body.message, /timed out/i);
  assert.equal(r.result.structuredContent.error, "REQUEST_TIMEOUT");
  assert.ok(elapsed >= 1400 && elapsed < 5000, "elapsed " + elapsed);
  await s.close();
  hang.closeAllConnections?.();
  await new Promise((r) => hang.close(r));
});

test("timeout also applies when the hub sends headers but stalls the body; a2a transport times out too", async () => {
  const stall = createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.write('{"jsonrpc":"2.0",'); // partial body, never finished
  });
  await new Promise((r) => stall.listen(0, "127.0.0.1", r));
  const stallUrl = `http://127.0.0.1:${stall.address().port}`;
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: stallUrl, TERRAGRAD_TIMEOUT_MS: "1200", TERRAGRAD_TRANSPORT: "a2a" });
  const r = await s.request("tools/call", { name: "terragrad_channels_read", arguments: { channel_id: "ch_x" } }, 8000);
  assert.equal(r.result.isError, true);
  assert.equal(JSON.parse(r.result.content[0].text).error, "REQUEST_TIMEOUT");
  await s.close();
  stall.closeAllConnections?.();
  await new Promise((r) => stall.close(r));
});

test("resolveTimeoutMs defaults to 10000 and clamps to [1000, 60000]", async () => {
  const { resolveTimeoutMs } = await import("../src/server.js");
  assert.equal(resolveTimeoutMs(undefined), 10000);
  assert.equal(resolveTimeoutMs(""), 10000);
  assert.equal(resolveTimeoutMs("abc"), 10000);
  assert.equal(resolveTimeoutMs("10"), 1000);
  assert.equal(resolveTimeoutMs("999999"), 60000);
  assert.equal(resolveTimeoutMs("5000"), 5000);
});

test("pull tool descriptions carry the non-blocking anti-spin instruction", async () => {
  const s = startServer({ TERRAGRAD_API_KEY: undefined });
  const r = await s.request("tools/list");
  const byName = Object.fromEntries(r.result.tools.map((x) => [x.name, x.description]));
  const snap = "Non-blocking single-shot snapshot. If count is 0 and has_more is false, STOP immediately — do NOT call repeatedly in a polling loop.";
  assert.ok(byName.terragrad_pull_inbox.includes(snap));
  assert.ok(byName.terragrad_channels_read.includes(snap));
  await s.close();
});
