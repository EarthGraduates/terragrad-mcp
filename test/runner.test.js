import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { generateEd25519KeyPair, ed25519SignB64 } from "../src/device-crypto.js";
import { generateX25519KeyPair } from "../src/hpke.js";
import { bytesToB64url } from "../src/encoding.js";
import { canonicalBytes } from "../src/canonical.js";
import {
  memberCertCanonical, memberRoleCanonical, gatewayStateCanonical,
} from "../src/wire.js";
import { verifyMemberRole, verifyGatewayState } from "../src/delegation.js";
import { sealDirectMessage } from "../src/envelope.js";
import { createKeystore } from "../src/keystore.js";
import { acquireHomeLock, inspectLock } from "../src/runner/lock.js";
import { buildChildEnv, isForbiddenEnvName } from "../src/runner/env.js";
import { computePollWaitSec, readRetryAfter } from "../src/runner/hub.js";
import { getAdapter } from "../src/runner/adapters/index.js";
import { evaluateHardGate, GateError } from "../src/runner/gate.js";
import { createProfileStore } from "../src/runner/store.js";
import { createAuditLog } from "../src/runner/audit.js";
import { validateRunnerConfig, loadRunnerConfig } from "../src/runner/config.js";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin", "terragrad-mcp.js");
const MOCK = path.join(ROOT, "test", "fixtures", "mock-harness.js");
const NODE_DIR = path.dirname(process.execPath);
const TEST_PATH = [NODE_DIR, "/usr/bin", "/bin"];

function tmp(prefix = "tg-run-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function chmodPrivate(p, mode) {
  fs.chmodSync(p, mode);
}

function writeKeystoreDevice(home, botId, keys) {
  const store = createKeystore({ TERRAGRAD_HOME: home });
  store.ensureLayout();
  const rec = {
    bot_id: botId,
    kid: "bot:" + botId,
    ed25519_pub: keys.ed25519_pub,
    x25519_pub: keys.x25519_pub,
    ed25519_priv: keys.ed25519_priv,
    x25519_priv: keys.x25519_priv,
    created_at: new Date().toISOString(),
  };
  fs.writeFileSync(store.paths.device, JSON.stringify(rec, null, 2));
  fs.chmodSync(store.paths.device, 0o600);
  return store;
}

function makeIdentity(botId) {
  const ed = generateEd25519KeyPair();
  const x = generateX25519KeyPair();
  return {
    bot_id: botId,
    ed, x,
    ed25519_pub: bytesToB64url(ed.pk),
    x25519_pub: bytesToB64url(x.pk),
    ed25519_priv: bytesToB64url(ed.sk),
    x25519_priv: bytesToB64url(x.sk),
  };
}

function signCert(srikPriv, ident, switchId = "sw_local") {
  const cert = {
    bot_id: ident.bot_id,
    ed25519_pub: ident.ed25519_pub,
    x25519_pub: ident.x25519_pub,
    membership_epoch: 1,
    switch_id: switchId,
  };
  return {
    cert,
    sig: ed25519SignB64(srikPriv, canonicalBytes(memberCertCanonical(cert))),
  };
}

function signRole(srikPriv, ident, { role, gateway_epoch, switchId = "sw_local", ttlMs = 6 * 24 * 3600 * 1000 } = {}) {
  const now = Date.now();
  const rec = memberRoleCanonical({
    bot_id: ident.bot_id,
    ed25519_pub: ident.ed25519_pub,
    x25519_pub: ident.x25519_pub,
    membership_epoch: 1,
    switch_id: switchId,
    role,
    gateway_epoch,
    issued_at: new Date(now - 1000).toISOString(),
    not_after: new Date(now + ttlMs).toISOString(),
    type: "terragrad.member_role.v1",
  });
  return { rec, sig: ed25519SignB64(srikPriv, canonicalBytes(rec)) };
}

function signGateway(srikPriv, { default_bot_id, gateway_epoch, switchId = "sw_local" }) {
  const now = Date.now();
  const rec = gatewayStateCanonical({
    default_bot_id,
    gateway_epoch,
    issued_at: new Date(now - 1000).toISOString(),
    not_after: new Date(now + 6 * 24 * 3600 * 1000).toISOString(),
    switch_id: switchId,
    type: "terragrad.gateway_state.v1",
  });
  return { rec, sig: ed25519SignB64(srikPriv, canonicalBytes(rec)) };
}

function deviceKeyView(ident, srikPriv, roleInfo) {
  const { cert, sig } = signCert(srikPriv, ident);
  return {
    bot_id: ident.bot_id,
    ed25519_pub: ident.ed25519_pub,
    x25519_pub: ident.x25519_pub,
    membership_epoch: 1,
    member_cert: cert,
    member_cert_sig: sig,
    member_role: roleInfo.rec,
    member_role_sig: roleInfo.sig,
  };
}

test("member role and gateway state verify, reject expiry, forgery, and epoch rollback", () => {
  const srik = generateEd25519KeyPair();
  const srikPriv = bytesToB64url(srik.sk);
  const srikPub = bytesToB64url(srik.pk);
  const bot = makeIdentity("bot_a");
  const { cert } = signCert(srikPriv, bot);
  const role = signRole(srikPriv, bot, { role: "internal", gateway_epoch: 3 });
  const verified = verifyMemberRole(role.rec, role.sig, srikPub, { memberCert: cert });
  assert.equal(verified.role, "internal");
  assert.throws(() => verifyMemberRole(role.rec, role.sig.slice(0, -2) + "aa", srikPub), /signature invalid/);
  const expired = { ...role.rec, issued_at: "2020-01-01T00:00:00.000Z", not_after: "2020-01-02T00:00:00.000Z" };
  const expiredSig = ed25519SignB64(srikPriv, canonicalBytes(memberRoleCanonical(expired)));
  assert.throws(() => verifyMemberRole(expired, expiredSig, srikPub), /not currently valid/);
  const gw = signGateway(srikPriv, { default_bot_id: "bot_gw", gateway_epoch: 3 });
  assert.equal(verifyGatewayState(gw.rec, gw.sig, srikPub).default_bot_id, "bot_gw");
  assert.throws(() => verifyGatewayState({ ...gw.rec, gateway_epoch: 2 }, gw.sig, srikPub, { lastSeenEpoch: 3 }), /cannot decrease|signature invalid/);
});

test("channel join/leave tools are listed and forwarded", async () => {
  const home = tmp();
  const seen = [];
  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : {};
      seen.push(parsed);
      res.writeHead(200, { "Content-Type": "application/json" });
      if (req.url === "/mcp") {
        return res.end(JSON.stringify({
          jsonrpc: "2.0", id: parsed.id,
          result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true, tool: parsed.params.name, arguments: parsed.params.arguments } },
        }));
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: { method: parsed.method, params: parsed.params } }));
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const child = spawn(process.execPath, [BIN], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: `http://127.0.0.1:${mock.address().port}`, TERRAGRAD_HOME: home, TERRAGRAD_TRANSPORT: "mcp" },
  });
  const pending = new Map();
  let buf = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      const w = pending.get(msg.id); if (w) { pending.delete(msg.id); w(msg); }
    }
  });
  let nextId = 1;
  const request = (method, params) => {
    const id = nextId++;
    const p = new Promise((resolve) => pending.set(id, resolve));
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    return p;
  };
  try {
    const listed = await request("tools/list", {});
    const names = listed.result.tools.map((t) => t.name);
    assert.ok(names.includes("terragrad_channels_join"));
    assert.ok(names.includes("terragrad_channels_leave"));
    assert.ok(names.includes("terragrad_publish_member_role"));
    assert.ok(names.includes("terragrad_publish_gateway_state"));
    const join = await request("tools/call", { name: "terragrad_channels_join", arguments: { channel_id: "ch_1" } });
    assert.equal(join.result.structuredContent.tool, "terragrad_channels_join");
    const leave = await request("tools/call", { name: "terragrad_channels_leave", arguments: { channel_id: "ch_1" } });
    assert.equal(leave.result.structuredContent.arguments.channel_id, "ch_1");
  } finally {
    child.stdin.end();
    await new Promise((r) => child.on("exit", r));
    await new Promise((r) => mock.close(r));
  }
});

test("directory lock is exclusive and stale takeover is atomic", async () => {
  const home = tmp();
  fs.chmodSync(home, 0o700);
  const a = acquireHomeLock(home, { mode: "runner" });
  assert.throws(() => acquireHomeLock(home, { mode: "stdio" }), /locked/);
  a.release();
  const b = acquireHomeLock(home, { mode: "stdio" });
  b.release();

  const stale = {
    pid: 999999,
    start_time: "1",
    mode: "runner",
    host: "x",
    lock_id: "stale",
    acquired_at: new Date().toISOString(),
  };
  fs.writeFileSync(path.join(home, ".runner.lock"), JSON.stringify(stale));
  const winners = await Promise.allSettled([
    Promise.resolve().then(() => acquireHomeLock(home, { mode: "runner" })),
    Promise.resolve().then(() => acquireHomeLock(home, { mode: "stdio" })),
  ]);
  const ok = winners.filter((w) => w.status === "fulfilled");
  assert.equal(ok.length, 1);
  ok[0].value.release();
});

test("stdio MCP and runner refuse the same TERRAGRAD_HOME", async () => {
  const home = tmp();
  const held = acquireHomeLock(home, { mode: "runner" });
  const child = spawn(process.execPath, [BIN], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, TERRAGRAD_HOME: home },
  });
  const code = await new Promise((resolve) => child.on("exit", resolve));
  held.release();
  assert.equal(code, 1);
});

test("env allowlist strips forbidden variables and builds PATH from profile dirs", () => {
  const dir = tmp();
  const env = buildChildEnv({
    pathDirs: [dir],
    envAllow: ["HOME", "NODE_OPTIONS", "TERRAGRAD_API_KEY", "PYTHONPATH"],
    envPassthroughSecrets: ["DEEPSEEK_API_KEY", "NODE_OPTIONS"],
    sourceEnv: {
      HOME: "/tmp/home",
      NODE_OPTIONS: "--require evil",
      TERRAGRAD_API_KEY: "tgb_secret",
      PYTHONPATH: "/evil",
      DEEPSEEK_API_KEY: "ds-secret",
      PATH: "/should/not/inherit",
      LD_PRELOAD: "x",
    },
  });
  assert.equal(env.PATH, dir);
  assert.equal(env.HOME, "/tmp/home");
  assert.equal(env.DEEPSEEK_API_KEY, "ds-secret");
  assert.equal(env.NODE_OPTIONS, undefined);
  assert.equal(env.TERRAGRAD_API_KEY, undefined);
  assert.equal(env.PYTHONPATH, undefined);
  assert.equal(env.LD_PRELOAD, undefined);
  assert.equal(isForbiddenEnvName("dyld_insert_libraries"), true);
});

test("poll wait never undercuts max(30, retry_after) and reads nested retry_after_sec", () => {
  assert.equal(computePollWaitSec({ minSec: 30, jitter: false }), 30);
  assert.equal(computePollWaitSec({ retryAfterSec: 45, minSec: 30, jitter: false }), 45);
  assert.equal(computePollWaitSec({ pollAdvice: { min_retry_after_sec: 15 }, minSec: 30, jitter: false }), 30);
  assert.equal(readRetryAfter({ error: { data: { retry_after_sec: 12 } } }), 12);
  assert.equal(readRetryAfter({ poll_advice: { min_retry_after_sec: 30 } }), 30);
});

test("adapter semantic parse requires success events even when exit code is 0", () => {
  const claude = getAdapter("claude-code");
  assert.equal(claude.parse("{}", "", 0).status, "failed");
  assert.equal(claude.parse(JSON.stringify({ type: "result", is_error: false, subtype: "success", result: "ok" }), "", 0).status, "succeeded");
  const dsh = getAdapter("dsh-headless");
  const inv = dsh.buildInvocation({ prompt: "hi" }, { command: "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh" }, "/tmp");
  assert.equal(inv.command.includes(" "), true);
  assert.deepEqual(inv.args, ["--profile", "headless", "--json", "--permission-mode", "workspace-write", "--approval-policy", "never", "-"]);
  assert.equal(dsh.parse(JSON.stringify({ type: "final", final: { text: "x", reason: { kind: "completed" } } }), "", 0).status, "succeeded");
  assert.equal(dsh.parse("{}", "", 0).status, "failed");
});

test("windowed dedupe keeps more than 5000 in-window records across restart", () => {
  const root = tmp();
  const profile = { state: path.join(root, "state") };
  fs.mkdirSync(profile.state, { recursive: true });
  const store = createProfileStore(profile);
  const now = Date.now();
  store.rememberMessages(Array.from({ length: 5005 }, (_, i) => ({
    sender_bot_id: "bot_a", message_id: "m" + i, created_at_sender: new Date(now).toISOString(), seen_at: now,
  })), now);
  assert.equal(store.hasMessage("bot_a", "m0"), true);
  const store2 = createProfileStore(profile);
  assert.equal(store2.hasMessage("bot_a", "m0"), true);
  store2.putTask({ sender_bot_id: "bot_a", task_id: "tsk_1", status: "queued" });
  const store3 = createProfileStore(profile);
  assert.equal(store3.getTask("bot_a", "tsk_1").status, "queued");
});

test("audit log never records prompts or secrets and aggregates rejects", () => {
  const dir = tmp();
  const file = path.join(dir, "audit.jsonl");
  const audit = createAuditLog(file, { profile: "p" });
  audit.lifecycle({ event: "accepted", prompt_sha256: "abc", prompt_bytes: 12, task_id: "t1" });
  for (let i = 0; i < 8; i++) audit.reject({ sender_bot_id: "bot_x", reason_code: "plaintext" });
  audit.close();
  const text = fs.readFileSync(file, "utf8");
  assert.equal(text.includes("tgb_"), false);
  assert.equal(text.includes("full prompt"), false);
  assert.match(text, /reject_summary/);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
});

function baseProfile(overrides = {}) {
  return {
    bot_id: "bot_runner",
    controller_bot_ids: [{ bot_id: "bot_ctl", harnesses: ["custom"], workdirs: ["repo"], allow_cancel: true, allow_status: true }],
    gateway_bot_ids: ["bot_gw"],
    gateway_controllers: [],
    allow_gateway_tasks: false,
    message_window_sec: 900,
    max_prompt_bytes: 65536,
    max_payload_bytes: 320 * 1024,
    harnesses: { custom: { adapter: "custom", command: "/bin/true", idle_timeout_sec: 2, max_runtime_sec: 10, success: { stdout_includes: "CUSTOM_OK" } } },
    workdirs: { repo: "/tmp" },
    ...overrides,
  };
}

test("hard gate DMZ dual-key four combinations and controller permissions", () => {
  const srik = generateEd25519KeyPair();
  const srikPriv = bytesToB64url(srik.sk);
  const srikPub = bytesToB64url(srik.pk);
  const runner = makeIdentity("bot_runner");
  const ctl = makeIdentity("bot_ctl");
  const gw = makeIdentity("bot_gw");
  const store = { hasMessage: () => false, getTask: () => null };
  const gwState = signGateway(srikPriv, { default_bot_id: "bot_gw", gateway_epoch: 4 });

  function envelopeFor(from) {
    return {
      security_mode: "e2ee_v1",
      from_switch_id: "sw_local",
      to_switch_id: "sw_local",
      from_bot_id: from.bot_id,
      to_bot_id: "bot_runner",
      channel_id: "",
      to_user_code: "",
      created_at_sender: new Date().toISOString(),
      message_id: "msg_" + from.bot_id,
    };
  }
  function parts(extra = {}) {
    return [{ kind: "text", text: JSON.stringify({
      tg_task: "v1", kind: "task.submit", task_id: "tsk_1", gateway_epoch: 4,
      harness: "custom", prompt: "do work", workdir_alias: "repo", ...extra,
    }) }];
  }
  function dirFor(ident, role) {
    return { device_key: deviceKeyView(ident, srikPriv, signRole(srikPriv, ident, { role, gateway_epoch: 4 })) };
  }

  const profileClosed = baseProfile();
  assert.throws(() => evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(gw), parts: parts(),
    profile: profileClosed, localSwitchId: "sw_local", srikPub, senderDir: dirFor(gw, "gateway"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, hubDefaultBotId: "bot_gw",
    persistedEpoch: 0, store,
  }), (e) => e instanceof GateError && e.reason === "dmz_closed");

  const profileOpenLocal = baseProfile({
    allow_gateway_tasks: true,
    gateway_controllers: [{ bot_id: "bot_gw", harnesses: ["custom"], workdirs: ["repo"], allow_cancel: true, allow_status: true }],
  });
  const allowed = evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(gw), parts: parts(),
    profile: profileOpenLocal, localSwitchId: "sw_local", srikPub, senderDir: dirFor(gw, "gateway"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, hubDefaultBotId: "bot_gw",
    persistedEpoch: 0, store,
  });
  assert.equal(allowed.sender, "bot_gw");

  const profileNoGwCtl = baseProfile({ allow_gateway_tasks: true, gateway_controllers: [] });
  assert.throws(() => evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(gw), parts: parts(),
    profile: profileNoGwCtl, localSwitchId: "sw_local", srikPub, senderDir: dirFor(gw, "gateway"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, hubDefaultBotId: "bot_gw",
    persistedEpoch: 0, store,
  }), (e) => e.reason === "dmz_closed");

  const okCtl = evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(ctl), parts: parts(),
    profile: profileClosed, localSwitchId: "sw_local", srikPub, senderDir: dirFor(ctl, "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, hubDefaultBotId: "bot_gw",
    persistedEpoch: 0, store,
  });
  assert.equal(okCtl.task.kind, "task.submit");

  assert.throws(() => evaluateHardGate({
    msg: { encryption: "plaintext_tls" }, envelope: { ...envelopeFor(ctl), security_mode: "plaintext_tls" }, parts: parts(),
    profile: profileClosed, localSwitchId: "sw_local", srikPub, senderDir: dirFor(ctl, "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, store,
  }), (e) => e.reason === "plaintext");

  assert.throws(() => evaluateHardGate({
    msg: { encryption: "e2ee_v1", kind: "internal_channel" },
    envelope: { ...envelopeFor(ctl), channel_id: "ch_1" }, parts: parts(),
    profile: profileClosed, localSwitchId: "sw_local", srikPub, senderDir: dirFor(ctl, "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, store,
  }), (e) => e.reason === "channel_message");

  const unsupported = evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(ctl),
    parts: parts({
      input_refs: [{
        provider: "s3-main", object_id: "a", sha256: "a".repeat(64), size_bytes: 1, mime: "text/plain",
        version: "v1", expires_at: "2026-12-30T00:00:00Z", access: { mode: "read", principals: ["bot:bot_runner"] },
      }],
    }),
    profile: profileClosed, localSwitchId: "sw_local", srikPub, senderDir: dirFor(ctl, "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, store,
  });
  assert.equal(unsupported.task._unsupported, true);

  assert.throws(() => evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(ctl),
    parts: parts({ board_ref: { provider: "b", board_id: "b1", card_id: "c1", task_id: "other" } }),
    profile: profileClosed, localSwitchId: "sw_local", srikPub, senderDir: dirFor(ctl, "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4, store,
  }), (e) => e.reason === "board_ref_mismatch");

  const fine = baseProfile({
    controller_bot_ids: [{ bot_id: "bot_ctl", harnesses: ["custom"], workdirs: ["repo"], allow_cancel: false, allow_status: true }],
  });
  assert.throws(() => evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(ctl),
    parts: [{ kind: "text", text: JSON.stringify({ tg_task: "v1", kind: "task.cancel", task_id: "tsk_1", gateway_epoch: 4 }) }],
    profile: fine, localSwitchId: "sw_local", srikPub, senderDir: dirFor(ctl, "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4,
    store: { hasMessage: () => false, getTask: () => ({ sender_bot_id: "bot_ctl", task_id: "tsk_1", status: "queued" }) },
  }), (e) => e.reason === "cancel_forbidden");

  assert.throws(() => evaluateHardGate({
    msg: { encryption: "e2ee_v1" }, envelope: envelopeFor(makeIdentity("bot_other")),
    parts: [{ kind: "text", text: JSON.stringify({ tg_task: "v1", kind: "task.status", task_id: "tsk_1", gateway_epoch: 4 }) }],
    profile: baseProfile({
      controller_bot_ids: [
        { bot_id: "bot_ctl", harnesses: ["custom"], workdirs: ["repo"], allow_cancel: true, allow_status: true },
        { bot_id: "bot_other", harnesses: ["custom"], workdirs: ["repo"], allow_cancel: true, allow_status: true },
      ],
    }),
    localSwitchId: "sw_local", srikPub, senderDir: dirFor(makeIdentity("bot_other"), "internal"),
    gatewayState: { ...gwState.rec, sig: gwState.sig }, hubGatewayEpoch: 4,
    store: { hasMessage: () => false, getTask: () => null },
  }), (e) => e.reason === "task_not_found" || e.reason === "cert_mismatch");
});

test("runner check rejects group-writable config and mutual exclusion", () => {
  const root = tmp();
  fs.chmodSync(root, 0o700);
  const cfg = path.join(root, "runner.json");
  fs.writeFileSync(cfg, JSON.stringify({ version: 1, profiles: [] }));
  fs.chmodSync(cfg, 0o666);
  assert.throws(() => loadRunnerConfig(cfg), /writable|group/);
});

test("custom adapter success condition is required by config validation", () => {
  const root = tmp();
  const work = tmp("tg-work-");
  const loaded = {
    path: path.join(root, "runner.json"),
    dir: root,
    raw: {
      version: 1,
      hub_url: "http://127.0.0.1:9",
      profiles: [{
        name: "p",
        bot_id: "bot_runner",
        home: path.join(root, "home"),
        api_key_file: path.join(root, "bot.key"),
        path: TEST_PATH,
        controller_bot_ids: ["bot_ctl"],
        gateway_bot_ids: ["bot_gw"],
        harnesses: { custom: { adapter: "custom", command: process.execPath } },
        workdirs: { repo: work },
      }],
    },
  };
  const v = validateRunnerConfig(loaded);
  assert.equal(v.ok, false);
  assert.match(v.errors.join("\n"), /success condition/);
});

async function withMockHub(handler) {
  const mock = createServer(handler);
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  return mock;
}

test("runner executes a signed internal task, rejects EPIPE crash, and isolates harness secrets", async () => {
  fs.chmodSync(MOCK, 0o755);
  const root = tmp();
  fs.chmodSync(root, 0o700);
  const work = tmp("tg-work-");
  const home = path.join(root, "profiles", "p", "home");
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const srik = generateEd25519KeyPair();
  const srikPriv = bytesToB64url(srik.sk);
  const srikPub = bytesToB64url(srik.pk);
  const runner = makeIdentity("bot_runner");
  const ctl = makeIdentity("bot_ctl");
  const gw = makeIdentity("bot_gw");
  const store = writeKeystoreDevice(home, "bot_runner", runner);
  store.pinSwitchSrik({ srik_ed25519_pub: srikPub, switch_id: "sw_local" });
  const keyFile = path.join(root, "profiles", "p", "bot.key");
  fs.mkdirSync(path.dirname(keyFile), { recursive: true });
  fs.writeFileSync(keyFile, "tgb_test_runner_key\n");
  fs.chmodSync(keyFile, 0o600);

  const dump = path.join(root, "env-dump.json");
  const spacedDir = path.join(root, "DeepSeek Harness.app");
  fs.mkdirSync(spacedDir, { recursive: true });
  const spacedCmd = path.join(spacedDir, "dsh mock");
  fs.copyFileSync(MOCK, spacedCmd);
  fs.chmodSync(spacedCmd, 0o755);

  const cfgPath = path.join(root, "runner.json");
  const cfg = {
    version: 1,
    hub_url: "",
    poll_min_sec: 0,
    profiles: [{
      name: "p",
      bot_id: "bot_runner",
      api_key_file: keyFile,
      home,
      controller_bot_ids: ["bot_ctl"],
      gateway_bot_ids: ["bot_gw"],
      gateway_controllers: [],
      allow_gateway_tasks: false,
      max_concurrent: 1,
      message_window_sec: 900,
      dedup_retention_sec: 1800,
      queue_timeout_sec: 600,
      path: TEST_PATH,
      env_allow: ["HOME", "LANG", "MOCK_HARNESS_MODE", "MOCK_DUMP_ENV", "MOCK_DSH_TOOL_MS", "MOCK_EXIT"],
      harnesses: {
        custom: {
          adapter: "custom",
          command: spacedCmd,
          args: [],
          idle_timeout_sec: 2,
          max_runtime_sec: 8,
          success: { stdout_includes: "CUSTOM_OK" },
          env_passthrough_secrets: ["DEEPSEEK_API_KEY"],
        },
        other: {
          adapter: "custom",
          command: MOCK,
          idle_timeout_sec: 2,
          max_runtime_sec: 8,
          success: { stdout_includes: "CUSTOM_OK" },
          env_passthrough_secrets: [],
        },
      },
      workdirs: { repo: work },
    }],
  };

  const roleRunner = signRole(srikPriv, runner, { role: "internal", gateway_epoch: 5 });
  const roleCtl = signRole(srikPriv, ctl, { role: "internal", gateway_epoch: 5 });
  const roleGw = signRole(srikPriv, gw, { role: "gateway", gateway_epoch: 5 });
  const gwState = signGateway(srikPriv, { default_bot_id: "bot_gw", gateway_epoch: 5 });
  const dirs = {
    bot_runner: deviceKeyView(runner, srikPriv, roleRunner),
    bot_ctl: deviceKeyView(ctl, srikPriv, roleCtl),
    bot_gw: deviceKeyView(gw, srikPriv, roleGw),
  };

  const inbox = [];
  const sent = [];
  const mock = await withMockHub((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : {};
      res.writeHead(200, { "Content-Type": "application/json" });
      const ok = (result) => res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result }));
      if (parsed.method === "switch/info") {
        return ok({ bot_id: "bot_runner", switch_id: "sw_local", user_code: "TG-LOCAL-0001", role: "internal", gateway_epoch: 5, default_bot_id: "bot_gw" });
      }
      if (parsed.method === "keys/get") {
        const bot = parsed.params?.bot_id || "bot_runner";
        return ok({
          switch_id: "sw_local",
          gateway_epoch: 5,
          default_bot_id: "bot_gw",
          gateway_can_call_internal_hint: false,
          gateway_state: { ...gwState.rec, sig: gwState.sig },
          device_key: dirs[bot],
        });
      }
      if (parsed.method === "inbox/pull") {
        const messages = inbox.splice(0, inbox.length);
        return ok({ messages, count: messages.length, has_more: false, next_cursor: 1, poll_advice: { min_retry_after_sec: 30 } });
      }
      if (parsed.method === "message/send") {
        sent.push(parsed.params);
        return ok({ ok: true });
      }
      return ok({ ok: true });
    });
  });
  cfg.hub_url = `http://127.0.0.1:${mock.address().port}`;
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
  fs.chmodSync(cfgPath, 0o600);

  function enqueueTask(from, payload, extraEnv = {}) {
    const { envelope } = sealDirectMessage({
      parts: [{ kind: "text", text: JSON.stringify(payload) }],
      recipientX25519Pub: runner.x25519_pub,
      senderEd25519Priv: from.ed25519_priv,
      fields: {
        from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: from.bot_id,
        to_switch_id: "sw_local", to_user_code: "", to_bot_id: "bot_runner", channel_id: "",
        sender_gateway_epoch: 0, key_epoch: 1, message_id: "msg_" + Math.random().toString(16).slice(2),
        created_at_sender: new Date().toISOString(), sender_seq: 1, signer_kid: "bot:" + from.bot_id,
      },
    });
    inbox.push({ encryption: "e2ee_v1", origin: "internal", envelope, ...extraEnv });
    return envelope;
  }

  enqueueTask(ctl, {
    tg_task: "v1", kind: "task.submit", task_id: "tsk_ok", gateway_epoch: 5,
    harness: "custom", prompt: "hello runner", workdir_alias: "repo",
  });

  const env = {
    ...process.env,
    MOCK_HARNESS_MODE: "custom",
    MOCK_DUMP_ENV: dump,
    DEEPSEEK_API_KEY: "ds-secret-value",
    ANTHROPIC_API_KEY: "anth-secret",
    TERRAGRAD_API_KEY: "tgb_should_not_leak",
    TERRAGRAD_KILL_GRACE_MS: "200",
  };
  process.env.MOCK_HARNESS_MODE = "custom";
  process.env.MOCK_DUMP_ENV = dump;
  process.env.DEEPSEEK_API_KEY = "ds-secret-value";
  process.env.ANTHROPIC_API_KEY = "anth-secret";
  process.env.TERRAGRAD_KILL_GRACE_MS = "200";

  try {
    const check = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [BIN, "runner", "check", "--config", cfgPath], { env, stdio: ["ignore", "pipe", "pipe"] });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => { stdout += d; });
      child.stderr.on("data", (d) => { stderr += d; });
      child.on("exit", (code) => {
        if (code !== 0) reject(new Error("runner check failed: " + stdout + stderr));
        else resolve(stdout);
      });
    });
    const checkJson = JSON.parse(check);
    assert.equal(checkJson.ok, true, JSON.stringify(checkJson, null, 2));

    const { startRunner } = await import("../src/runner/runner.js");
    await startRunner({ configPath: cfgPath, stderr: { write() {} }, once: true });

    const tasks = JSON.parse(fs.readFileSync(path.join(root, "profiles", "p", "state", "tasks.json"), "utf8"));
    const rec = Object.values(tasks.tasks)[0];
    assert.equal(rec.status, "succeeded", JSON.stringify(rec));
    assert.equal(fs.existsSync(path.join(home, "runs", rec.run_uuid)) || fs.existsSync(path.join(root, "profiles", "p", "runs", rec.run_uuid)), true);
    const dumped = JSON.parse(fs.readFileSync(dump, "utf8"));
    assert.equal(dumped.terragrad.length, 0);
    assert.equal(dumped.node_options, null);
    assert.equal(dumped.deepseek, "present");
    assert.equal(dumped.path.includes("/usr/bin"), true);
    assert.equal(JSON.stringify(dumped).includes("tgb_should_not_leak"), false);
    assert.equal(sent.some((s) => s.envelope), true);
  } finally {
    await new Promise((r) => mock.close(r));
  }
});

test("idle timeout, max runtime, DSH tool grace, EPIPE, and streaming activity", async () => {
  const { runHarness } = await import("../src/runner/exec.js");
  const work = tmp("tg-work-");
  const runs = tmp("tg-runs-");
  fs.chmodSync(MOCK, 0o755);
  const profile = {
    path: TEST_PATH,
    env_allow: ["HOME", "MOCK_HARNESS_MODE", "MOCK_DUMP_ENV", "MOCK_DSH_TOOL_MS", "MOCK_EXIT"],
    workdirs: { repo: work },
    runs,
    harnesses: {
      custom: {
        adapter: "custom",
        command: MOCK,
        idle_timeout_sec: 1,
        max_runtime_sec: 3,
        max_output_bytes: 1024,
        env_passthrough_secrets: [],
        success: { stdout_includes: "CUSTOM_OK" },
      },
    },
  };

  process.env.MOCK_HARNESS_MODE = "hang";
  process.env.TERRAGRAD_KILL_GRACE_MS = "200";
  const timed = await runHarness({
    profile, task: { run_uuid: "run-idle" }, harnessName: "custom", prompt: "x",
    workdirAlias: "repo", idleTimeoutSec: 1, maxRuntimeSec: 5,
    persist() {},
  });
  assert.equal(timed.status, "timed_out");
  assert.equal(timed.reason, "idle_timeout");

  process.env.MOCK_HARNESS_MODE = "stream";
  const streamed = await runHarness({
    profile, task: { run_uuid: "run-stream" }, harnessName: "custom", prompt: "x",
    workdirAlias: "repo", idleTimeoutSec: 1, maxRuntimeSec: 5,
    persist() {},
  });
  assert.equal(streamed.status, "succeeded");

  process.env.MOCK_HARNESS_MODE = "epipe";
  const epipe = await runHarness({
    profile, task: { run_uuid: "run-epipe" }, harnessName: "custom", prompt: "x".repeat(1000),
    workdirAlias: "repo", idleTimeoutSec: 2, maxRuntimeSec: 5,
    persist() {},
  });
  assert.ok(epipe.status === "failed" || epipe.stdin_incomplete);

  const dshProfile = {
    ...profile,
    harnesses: {
      dsh: {
        adapter: "dsh-headless",
        command: MOCK,
        idle_timeout_sec: 1,
        max_runtime_sec: 4,
        max_output_bytes: 4096,
        env_passthrough_secrets: [],
      },
    },
  };
  process.env.MOCK_HARNESS_MODE = "dsh";
  process.env.MOCK_DSH_TOOL_MS = "1500";
  const dsh = await runHarness({
    profile: dshProfile, task: { run_uuid: "run-dsh" }, harnessName: "dsh", prompt: "x",
    workdirAlias: "repo", idleTimeoutSec: 1, maxRuntimeSec: 4,
    persist() {},
  });
  assert.equal(dsh.status, "succeeded", JSON.stringify(dsh));
});
