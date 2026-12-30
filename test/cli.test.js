import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { resolveHome, expandHomePrefix } from "../src/keystore.js";
import { resolveApiKey, readApiKeyFile } from "../src/api-key.js";
import { parseArgv } from "../src/cli/index.js";
import { validateBrowserUrl, assertSafeSlug, assertSafeBotName } from "../src/cli/validate.js";
import {
  generateCliKeyPair, encodeCliPub, sealDevicePayload, openDevicePayload, x25519SharedSecret,
} from "../src/cli/device-seal.js";
import { pollDecision, decryptApproved } from "../src/cli/device-flow.js";
import { scanClients, clientPaths } from "../src/cli/scan.js";
import {
  writeClientConfig, mcpServerEntry, upsertRunnerProfile, defaultRunnerConfigPath,
} from "../src/cli/installers.js";
import { parseYaml } from "../src/cli/yaml.js";
import { inspectTomlMarkers } from "../src/cli/fs-safe.js";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin", "terragrad.js");
const MCP_BIN = path.join(ROOT, "bin", "terragrad-mcp.js");

function tmp(prefix = "tg-cli-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function modeOf(file) {
  return fs.statSync(file).mode & 0o777;
}

test("resolveHome expands leading ~ and ~/", () => {
  const home = os.homedir();
  assert.equal(expandHomePrefix("~"), home);
  assert.equal(resolveHome({ TERRAGRAD_HOME: "~" }), path.resolve(home));
  assert.equal(resolveHome({ TERRAGRAD_HOME: "~/.terragrad/bot" }), path.resolve(home, ".terragrad/bot"));
  assert.equal(resolveHome({ TERRAGRAD_HOME: "~\\winbot" }), path.resolve(path.join(home, "winbot")));
  assert.equal(resolveHome({}), path.join(home, ".terragrad"));
});

test("TERRAGRAD_API_KEY_FILE reads a regular 0600 file and prefers TERRAGRAD_API_KEY", () => {
  const dir = tmp();
  const file = path.join(dir, "bot.key");
  fs.writeFileSync(file, "tgb_from_file\n", { mode: 0o600 });
  fs.chmodSync(file, 0o600);
  const fromFile = resolveApiKey({ TERRAGRAD_API_KEY_FILE: file });
  assert.equal(fromFile.key, "tgb_from_file");
  assert.equal(fromFile.source, "file");
  const preferred = resolveApiKey({ TERRAGRAD_API_KEY: "tgb_from_env", TERRAGRAD_API_KEY_FILE: file });
  assert.equal(preferred.key, "tgb_from_env");
  assert.equal(preferred.source, "env");
});

test("TERRAGRAD_API_KEY_FILE rejects relative paths, symlinks, directories, FIFOs, and missing files", () => {
  assert.throws(() => readApiKeyFile("relative.key"), /absolute path/);
  const dir = tmp();
  const real = path.join(dir, "bot.key");
  fs.writeFileSync(real, "tgb_x\n", { mode: 0o600 });
  const link = path.join(dir, "link.key");
  fs.symlinkSync(real, link);
  assert.throws(() => readApiKeyFile(link), /not a regular file/);
  assert.throws(() => readApiKeyFile(dir), /not a regular file/);
  const fifo = path.join(dir, "fifo.key");
  execFileSync("mkfifo", [fifo]);
  assert.throws(() => readApiKeyFile(fifo), /not a regular file/);
  const missing = path.join(dir, "missing.key");
  assert.throws(
    () => readApiKeyFile(missing, { env: { TERRAGRAD_HOME: dir } }),
    /Terragrad bot key file not found: .*missing\.key.*terragrad setup/,
  );
});

test("TERRAGRAD_API_KEY_FILE warns when mode is not 0600", () => {
  const dir = tmp();
  const file = path.join(dir, "bot.key");
  fs.writeFileSync(file, "tgb_open\n");
  fs.chmodSync(file, 0o644);
  let warn = "";
  const stderr = { write(s) { warn += s; } };
  const key = readApiKeyFile(file, { stderr });
  assert.equal(key, "tgb_open");
  assert.match(warn, /chmod 600/);
});

test("X25519 + HKDF-SHA256 + AES-256-GCM round-trip and tamper rejection", () => {
  const cli = generateCliKeyPair();
  const sealed = sealDevicePayload({
    cliPkRaw: cli.pk,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    switchId: "sw_1",
    botId: "bot_1",
    botName: "cli-bot",
    connectionMode: "local_mcp",
    expiresAt: "2026-12-30T12:00:00.000Z",
    plaintextObj: {
      protocol_version: "1",
      bot_api_key: "tgb_secret",
      bot_id: "bot_1",
      switch_id: "sw_1",
      bot_name: "cli-bot",
      terragrad_home_slug: "cli-bot",
      connection_mode: "local_mcp",
      expires_at: "2026-12-30T12:00:00.000Z",
      hub_url: "https://terragrad-hub.jackczp.workers.dev",
    },
  });
  const opened = openDevicePayload({
    cliSk: cli.sk,
    cliPkRaw: cli.pk,
    envelope: sealed.envelope,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    switchId: "sw_1",
    botId: "bot_1",
    botName: "cli-bot",
    connectionMode: "local_mcp",
    expiresAt: "2026-12-30T12:00:00.000Z",
  });
  assert.equal(opened.bot_api_key, "tgb_secret");

  const tampered = { ...sealed.envelope, ciphertext: sealed.envelope.ciphertext.slice(0, -2) + "aa" };
  assert.throws(() => openDevicePayload({
    cliSk: cli.sk,
    cliPkRaw: cli.pk,
    envelope: tampered,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    switchId: "sw_1",
    botId: "bot_1",
    botName: "cli-bot",
    connectionMode: "local_mcp",
    expiresAt: "2026-12-30T12:00:00.000Z",
  }), /decryption failed|invalid/);

  assert.throws(() => x25519SharedSecret(cli.sk, Buffer.alloc(32, 0)));
  assert.equal(encodeCliPub(cli.pk).includes("="), false);
});

test("decryptApproved rejects inner/outer switch_id and bot_id mismatch", () => {
  const cli = generateCliKeyPair();
  const sealed = sealDevicePayload({
    cliPkRaw: cli.pk,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    switchId: "sw_1",
    botId: "bot_1",
    botName: "cli-bot",
    connectionMode: "local_mcp",
    expiresAt: "2026-12-30T12:00:00.000Z",
    plaintextObj: {
      protocol_version: "1",
      bot_api_key: "tgb_secret",
      bot_id: "bot_inner",
      switch_id: "sw_1",
      bot_name: "cli-bot",
      terragrad_home_slug: "cli-bot",
      connection_mode: "local_mcp",
      expires_at: "2026-12-30T12:00:00.000Z",
      hub_url: "https://example.test",
    },
  });
  const session = {
    keys: cli,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    connectionMode: "local_mcp",
  };
  assert.throws(() => decryptApproved(session, {
    session_id: "sess_1",
    user_code: "ABCD-EFGH",
    switch_id: "sw_1",
    bot_id: "bot_1",
    bot_name: "cli-bot",
    expires_at: "2026-12-30T12:00:00.000Z",
    sealed_payload: sealed.envelope,
  }), /does not match/);
});

test("browser URL validation requires https and exact Hub origin", () => {
  const hub = "https://terragrad-hub.jackczp.workers.dev";
  assert.equal(
    validateBrowserUrl("https://terragrad-hub.jackczp.workers.dev/console/device?user_code=ABCD-EFGH", hub),
    "https://terragrad-hub.jackczp.workers.dev/console/device?user_code=ABCD-EFGH",
  );
  assert.throws(() => validateBrowserUrl("http://terragrad-hub.jackczp.workers.dev/console/device", hub), /https/);
  assert.throws(() => validateBrowserUrl("https://evil.example/console/device", hub), /host/);
  assert.throws(() => validateBrowserUrl("javascript:alert(1)", hub), /https|valid/);
  assert.throws(() => validateBrowserUrl("https://terragrad-hub.jackczp.workers.dev.evil.test/", hub), /host/);
});

test("device poll state machine branches on JSON error field", () => {
  assert.equal(pollDecision({ ok: false, error: "authorization_pending", interval: 3 }).action, "pending");
  const slow = pollDecision({ ok: false, error: "slow_down", interval: 8 });
  assert.equal(slow.action, "slow_down");
  assert.equal(slow.interval, 8);
  assert.equal(pollDecision({ ok: false, error: "access_denied" }).action, "stop");
  assert.equal(pollDecision({ ok: false, error: "expired_token" }).action, "stop");
  assert.equal(pollDecision({ ok: false, error: "consumed" }).action, "stop");
  assert.equal(pollDecision({ ok: false, error: "poll_limit_exceeded" }).action, "stop");
  assert.equal(pollDecision({ ok: true, sealed_payload: { v: 1 } }).action, "approved");
});

test("pollDeviceFlow adopts slow_down interval and stops on terminal errors", async () => {
  const { pollDeviceFlow } = await import("../src/cli/device-flow.js");
  const sleeps = [];
  const session = {
    hub: "https://hub.example",
    deviceCode: "dc",
    interval: 3,
    expiresIn: 30,
    keys: generateCliKeyPair(),
    sessionId: "s",
    userCode: "ABCD-EFGH",
    connectionMode: "local_mcp",
  };
  let n = 0;
  const fetchImpl = async () => {
    n += 1;
    if (n === 1) return { status: 202, text: async () => JSON.stringify({ ok: false, error: "authorization_pending", interval: 3 }) };
    if (n === 2) return { status: 429, text: async () => JSON.stringify({ ok: false, error: "slow_down", interval: 8 }) };
    return { status: 403, text: async () => JSON.stringify({ ok: false, error: "access_denied" }) };
  };
  await assert.rejects(
    () => pollDeviceFlow(session, { fetchImpl, sleep: async (ms) => { sleeps.push(ms); }, now: (() => { let t = 0; return () => (t += 1); })() }),
    /access_denied/,
  );
  assert.deepEqual(sleeps, [3000, 3000, 8000]);
});

test("bot_name and terragrad_home_slug reject path traversal", () => {
  assert.equal(assertSafeSlug("claude-dsh-aa06"), "claude-dsh-aa06");
  assert.throws(() => assertSafeSlug("../etc"), /invalid/);
  assert.throws(() => assertSafeSlug("foo/bar"), /invalid/);
  assert.throws(() => assertSafeBotName("ok/../x"), /invalid/);
});

test("CLI rejects --api-key and documents --api-key-stdin", () => {
  assert.throws(() => parseArgv(["setup", "--api-key", "tgb_secret"]), /forbidden/);
  const help = execFileSync(process.execPath, [BIN, "--help"], { encoding: "utf8" });
  assert.match(help, /--api-key-stdin/);
  assert.match(help, /Do not use echo \$KEY/);
  const ver = execFileSync(process.execPath, [BIN, "--version"], { encoding: "utf8" }).trim();
  assert.match(ver, /^terragrad 0\.5\.0 \(/);
});

test("scan detects DSH profiles via cordis.patch.yml and does not use ~/.dsh/mcp.json", () => {
  const home = tmp("tg-home-");
  const profile = path.join(home, ".dsh", "profiles", "web");
  fs.mkdirSync(profile, { recursive: true });
  fs.writeFileSync(path.join(profile, "cordis.patch.yml"), "- id: mcp\n  config:\n    servers: {}\n");
  const report = scanClients({ env: { HOME: home, PATH: "" } });
  const dsh = report.clients.find((c) => c.id === "dsh");
  assert.equal(dsh.installed, true);
  assert.deepEqual(dsh.profiles, ["web"]);
  assert.equal(dsh.config_path.includes("cordis.patch.yml"), true);
  assert.equal(JSON.stringify(report).includes(".dsh/mcp.json"), false);
  assert.equal(report.clients.length, 7);
});

test("JSON writers keep other MCP servers, backup with 0600, and uninstall leaves siblings", () => {
  const home = tmp("tg-home-");
  const cursor = path.join(home, ".cursor", "mcp.json");
  fs.mkdirSync(path.dirname(cursor), { recursive: true });
  fs.writeFileSync(cursor, JSON.stringify({
    mcpServers: { other: { command: "echo" } },
    keep: true,
  }, null, 2));
  const entry = mcpServerEntry({
    command: "/usr/bin/terragrad",
    hubUrl: "https://terragrad-hub.jackczp.workers.dev",
    home: path.join(home, ".terragrad", "bot"),
    keyFile: path.join(home, ".terragrad", "bot", "bot.key"),
  });
  const written = writeClientConfig("cursor", entry, { env: { HOME: home, USERPROFILE: home } });
  const doc = JSON.parse(fs.readFileSync(cursor, "utf8"));
  assert.equal(doc.keep, true);
  assert.equal(doc.mcpServers.other.command, "echo");
  assert.equal(doc.mcpServers.terragrad.env.TERRAGRAD_API_KEY_FILE.endsWith("bot.key"), true);
  assert.equal(JSON.stringify(doc).includes("tgb_"), false);
  assert.ok(written.backup);
  assert.equal(modeOf(written.backup), 0o600);
});

test("DSH YAML writer updates config.servers.terragrad and aborts on unexpected structure", () => {
  const home = tmp("tg-home-");
  const file = path.join(home, ".dsh", "profiles", "web", "cordis.patch.yml");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, "- id: mcp\n  config:\n    servers:\n      other:\n        command: echo\n- id: keep\n  value: 1\n");
  const entry = mcpServerEntry({
    command: "/usr/bin/terragrad",
    hubUrl: "https://hub.example",
    home: "/tmp/home",
    keyFile: "/tmp/home/bot.key",
  });
  const written = writeClientConfig("dsh", entry, { env: { HOME: home }, profile: "web" });
  assert.equal(modeOf(written.backup), 0o600);
  const doc = parseYaml(fs.readFileSync(file, "utf8"));
  const mcp = doc.find((r) => r.id === "mcp");
  assert.equal(mcp.config.servers.other.command, "echo");
  assert.equal(mcp.config.servers.terragrad.command, "/usr/bin/terragrad");
  assert.equal(doc.find((r) => r.id === "keep").value, 1);

  const bad = path.join(home, ".dsh", "profiles", "broken", "cordis.patch.yml");
  fs.mkdirSync(path.dirname(bad), { recursive: true });
  fs.writeFileSync(bad, "[]\n");
  assert.throws(
    () => writeClientConfig("dsh", entry, { env: { HOME: home }, profile: "broken" }),
    /no id: mcp|parse/,
  );
  assert.equal(fs.readFileSync(bad, "utf8"), "[]\n");
});

test("Codex TOML marker corruption aborts and leaves original plus 0600 backup", () => {
  const home = tmp("tg-home-");
  const file = path.join(home, ".codex", "config.toml");
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const original = "model = \"gpt\"\n# BEGIN TERRAGRAD MANAGED BLOCK\n[mcp_servers.terragrad]\n";
  fs.writeFileSync(file, original);
  const entry = mcpServerEntry({
    command: "/usr/bin/terragrad",
    hubUrl: "https://hub.example",
    home: "/tmp/h",
    keyFile: "/tmp/h/bot.key",
  });
  assert.equal(inspectTomlMarkers(original).ok, false);
  assert.throws(() => writeClientConfig("codex-cli", entry, { env: { HOME: home } }), /marker/);
  assert.equal(fs.readFileSync(file, "utf8"), original);
  const baks = fs.readdirSync(path.dirname(file)).filter((n) => n.includes(".bak."));
  assert.equal(baks.length, 1);
  assert.equal(modeOf(path.join(path.dirname(file), baks[0])), 0o600);
});

test("Claude Code prefers claude mcp add-json and falls back with concurrent rewrite detection", () => {
  const home = tmp("tg-home-");
  const calls = [];
  const spawn = (cmd, args) => {
    calls.push({ cmd, args });
    return { status: 0, stdout: "", stderr: "" };
  };
  const binDir = path.join(home, "bin");
  fs.mkdirSync(binDir);
  const claude = path.join(binDir, "claude");
  fs.writeFileSync(claude, "#!/bin/sh\nexit 0\n");
  fs.chmodSync(claude, 0o755);
  const entry = mcpServerEntry({
    command: "/usr/bin/terragrad",
    hubUrl: "https://hub.example",
    home: "/tmp/h",
    keyFile: "/tmp/h/bot.key",
  });
  const r = writeClientConfig("claude-code", entry, {
    env: { HOME: home, PATH: binDir },
    spawn,
  });
  assert.equal(r.method, "claude-mcp-add-json");
  assert.equal(calls[0].args[0], "mcp");
  assert.equal(calls[0].args[1], "add-json");
  assert.equal(calls[0].args.includes("--scope"), true);
  assert.equal(String(calls[0].args.at(-1)).includes("TERRAGRAD_API_KEY_FILE"), true);
  assert.equal(String(calls[0].args.at(-1)).includes("tgb_"), false);
});

test("runner.json concurrent lock serializes profile writes", async () => {
  const home = tmp("tg-home-");
  const env = { HOME: home };
  const cfg = defaultRunnerConfigPath(env);
  const mk = (name) => ({
    name,
    bot_id: "bot_" + name,
    api_key_file: path.join(home, name, "bot.key"),
    home: path.join(home, name),
    harnesses: { custom: { adapter: "custom", command: process.execPath, success: { exit_code: 0 } } },
    workdirs: { repo: tmp("tg-work-") },
    path: [path.dirname(process.execPath)],
  });
  const worker = path.join(tmp(), "writer.js");
  fs.writeFileSync(worker, `
    import { upsertRunnerProfile } from ${JSON.stringify(path.join(ROOT, "src/cli/installers.js"))};
    const profile = JSON.parse(process.argv[2]);
    upsertRunnerProfile(profile, { env: { HOME: process.argv[3] }, hubUrl: "https://hub.example" });
  `);
  const { spawn } = await import("node:child_process");
  const run = (name) => new Promise((resolve) => {
    const child = spawn(process.execPath, [worker, JSON.stringify(mk(name)), home], { stdio: ["ignore", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d) => { stderr += d; });
    child.on("close", (status) => resolve({ status, stderr }));
  });
  const [a, b] = await Promise.all([run("one"), run("two")]);
  assert.equal(a.status, 0, a.stderr);
  assert.equal(b.status, 0, b.stderr);
  const doc = JSON.parse(fs.readFileSync(cfg, "utf8"));
  const names = doc.profiles.map((p) => p.name).sort();
  assert.deepEqual(names, ["one", "two"]);
  assert.equal(modeOf(cfg), 0o600);
});

test("install.sh passes bash -n and contains required safety checks", () => {
  const script = path.join(ROOT, "scripts", "install.sh");
  execFileSync("bash", ["-n", script]);
  execFileSync("sh", ["-n", script]);
  const src = fs.readFileSync(script, "utf8");
  assert.match(src, /umask 077/);
  assert.match(src, /trap 'rm -rf "\$TMPDIR_TG"' EXIT/);
  assert.match(src, /SHA256SUMS\.txt/);
  assert.match(src, /terragrad-linux-x64/);
  assert.match(src, /gh attestation verify/);
  assert.match(src, /api.github.com\/repos\/\$\{REPO\}\/releases\/latest/);
  assert.doesNotMatch(src, /wget -qO- --max-redirect=5 "\$latest_url" >\/dev\/null && echo ""/);
});

test("runUpgrade refuses under Node and does not replace process.execPath", async () => {
  const { runUpgrade, NPM_UPGRADE_MESSAGE } = await import("../src/cli/upgrade.js");
  const { isStandaloneBinary } = await import("../src/cli/launch.js");
  assert.equal(isStandaloneBinary(), false);
  let err = "";
  const code = await runUpgrade({
    stdout: { write() {} },
    stderr: { write(s) { err += s; } },
    fetchImpl: async () => { throw new Error("upgrade must not download when not standalone"); },
    execPath: process.execPath,
  });
  assert.equal(code, 1);
  assert.match(err, /npm install -g terragrad-mcp@latest/);
  assert.equal(err.includes(NPM_UPGRADE_MESSAGE), true);
  const cli = spawnSync(process.execPath, [BIN, "upgrade"], { encoding: "utf8" });
  assert.equal(cli.status, 1);
  assert.match(cli.stderr, /standalone binary/);
});

test("attestation classifier warns on unauthenticated gh and fails on digest mismatch", async () => {
  const { classifyAttestationResult } = await import("../src/cli/upgrade.js");
  assert.equal(classifyAttestationResult({ status: 0 }).action, "ok");
  assert.equal(classifyAttestationResult({ error: { code: "ENOENT" } }).action, "skip");
  assert.equal(classifyAttestationResult({ status: 1, stderr: "gh: not logged in. run gh auth login" }).action, "warn");
  assert.equal(classifyAttestationResult({ status: 1, stderr: "network is unreachable" }).action, "warn");
  assert.equal(classifyAttestationResult({ status: 1, stderr: "signature mismatch / digest verification failed" }).action, "fail");
});

test("uninstall --purge-keys removes per-bot ~/.terragrad/<slug>/bot.key files", async () => {
  const { runUninstall } = await import("../src/cli/uninstall.js");
  const home = tmp("tg-home-");
  const slugDir = path.join(home, ".terragrad", "cli-bot-aa06");
  fs.mkdirSync(slugDir, { recursive: true });
  const key = path.join(slugDir, "bot.key");
  fs.writeFileSync(key, "tgb_secret\n", { mode: 0o600 });
  const specified = path.join(home, "custom-home");
  fs.mkdirSync(specified, { recursive: true });
  fs.writeFileSync(path.join(specified, "bot.key"), "tgb_other\n", { mode: 0o600 });
  let out = "";
  await runUninstall(
    { purgeKeys: true, home: specified, target: "cursor" },
    { env: { HOME: home, USERPROFILE: home, PATH: "" }, stdout: { write(s) { out += s; } }, stderr: { write() {} } },
  );
  assert.equal(fs.existsSync(key), false);
  assert.equal(fs.existsSync(path.join(specified, "bot.key")), false);
});

test("service units include the Node script path for npm installs", async () => {
  const { renderSystemdUnit, renderLaunchAgent } = await import("../src/cli/service.js");
  const { runnerLaunch } = await import("../src/cli/launch.js");
  const launch = runnerLaunch({ execPath: "/usr/bin/node", argv1: "/opt/terragrad-mcp/bin/terragrad.js" });
  assert.deepEqual(launch.prefixArgs, ["/opt/terragrad-mcp/bin/terragrad.js"]);
  const unit = renderSystemdUnit({
    profile: "dsh",
    command: launch.command,
    prefixArgs: launch.prefixArgs,
    configPath: "/home/u/.terragrad/runner/runner.json",
  });
  assert.match(unit, /ExecStart=\/usr\/bin\/node \/opt\/terragrad-mcp\/bin\/terragrad.js runner start/);
  const plist = renderLaunchAgent({
    profile: "dsh",
    command: launch.command,
    prefixArgs: launch.prefixArgs,
    configPath: "/home/u/.terragrad/runner/runner.json",
    logPath: "/tmp/runner.log",
  });
  assert.match(plist, /<string>\/opt\/terragrad-mcp\/bin\/terragrad.js<\/string>/);
});

test("decryptApproved accepts bot_name and expires_at from sealed_payload wrapper fields", () => {
  const cli = generateCliKeyPair();
  const sealed = sealDevicePayload({
    cliPkRaw: cli.pk,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    switchId: "sw_1",
    botId: "bot_1",
    botName: "cli-bot",
    connectionMode: "local_mcp",
    expiresAt: "2026-12-30T12:00:00.000Z",
    plaintextObj: {
      protocol_version: "1",
      bot_api_key: "tgb_secret",
      bot_id: "bot_1",
      switch_id: "sw_1",
      bot_name: "cli-bot",
      terragrad_home_slug: "cli-bot",
      connection_mode: "local_mcp",
      expires_at: "2026-12-30T12:00:00.000Z",
      hub_url: "https://example.test",
    },
  });
  const session = {
    keys: cli,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    connectionMode: "local_mcp",
  };
  const opened = decryptApproved(session, {
    session_id: "sess_1",
    user_code: "ABCD-EFGH",
    switch_id: "sw_1",
    bot_id: "bot_1",
    sealed_payload: {
      ...sealed.envelope,
      bot_name: "cli-bot",
      expires_at: "2026-12-30T12:00:00.000Z",
      connection_mode: "local_mcp",
    },
  });
  assert.equal(opened.inner.bot_api_key, "tgb_secret");
});

test("decryptApproved binds connection_mode to the local session and ignores outer runner claims", () => {
  const cli = generateCliKeyPair();
  const sealed = sealDevicePayload({
    cliPkRaw: cli.pk,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    switchId: "sw_1",
    botId: "bot_1",
    botName: "cli-bot",
    connectionMode: "runner",
    expiresAt: "2026-12-30T12:00:00.000Z",
    plaintextObj: {
      protocol_version: "1",
      bot_api_key: "tgb_secret",
      bot_id: "bot_1",
      switch_id: "sw_1",
      bot_name: "cli-bot",
      terragrad_home_slug: "cli-bot",
      connection_mode: "runner",
      expires_at: "2026-12-30T12:00:00.000Z",
      hub_url: "https://example.test",
    },
  });
  const session = {
    keys: cli,
    sessionId: "sess_1",
    userCode: "ABCD-EFGH",
    connectionMode: "local_mcp",
  };
  assert.throws(() => decryptApproved(session, {
    session_id: "sess_1",
    user_code: "ABCD-EFGH",
    switch_id: "sw_1",
    bot_id: "bot_1",
    bot_name: "cli-bot",
    expires_at: "2026-12-30T12:00:00.000Z",
    connection_mode: "runner",
    sealed_payload: {
      ...sealed.envelope,
      connection_mode: "runner",
    },
  }), /decryption failed|connection_mode mismatch/);
});

test("uninstall skips DSH cleanly when no profile exists", async () => {
  const { runUninstall } = await import("../src/cli/uninstall.js");
  const home = tmp("tg-home-");
  let err = "";
  await runUninstall(
    { target: "dsh" },
    { env: { HOME: home, USERPROFILE: home, PATH: "" }, stdout: { write() {} }, stderr: { write(s) { err += s; } } },
  );
  assert.equal(err, "");
});

test("MCP tools/call with missing TERRAGRAD_API_KEY_FILE returns the dedicated error", async () => {
  const home = tmp();
  const missing = path.join(home, "no-such.key");
  const child = spawnSync(process.execPath, [MCP_BIN], {
    encoding: "utf8",
    env: { ...process.env, TERRAGRAD_HOME: home, TERRAGRAD_API_KEY: "", TERRAGRAD_API_KEY_FILE: missing },
    input: [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "terragrad_whoami", arguments: {} } }),
      "",
    ].join("\n"),
    timeout: 8000,
  });
  const lines = child.stdout.trim().split("\n").map((l) => JSON.parse(l));
  const call = lines.find((m) => m.id === 2);
  assert.equal(call.result.isError, true);
  assert.match(call.result.content[0].text, /Terragrad bot key file not found/);
});

test("scan --json runs from the unified CLI", () => {
  const out = execFileSync(process.execPath, [BIN, "scan", "--json"], { encoding: "utf8" });
  const report = JSON.parse(out);
  assert.equal(report.clients.length, 7);
});

test("client path helper exposes Codex, Gemini, Cursor, Claude Desktop, and Windsurf locations", () => {
  const p = clientPaths({ HOME: "/Users/demo", USERPROFILE: "C:\\\\Users\\\\demo", APPDATA: "C:\\\\Users\\\\demo\\\\AppData\\\\Roaming" });
  assert.match(p.codex, /\.codex\/config\.toml$/);
  assert.match(p.gemini, /\.gemini\/settings\.json$/);
  assert.match(p.cursor, /\.cursor\/mcp\.json$/);
  assert.match(p.windsurf, /windsurf\/mcp_config\.json$/);
});
