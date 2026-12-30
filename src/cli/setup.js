// Interactive and non-interactive terragrad setup.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { spawn } from "node:child_process";
import { atomicWrite, ensureDir, FILE_MODE, DIR_MODE } from "./fs-safe.js";
import { scanClients, resolveDshCommand, which } from "./scan.js";
import { mcpServerEntry, writeClientConfig, upsertRunnerProfile, defaultRunnerConfigPath } from "./installers.js";
import { startDeviceFlow, pollDeviceFlow, terminalMessage } from "./device-flow.js";
import { DEFAULT_HUB_URL } from "./meta.js";
import { slugify, assertSafeSlug, assertSafeBotName, connectionModeFromCli } from "./validate.js";
import { runCheck } from "../runner/check.js";
import { writeServiceUnit } from "./service.js";
import { DEFAULT_SYSTEM_PATH } from "../runner/env.js";

function mcpLaunch() {
  const argv1 = process.argv[1] || "";
  const base = path.basename(process.execPath).replace(/\.exe$/i, "");
  if (base === "terragrad" || base === "terragrad-mcp") {
    return { command: process.execPath, args: ["mcp"] };
  }
  if (argv1.endsWith(".js")) {
    return { command: process.execPath, args: [path.resolve(argv1), "mcp"] };
  }
  return { command: process.execPath, args: ["mcp"] };
}

async function prompt(question, stdin, stdout) {
  const rl = readline.createInterface({ input: stdin, output: stdout });
  const answer = await new Promise((resolve) => rl.question(question, resolve));
  rl.close();
  return String(answer || "").trim();
}

async function readStdinLine(stdin) {
  const chunks = [];
  for await (const chunk of stdin) chunks.push(chunk);
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8").split(/\r?\n/)[0].trim();
}

function openBrowser(url) {
  const platform = process.platform;
  if (platform === "darwin") spawn("open", [url], { stdio: "ignore", detached: true }).unref();
  else if (platform === "win32") spawn("cmd", ["/c", "start", "", url], { stdio: "ignore", detached: true }).unref();
  else spawn("xdg-open", [url], { stdio: "ignore", detached: true }).unref();
}

async function whoami({ hubUrl, apiKey, fetchImpl = fetch }) {
  const res = await fetchImpl(String(hubUrl).replace(/\/+$/, "") + "/a2a", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + apiKey,
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: "setup-whoami", method: "switch/info", params: {} }),
  });
  const body = await res.json();
  if (!body || body.error || !body.result) {
    throw new Error("whoami failed: " + ((body && body.error && body.error.message) || ("HTTP " + res.status)));
  }
  return body.result;
}

function commandForClient(clientId, env) {
  if (clientId === "dsh") return resolveDshCommand(env);
  if (clientId === "claude-code") return which("claude", env);
  if (clientId === "codex-cli") return which("codex", env);
  if (clientId === "gemini-cli") return which("gemini", env);
  return null;
}

function adapterFor(clientId) {
  if (clientId === "dsh") return "dsh-headless";
  if (clientId === "claude-code") return "claude-code";
  if (clientId === "codex-cli") return "codex-cli";
  if (clientId === "gemini-cli") return "gemini-cli";
  return null;
}

export async function runSetup(opts, io = {}) {
  const stdout = io.stdout || process.stdout;
  const stderr = io.stderr || process.stderr;
  const stdin = io.stdin || process.stdin;
  const env = io.env || process.env;
  const fetchImpl = io.fetchImpl || fetch;
  const hubUrl = (opts.hub || env.TERRAGRAD_HUB_URL || DEFAULT_HUB_URL).replace(/\/+$/, "");
  const scan = scanClients({ env });

  let mode = opts.mode;
  let target = opts.target || opts.clients;
  if (Array.isArray(target)) target = target[0];
  if (typeof target === "string" && target.includes(",")) target = target.split(",")[0].trim();

  if (!opts.yes && stdin.isTTY) {
    if (!mode) {
      stdout.write("Mode: [A] Local MCP client  [B] 7x24 Runner\n");
      const ans = (await prompt("Select mode (mcp/runner) [mcp]: ", stdin, stdout)) || "mcp";
      mode = ans === "B" || ans === "b" || ans === "runner" ? "runner" : "mcp";
    }
    if (!target) {
      stdout.write("Detected clients:\n");
      for (const c of scan.clients) {
        stdout.write("  " + (c.installed ? "*" : " ") + " " + c.id + "  " + c.name + "\n");
      }
      target = await prompt("Target client id: ", stdin, stdout);
    }
  }
  mode = mode || "mcp";
  if (!target) {
    const installed = scan.clients.find((c) => c.installed);
    target = installed ? installed.id : "cursor";
  }

  const client = scan.clients.find((c) => c.id === target);
  if (!client) throw new Error("unknown --target/--clients id: " + target);

  let profile = opts.profile;
  if (target === "dsh") {
    const profiles = client.profiles || [];
    if (!profile) {
      if (profiles.length === 1) profile = profiles[0];
      else if (profiles.length > 1 && !opts.yes && stdin.isTTY) {
        stdout.write("DSH profiles: " + profiles.join(", ") + "\n");
        profile = await prompt("Profile: ", stdin, stdout);
      } else if (profiles.length > 1) {
        throw new Error("multiple DSH profiles found; pass --profile");
      } else profile = "web";
    }
  }

  const hostname = os.hostname().split(".")[0];
  const suggested = opts.name || (hostname + "-" + target);
  assertSafeBotName(suggested);

  let apiKey = "";
  let botId = "";
  let switchId = "";
  let homeSlug = "";
  let botName = suggested;

  if (opts.apiKeyStdin) {
    apiKey = await readStdinLine(stdin);
    if (!apiKey) throw new Error("no API key read from stdin");
  } else if (env.TERRAGRAD_API_KEY) {
    apiKey = String(env.TERRAGRAD_API_KEY).trim();
  } else {
    const session = await startDeviceFlow({
      hubUrl,
      hostname: os.hostname(),
      connectionMode: connectionModeFromCli(mode),
      suggestedName: suggested,
      clientHint: target,
      fetchImpl,
    });
    stdout.write("User code: " + session.userCode + "\n");
    stdout.write("Open: " + session.verificationUriComplete + "\n");
    stdout.write("Only approve if YOU ran terragrad setup. Verify the 8-character code matches this terminal.\n");
    const headless = opts.noBrowser || !env.DISPLAY && process.platform !== "darwin" && process.platform !== "win32";
    if (!opts.noBrowser && !headless) {
      try { openBrowser(session.verificationUriComplete); } catch { /* print-only fallback */ }
    }
    try {
      const approved = await pollDeviceFlow(session, { fetchImpl, sleep: io.sleep });
      apiKey = approved.inner.bot_api_key;
      botId = approved.inner.bot_id;
      switchId = approved.inner.switch_id;
      homeSlug = approved.inner.terragrad_home_slug;
      botName = approved.inner.bot_name;
    } catch (e) {
      stderr.write(terminalMessage(e.code) + "\n");
      throw e;
    }
  }

  if (!botId || !switchId) {
    const id = await whoami({ hubUrl, apiKey, fetchImpl });
    botId = id.bot_id;
    switchId = id.switch_id;
    if (id.role && id.role !== "internal" && !opts.apiKeyStdin) {
      stderr.write("warning: whoami role is " + id.role + "\n");
    }
  }

  if (!homeSlug) homeSlug = slugify(suggested + "-" + String(botId).slice(-12));
  assertSafeSlug(homeSlug);

  const homeRoot = path.join(env.HOME || env.USERPROFILE || os.homedir(), ".terragrad");
  const terragradHome = path.join(homeRoot, homeSlug);
  if (!terragradHome.startsWith(homeRoot + path.sep) && terragradHome !== homeRoot) {
    throw new Error("refusing to write TERRAGRAD_HOME outside ~/.terragrad");
  }
  ensureDir(terragradHome, DIR_MODE);
  const keyFile = path.join(terragradHome, "bot.key");
  atomicWrite(keyFile, apiKey + "\n", FILE_MODE);

  const launch = mcpLaunch();
  const entry = mcpServerEntry({
    command: launch.command,
    hubUrl,
    home: terragradHome,
    keyFile,
  });
  entry.args = launch.args;

  if (mode === "runner") {
    const adapter = adapterFor(target);
    if (!adapter) throw new Error(target + " does not support runner mode");
    const harnessCmd = commandForClient(target, env);
    if (!harnessCmd) throw new Error("harness executable not found for " + target);
    const workdir = path.resolve(opts.workdir || process.cwd());
    const runnerProfile = {
      name: profile || slugify(target),
      bot_id: botId,
      api_key_file: keyFile,
      home: terragradHome,
      controller_bot_ids: [],
      gateway_bot_ids: [],
      allow_gateway_tasks: false,
      max_concurrent: 1,
      message_window_sec: 900,
      dedup_retention_sec: 1800,
      queue_timeout_sec: 600,
      path: [...new Set([path.dirname(harnessCmd), ...DEFAULT_SYSTEM_PATH])],
      env_allow: ["HOME", "LANG"],
      harnesses: {
        [adapter]: { adapter, command: harnessCmd },
      },
      workdirs: { default: workdir },
    };
    const written = upsertRunnerProfile(runnerProfile, { env, hubUrl });
    stdout.write("Wrote runner profile " + runnerProfile.name + " to " + written.path + "\n");
    const report = await runCheck({ configPath: written.path, profileName: runnerProfile.name, stderr });
    stdout.write(JSON.stringify({ check: report.ok, bot_id: botId, switch_id: switchId }, null, 2) + "\n");
    if (!opts.yes && stdin.isTTY) {
      const yn = await prompt("Install a user service unit? [y/N]: ", stdin, stdout);
      if (yn === "y" || yn === "Y") {
        const unit = writeServiceUnit({
          profile: runnerProfile.name,
          command: mcpLaunch().command,
          configPath: written.path,
          homeDir: env.HOME || os.homedir(),
          logPath: path.join(terragradHome, "runner.log"),
        });
        if (unit) stdout.write("Wrote " + unit.path + "\nLoad with: " + unit.load + "\n");
      }
    }
  } else {
    const written = writeClientConfig(target, entry, { env, profile, spawn: io.spawn });
    stdout.write("Wrote " + target + " config at " + written.path + "\n");
    const id = await whoami({ hubUrl, apiKey, fetchImpl });
    stdout.write("Ready. bot_id=" + id.bot_id + " switch_id=" + id.switch_id + " role=" + (id.role || "") + "\n");
    stdout.write("Restart the GUI client if it does not pick up the new MCP server automatically.\n");
  }

  stdout.write("Key file (0600): " + keyFile + "\n");
  stdout.write("Note: 0600 stops other OS users; processes running as the same user can still read the file.\n");
  return 0;
}
