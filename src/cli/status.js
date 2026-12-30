// terragrad status: bot identity, hub, key file, E2EE, runner, clients.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { resolveApiKey } from "../api-key.js";
import { resolveHome, createKeystore } from "../keystore.js";
import { scanClients } from "./scan.js";
import { defaultRunnerConfigPath } from "./installers.js";
import { runStatus } from "../runner/status.js";
import { DEFAULT_HUB_URL } from "./meta.js";

function configuredClients(scan) {
  const out = [];
  for (const c of scan.clients) {
    const paths = [];
    if (c.id === "dsh") {
      for (const profile of c.profiles || []) {
        paths.push(path.join(scan.home, ".dsh", "profiles", profile, "cordis.patch.yml"));
      }
    } else if (c.config_path) paths.push(c.config_path);
    for (const file of paths) {
      if (!file || !fs.existsSync(file)) continue;
      const raw = fs.readFileSync(file, "utf8");
      if (raw.includes("terragrad")) out.push({ id: c.id, path: file });
    }
  }
  return out;
}

export async function runStatusCli({ json = false, env = process.env, stdout = process.stdout, fetchImpl = fetch } = {}) {
  const hubUrl = String(env.TERRAGRAD_HUB_URL || DEFAULT_HUB_URL).replace(/\/+$/, "");
  const resolved = resolveApiKey(env, { stderr: process.stderr });
  const home = resolveHome(env);
  const store = createKeystore(env);
  let identity = null;
  let hubReachable = false;
  let hubError = null;
  try {
    const res = await fetchImpl(hubUrl + "/a2a", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(resolved.key ? { Authorization: "Bearer " + resolved.key } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: "status", method: "switch/info", params: {} }),
    });
    hubReachable = res.ok || res.status === 401;
    if (resolved.key && res.ok) {
      const body = await res.json();
      identity = body.result || null;
    }
  } catch (e) {
    hubError = e.message;
  }

  const keyFile = env.TERRAGRAD_API_KEY_FILE || (fs.existsSync(path.join(home, "bot.key")) ? path.join(home, "bot.key") : null);
  let keyMode = null;
  if (keyFile && fs.existsSync(keyFile)) {
    try { keyMode = (fs.statSync(keyFile).mode & 0o777).toString(8); } catch { /* ignore */ }
  }

  let runner = null;
  const runnerPath = defaultRunnerConfigPath(env);
  if (fs.existsSync(runnerPath)) {
    try { runner = runStatus({ configPath: runnerPath }); } catch (e) { runner = { ok: false, error: e.message }; }
  }

  const scan = scanClients({ env });
  const report = {
    hub_url: hubUrl,
    hub_reachable: hubReachable,
    hub_error: hubError,
    identity,
    terragrad_home: home,
    api_key_source: resolved.source,
    api_key_error: resolved.error,
    key_file: keyFile,
    key_file_mode: keyMode,
    key_file_note: "0600 stops other OS users; processes running as the same OS user can still read the file",
    e2ee: {
      srik: Boolean(store.loadSrik()),
      require_e2ee: Boolean(store.loadPolicy().require_e2ee),
    },
    runner,
    clients: configuredClients(scan),
    scan: scan.installed,
  };

  if (json) stdout.write(JSON.stringify(report, null, 2) + "\n");
  else {
    stdout.write("Hub: " + hubUrl + (hubReachable ? " (reachable)" : " (unreachable)") + "\n");
    if (identity) stdout.write("Bot: " + identity.bot_id + " switch=" + identity.switch_id + " role=" + identity.role + "\n");
    stdout.write("Home: " + home + "\n");
    stdout.write("Key source: " + resolved.source + (keyFile ? " file=" + keyFile + " mode=" + keyMode : "") + "\n");
    stdout.write(report.key_file_note + "\n");
    stdout.write("E2EE SRIK local: " + report.e2ee.srik + " require_e2ee=" + report.e2ee.require_e2ee + "\n");
    stdout.write("Configured clients: " + (report.clients.map((c) => c.id).join(", ") || "(none)") + "\n");
    stdout.write("Detected clients: " + (scan.installed.join(", ") || "(none)") + "\n");
  }
  return 0;
}
