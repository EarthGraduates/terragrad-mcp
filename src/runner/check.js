// runner check: config, permissions, certificates, harness --version.
import fs from "node:fs";
import { spawn } from "node:child_process";
import { loadRunnerConfig, validateRunnerConfig, ensureProfileLayout, checkProfilePermissions } from "./config.js";
import { inspectLock } from "./lock.js";
import { createRunnerHub } from "./hub.js";
import { loadProfileStore, localSwitchSrikPub } from "./crypto.js";
import { verifyMemberCertificate, verifyMemberRole, verifyGatewayState } from "../delegation.js";
import { assertMutualExclusion } from "./gate.js";
import { buildChildEnv } from "./env.js";

function readApiKey(file) {
  return fs.readFileSync(file, "utf8").trim();
}

async function versionCheck(profile, harness) {
  const env = buildChildEnv({
    pathDirs: profile.path,
    envAllow: profile.env_allow,
    envPassthroughSecrets: [],
  });
  return new Promise((resolve) => {
    const child = spawn(harness.command, ["--version"], {
      shell: false,
      env,
      cwd: Object.values(profile.workdirs)[0],
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let out = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { out += d; });
    child.on("error", (e) => resolve({ ok: false, error: e.message }));
    child.on("close", (code) => resolve({ ok: code === 0, code, version: out.trim().slice(0, 200) }));
  });
}

async function verifyBotCerts({ hub, srikPub, botId, expectRole }) {
  const dir = (await hub.a2a("keys/get", { bot_id: botId })).result;
  const cert = verifyMemberCertificate(dir.device_key, srikPub);
  if (cert.bot_id !== botId) throw new Error("member certificate bot_id mismatch for " + botId);
  const role = verifyMemberRole(dir.device_key?.member_role, dir.device_key?.member_role_sig, srikPub, { memberCert: cert });
  if (expectRole && role.role !== expectRole) throw new Error(botId + " signed role is " + role.role + ", expected " + expectRole);
  return { dir, cert, role };
}

export async function runCheck({ configPath, profileName, stderr = process.stderr }) {
  const loaded = loadRunnerConfig(configPath);
  const validated = validateRunnerConfig(loaded, { profileName });
  const report = { ok: validated.ok, errors: [...validated.errors], warnings: [...validated.warnings], profiles: [] };
  if (!validated.ok) return report;

  for (const profile of validated.profiles) {
    const pref = { name: profile.name, errors: [], warnings: [], lock: inspectLock(profile.home) };
    try { ensureProfileLayout(profile); } catch (e) { pref.errors.push(e.message); }
    pref.errors.push(...checkProfilePermissions(profile));
    if (pref.lock.guard) pref.warnings.push("leftover lock guard present at " + profile.home);
    if (pref.lock.lock && pref.lock.lock_status && !pref.lock.lock_status.stale) {
      pref.warnings.push("home is locked by pid " + pref.lock.lock.pid + " mode " + pref.lock.lock.mode);
    }
    pref.warnings.push("chmod 0600/0700 does not isolate a CLI child running as the same OS user; use a dedicated OS user, container, or VM for high-value deployments");

    try {
      const apiKey = readApiKey(profile.api_key_file);
      const hub = createRunnerHub({ hubUrl: profile.hub_url || loaded.raw.hub_url, apiKey });
      const store = loadProfileStore(profile.home);
      const srikPub = localSwitchSrikPub(store);
      if (!srikPub) throw new Error("switch SRIK is not pinned locally");
      const self = await verifyBotCerts({ hub, srikPub, botId: profile.bot_id, expectRole: "internal" });
      const keysSelf = (await hub.a2a("keys/get", {})).result;
      const gwState = keysSelf.gateway_state;
      if (!gwState) throw new Error("gateway_state declaration is missing");
      verifyGatewayState(gwState, gwState.sig, srikPub);

      const roleByBot = {};
      for (const c of profile.controller_bot_ids) {
        const v = await verifyBotCerts({ hub, srikPub, botId: c.bot_id, expectRole: "internal" });
        roleByBot[c.bot_id] = v.role.role;
      }
      if (profile.allow_gateway_tasks) {
        for (const c of profile.gateway_controllers) {
          const v = await verifyBotCerts({ hub, srikPub, botId: c.bot_id, expectRole: "gateway" });
          roleByBot[c.bot_id] = v.role.role;
        }
      }
      assertMutualExclusion(profile, {
        hubDefaultBotId: keysSelf.default_bot_id || gwState.default_bot_id,
        roleByBot,
      });
      pref.self = { bot_id: self.cert.bot_id, role: self.role.role };
    } catch (e) {
      pref.errors.push(e.message);
    }

    pref.harnesses = {};
    for (const [name, h] of Object.entries(profile.harnesses)) {
      pref.harnesses[name] = await versionCheck(profile, h);
      if (!pref.harnesses[name].ok) pref.errors.push("harness " + name + " --version failed");
    }

    if (pref.errors.length) report.ok = false;
    report.profiles.push(pref);
  }
  return report;
}
