// Remove Terragrad client entries, optionally stop runner and purge keys.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanClients } from "./scan.js";
import { removeClientConfig, removeRunnerProfile, defaultRunnerConfigPath } from "./installers.js";
import { resolveConfigPath } from "../runner/config.js";
import { stopRunner } from "./service.js";
import { resolveHome } from "../keystore.js";

function terragradRoot(env) {
  return path.join(env.HOME || env.USERPROFILE || os.homedir(), ".terragrad");
}

function collectKeyFiles({ env, home }) {
  const files = new Set();
  const add = (p) => {
    if (p) files.add(path.resolve(p));
  };
  add(path.join(resolveHome(env), "bot.key"));
  if (env.TERRAGRAD_API_KEY_FILE) add(env.TERRAGRAD_API_KEY_FILE);
  if (home) add(path.join(path.resolve(home), "bot.key"));

  const root = terragradRoot(env);
  if (fs.existsSync(root)) {
    for (const name of fs.readdirSync(root)) {
      const dir = path.join(root, name);
      try {
        if (fs.statSync(dir).isDirectory()) add(path.join(dir, "bot.key"));
      } catch { /* ignore */ }
    }
  }

  const runnerCfg = defaultRunnerConfigPath(env);
  if (fs.existsSync(runnerCfg)) {
    try {
      const doc = JSON.parse(fs.readFileSync(runnerCfg, "utf8"));
      for (const profile of doc.profiles || []) {
        if (profile && profile.api_key_file) add(profile.api_key_file);
        if (profile && profile.home) add(path.join(profile.home, "bot.key"));
      }
    } catch { /* ignore corrupt runner.json */ }
  }
  return [...files];
}

export async function runUninstall(opts, { env = process.env, stdout = process.stdout, stderr = process.stderr } = {}) {
  const target = opts.target;
  if (!target || target === "runner") {
    const cfg = defaultRunnerConfigPath(env);
    if (fs.existsSync(cfg)) {
      try { stopRunner({ configPath: resolveConfigPath(opts.config), profileName: opts.profile, stdout, stderr }); } catch { /* ignore */ }
      if (opts.profile) removeRunnerProfile(opts.profile, { env });
    }
    if (target === "runner") {
      stdout.write("Runner uninstall complete. Restore from .bak files if needed.\n");
      return 0;
    }
  }

  const scan = scanClients({ env });
  const ids = target && target !== "runner" ? [target] : scan.clients.map((c) => c.id);
  for (const id of ids) {
    try {
      const dshProfiles = ((scan.clients.find((c) => c.id === "dsh") || {}).profiles || []);
      const profile = opts.profile || dshProfiles[0];
      if (id === "dsh" && !profile) continue;
      const r = removeClientConfig(id, { env, profile });
      if (r && r.removed !== false) stdout.write("Removed terragrad from " + id + " (" + r.path + ")\n");
    } catch (e) {
      stderr.write("uninstall " + id + ": " + e.message + "\n");
    }
  }

  if (opts.purgeKeys) {
    const purged = [];
    for (const key of collectKeyFiles({ env, home: opts.home })) {
      try {
        if (fs.existsSync(key) && fs.lstatSync(key).isFile()) {
          fs.unlinkSync(key);
          purged.push(key);
        }
      } catch { /* ignore */ }
    }
    stdout.write("Purged key files: " + (purged.join(", ") || "(none found)") + "\n");
  } else {
    stdout.write("Key files were left in place. Re-run with --purge-keys to delete ~/.terragrad/<slug>/bot.key. Backups use the .bak.<timestamp> suffix.\n");
  }
  return 0;
}

export { collectKeyFiles };
