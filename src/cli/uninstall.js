// Remove Terragrad client entries, optionally stop runner and purge keys.
import fs from "node:fs";
import path from "node:path";
import { scanClients } from "./scan.js";
import { removeClientConfig, removeRunnerProfile, defaultRunnerConfigPath } from "./installers.js";
import { resolveConfigPath } from "../runner/config.js";
import { stopRunner } from "./service.js";
import { resolveHome } from "../keystore.js";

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
      const profile = opts.profile || ((scan.clients.find((c) => c.id === "dsh") || {}).profiles || [])[0];
      const r = removeClientConfig(id, { env, profile });
      if (r && r.removed !== false) stdout.write("Removed terragrad from " + id + " (" + r.path + ")\n");
    } catch (e) {
      stderr.write("uninstall " + id + ": " + e.message + "\n");
    }
  }

  if (opts.purgeKeys) {
    const home = resolveHome(env);
    const key = path.join(home, "bot.key");
    try { if (fs.existsSync(key)) fs.unlinkSync(key); } catch { /* ignore */ }
    stdout.write("Purged key file if present: " + key + "\n");
  } else {
    stdout.write("Key files were left in place. Re-run with --purge-keys to delete bot.key. Backups use the .bak.<timestamp> suffix.\n");
  }
  return 0;
}
