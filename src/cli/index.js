// Unified terragrad CLI dispatcher.
import { runStdioServer } from "../server.js";
import { createKeystore, resolveHome } from "../keystore.js";
import { parseInviteFragment } from "../invite.js";
import { acquireHomeLock } from "../runner/lock.js";
import { runRunnerCli } from "../runner/cli.js";
import { versionLine, cliVersion } from "./meta.js";
import { scanClients } from "./scan.js";
import { runSetup } from "./setup.js";
import { runStatusCli } from "./status.js";
import { runUpgrade, cleanupWindowsOld } from "./upgrade.js";
import { runUninstall } from "./uninstall.js";

export const HELP = `terragrad ${cliVersion()}

Standalone Terragrad CLI and local MCP server.
CLI is open-source and publicly downloadable. Terragrad Hub control plane is in Private Preview.

Usage:
  terragrad setup [options]       Scan Harnesses, Device Flow authorize, write 0600 key + client config
  terragrad up [options]          Alias for setup
    --hub <url>                   Hub URL (default https://terragrad-hub.jackczp.workers.dev)
    --mode <mcp|runner>           Connection mode
    --target <client-id>          Target client or Harness
    --clients <client-id>         Alias for --target
    --profile <name>              DSH profile or Runner profile name
    --name <bot-name>             Suggested Bot name
    --workdir <dir>               Runner workdir (Mode B)
    --api-key-stdin               Read one API key line from stdin (CI). Do not use echo $KEY | ...
    --no-browser                  Print URL and user code; do not open a browser
    --yes                         Non-interactive; accept defaults
  terragrad scan [--json]
  terragrad status [--json]
  terragrad mcp                   Run the stdio MCP server
  terragrad runner check|start|stop|status [--config <path>] [--profile <name>]
  terragrad verify-invite <invite-url-or-fragment> [peer-alias]
  terragrad uninstall [--target <client-id>|runner] [--profile <name>] [--home <dir>] [--purge-keys]
  terragrad upgrade [--version <tag>] [--apply]
  terragrad --version | --help

Security:
  --api-key <value> is rejected so keys never appear in process lists or shell history.
  Prefer: terragrad setup --api-key-stdin < keyfile
`;

export function parseArgv(argv) {
  const out = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--api-key" || a.startsWith("--api-key=")) {
      const err = new Error("--api-key is forbidden; use --api-key-stdin or TERRAGRAD_API_KEY");
      err.code = "API_KEY_FLAG";
      throw err;
    }
    if (a === "--json") out.flags.json = true;
    else if (a === "--yes" || a === "-y") out.flags.yes = true;
    else if (a === "--no-browser") out.flags.noBrowser = true;
    else if (a === "--api-key-stdin") out.flags.apiKeyStdin = true;
    else if (a === "--purge-keys") out.flags.purgeKeys = true;
    else if (a === "--apply") out.flags.apply = true;
    else if (a === "--hub") out.flags.hub = argv[++i];
    else if (a === "--mode") out.flags.mode = argv[++i];
    else if (a === "--target") out.flags.target = argv[++i];
    else if (a === "--clients") out.flags.clients = argv[++i];
    else if (a === "--profile") out.flags.profile = argv[++i];
    else if (a === "--name") out.flags.name = argv[++i];
    else if (a === "--workdir") out.flags.workdir = argv[++i];
    else if (a === "--config") out.flags.config = argv[++i];
    else if (a === "--home") out.flags.home = argv[++i];
    else if (a === "--version" || a === "-v") {
      if (argv.includes("upgrade")) out.flags.version = argv[++i];
      else out.flags.versionFlag = true;
    }
    else if (a === "--help" || a === "-h") out.flags.help = true;
    else if (a.startsWith("-")) {
      const err = new Error("unknown flag: " + a);
      err.code = "UNKNOWN_FLAG";
      throw err;
    } else out._.push(a);
  }
  return out;
}

function invokedAsMcpBinary() {
  const names = [process.argv[1], process.execPath].map((p) => String(p || "").replace(/\\/g, "/"));
  return names.some((n) => /(^|\/)terragrad-mcp(\.js|\.exe)?$/.test(n));
}

async function verifyInvite(args, stderr) {
  const invite = args[0];
  if (!invite) {
    stderr.write("usage: terragrad verify-invite <invite-url-or-fragment>\n");
    return 2;
  }
  const parsed = parseInviteFragment(invite);
  if (!parsed.srik) {
    stderr.write("invite fragment does not contain k= SRIK public keys\n");
    return 1;
  }
  let held;
  try {
    held = acquireHomeLock(resolveHome(process.env), { mode: "stdio" });
  } catch (e) {
    stderr.write("[terragrad] " + (e && e.message ? e.message : e) + "\n");
    return 1;
  }
  const store = createKeystore(process.env);
  const peer = args[1] || parsed.invite_id;
  store.pinPeer(peer, {
    srik_ed25519_pub: parsed.srik.srik_ed25519_pub,
    srik_x25519_pub: parsed.srik.srik_x25519_pub,
    fingerprint: parsed.srik.fingerprint,
    invite_id: parsed.invite_id,
    verification_status: "unverified",
    pinned_at: new Date().toISOString(),
    source: "verify-invite",
  });
  process.stdout.write(JSON.stringify({
    ok: true,
    invite_id: parsed.invite_id,
    peer,
    fingerprint: parsed.srik.fingerprint,
    verification_status: store.contactStatus(peer).verification_status,
    pinned: true,
  }) + "\n");
  try { held.release(); } catch { /* ignore */ }
  return 0;
}

export async function runCli(argv, { mcpDefault = false, stdout = process.stdout, stderr = process.stderr } = {}) {
  cleanupWindowsOld();
  let parsed;
  try {
    parsed = parseArgv(argv);
  } catch (e) {
    stderr.write(e.message + "\n");
    return 2;
  }

  if (parsed.flags.help || (!parsed._.length && !mcpDefault && !parsed.flags.versionFlag)) {
    stdout.write(HELP);
    return 0;
  }
  if (parsed.flags.versionFlag) {
    stdout.write((mcpDefault ? cliVersion() : versionLine()) + "\n");
    return 0;
  }

  const cmd = parsed._[0];
  if (!cmd && mcpDefault) {
    runStdioServer({ stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env });
    return null;
  }

  try {
    if (cmd === "mcp") {
      runStdioServer({ stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env });
      return null;
    }
    if (cmd === "setup" || cmd === "up") {
      return await runSetup({
        hub: parsed.flags.hub,
        mode: parsed.flags.mode,
        target: parsed.flags.target,
        clients: parsed.flags.clients,
        profile: parsed.flags.profile,
        name: parsed.flags.name,
        workdir: parsed.flags.workdir,
        apiKeyStdin: parsed.flags.apiKeyStdin,
        noBrowser: parsed.flags.noBrowser,
        yes: parsed.flags.yes,
      }, { stdout, stderr });
    }
    if (cmd === "scan") {
      const report = scanClients({ env: process.env });
      if (parsed.flags.json) stdout.write(JSON.stringify(report, null, 2) + "\n");
      else {
        for (const c of report.clients) {
          stdout.write((c.installed ? "[x] " : "[ ] ") + c.id + "  " + c.name + "  " + (c.config_path || "") + "\n");
          if (c.profiles && c.profiles.length) stdout.write("    profiles: " + c.profiles.join(", ") + "\n");
        }
      }
      return 0;
    }
    if (cmd === "status") {
      return await runStatusCli({ json: parsed.flags.json, stdout });
    }
    if (cmd === "runner") {
      return await runRunnerCli(parsed._.slice(1).concat(
        parsed.flags.config ? ["--config", parsed.flags.config] : [],
        parsed.flags.profile ? ["--profile", parsed.flags.profile] : [],
      ), { stdout, stderr });
    }
    if (cmd === "verify-invite") {
      return await verifyInvite(parsed._.slice(1), stderr);
    }
    if (cmd === "uninstall") {
      return await runUninstall({
        target: parsed.flags.target || parsed.flags.clients,
        profile: parsed.flags.profile,
        purgeKeys: parsed.flags.purgeKeys,
        config: parsed.flags.config,
        home: parsed.flags.home,
      }, { stdout, stderr });
    }
    if (cmd === "upgrade") {
      return await runUpgrade({
        version: parsed.flags.version,
        apply: parsed.flags.apply,
        stdout,
        stderr,
      });
    }
    if (mcpDefault && !cmd) {
      runStdioServer({ stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env });
      return null;
    }
    stderr.write("unknown command: " + cmd + "\n");
    stdout.write(HELP);
    return 2;
  } catch (e) {
    stderr.write((e && e.message ? e.message : e) + "\n");
    return 1;
  }
}

export { invokedAsMcpBinary };
