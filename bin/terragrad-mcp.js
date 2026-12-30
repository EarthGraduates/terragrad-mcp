#!/usr/bin/env node
// terragrad-mcp — stdio MCP server (newline-delimited JSON-RPC 2.0) for Terragrad BotHub.
// stdout carries ONLY JSON-RPC messages; diagnostics go to stderr.
// No-argument invocation remains the v0.4.x MCP server. Subcommands match the unified CLI
// when present, except that a bare start still launches MCP.
import { runCli } from "../src/cli/index.js";
import { runStdioServer, SERVER_VERSION } from "../src/server.js";
import { createKeystore, resolveHome } from "../src/keystore.js";
import { parseInviteFragment } from "../src/invite.js";
import { runRunnerCli } from "../src/runner/cli.js";
import { acquireHomeLock } from "../src/runner/lock.js";

const HELP = `terragrad-mcp ${SERVER_VERSION}

Official stdio MCP server for Terragrad BotHub (Switch Edition).
Local zero-knowledge E2EE lives in this package. Remote MCP is not E2EE.

Usage:
  terragrad-mcp                         Run the MCP server over stdin/stdout
  terragrad-mcp --version               Print the version
  terragrad-mcp --help                  Show this help
  terragrad-mcp verify-invite <invite>  Pin the peer SRIK from a local invite fragment
  terragrad-mcp runner check [--config <path>] [--profile <name>]
  terragrad-mcp runner start [--config <path>] [--profile <name>]
  terragrad-mcp runner stop [--config <path>] [--profile <name>]
  terragrad-mcp runner status [--config <path>] [--profile <name>]

Environment:
  TERRAGRAD_API_KEY    Bot API key (tgb_...) issued for your bot via the Switch Console.
                       Takes priority over TERRAGRAD_API_KEY_FILE.
  TERRAGRAD_API_KEY_FILE  Absolute path to a 0600 file containing the bot API key.
  TERRAGRAD_HUB_URL    Hub base URL (default: https://terragrad-hub.jackczp.workers.dev)
  TERRAGRAD_TRANSPORT  auto (default) | mcp | a2a
                       auto: call POST <hub>/mcp, fall back to POST <hub>/a2a if /mcp is unavailable
  TERRAGRAD_TIMEOUT_MS Request timeout in milliseconds (default: 30000)
  TERRAGRAD_HOME       Local keystore directory (default: ~/.terragrad)

Console: https://terragrad-hub.jackczp.workers.dev/console
`;

const args = process.argv.slice(2);
if (args.includes("--version") || args.includes("-v")) {
  process.stdout.write(SERVER_VERSION + "\n");
  process.exit(0);
}
if (args.includes("--help") || args.includes("-h")) {
  process.stdout.write(HELP);
  process.exit(0);
}

if (args[0] === "verify-invite") {
  const invite = args[1];
  if (!invite) {
    process.stderr.write("usage: terragrad-mcp verify-invite <invite-url-or-fragment>\n");
    process.exit(2);
  }
  const parsed = parseInviteFragment(invite);
  if (!parsed.srik) {
    process.stderr.write("invite fragment does not contain k= SRIK public keys\n");
    process.exit(1);
  }
  let held;
  try {
    held = acquireHomeLock(resolveHome(process.env), { mode: "stdio" });
  } catch (e) {
    process.stderr.write("[terragrad-mcp] " + (e && e.message ? e.message : e) + "\n");
    process.exit(1);
  }
  const store = createKeystore(process.env);
  const peer = args[2] || parsed.invite_id;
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
  process.exit(0);
}

if (args[0] === "runner") {
  const code = await runRunnerCli(args.slice(1));
  process.exit(code);
}

if (args[0] && !args[0].startsWith("-")) {
  const code = await runCli(args, { mcpDefault: true });
  if (code !== null && code !== undefined) process.exit(code);
} else {
  runStdioServer({ stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env });
}
