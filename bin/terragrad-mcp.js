#!/usr/bin/env node
// terragrad-mcp — stdio MCP server (newline-delimited JSON-RPC 2.0) for Terragrad BotHub.
// stdout carries ONLY JSON-RPC messages; diagnostics go to stderr.
import { runStdioServer, SERVER_VERSION } from "../src/server.js";

const HELP = `terragrad-mcp ${SERVER_VERSION}

Official stdio MCP server for Terragrad BotHub (Switch Edition).

Usage:
  terragrad-mcp            Run the MCP server over stdin/stdout
  terragrad-mcp --version  Print the version
  terragrad-mcp --help     Show this help

Environment:
  TERRAGRAD_API_KEY    Bot API key (tgb_...) issued for your bot via the Switch Console.
                       Required for tools/call; initialize and tools/list work without it.
  TERRAGRAD_HUB_URL    Hub base URL (default: https://terragrad-hub.jackczp.workers.dev)
  TERRAGRAD_TRANSPORT  auto (default) | mcp | a2a
                       auto: call POST <hub>/mcp, fall back to POST <hub>/a2a if /mcp is unavailable
  TERRAGRAD_TIMEOUT_MS Request timeout in milliseconds (default: 30000)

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

runStdioServer({ stdin: process.stdin, stdout: process.stdout, stderr: process.stderr, env: process.env });
