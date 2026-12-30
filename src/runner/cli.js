import { resolveConfigPath } from "./config.js";
import { runCheck } from "./check.js";
import { runStatus } from "./status.js";
import { startRunner } from "./runner.js";
import { stopRunner } from "../cli/service.js";

function parseRunnerArgs(argv) {
  const out = { cmd: argv[0], config: undefined, profile: undefined };
  for (let i = 1; i < argv.length; i++) {
    if (argv[i] === "--config") out.config = argv[++i];
    else if (argv[i] === "--profile") out.profile = argv[++i];
  }
  return out;
}

export async function runRunnerCli(argv, { stdout = process.stdout, stderr = process.stderr } = {}) {
  const args = parseRunnerArgs(argv);
  const configPath = resolveConfigPath(args.config);
  if (args.cmd === "check") {
    const report = await runCheck({ configPath, profileName: args.profile, stderr });
    stdout.write(JSON.stringify(report, null, 2) + "\n");
    return report.ok ? 0 : 1;
  }
  if (args.cmd === "status") {
    const report = runStatus({ configPath, profileName: args.profile });
    stdout.write(JSON.stringify(report, null, 2) + "\n");
    return report.ok ? 0 : 1;
  }
  if (args.cmd === "start") {
    try {
      await startRunner({ configPath, profileName: args.profile, stderr });
      return 0;
    } catch (e) {
      stderr.write("[terragrad-mcp] runner start failed: " + (e && e.message ? e.message : e) + "\n");
      return 1;
    }
  }
  if (args.cmd === "stop") {
    try {
      return stopRunner({ configPath, profileName: args.profile, stdout, stderr });
    } catch (e) {
      stderr.write("[terragrad-mcp] runner stop failed: " + (e && e.message ? e.message : e) + "\n");
      return 1;
    }
  }
  stderr.write("usage: terragrad-mcp runner check|start|stop|status [--config <path>] [--profile <name>]\n");
  return 2;
}
