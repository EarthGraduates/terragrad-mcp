// Resolve how this process was launched: compiled standalone binary vs Node/npm.
import path from "node:path";

function unwrapDefine(value) {
  const s = String(value ?? "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

export function isStandaloneBinary() {
  try {
    const flag = unwrapDefine(TERRAGRAD_STANDALONE);
    return flag === "1" || flag === "true";
  } catch {
    return false;
  }
}

export function mcpLaunch({
  execPath = process.execPath,
  argv1 = process.argv[1] || "",
} = {}) {
  if (isStandaloneBinary()) {
    return { command: execPath, args: ["mcp"] };
  }
  const base = path.basename(execPath).replace(/\.exe$/i, "");
  if ((base === "terragrad" || base === "terragrad-mcp") && !String(argv1).endsWith(".js")) {
    return { command: execPath, args: ["mcp"] };
  }
  if (String(argv1).endsWith(".js")) {
    return { command: execPath, args: [path.resolve(argv1), "mcp"] };
  }
  return { command: execPath, args: ["mcp"] };
}

export function runnerLaunch(opts) {
  const launch = mcpLaunch(opts);
  return {
    command: launch.command,
    prefixArgs: launch.args.filter((a) => a !== "mcp"),
  };
}
