// Build metadata. bun build --compile --define replaces the embedded identifiers.
import { SERVER_VERSION } from "../server.js";

function unwrapDefine(value) {
  const s = String(value ?? "").trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function readEmbedded(name) {
  try {
    if (name === "version") return unwrapDefine(TERRAGRAD_EMBEDDED_VERSION);
    if (name === "commit") return unwrapDefine(TERRAGRAD_EMBEDDED_COMMIT);
    if (name === "run") return unwrapDefine(TERRAGRAD_EMBEDDED_RUN_ID);
    if (name === "standalone") return unwrapDefine(TERRAGRAD_STANDALONE);
  } catch {
    /* not compiled with --define */
  }
  return "";
}

export function cliVersion() {
  return String(readEmbedded("version") || SERVER_VERSION);
}

export function cliCommit() {
  const embedded = String(readEmbedded("commit") || "").trim();
  if (embedded) return embedded;
  const env = String(process.env.TERRAGRAD_BUILD_COMMIT || process.env.GITHUB_SHA || "").trim();
  if (env) return env.slice(0, 40);
  return "dev";
}

export function cliRunId() {
  return String(readEmbedded("run") || process.env.GITHUB_RUN_ID || "").trim();
}

export function versionLine() {
  return "terragrad " + cliVersion() + " (" + cliCommit() + ")";
}

export const DEFAULT_HUB_URL = "https://terragrad-hub.jackczp.workers.dev";
export const GITHUB_REPO = "EarthGraduates/terragrad-mcp";
