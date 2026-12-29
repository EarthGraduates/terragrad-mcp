import * as claude from "./claude-code.js";
import * as gemini from "./gemini-cli.js";
import * as codex from "./codex-cli.js";
import * as dsh from "./dsh-headless.js";
import * as custom from "./custom.js";

const ADAPTERS = {
  "claude-code": claude,
  "gemini-cli": gemini,
  "codex-cli": codex,
  "dsh-headless": dsh,
  custom,
};

export function getAdapter(name) {
  const mod = ADAPTERS[name];
  if (!mod) throw Object.assign(new Error("unknown adapter: " + name), { code: "UNKNOWN_ADAPTER" });
  return mod;
}

export function adapterNames() {
  return Object.keys(ADAPTERS);
}

export { ADAPTERS };
