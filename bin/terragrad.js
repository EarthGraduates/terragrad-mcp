#!/usr/bin/env node
import { runCli } from "../src/cli/index.js";

const code = await runCli(process.argv.slice(2), { mcpDefault: false });
if (code !== null && code !== undefined) process.exit(code);
