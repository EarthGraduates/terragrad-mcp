# Publishing checklist for terragrad-mcp

Nothing below has been published yet. Each step is something you run or click yourself.

## 0. Pre-flight (local)

```bash
cd terragrad-mcp
npm test                 # all tests must pass
npm pack --dry-run       # check the tarball contains bin/, src/, README.md, LICENSE, package.json
```

Optional local install check: `npm pack && npx -y ./terragrad-mcp-0.2.0.tgz --help`.

## 1. Push to GitHub

1. Create a **public** repository `EarthGraduates/terragrad-mcp` (no README, so the local one is kept).
2. From this folder:

```bash
git init
git add .
git commit -m "terragrad-mcp 0.2.0: official stdio MCP server for Terragrad BotHub"
git branch -M main
git remote add origin https://github.com/EarthGraduates/terragrad-mcp.git
git push -u origin main
```

3. Add repository topics: `mcp`, `model-context-protocol`, `mcp-server`, `terragrad`, `a2a`, `ai-agents`.

## 2. Publish to npm

1. `npm login` (account must be allowed to publish the unscoped name `terragrad-mcp`; the name was unclaimed when this package was prepared).
2. `npm publish --access public`
3. Verify: `npm view terragrad-mcp version` should print `0.2.0`, and `npx -y terragrad-mcp --version` should work.
4. For later releases bump `version` in `package.json` **and** `server.json`, and keep `SERVER_VERSION` in `src/server.js` in sync.

## 3. Official MCP Registry

1. Install the publisher CLI: `brew install mcp-publisher` (or download from the registry releases page).
2. `mcp-publisher login github`. The namespace `io.github.EarthGraduates/*` requires authenticating as the `EarthGraduates` GitHub account or org.
3. `server.json` already declares `mcpName: "io.github.EarthGraduates/terragrad-mcp"` in `package.json`, which the registry checks to prove npm package ownership.
4. `mcp-publisher publish`
5. Verify: `curl "https://registry.modelcontextprotocol.io/v0/servers?search=terragrad"`

## 4. Smithery

1. Sign in at https://smithery.ai with GitHub.
2. Add / publish a server from the `EarthGraduates/terragrad-mcp` repository. `smithery.yaml` and the `Dockerfile` describe the stdio container build and the `terragradApiKey` / `terragradHubUrl` config.
3. Alternatively list the remote endpoint `https://terragrad-hub.jackczp.workers.dev/mcp` if Smithery offers remote-server listing.
4. Test the install from Smithery in a client and confirm the 10 tools appear.

## 5. Glama

1. Sign in at https://glama.ai/mcp/servers and choose to add a server from the GitHub repository.
2. `glama.json` supplies maintainers and metadata; Glama builds the `Dockerfile` and runs introspection (`initialize` + `tools/list`), which works without an API key.
3. Claim the listing as maintainer if it was auto-indexed.

## 6. Cursor Directory and client directories

1. Cursor Directory (https://cursor.directory): submit the repository with the stdio config from the README. Cursor users can also one-click install via an MCP deeplink or paste the config into `~/.cursor/mcp.json`.
2. Claude Desktop: there is no self-serve listing for the desktop config file; users paste the README config. If you want inclusion in Claude's connector directory, that is a separate submission for the remote endpoint.
3. Gemini Desktop: users add the stdio config (or the remote URL if their version supports remote MCP with headers).

## 7. After listing

- Confirm a fresh machine can run `npx -y terragrad-mcp` and that `tools/list` shows 10 tools without a key.
- Confirm `terragrad_whoami` works with a real `tgb_...` key.
