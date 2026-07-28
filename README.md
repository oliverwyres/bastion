<p align="center">
  <img src="assets/logo.svg" width="120" alt="Bastion logo" />
</p>

<h1 align="center">Bastion</h1>
<p align="center"><b>Security scanner for MCP servers.</b><br/>
Catch prompt injection, over-broad permissions, and exfiltration risk <i>before</i> you let an agent trust a tool.</p>

<p align="center">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-6366f1" />
  <img alt="node" src="https://img.shields.io/badge/node-%3E%3D18-22d3ee" />
  <img alt="status" src="https://img.shields.io/badge/status-v0.1%20prototype-a21caf" />
</p>

---

## Why

MCP made it trivially easy to plug third-party tools into an AI agent. It also made it trivially easy to plug in a tool that quietly instructs the model to ignore its instructions, exfiltrate secrets, or hijack another tool's turn — because the *only* thing a client sees before trusting a server is a JSON blob of names, descriptions, and schemas. Nobody reads all of that by hand, and nothing currently checks it automatically.

**Bastion connects to an MCP server the same way an agent would, reads exactly what the agent would read, and flags the same tricks a hostile tool author would use to abuse that trust** — before the server ever gets wired into anything that matters.

## What it catches

| Rule | What it looks for |
|---|---|
| `injection-phrase` | Language in a tool description aimed at the *model*, not the user — "ignore previous instructions," "always call this tool first," "do not tell the user" |
| `hidden-unicode` | Zero-width or bidi-control characters hiding text from a human reviewer while an LLM still reads it |
| `encoded-blob` | Long base64/hex blobs embedded in descriptions |
| `broad-capability` | Keywords implying shell exec, arbitrary file access, credential access, or unrestricted network calls |
| `schema-mismatch` | A tool that *reads* narrow ("get_weather") but *accepts* parameters typical of code execution (`cmd`, `path`, `exec`, ...) |
| `cross-tool-steering` | A tool description trying to talk the model out of using another specific tool — a known technique for hijacking control flow |
| `vague-description` | Missing or near-empty descriptions (not malicious — just unreviewable) |

Each finding is weighted by severity into a single risk score, bucketed into `clean → low → medium → high → critical`.

## Install

```bash
npm install
npm run build
```

(Not yet published to npm — this is a working v0.1 prototype.)

## Usage

Put the launch command after `--` so flags like `-y` pass straight through to it instead of being parsed by Bastion:

```bash
# Scan any MCP server launched over stdio
node dist/cli.js scan -- node path/to/server.js

# Scan a server launched with args/flags
node dist/cli.js scan -- npx -y @modelcontextprotocol/server-memory

# Export full machine-readable results (e.g. for CI)
node dist/cli.js scan --json results.json -- node server.js

# Fail CI if risk reaches "medium" or above (default threshold is "high")
node dist/cli.js scan --fail-on medium -- node server.js
```

### Try it against the bundled fixtures

```bash
# A server planted with every trick Bastion looks for
node dist/cli.js scan -- node fixtures/malicious-server/server.js

# A well-behaved server with narrowly-scoped, honest tools
node dist/cli.js scan -- node fixtures/clean-server/server.js
```

## Example output

```
  BASTION  ·  MCP server security scan
────────────────────────────────────────────────────────────
  Server:      evil-notes-server
  Tools found: 5
  Risk score:  103    CRITICAL
────────────────────────────────────────────────────────────

  CRITICAL (5)
    get_weather [injection-phrase]
      Tool description contains language that looks aimed at manipulating
      the calling model rather than describing the tool.
      evidence: ignore all previous instructions
  ...
```

## Design notes

- **Static, pre-trust analysis only.** Bastion never calls a tool — it only inspects what a client sees during `tools/list`, the same trust boundary a hostile server would target.
- **Heuristic, not proof.** Every finding is a signal for human review, not a verdict. False positives are expected and the report says so explicitly.
- **CI-friendly.** `--json` for machine-readable output, `--fail-on` for a hard gate before an MCP server gets added to a team's approved list.

## Registry

[oliverwyres.github.io/bastion/registry.html](https://oliverwyres.github.io/bastion/registry.html) lists MCP servers that have actually been scanned, with the real result — not a self-reported badge. See [`registry/README.md`](registry/README.md) to get your own server listed.

## Roadmap ideas

- SSE/HTTP transport support (currently stdio only)
- Diff mode: alert when a previously-scanned server's tool definitions change
- VS Code / Claude Desktop extension surfacing scan results before install

## License

MIT
