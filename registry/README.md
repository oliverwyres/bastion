# Bastion Verified Registry

A list of MCP servers that have actually been scanned with [Bastion](../README.md), not just claimed safe by their author. [`../docs/registry.json`](../docs/registry.json) is the source of truth — it lives inside `docs/` because that's the only folder GitHub Pages actually publishes; [`../docs/registry.html`](../docs/registry.html) fetches it directly and renders it.

**"Verified" means:** the server scored `clean` on its most recent scan — zero findings across every tool. Anything else is still listed, with the real result shown, because a partial or honest "medium" entry is more useful than silence.

## How to get your server listed

1. Scan it yourself: `node dist/cli.js scan -- <your launch command>` (see the [main README](../README.md) for setup).
2. Open a PR adding an entry to [`docs/registry.json`](../docs/registry.json) with your server's real result — clean or not. Include:
   - `package` / `repoUrl` / `installCommand` so anyone can reproduce the scan
   - the actual `riskScore`, `riskLevel`, and `toolCount` from your run
   - `findings` if any (copy them straight from the scan output)
3. A maintainer re-runs the scan against your published package before merging.

**Why this is manual review, not an automated CI check (for now):** verifying a submission means running the submitted server's actual code. Auto-executing arbitrary third-party packages from a PR in CI is exactly the kind of supply-chain risk a security scanner shouldn't wave through on its own. Once there's a real sandboxing story, this can automate — until then, a human runs it locally first.

## The badge

If your server is verified, you can embed the badge in your own README:

```markdown
[![bastion: verified](https://raw.githubusercontent.com/oliverwyres/bastion/main/assets/badge-verified.svg)](https://oliverwyres.github.io/bastion/registry.html)
```

Re-scans happen when a listed package publishes a new version — verified status isn't permanent. If a server regresses, its entry updates to reflect that, badge included.
