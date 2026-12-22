# Cribl AI Observability Plugins

Standalone dual-marketplace monorepo for Cribl AI Observability policy enforcement plugins across AI coding agents (Claude Code and OpenAI Codex).

Each plugin evaluates your organization's Cribl AI Observability policy locally on prompts, tool inputs, and tool results, fails closed when a policy cannot load or a check fails, and reports violations and session heartbeats over OTLP/HTTP JSON.

## Repository Layout

```text
ai-o11y-plugins/
├── .claude-plugin/marketplace.json   # Claude Code plugin marketplace catalog -> ./packages/claude
├── .agents/plugins/marketplace.json  # OpenAI Codex plugin marketplace catalog -> ./packages/codex
├── package.json                      # npm workspaces + root build/check/test scripts
└── packages/
    ├── policy-core/                  # Shared policy schema, regex engine, OTLP events, queue, and source logic
    ├── claude/                       # Claude Code plugin (bundles policy-core into hooks/core.bundle.js)
    └── codex/                        # OpenAI Codex plugin & CLI (bundles policy-core into dist/cribl-codex-policy.mjs)
```

## Installing Plugins

### Claude Code

For single-user or pilot installs on Claude Code `2.1.275` or later:

```sh
/plugin install cribl-ai-o11y-policy --marketplace criblio/ai-o11y-plugins
```

For organization-wide managed enforcement (recommended), pin the marketplace `ref` to a `claude-vX.Y.Z` release tag in managed `settings.json`. See [`packages/claude/README.md`](./packages/claude/README.md) for full managed settings, least-privilege `MacroRead` setup, and offline `policy_file` mode.

### OpenAI Codex

Register the Codex marketplace (sparse checkout keeps installs minimal) and add the plugin:

```sh
codex plugin marketplace add criblio/ai-o11y-plugins --sparse .agents/plugins --sparse packages/codex
codex plugin add cribl-ai-o11y-policy@ai-o11y-plugins
```

Then run `configure` and `doctor` (or follow the bundled `setup` skill) and approve the hooks in `/hooks`. See [`packages/codex/README.md`](./packages/codex/README.md) for pilot configuration, `requirements.toml` enterprise lockdown, and offline `policy_file` mode.

## Per-Client Release Tags

Claude Code and Codex plugins are versioned and tagged independently so organizations can pin and roll out each client on its own cadence:

- **Claude Code:** `claude-vX.Y.Z` (current: `claude-v0.1.2`)
- **OpenAI Codex:** `codex-vX.Y.Z` (current: `codex-v0.1.2`)

Pushing a `claude-vX.Y.Z` or `codex-vX.Y.Z` tag triggers [`.github/workflows/release.yml`](./.github/workflows/release.yml), which verifies bundle freshness, version parity, and `npm test`, then publishes the GitHub Release (attaching `cribl-codex-policy-X.Y.Z.tar.gz` and `.sha256` for Codex MDM deployments). You can also trigger it manually via **Actions → Release Plugin → Run workflow** for an existing tag.

## Development

Requires **Node.js 20+**.

```sh
npm install
npm run build
npm run check:bundle
npm test
npm run validate:claude
```

### Root Scripts

| Script                      | Purpose                                                                                                       |
| --------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `npm run build`             | Rebuild self-contained bundles for `packages/claude` and `packages/codex`                                     |
| `npm run check:bundle`      | Verify committed bundles match `packages/policy-core` and plugin sources                                      |
| `npm test`                  | Run unit and bundle tests across `policy-core`, `claude`, and `codex`                                         |
| `npm run test:core`         | Run `packages/policy-core` unit and schema tests                                                              |
| `npm run test:claude`       | Run `packages/claude` unit and bundle freshness tests                                                         |
| `npm run test:codex`        | Run `packages/codex` unit, bundle, worker, and E2E tests                                                      |
| `npm run validate:claude`   | Validate both the root marketplace manifest and `packages/claude` plugin                                      |
| `npm run package:codex:mdm` | Build the Codex enterprise MDM archive (`packages/codex/release/cribl-codex-policy-X.Y.Z.tar.gz` + `.sha256`) |

To run Claude Code's hook-wiring test suite:

```sh
cd packages/claude && claude plugin test
```
