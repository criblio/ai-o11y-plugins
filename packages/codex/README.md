# Cribl AI Observability Policy for Codex

This Codex plugin and CLI (`cribl-codex-policy`) enforces your org-wide Cribl AI Observability policy on Codex prompts, tool inputs, and tool results using local regex evaluation, and reports violations and heartbeats over OTLP/HTTP JSON.

## Requirements

- **Codex CLI `0.173.0` or later** (minimum release supporting host-level fail-closed `onFailure: "block"`, `PreToolUse` `updatedInput`, and `allow_managed_hooks_only`).
- **Node.js `20` or later** on `PATH` (zero runtime npm dependencies; `dist/cribl-codex-policy.mjs` is a single self-contained ESM bundle).
- Local execution environment (`requires_local_executor: true`).

## Surface and Action Mapping

Each rule in the org policy sets an action (`off`, `detect`, `redact`, or `block`) per surface. When multiple rules match, the strongest action wins (`block > redact > detect`) and every matched rule emits its own violation event.

| Surface       | Codex Hook          | `detect`                | `redact`                                                                                                                                                                                                                                        | `block`                                                                 |
| ------------- | ------------------- | ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `prompt`      | `UserPromptSubmit`  | Allow + report `detect` | **Fail closed** (`decision: "block"`) + report `redaction_failed` (Codex `UserPromptSubmit` cannot rewrite prompts in place)                                                                                                                    | Block (`decision: "block"`) + report `block`                            |
| `tool_input`  | `PreToolUse` (`*`)  | Allow + report `detect` | Rewrite via `hookSpecificOutput.updatedInput` + report `redact`; if rewritten shape is invalid (`Bash`/`apply_patch` missing string `command` or key collapse), fail closed (`deny`) + report `redaction_failed`                                | Deny (`hookSpecificOutput.permissionDecision: "deny"`) + report `block` |
| `tool_output` | `PostToolUse` (`*`) | Allow + report `detect` | **Direct-mode string (<= 64 KB):** redact via `continue: false` + report `redact`. **Code Mode (`parent_tool_use_id != null`), non-string, or > 64 KB:** fail closed (`decision: "block"`, never `continue: false`) + report `redaction_failed` | Block (`decision: "block"`, never `continue: false`) + report `block`   |

- **Never-loaded or `{"status":"none"}` policy:** `UserPromptSubmit`, `PreToolUse`, and `PostToolUse` fail closed with `Cribl policy hasn't loaded, so this was blocked.` and emit **no** violation event (the heartbeat reports `policy_version: "none"`).
- **Hook exceptions / scan limits / timeouts:** Any unhandled error, scan limit breach (`> 2,000,000` chars, `> 50,000` strings, or `> 64` nesting depth), or 8s internal deadline breach writes a safe metadata-only message to `stderr` and exits `2` on blocking hooks (triggering Codex's `onFailure: "block"`). Matched text and secrets are never written to stdout, stderr, or OTLP logs.
- **Discriminated `PostToolUse` redaction:** Direct-mode string tool outputs (`parent_tool_use_id == null` and `typeof tool_response === 'string'`) up to 64 KB redact in place via `{"continue":false,"reason":"<redacted>"}` and report `action: "redact"`. Oversized (> 64 KB), Code Mode (`parent_tool_use_id != null`), and non-string responses always fail closed with `{"decision":"block","reason":"..."}` and report `action: "redaction_failed"` (never `continue: false`), ensuring original tool output is never exposed to Code Mode JS.

## Pilot Installation

1. Register the marketplace and add the plugin in Codex:

```sh
codex plugin marketplace add criblio/ai-o11y-plugins --sparse .agents/plugins --sparse packages/codex
codex plugin add cribl-ai-o11y-policy@ai-o11y-plugins
```

2. Run `configure` to write `$CODEX_HOME/cribl-policy.json` (mode `0600`) and store the client secret in a `0600` secret file:

```sh
printf '%s' "$CRIBL_CLIENT_SECRET" | node "${PLUGIN_ROOT}/dist/cribl-codex-policy.mjs" configure \
  --api-url "https://<workspace>-<org>.cribl.cloud/api/v1" \
  --client-id "<CLIENT_ID>" \
  --client-secret-stdin \
  --store-secret-file
```

3. Run `doctor` to verify config precedence, Codex version (`>= 0.173.0`), identity, Search Macro connectivity, `otlp_logs_url`, and cache health:

```sh
node "${PLUGIN_ROOT}/dist/cribl-codex-policy.mjs" doctor
```

4. Open Codex, run `/hooks`, and approve `cribl-ai-o11y-policy` (Codex skips newly installed plugin hooks until approved).

## Enterprise Managed Deployment (`requirements.toml`)

### 1. Publish a policy and grant least-privilege `MacroRead`

1. In **AI Observability → Policy** (`/policy`), configure rules and publish version `1` (writes Search Macro `ai_o11y_policy` in `default_search`).
2. Create a dedicated Cribl API Credential with only `org_user` + workspace `ws_user` (zero product roles), and grant `MacroRead` on `ai_o11y_policy` from **Deploy & access**.

### 2. Download or build the MDM release archive

Enterprise MDM admins (Jamf, Kandji, Intune, Fleet) deploy the managed CLI bundle and `requirements.toml` directly rather than via `codex plugin add`, so org hooks are auto-trusted, non-disableable, and work under both default and managed-only lockdown postures. Download the versioned `cribl-codex-policy-X.Y.Z.tar.gz` archive and `.sha256` checksum from [GitHub Releases](https://github.com/criblio/ai-o11y-plugins/releases) — or build them locally from this repo:

```sh
npm run package:codex:mdm # (or `npm run package:mdm` inside packages/codex)
```

This writes `packages/codex/release/cribl-codex-policy-<version>.tar.gz` and `.sha256` containing four self-contained files:

- `cribl-codex-policy.mjs` — bundled single-file hook CLI (`Node.js 20+`, zero external dependencies)
- `requirements.toml.example` — managed hooks & lockdown template
- `cribl-policy.json.example` — managed config template (`managed_only: true`, `cribl_client_secret_file`)
- `README.md` — deployment and troubleshooting documentation

Verify the archive checksum before deploying:

```sh
shasum -a 256 -c cribl-codex-policy-<version>.tar.gz.sha256
```

### 3. Distribute managed CLI, config, and `requirements.toml`

Deploy `cribl-codex-policy.mjs` (`0755`, root-owned) to `/etc/codex/hooks/cribl-codex-policy.mjs` on macOS/Linux (or `C:\ProgramData\OpenAI\Codex\hooks\cribl-codex-policy.mjs` on Windows), place the client secret in `/etc/codex/cribl-policy.secret` (`0600`), and write `/etc/codex/cribl-policy.json` (`%ProgramData%\OpenAI\Codex\cribl-policy.json` on Windows):

```json
{
  "managed_only": true,
  "cribl_api_url": "https://<workspace>-<org>.cribl.cloud/api/v1",
  "cribl_policy_macro": "ai_o11y_policy",
  "cribl_client_id": "<CLIENT_ID>",
  "cribl_client_secret_file": "/etc/codex/cribl-policy.secret"
}
```

Lock down Codex hooks in managed `requirements.toml` (also shipped as [`examples/requirements.toml.example`](./examples/requirements.toml.example)):

```toml
# Managed + user hooks (default): org hooks stay auto-trusted, non-disableable, and win on
# Block/Deny; prefer Block over Redact on tool_input for high-sensitivity rules.
# Uncomment below for managed-only lockdown / non-bypassable PreToolUse redaction.
# allow_managed_hooks_only = true

[features]
hooks = true

[hooks]
managed_dir = "/etc/codex/hooks"
windows_managed_dir = "C:\\ProgramData\\OpenAI\\Codex\\hooks"

[[hooks.SessionStart]]
type = "command"
command = "node /etc/codex/hooks/cribl-codex-policy.mjs hook"
timeout = 10

[[hooks.UserPromptSubmit]]
type = "command"
command = "node /etc/codex/hooks/cribl-codex-policy.mjs hook"
timeout = 10
onFailure = "block"

[[hooks.PreToolUse]]
matcher = "*"
type = "command"
command = "node /etc/codex/hooks/cribl-codex-policy.mjs hook"
timeout = 10
onFailure = "block"

[[hooks.PostToolUse]]
matcher = "*"
type = "command"
command = "node /etc/codex/hooks/cribl-codex-policy.mjs hook"
timeout = 10
onFailure = "block"

[[hooks.SessionEnd]]
type = "command"
command = "node /etc/codex/hooks/cribl-codex-policy.mjs hook"
timeout = 3
```

**Choosing a managed-hooks posture:**

- **Managed + user hooks (default):** Leave `allow_managed_hooks_only` commented out (or `false`). Developers can keep their own user, project, and plugin hooks while Cribl's org-defined hooks in `requirements.toml` stay auto-trusted, cannot be disabled in `/hooks` or `config.toml`, and always win on `Block`/`Deny`. With user hooks enabled, prefer **Block** over **Redact** on `tool_input` for high-sensitivity rules so untrusted user `PreToolUse` hooks cannot overwrite `updatedInput`.
- **Managed-only lockdown (opt-in):** Uncomment `allow_managed_hooks_only = true`. Only org-managed hooks run; user, project, session, and plugin hooks are skipped. Enable this when your organization requires non-bypassable `PreToolUse` redaction (`updatedInput`), because Codex resolves concurrent `PreToolUse` rewrites by last-to-finish.

When `"managed_only": true` is set in `/etc/codex/cribl-policy.json`, all user config files (`$PLUGIN_DATA/config.json`, `$CODEX_HOME/cribl-policy.json`) and user environment overrides are ignored.

### 4. Offline / MDM File-Based Mode (`policy_file`)

For air-gapped or MDM file-distributed endpoints:

```json
{
  "managed_only": true,
  "policy_file": "/etc/codex/ai-o11y-policy.json",
  "otlp_endpoint": "https://<worker-host>:20001/v1/logs"
}
```

## Configuration Precedence

Configuration is resolved in strict order (highest to lowest):

1. **Managed system config:** `CRIBL_POLICY_MANAGED_CONFIG` (testing override) → `/etc/codex/cribl-policy.json` (Unix) or `%ProgramData%\OpenAI\Codex\cribl-policy.json` (Windows). If `"managed_only": true`, layers 2 and 3 are ignored.
2. **Environment variables:** `CRIBL_POLICY_CONFIG` (file path), then `CRIBL_API_URL`, `CRIBL_POLICY_MACRO`, `CRIBL_CLIENT_ID`, `CRIBL_CLIENT_SECRET`, `CRIBL_CLIENT_SECRET_FILE`, `CRIBL_AUTH_URL`, `CRIBL_AUTH_AUDIENCE`, `CRIBL_POLICY_FILE`, `CRIBL_OTLP_ENDPOINT`, `CRIBL_POLICY_REFRESH_MINUTES`, `CRIBL_POLICY_USER_EMAIL`, `CRIBL_POLICY_USER_ID`.
3. **User config files:** `$PLUGIN_DATA/config.json` (when `PLUGIN_DATA` is set) → `$CODEX_HOME/cribl-policy.json` (default `~/.codex/cribl-policy.json`).

**Credentials and caching:**

- Supply `cribl_client_secret_file` (recommended, mode `0600`) or `CRIBL_CLIENT_SECRET`. OS Keychain is not used.
- OAuth bearer tokens are kept strictly in process memory and are **never** written to disk (no `token-cache.json`).
- State directory resolution: `CRIBL_POLICY_STATE_DIR` → `PLUGIN_DATA` → `<CODEX_HOME>/cribl-ai-o11y-policy` (created with mode `0700`).
- `policy-cache.json` and queue files under `<stateDir>/queue/` are written atomically with mode `0600`.
- **Policy refresh interval:** Optional `policy_refresh_minutes` (or `CRIBL_POLICY_REFRESH_MINUTES`) configures how often the detached worker refreshes the policy (default `30` minutes, clamped to `5`–`1440` minutes). Increasing this value reduces OAuth M2M token exchanges on large fleets.

## Identity and Version Resolution

OTLP events carry `client: "codex"` (or `"codex_desktop"` when `session_meta.payload.originator` / `event.originator` starts with `"Codex Desktop"`), heartbeat `plugin.version`, and user attribution resolved without ever reading `$USER` or `os.userInfo().username`:

1. Operator overrides (`CRIBL_POLICY_USER_EMAIL` / `CRIBL_POLICY_USER_ID`, or `user_email` / `user_id` in config).
2. `$CODEX_HOME/auth.json` (capped at 4 MiB): decodes `tokens.id_token` JWT payload (`email`, `https://api.openai.com/auth.user_id` / `chatgpt_user_id` / `tokens.account_id` / `sub`).
3. Fallback: line 0 (`session_meta`) of `transcript_path` (`payload.creator_user_id` / `payload.creator_account_id`).
4. When unavailable, `user.email` and `user.id` are omitted so events land unattributed.

`client.version` is resolved from `transcript_path` line 0 `session_meta.payload.cli_version`, falling back to a cached `codex --version` check.

## Heartbeats and Background Worker

- `SessionStart` performs a bounded cold-start fetch (`<= 5000ms`) when no valid cached policy exists, enqueues a session-start `cribl.policy.heartbeat`, and spawns a detached background worker (`cribl-codex-policy worker`) when needed.
- On warm starts with a valid cache, `SessionStart` enqueues the heartbeat synchronously without waiting on the network and spawns the worker if the cache is `>= 30m` old or the queue is non-empty.
- The background worker uses an exclusive lock (`worker.lock`, stale takeover after 2 minutes), refreshes stale/retrying policies, emits edge-triggered transition heartbeats when `(policy_version, policy_source)` changes (no duplicates on unchanged or failed refreshes), flushes OTLP batches (`<= 100` records/POST), and exits cleanly when idle.
- `SessionEnd` performs a bounded (`<= 2000ms`) best-effort queue flush within Codex's 3-second hard timeout.

## Known Coverage Boundaries

Local Codex hooks enforce prompts and locally mediated tool calls inside Codex CLI/Desktop. They do **not** cover:

- **OpenAI hosted tools** that execute entirely server-side without invoking local `PreToolUse`/`PostToolUse` hooks (for example hosted `web_search`; use `allowed_web_search_modes` in `requirements.toml` to restrict them).
- **Direct MCP App widget calls** initiated directly between an embedded UI widget and an MCP server outside Codex's tool hook pipeline.
- **Codex Cloud / Work Cloud** remote environments where local plugin hooks (`requires_local_executor: true`) do not execute.

## Development

```sh
npm run build
npm run check:bundle
npm test
```
