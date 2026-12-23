# Cribl AI Observability policy for Claude Code

This Claude Code plugin enforces your Cribl AI Observability policy on everything Claude Code sends and receives. It checks three places:

- **Prompts** you submit.
- **Tool inputs:** the arguments of every tool call, before the tool runs.
- **Tool outputs:** every tool result, before the model sees it.

Each rule in the policy sets one action per place:

- **Detect** lets the content through and reports the match.
- **Redact** replaces each match with `[redacted:<rule_id>]`, then lets the content through. When a prompt is redacted, the plugin also shows a toast naming the matched rule IDs (never the matched text).
- **Block** stops the prompt, or denies the tool call, or withholds the tool result.
- **Off** ignores the rule in that place.

> **Claude Desktop display note:** Claude Code CLI displays the redacted prompt (`[redacted:<rule_id>]`) in the terminal. Claude Desktop optimistically renders the message bubble from your local input box, so the bubble may still display what you typed even though the model only ever receives the redacted text and the violation is recorded. The redaction toast confirms that redaction ran before the prompt was sent.

When several rules match, the strongest action wins (block, then redact, then detect). Every matched rule is reported on its own.

What is scanned is everything the other side will read, object keys included:

- A **prompt** is scanned as text.
- A **tool input** is scanned in every string, and in every object key at any depth.
- A **tool output** is scanned in the text Claude reads, in the structured result, and in the extra context entries. Object keys of a structured result count.

When redact rules overlap (for example a URL with credentials that contains an email address), the overlapping matches are merged and replaced once, by the token of the rule whose match starts first. No part of an overlapped match is left behind.

An object key that matches a redact rule is renamed to the token. Two keys that would be renamed to the same token can't be rewritten safely, so the content is blocked.

Each decision is sent to your OTLP collector as a log record. Records never include the matched text or the prompt.

## Requirements

- Claude Code **2.1.287** or later (CLI), or Claude Desktop **2.1.286** or later.
- Claude Desktop under WSL is not supported.
- **`WebFetch` must remain enabled** in Claude Code policy: plugin HTTP requests use Claude Code's managed HTTP layer and fail when `WebFetch` is disabled.

## Installing from a Marketplace

For single-user or pilot testing on Claude Code 2.1.275 or later, install from the marketplace hosting this plugin:

```sh
/plugin install cribl-ai-o11y-policy --marketplace criblio/ai-o11y-plugins
```

For organization-wide enforcement, deploy the plugin through Claude Code **managed settings** below.

## Enterprise Managed Deployment

### 1. Publish a policy and grant least-privilege access in Cribl

1. Open **AI Observability → Policy** (`/policy`) as an administrator, configure rules, and save version `1` (this creates and publishes the `ai_o11y_policy` Search Macro in `default_search`).
2. Create a dedicated Cribl API Credential under **Organization → API Credentials** with:
   - **Organization role:** `org_user`
   - **Workspace role:** `ws_user` on the target workspace
   - **Product roles:** none
3. In **AI Observability → Policy**, open **Deploy & access**, select that credential (labeled **Recommended (read-only)**), and confirm **Grant read access** (`MacroRead` on `ai_o11y_policy`). That credential can only `GET` the single policy macro and receives `403` on every other Cribl API.

### 2. Configure Claude Code managed settings

Deploy the following in your organization's managed `settings.json` (via MDM, endpoint management, or Claude Enterprise admin policy). Pin the marketplace `ref` to a release tag (`claude-vX.Y.Z`) so upgrades are controlled, and **keep `"sec-default@builtin"` in `prependPlugins`** so Anthropic's built-in security guardrails remain ahead of user plugins:

```json
{
  "extraKnownMarketplaces": {
    "ai-o11y-plugins": {
      "source": {
        "source": "github",
        "repo": "criblio/ai-o11y-plugins",
        "ref": "claude-v0.1.2"
      }
    }
  },
  "enabledPlugins": {
    "cribl-ai-o11y-policy@ai-o11y-plugins": true
  },
  "prependPlugins": ["sec-default@builtin", "cribl-ai-o11y-policy@ai-o11y-plugins"],
  "pluginConfigs": {
    "cc-plugin-sec-default@builtin": {
      "options": {
        "allowManagedModsOnly": true
      }
    },
    "cribl-ai-o11y-policy@ai-o11y-plugins": {
      "options": {
        "cribl_api_url": "https://<workspace>-<org>.cribl.cloud/api/v1",
        "cribl_policy_macro": "ai_o11y_policy",
        "cribl_client_id": "<CLIENT_ID>",
        "cribl_client_secret": "<CLIENT_SECRET>"
      }
    }
  }
}
```

- **Custom / non-default OAuth endpoints:** override `cribl_auth_url` and `cribl_auth_audience` only when your Cribl environment uses a non-default OAuth authority.
- **OTLP destination:** leave `otlp_endpoint` unset in Cribl Cloud so the plugin learns `otlp_logs_url` automatically from the Search Macro envelope. Set `otlp_endpoint` only when routing through a custom collector or on-prem ingress.
- **`allowManagedModsOnly`:** prevents developers from installing unapproved local mods alongside managed plugins.
- **`disableAllHooks`:** do not rely on user-level hook toggles; keep managed policy settings locked so enforcement hooks cannot be bypassed.

### 3. Offline / MDM file-based mode (`policy_file`)

For air-gapped or file-distributed environments where laptops should not call the Cribl API:

1. Export the policy JSON from **AI Observability → Policy** and distribute it to a read-only path via MDM (e.g., `/etc/cribl/ai-o11y-policy.json`).
2. Configure `policy_file` and `otlp_endpoint` (since an exported policy file does not include `otlp_logs_url`) and omit `cribl_api_url`, `cribl_client_id`, and `cribl_client_secret`:

```json
{
  "pluginConfigs": {
    "cribl-ai-o11y-policy@ai-o11y-plugins": {
      "policy_file": "/etc/cribl/ai-o11y-policy.json",
      "otlp_endpoint": "https://<worker-host>:20001/v1/logs"
    }
  }
}
```

### 4. Verify rollout coverage

Open **AI Observability → Policy Violations** (`/policy/violations`) and check the **Policy mod coverage** card:

- **Covered** — user sent both native Claude Code telemetry and a heartbeat on the current policy version.
- **Outdated policy** — user is running the mod on an older policy version (`vN` behind `vM`) and will advance on the next 30-minute refresh or new session.
- **Uncovered** — user is sending Claude Code telemetry with no policy heartbeat (plugin missing, older Claude Code version, or blocked `WebFetch`).
- **Mod only** — user sent a policy heartbeat without native Claude Code telemetry in the selected window.

## Configuration

Claude Code asks for these values when you enable the plugin. The client secret is stored as a sensitive value.

| Setting               | Required                         | Default                                 | Purpose                                                                                                                                                                        |
| --------------------- | -------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cribl_api_url`       | Yes, unless `policy_file` is set | none                                    | Your Cribl API base URL, such as `https://<tenant>/api/v1`. The policy is read from the Search Macro at `<cribl_api_url>/m/default_search/search/macros/<cribl_policy_macro>`. |
| `cribl_policy_macro`  | No                               | `ai_o11y_policy`                        | Optional ID of the Cribl Search Macro in `default_search` that AI Observability publishes the policy envelope to. It is URL-encoded in the path.                               |
| `cribl_client_id`     | Yes, unless `policy_file` is set | none                                    | Client ID of the least-privilege API credential granted `MacroRead` on `ai_o11y_policy` (`org_user` + workspace `ws_user`, zero product roles).                                |
| `cribl_client_secret` | Yes, unless `policy_file` is set | none                                    | Client secret for that credential.                                                                                                                                             |
| `cribl_auth_url`      | No                               | `https://login.cribl.cloud/oauth/token` | Where the client credentials are exchanged for a bearer token.                                                                                                                 |
| `cribl_auth_audience` | No                               | `https://api.cribl.cloud`               | Audience for the token request. Override only when targeting a custom OAuth authority.                                                                                         |
| `policy_file`         | No                               | none                                    | A policy file exported from AI Observability. When set, it replaces the Cribl API as the policy source.                                                                        |
| `otlp_endpoint`          | No                               | none                                    | Optional override for the OTLP/HTTP logs URL. When unset, the plugin uses the URL published in the Search Macro envelope and remembers it with the queued reports.             |
| `policy_refresh_minutes` | No                               | `30`                                    | Optional background policy refresh interval in minutes (clamped to `5`–`1440`).                                                                                                |

### Loading and refreshing the policy

- The policy is loaded when a session starts, before any queued report is read, and reloaded every 30 minutes.
- Loading happens in the background. Hooks only read the copy already in memory and never wait on the network, with one exception: while nothing has loaded yet, the first prompt or tool call of a session waits for that session's first load to finish, for at most 5 seconds. A prompt sent as the session opens is therefore checked rather than blocked. If the load fails or takes longer, the hook blocks as described below, and later hooks in the session do not wait again.
- While no policy is loaded, a failed load is retried after 5 seconds, then 10, doubling up to 5 minutes between tries. Once a policy loads, the retries stop and the 30-minute schedule applies. A reload that the API rejects with 401 or 403 (an expired or revoked token) is retried on the same short backoff with a fresh token, while the last good copy keeps being enforced.
- The user sees one toast saying the policy hasn't loaded, with the first reason, and one when it loads. Retries with a different reason don't show it again. It is shown again only for a new not-loaded period after a successful load. The reason never includes credentials.
- If a reload fails, or returns a policy that does not validate or compile, the plugin keeps enforcing the last good copy.
- With `policy_file` set, the file is re-read on the same schedule.

## Fail-closed behavior

The plugin blocks rather than lets content through unchecked.

- **No policy loaded yet.** Every prompt is dropped and every tool call is denied with: `Cribl policy hasn't loaded, so this was blocked.` This applies before the first load finishes and whenever loading has never succeeded. Possible causes are a missing or wrong credential, an unreachable tenant, or a policy file that cannot be read.
- **The endpoint reports no policy.** If `policy` is `{"status":"none"}` (no policy has been published), the plugin treats it as never loaded and blocks everything, as above. Publish a policy in AI Observability to unblock.
- **The check itself fails.** If a check throws or runs out of time, the prompt is dropped or the tool call is denied with `The Cribl policy check failed (<reason>), so this was blocked.` Content is too large to check when it holds more than 2,000,000 characters in total (keys included), more than 50,000 strings, or is nested more than 64 levels deep. It is blocked, not skipped. A tool result usually carries its content twice, once in the text Claude reads and once in the structured result, and both count toward the cap. So the effective cap for a typical tool result is about 1,000,000 characters of output. A tool result whose check fails is withheld even though the tool has already run.
- **A redaction cannot be applied.** Some content cannot be rewritten, and is blocked and reported with action `redaction_failed`:
  - a slash command's arguments;
  - a tool error result;
  - a redact match that appears only in the text Claude reads from a tool result and not in its structured result, so rewriting the result would not remove it;
  - a redact match in a tool result's extra context entries, which a plugin may not change;
  - keys that would be renamed to the same key;
  - a redaction whose output still matches a redact or block rule.

### Blocks without a violation report

The blocks above that have no matched rule (the policy hasn't loaded, or the check failed) send **no** `cribl.policy.violation` record, because a violation names a `rule_id` and these have none. Not-loaded is still visible to the collector: the session's heartbeat reports `policy_version` as `none`. A `redaction_failed` block does name its rule and is reported.

## Identity

Reports carry `user.email` and `user.id` so they join with Claude Code's own telemetry and with AI Observability's per-user views.

Two sources are read, and each field takes the first value found, in this order:

| Field        | 1st                                                | 2nd                                             | 3rd                                            |
| ------------ | -------------------------------------------------- | ----------------------------------------------- | ---------------------------------------------- |
| `user.email` | the email of the session identity from Claude Code | `oauthAccount.emailAddress` in the login record | the session's `contextEmail`                   |
| `user.id`    | `userID` in the login record                       | the session identity's `accountId`              | `oauthAccount.accountUuid` in the login record |

- **The session identity** comes from Claude Code when it allows the plugin to read it. That is normally an organization-managed install. A user-installed plugin is refused, so there the login record and nothing else is used.
- **The login record** is `~/.claude.json`, or `$CLAUDE_CONFIG_DIR/.claude.json` when that variable is set. `userID` and the email are the same values Claude Code puts on its own telemetry as `user.id` and `user.email`.

What is read and kept:

- The whole login record is read and parsed in memory, because it is one JSON file. Only the email and the ids above are kept. Nothing else from it is sent anywhere or written to disk.
- The mods file-read limit is 4 MiB per file. A login record over that size can't be read, so reports are unattributed (no `user.email` or `user.id`) unless the session identity supplies them.
- When no source gives a value, the attribute is left off rather than guessed.

The `USER` environment variable is not used. It names the local OS account, not the Claude account, and can differ between machines for the same person.

## Context keywords

Policy rules can carry `context_keywords`. This plugin reads them but does not enforce them: a rule matches on its pattern alone, whether or not any keyword appears nearby. As a result, the plugin can report or act on matches that keyword-aware enforcement elsewhere in Cribl would skip.

## Reports

Reports are OTLP/HTTP JSON log records. `service.name` and the scope name are both `cribl-ai-o11y-policy`.

**`cribl.policy.violation`** is sent once per matched rule. Attributes:

- `rule_id`
- `action`: `detect`, `redact`, `block`, or `redaction_failed`
- `surface`: `prompt`, `tool_input`, or `tool_output`
- `policy_version`
- `client`: `claude_code`
- `user.email`, `user.id`, `session.id`
- `tool.name`, on tool surfaces only

**`cribl.policy.heartbeat`** is sent once per session start, after the first policy load attempt, and again whenever a startup retry or 30-minute refresh transitions `policy_version` or `policy_source` (for example `none` → `1`, or `1` → `2`). Unchanged or failed refreshes do not emit duplicate heartbeats. Attributes:

- `policy_version`, or `none` when no policy is loaded
- `policy_source`: `endpoint`, `file`, or `none`
- `client`
- `user.email`, `user.id`, `session.id`
- `claude_code.version`
- `plugin.version`

### Delivery

Sending reports never holds up a hook:

- Reports are queued in memory and sent in the background every few seconds.
- The Search Macro's `replacement` JSON envelope carries both `policy` and `otlp_logs_url`, so one request supplies the policy and the OTLP/HTTP logs URL. The plugin remembers that URL and saves it with the queued reports, so a later session can still deliver when the Cribl API is unreachable. `otlp_endpoint`, when set in managed settings, overrides it. There is no local-collector default. Reports stay queued until one of those URLs exists.
- If the collector is unreachable or returns an error, the queue is saved to `~/.claude/cribl-ai-o11y-policy/queue/` (under `$CLAUDE_CONFIG_DIR` if set), in one file per session. Sending is retried with backoff.
- A running session rewrites its file at least every 5 minutes, so other sessions can tell it is alive.
- Queues left by sessions that stopped more than 15 minutes ago are picked up and sent by the next session.
- Plugins can't delete files, so a new session reuses a stopped session's emptied file instead of creating another. The number of queue files stays near the number of sessions that run at once. A session without an id gets a randomly named file.
- Plugins also can't create a file exclusively or rename one, so two sessions starting together can claim the same file. Each write checks the file's owner before and after writing. A session that finds another session's name on its file moves its whole queue to a new, uniquely named file, so neither session's reports are lost.
- When a session ends, the session id is read again, and the saved file is stamped with the current one.
- Delivery is at least once, so a collector can occasionally see a report twice.

## Development

```sh
npm run build
npm run check:bundle
npm test
npx -y @anthropic-ai/claude-code@2.1.330 plugin validate .
npx -y @anthropic-ai/claude-code@2.1.330 plugin test
```

- `npm run build` bundles `../policy-core` into self-contained `hooks/core.bundle.js` (so the plugin stays self-contained when copied into Claude Code's plugin cache).
- `npm run check:bundle` verifies `hooks/core.bundle.js` matches `../policy-core`.
- `npm test` runs the Claude-specific unit and bundle freshness tests with `node --test`.
- `plugin test` runs the hook-wiring tests in `test/register.test.ts` against stubbed Claude Code calls.
- Both suites assert the hand-listed cases in `test/fixtures/anchor.js`.
