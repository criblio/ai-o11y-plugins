---
name: setup
description: Configure and verify the Cribl AI Observability policy enforcement plugin for Codex.
---

# Cribl AI Observability Policy Setup (Codex)

Use this checklist when onboarding a pilot workstation to `cribl-ai-o11y-policy`.

## 1. Configure Cribl credentials or an offline policy file

Write `$CODEX_HOME/cribl-policy.json` (mode `0600`) using `configure`. To keep the client secret out of shell history and config JSON, pass `--store-secret-file` and pipe the secret over stdin:

```sh
printf '%s' "$CRIBL_CLIENT_SECRET" | node "${PLUGIN_ROOT}/dist/cribl-codex-policy.mjs" configure \
  --api-url "https://<workspace>-<org>.cribl.cloud/api/v1" \
  --client-id "<CLIENT_ID>" \
  --client-secret-stdin \
  --store-secret-file
```

For offline / MDM file-based mode, configure `policy_file` and `otlp_endpoint` instead:

```sh
node "${PLUGIN_ROOT}/dist/cribl-codex-policy.mjs" configure \
  --policy-file "/etc/codex/ai-o11y-policy.json" \
  --otlp-endpoint "https://<worker-host>:20001/v1/logs"
```

## 2. Verify configuration, Codex version, and connectivity

Run `doctor` to verify config precedence, Codex CLI version (`>= 0.173.0`), identity resolution, Search Macro reachability, `otlp_logs_url`, and local cache health:

```sh
node "${PLUGIN_ROOT}/dist/cribl-codex-policy.mjs" doctor
```

Fix any reported issues before starting a session. If a policy cannot load, Codex prompts and tool calls fail closed (`Cribl policy hasn't loaded, so this was blocked.`).

## 3. Review hook trust in Codex

In Codex, run `/hooks` and confirm the `cribl-ai-o11y-policy` hooks are active and trusted:

- `SessionStart` (policy bootstrap and session heartbeat)
- `UserPromptSubmit` (`onFailure: "block"`)
- `PreToolUse` (`matcher: "*"`, `onFailure: "block"`)
- `PostToolUse` (`matcher: "*"`, `onFailure: "block"`)
- `SessionEnd` (bounded best-effort queue flush)
