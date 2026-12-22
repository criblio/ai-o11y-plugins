import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { decodeQueueFile } from '../../policy-core/src/index.js';
import { policyCachePath, readPolicyCache, writePolicyCache } from '../src/cache.js';
import { runHookCommand } from '../src/cli.js';
import { MAX_DIRECT_POST_TOOL_REDACT_CHARS, MOD_VERSION, NOT_LOADED } from '../src/constants.js';
import { countPendingQueueRecords, createFsQueueIo, listQueueFilesSync } from '../src/fsQueueIo.js';
import { handleHookEvent } from '../src/handlers.js';
import { acquireWorkerLock, WORKER_LOCK_FILE } from '../src/worker.js';

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'cribl-codex-hooks-'));
}

function samplePolicy(rules, version = 3) {
  return {
    schema_version: 1,
    version,
    audience: 'org',
    generated_at: '2026-04-20T00:00:00.000Z',
    generated_by: 'test',
    rules,
  };
}

function readQueuedRecords(stateDir) {
  const queueDir = path.join(stateDir, 'queue');
  const records = [];
  for (const name of listQueueFilesSync(queueDir)) {
    const decoded = decodeQueueFile(readFileSync(path.join(queueDir, name), 'utf8'));
    if (decoded) records.push(...decoded.records);
  }
  return records;
}

function envFor(root, extra = {}) {
  return {
    HOME: root,
    CODEX_HOME: path.join(root, '.codex'),
    CRIBL_POLICY_STATE_DIR: path.join(root, 'state'),
    CRIBL_POLICY_MANAGED_CONFIG: path.join(root, 'no-managed.json'),
    CRIBL_POLICY_USER_EMAIL: 'ada@example.com',
    CRIBL_POLICY_USER_ID: 'uid-ada',
    ...extra,
  };
}

test('never-loaded and {status:"none"} fail closed with exact NOT_LOADED message and emit ZERO violation events', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const spawnCalls = [];

    for (const [event, check] of [
      [
        { hook_event_name: 'UserPromptSubmit', session_id: 's1', prompt: 'hello' },
        (out) => assert.deepEqual(JSON.parse(out), { decision: 'block', reason: NOT_LOADED }),
      ],
      [
        { hook_event_name: 'PreToolUse', session_id: 's1', tool_name: 'Bash', tool_input: { command: 'ls' } },
        (out) =>
          assert.deepEqual(JSON.parse(out), {
            hookSpecificOutput: {
              hookEventName: 'PreToolUse',
              permissionDecision: 'deny',
              permissionDecisionReason: NOT_LOADED,
            },
          }),
      ],
      [
        { hook_event_name: 'PostToolUse', session_id: 's1', tool_name: 'Bash', tool_response: 'ok' },
        (out) => assert.deepEqual(JSON.parse(out), { decision: 'block', reason: NOT_LOADED }),
      ],
    ]) {
      const res = await handleHookEvent(event, {
        env,
        homeDir: root,
        spawnWorker: () => spawnCalls.push(event.hook_event_name),
      });
      assert.equal(res.exitCode, 0);
      check(res.stdout);
      assert.equal(res.stdout.includes('"continue":false'), false);
    }

    assert.equal(
      countPendingQueueRecords(path.join(stateDir, 'queue')),
      0,
      'no violation events when policy not loaded',
    );
    assert.ok(spawnCalls.length >= 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('UserPromptSubmit handles detect, block, and fail-closed redact (redaction_failed) without leaking PII', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const policy = samplePolicy([
      {
        rule_id: 'detect_tag',
        description: 'Internal tag',
        pattern: 'INTERNAL-\\d+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'detect', tool_input: 'off', tool_output: 'off' },
      },
      {
        rule_id: 'redact_email',
        description: 'Email address',
        pattern: '[a-z]+@secret\\.test',
        flags: 'i',
        context_keywords: [],
        actions: { prompt: 'redact', tool_input: 'off', tool_output: 'off' },
      },
      {
        rule_id: 'block_key',
        description: 'API key',
        pattern: 'sk-secret-[a-z0-9]+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'block', tool_input: 'off', tool_output: 'off' },
      },
    ]);
    writePolicyCache(stateDir, {
      policy,
      policy_source: 'endpoint',
      fetched_at: 1000,
      otlp_logs_url: 'https://otlp.test/v1/logs',
    });

    const opts = { env, homeDir: root, now: () => 2000, spawnWorker: () => {} };

    // detect
    const detectRes = await handleHookEvent(
      { hook_event_name: 'UserPromptSubmit', session_id: 's-prompt', prompt: 'ref INTERNAL-42' },
      opts,
    );
    assert.equal(detectRes.exitCode, 0);
    assert.equal(detectRes.stdout, '');

    // redact + detect => fail closed with redaction_failed + detect
    const redactRes = await handleHookEvent(
      {
        hook_event_name: 'UserPromptSubmit',
        session_id: 's-prompt',
        prompt: 'ping alice@secret.test about INTERNAL-99',
      },
      opts,
    );
    assert.equal(redactRes.exitCode, 0);
    const redactJson = JSON.parse(redactRes.stdout);
    assert.equal(redactJson.decision, 'block');
    assert.match(
      redactJson.reason,
      /Cribl policy version 3 blocked this prompt:.*redact_email.*cannot be redacted in place on Codex\./,
    );
    assert.equal(redactRes.stdout.includes('alice@secret.test'), false, 'must never leak matched PII');

    // block
    const blockRes = await handleHookEvent(
      { hook_event_name: 'UserPromptSubmit', session_id: 's-prompt', prompt: 'key sk-secret-9999' },
      opts,
    );
    assert.equal(blockRes.exitCode, 0);
    const blockJson = JSON.parse(blockRes.stdout);
    assert.equal(blockJson.decision, 'block');
    assert.match(blockJson.reason, /Cribl policy version 3 blocked this prompt:.*block_key/);
    assert.equal(blockRes.stdout.includes('sk-secret-9999'), false, 'must never leak matched secret');

    const records = readQueuedRecords(stateDir);
    assert.deepEqual(
      records.map((r) => [
        r.body,
        r.attributes.rule_id,
        r.attributes.action,
        r.attributes.surface,
        r.attributes.client,
      ]),
      [
        ['cribl.policy.violation', 'detect_tag', 'detect', 'prompt', 'codex'],
        ['cribl.policy.violation', 'detect_tag', 'detect', 'prompt', 'codex'],
        ['cribl.policy.violation', 'redact_email', 'redaction_failed', 'prompt', 'codex'],
        ['cribl.policy.violation', 'block_key', 'block', 'prompt', 'codex'],
      ],
    );
    for (const record of records) {
      assert.equal('tool.name' in record.attributes, false, 'prompt violations must not set tool.name');
      assert.equal(JSON.stringify(record).includes('alice@secret.test'), false);
      assert.equal(JSON.stringify(record).includes('sk-secret-9999'), false);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PreToolUse handles detect, block, valid Bash redact updatedInput, and invalid rewritten shape fail-closed', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const policy = samplePolicy([
      {
        rule_id: 'redact_email',
        description: 'Email',
        pattern: '[a-z]+@secret\\.test',
        flags: 'i',
        context_keywords: [],
        actions: { prompt: 'off', tool_input: 'redact', tool_output: 'off' },
      },
      {
        rule_id: 'block_prod',
        description: 'Prod delete',
        pattern: 'rm -rf /prod',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'off', tool_input: 'block', tool_output: 'off' },
      },
      {
        rule_id: 'redact_cmd_key',
        description: 'Command key conflict',
        pattern: '^command$',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'off', tool_input: 'redact', tool_output: 'off' },
      },
    ]);
    writePolicyCache(stateDir, { policy, policy_source: 'endpoint', fetched_at: 1000 });
    const opts = { env, homeDir: root, now: () => 2000, spawnWorker: () => {} };

    // Valid redact on custom tool (no command key)
    const redactCustom = await handleHookEvent(
      {
        hook_event_name: 'PreToolUse',
        session_id: 's-tool',
        tool_name: 'SendMessage',
        tool_input: { recipient: 'bob@secret.test', note: 'hi' },
      },
      opts,
    );
    assert.deepEqual(JSON.parse(redactCustom.stdout), {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'allow',
        updatedInput: { recipient: '[redacted:redact_email]', note: 'hi' },
      },
    });

    // Invalid Bash rewrite when key 'command' gets renamed => fails closed with deny + redaction_failed
    const badBash = await handleHookEvent(
      {
        hook_event_name: 'PreToolUse',
        session_id: 's-tool',
        tool_name: 'Bash',
        tool_input: { command: 'echo bob@secret.test' },
      },
      opts,
    );
    const badBashJson = JSON.parse(badBash.stdout);
    assert.equal(badBashJson.hookSpecificOutput.permissionDecision, 'deny');
    assert.equal('updatedInput' in badBashJson.hookSpecificOutput, false);

    // Valid Bash rewrite when only value matches (policy without command-key rule)
    const cleanBashPolicy = samplePolicy([policy.rules[0], policy.rules[1]], 4);
    writePolicyCache(stateDir, { policy: cleanBashPolicy, policy_source: 'endpoint', fetched_at: 1000 });
    const goodBash = await handleHookEvent(
      {
        hook_event_name: 'PreToolUse',
        session_id: 's-tool',
        tool_name: 'Bash',
        tool_input: { command: 'echo bob@secret.test' },
      },
      opts,
    );
    assert.deepEqual(JSON.parse(goodBash.stdout), {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'allow',
        updatedInput: { command: 'echo [redacted:redact_email]' },
      },
    });

    // Hard block
    const blocked = await handleHookEvent(
      {
        hook_event_name: 'PreToolUse',
        session_id: 's-tool',
        tool_name: 'Bash',
        tool_input: { command: 'rm -rf /prod' },
      },
      opts,
    );
    const blockedJson = JSON.parse(blocked.stdout);
    assert.equal(blockedJson.hookSpecificOutput.permissionDecision, 'deny');
    assert.match(blockedJson.hookSpecificOutput.permissionDecisionReason, /block_prod/);
    assert.equal(blocked.stdout.includes('rm -rf /prod'), false);

    const records = readQueuedRecords(stateDir);
    const actions = records.map((r) => [r.attributes.rule_id, r.attributes.action, r.attributes['tool.name']]);
    assert.deepEqual(actions, [
      ['redact_email', 'redact', 'SendMessage'],
      ['redact_email', 'redaction_failed', 'Bash'],
      ['redact_cmd_key', 'redaction_failed', 'Bash'],
      ['redact_email', 'redact', 'Bash'],
      ['block_prod', 'block', 'Bash'],
    ]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('PostToolUse discriminates direct string redact (<= 64 KB) vs oversized, Code Mode, and non-string fail-closed', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const policy = samplePolicy([
      {
        rule_id: 'detect_note',
        description: 'Note',
        pattern: 'NOTE-\\d+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'off', tool_input: 'off', tool_output: 'detect' },
      },
      {
        rule_id: 'redact_ssn',
        description: 'SSN',
        pattern: '\\b\\d{3}-\\d{2}-\\d{4}\\b',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'off', tool_input: 'off', tool_output: 'redact' },
      },
      {
        rule_id: 'block_token',
        description: 'Token',
        pattern: 'tok_live_[a-z0-9]+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'off', tool_input: 'off', tool_output: 'block' },
      },
    ]);
    writePolicyCache(stateDir, { policy, policy_source: 'endpoint', fetched_at: 1000 });
    const opts = { env, homeDir: root, now: () => 2000, spawnWorker: () => {} };

    // 1. detect => allow
    const detectRes = await handleHookEvent(
      { hook_event_name: 'PostToolUse', session_id: 's-post', tool_name: 'Read', tool_response: 'see NOTE-7' },
      opts,
    );
    assert.equal(detectRes.stdout, '');

    // 2. Direct-mode string redact (<= 64 KB) => continue: false + redacted reason + action: redact
    const directRedactRes = await handleHookEvent(
      {
        hook_event_name: 'PostToolUse',
        session_id: 's-post',
        tool_name: 'Read',
        tool_response: 'NOTE-8 ssn 123-45-6789 done',
      },
      opts,
    );
    assert.deepEqual(JSON.parse(directRedactRes.stdout), {
      continue: false,
      reason: 'NOTE-8 ssn [redacted:redact_ssn] done',
    });
    assert.equal(directRedactRes.stdout.includes('123-45-6789'), false);

    // 3. Direct-mode oversized string (> 64 KB) redact => fail-closed decision: "block" + action: redaction_failed
    const oversizedPayload = `${'x'.repeat(MAX_DIRECT_POST_TOOL_REDACT_CHARS + 10)} 123-45-6789`;
    const oversizedRes = await handleHookEvent(
      {
        hook_event_name: 'PostToolUse',
        session_id: 's-post',
        tool_name: 'Read',
        tool_response: oversizedPayload,
      },
      opts,
    );
    const oversizedJson = JSON.parse(oversizedRes.stdout);
    assert.equal(oversizedJson.decision, 'block');
    assert.equal(
      'continue' in oversizedJson,
      false,
      'oversized PostToolUse must fail closed, not emit continue: false',
    );
    assert.match(oversizedJson.reason, /Cribl policy version 3 blocked this tool result:.*redact_ssn/);
    assert.equal(oversizedRes.stdout.includes('123-45-6789'), false);

    // 4. Code Mode (parent_tool_use_id != null) string redact => fail-closed decision: "block", NEVER continue: false
    const codeModeRes = await handleHookEvent(
      {
        hook_event_name: 'PostToolUse',
        session_id: 's-post',
        parent_tool_use_id: 'call_parent_1',
        tool_name: 'Read',
        tool_response: 'ssn 123-45-6789',
      },
      opts,
    );
    const codeModeJson = JSON.parse(codeModeRes.stdout);
    assert.equal(codeModeJson.decision, 'block');
    assert.equal('continue' in codeModeJson, false, 'Code Mode PostToolUse must NEVER emit continue: false');
    assert.match(codeModeJson.reason, /Cribl policy version 3 blocked this tool result:.*redact_ssn/);
    assert.equal(codeModeRes.stdout.includes('123-45-6789'), false);

    // 5. Non-string tool_response redact => fail-closed decision: "block", NEVER continue: false
    const nonStringRes = await handleHookEvent(
      {
        hook_event_name: 'PostToolUse',
        session_id: 's-post',
        tool_name: 'Read',
        tool_response: { body: 'NOTE-9 ssn 123-45-6789' },
      },
      opts,
    );
    const nonStringJson = JSON.parse(nonStringRes.stdout);
    assert.equal(nonStringJson.decision, 'block');
    assert.equal('continue' in nonStringJson, false, 'Non-string PostToolUse must NEVER emit continue: false');
    assert.match(nonStringJson.reason, /Cribl policy version 3 blocked this tool result:.*redact_ssn/);
    assert.equal(nonStringRes.stdout.includes('123-45-6789'), false);

    // 6. Hard block => decision: "block", NEVER continue: false
    const blockRes = await handleHookEvent(
      {
        hook_event_name: 'PostToolUse',
        session_id: 's-post',
        tool_name: 'Bash',
        tool_response: 'tok_live_abcdef123',
      },
      opts,
    );
    const blockJson = JSON.parse(blockRes.stdout);
    assert.equal(blockJson.decision, 'block');
    assert.equal('continue' in blockJson, false);
    assert.equal(blockRes.stdout.includes('tok_live_abcdef123'), false);

    const records = readQueuedRecords(stateDir);
    assert.deepEqual(
      records.map((r) => [r.attributes.rule_id, r.attributes.action, r.attributes.surface, r.attributes['tool.name']]),
      [
        ['detect_note', 'detect', 'tool_output', 'Read'],
        ['detect_note', 'detect', 'tool_output', 'Read'],
        ['redact_ssn', 'redact', 'tool_output', 'Read'],
        ['redact_ssn', 'redaction_failed', 'tool_output', 'Read'],
        ['redact_ssn', 'redaction_failed', 'tool_output', 'Read'],
        ['detect_note', 'detect', 'tool_output', 'Read'],
        ['redact_ssn', 'redaction_failed', 'tool_output', 'Read'],
        ['block_token', 'block', 'tool_output', 'Bash'],
      ],
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('SessionStart cold start fetches policy (no token cache on disk), warm start skips network', async () => {
  const root = makeTempDir();
  try {
    const policyFile = path.join(root, 'policy.json');
    const policy = samplePolicy(
      [
        {
          rule_id: 'r1',
          description: 'Rule 1',
          pattern: 'secret',
          flags: '',
          context_keywords: [],
          actions: { prompt: 'block', tool_input: 'off', tool_output: 'off' },
        },
      ],
      7,
    );
    writeFileSync(policyFile, JSON.stringify(policy));

    const env = envFor(root, { CRIBL_POLICY_FILE: policyFile });
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    let fetchCount = 0;
    let spawnCount = 0;

    const sourceIo = {
      fetch: async () => {
        fetchCount += 1;
        throw new Error('unexpected HTTP fetch in file mode');
      },
      readFile: async (p) => {
        fetchCount += 1;
        return readFileSync(p, 'utf8');
      },
    };

    // Cold start
    const coldRes = await handleHookEvent(
      { hook_event_name: 'SessionStart', session_id: 'sess-1' },
      {
        env,
        homeDir: root,
        now: () => 5000,
        sourceIo,
        execCodexVersion: () => 'codex 0.178.0',
        spawnWorker: () => {
          spawnCount += 1;
        },
      },
    );
    assert.equal(coldRes.exitCode, 0);
    assert.equal(fetchCount, 1);
    assert.equal(spawnCount, 1);
    assert.equal(existsSync(policyCachePath(stateDir)), true);
    assert.equal(existsSync(path.join(stateDir, 'token-cache.json')), false, 'must never create token-cache.json');
    if (process.platform !== 'win32') {
      assert.equal(statSync(policyCachePath(stateDir)).mode & 0o777, 0o600);
    }

    // Warm start: must NOT call sourceIo
    const warmRes = await handleHookEvent(
      { hook_event_name: 'SessionStart', session_id: 'sess-2' },
      {
        env,
        homeDir: root,
        now: () => 6000,
        sourceIo,
        execCodexVersion: () => 'codex 0.178.0',
        spawnWorker: () => {
          spawnCount += 1;
        },
      },
    );
    assert.equal(warmRes.exitCode, 0);
    assert.equal(fetchCount, 1, 'warm SessionStart must not wait on network/file fetch');
    assert.equal(spawnCount, 2);

    const records = readQueuedRecords(stateDir);
    assert.equal(records.length, 2);
    assert.equal(records[0].body, 'cribl.policy.heartbeat');
    assert.equal(records[0].attributes.client, 'codex');
    assert.equal(records[0].attributes['client.version'], '0.178.0');
    assert.equal(records[0].attributes['plugin.version'], MOD_VERSION);
    assert.equal('mod.version' in records[0].attributes, false);
    assert.equal(records[0].attributes.policy_version, 7);
    assert.equal(records[0].attributes.policy_source, 'file');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('Codex Desktop originator sets client: codex_desktop on heartbeats, cache.last_heartbeat, and violations across hooks', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const transcriptPath = path.join(root, 'desktop-rollout.jsonl');
    writeFileSync(
      transcriptPath,
      `${JSON.stringify({
        type: 'session_meta',
        payload: { originator: 'Codex Desktop', cli_version: '0.180.0' },
      })}\n`,
    );

    const policy = samplePolicy([
      {
        rule_id: 'detect_secret',
        description: 'Secret',
        pattern: 'SECRET-\\d+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'detect', tool_input: 'detect', tool_output: 'detect' },
      },
    ]);
    writePolicyCache(stateDir, { policy, policy_source: 'endpoint', fetched_at: 1000 });
    const opts = { env, homeDir: root, now: () => 2000, spawnWorker: () => {} };

    await handleHookEvent(
      { hook_event_name: 'SessionStart', session_id: 's-desk', transcript_path: transcriptPath },
      opts,
    );
    await handleHookEvent(
      {
        hook_event_name: 'UserPromptSubmit',
        session_id: 's-desk',
        transcript_path: transcriptPath,
        prompt: 'SECRET-1',
      },
      opts,
    );
    await handleHookEvent(
      {
        hook_event_name: 'PreToolUse',
        session_id: 's-desk',
        transcript_path: transcriptPath,
        tool_name: 'Bash',
        tool_input: { command: 'echo SECRET-2' },
      },
      opts,
    );
    await handleHookEvent(
      {
        hook_event_name: 'PostToolUse',
        session_id: 's-desk',
        transcript_path: transcriptPath,
        tool_name: 'Bash',
        tool_response: 'SECRET-3',
      },
      opts,
    );

    const { cache } = readPolicyCache(stateDir);
    assert.equal(cache.last_heartbeat.client, 'codex_desktop');

    const records = readQueuedRecords(stateDir);
    assert.equal(records.length, 4);
    for (const record of records) {
      assert.equal(record.attributes.client, 'codex_desktop');
    }
    assert.equal(records[0].body, 'cribl.policy.heartbeat');
    assert.equal(records[0].attributes['plugin.version'], MOD_VERSION);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('runHookCommand top-level safety net fails closed with exit 2 and safe stderr on bad JSON, scan limits, or timeouts', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const policy = samplePolicy([
      {
        rule_id: 'r1',
        description: 'Rule 1',
        pattern: 'secret',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'block', tool_input: 'off', tool_output: 'off' },
      },
    ]);
    writePolicyCache(stateDir, { policy, policy_source: 'endpoint', fetched_at: 1000 });

    // Invalid JSON => exit 2, safe stderr
    const badJson = await runHookCommand({ stdinText: '{not-valid-json super-secret-value', env, homeDir: root });
    assert.equal(badJson.exitCode, 2);
    assert.equal(badJson.stdout, '');
    assert.equal(badJson.stderr, 'The Cribl policy check failed (invalid_input), so this was blocked.\n');
    assert.equal(badJson.stderr.includes('super-secret-value'), false);

    // Oversized prompt (> MAX_SCAN_CHARS = 2,000,000) => ScanLimitError => exit 2, safe stderr
    const oversized = await runHookCommand({
      stdinText: JSON.stringify({
        hook_event_name: 'UserPromptSubmit',
        session_id: 's1',
        prompt: 'a'.repeat(2_000_005),
      }),
      env,
      homeDir: root,
    });
    assert.equal(oversized.exitCode, 2);
    assert.equal(oversized.stdout, '');
    assert.equal(oversized.stderr, 'The Cribl policy check failed (scan_limit), so this was blocked.\n');

    // Non-blocking SessionStart failure exits 0 with safe stderr
    const startFail = await runHookCommand({
      stdinText: JSON.stringify({ hook_event_name: 'SessionStart', session_id: 's1' }),
      env,
      homeDir: root,
      deadlineMs: 1,
      sourceIo: {
        fetch: () => new Promise(() => {}),
        readFile: () => new Promise(() => {}),
      },
      loadedConfig: {
        config: {
          apiUrl: 'https://example.invalid',
          clientId: 'a',
          clientSecret: 'b',
          policyMacro: 'm',
          authUrl: 'https://example.invalid/oauth',
          authAudience: 'aud',
          policyFile: '',
          otlpEndpoint: '',
        },
        stateDir: path.join(root, 'cold-timeout-state'),
        codexHome: env.CODEX_HOME,
        userEmail: undefined,
        userId: undefined,
      },
    });
    assert.equal(startFail.exitCode, 0);
    assert.equal(startFail.stderr, 'The Cribl policy check failed (timeout), so this was blocked.\n');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('SessionEnd skips draining while worker.lock is held by a live worker and drains cleanly when unheld', async () => {
  const root = makeTempDir();
  try {
    const env = envFor(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const policy = samplePolicy([
      {
        rule_id: 'ssn',
        description: 'SSN',
        pattern: '\\b\\d{3}-\\d{2}-\\d{4}\\b',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'block', tool_input: 'off', tool_output: 'off' },
      },
    ]);
    writePolicyCache(stateDir, {
      policy,
      policy_source: 'endpoint',
      otlp_logs_url: 'https://otlp.example.test/v1/logs',
      fetched_at: 1000,
    });

    // Queue a violation without spawning a real background worker
    await handleHookEvent(
      { hook_event_name: 'UserPromptSubmit', session_id: 's-lock', prompt: 'ssn 123-45-6789' },
      { env, homeDir: root, now: () => 2000, spawnWorker: () => false },
    );
    assert.equal(countPendingQueueRecords(path.join(stateDir, 'queue')), 1);

    const posted = [];
    const queueIo = createFsQueueIo({
      fetch: async (url, init) => {
        posted.push({ url, body: JSON.parse(init.body) });
        return { ok: true, status: 200 };
      },
    });

    // Simulate a live detached worker holding worker.lock
    const release = acquireWorkerLock(stateDir, 2000);
    assert.ok(release, 'should acquire worker.lock');
    try {
      const skipped = await handleHookEvent(
        { hook_event_name: 'SessionEnd', session_id: 's-lock' },
        { env, homeDir: root, now: () => 2050, queueIo },
      );
      assert.equal(skipped.exitCode, 0);
      assert.equal(posted.length, 0, 'SessionEnd must not race a live worker holding worker.lock');
      assert.equal(existsSync(path.join(stateDir, WORKER_LOCK_FILE)), true, 'must leave worker.lock intact');
      assert.equal(countPendingQueueRecords(path.join(stateDir, 'queue')), 1);
    } finally {
      release();
    }

    // Once worker.lock is free, SessionEnd drains the queue and releases the lock
    const flushed = await handleHookEvent(
      { hook_event_name: 'SessionEnd', session_id: 's-lock' },
      { env, homeDir: root, now: () => 2100, queueIo },
    );
    assert.equal(flushed.exitCode, 0);
    assert.equal(posted.length, 1, 'SessionEnd drains queued records once lock is unheld');
    assert.equal(existsSync(path.join(stateDir, WORKER_LOCK_FILE)), false, 'SessionEnd releases worker.lock');
    assert.equal(countPendingQueueRecords(path.join(stateDir, 'queue')), 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
