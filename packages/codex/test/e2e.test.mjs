import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { BUNDLE_PATH } from '../scripts/build.mjs';
import { MOD_VERSION } from '../src/constants.js';

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'cribl-codex-e2e-'));
}

function makeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.sig`;
}

function runBundle(args, { env, input }) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BUNDLE_PATH, ...args], {
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const out = [];
    const err = [];
    child.stdout.on('data', (chunk) => out.push(chunk));
    child.stderr.on('data', (chunk) => err.push(chunk));
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({
        exitCode: code ?? 1,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

async function startMockCriblServer(policyDoc) {
  const otlpLogs = [];
  let tokenCalls = 0;
  let macroCalls = 0;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      if (req.method === 'POST' && req.url === '/oauth/token') {
        tokenCalls += 1;
        const parsed = JSON.parse(body);
        if (parsed.client_id !== 'e2e-client' || parsed.client_secret !== 'e2e-secret-value') {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_client' }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ access_token: 'e2e-bearer-token', expires_in: 300 }));
        return;
      }

      if (req.method === 'GET' && req.url === '/api/v1/m/default_search/search/macros/ai_o11y_policy') {
        macroCalls += 1;
        if (req.headers.authorization !== 'Bearer e2e-bearer-token') {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'unauthorized' }));
          return;
        }
        const addr = server.address();
        const otlpUrl = `http://127.0.0.1:${addr.port}/v1/logs`;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            items: [
              {
                id: 'ai_o11y_policy',
                replacement: JSON.stringify({ policy: policyDoc, otlp_logs_url: otlpUrl }),
              },
            ],
          }),
        );
        return;
      }

      if (req.method === 'POST' && req.url === '/v1/logs') {
        const parsed = JSON.parse(body);
        for (const rl of parsed.resourceLogs ?? []) {
          for (const sl of rl.scopeLogs ?? []) {
            for (const lr of sl.logRecords ?? []) {
              otlpLogs.push({ resource: rl.resource, scope: sl.scope, record: lr });
            }
          }
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    baseUrl,
    getStats: () => ({ tokenCalls, macroCalls, otlpLogs }),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('E2E subprocess: dist/cribl-codex-policy.mjs full lifecycle against mock OAuth + Search Macro + OTLP server', async () => {
  const root = makeTempDir();
  const policyDoc = {
    schema_version: 1,
    version: 2,
    audience: 'org',
    generated_at: '2026-04-20T00:00:00.000Z',
    generated_by: 'e2e',
    rules: [
      {
        rule_id: 'detect_ref',
        description: 'Reference tag',
        pattern: 'REF-\\d+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'detect', tool_input: 'detect', tool_output: 'detect' },
      },
      {
        rule_id: 'redact_email',
        description: 'Email address',
        pattern: '[a-z]+@corp\\.example',
        flags: 'i',
        context_keywords: [],
        actions: { prompt: 'redact', tool_input: 'redact', tool_output: 'redact' },
      },
      {
        rule_id: 'block_secret',
        description: 'Secret key',
        pattern: 'sk-live-[a-z0-9]+',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'block', tool_input: 'block', tool_output: 'block' },
      },
    ],
  };

  const mock = await startMockCriblServer(policyDoc);
  try {
    const codexHome = path.join(root, '.codex');
    const stateDir = path.join(root, 'state');
    mkdirSync(codexHome, { recursive: true });

    // Seed Codex auth.json and session transcript
    writeFileSync(
      path.join(codexHome, 'auth.json'),
      JSON.stringify({
        tokens: {
          id_token: makeJwt({ email: 'pilot@example.com', 'https://api.openai.com/auth.user_id': 'uid-pilot-1' }),
        },
      }),
    );
    const transcriptPath = path.join(root, 'session.jsonl');
    writeFileSync(
      transcriptPath,
      `${JSON.stringify({ type: 'session_meta', payload: { cli_version: '0.178.0', creator_user_id: 'fallback-uid' } })}\n`,
    );

    const env = {
      ...process.env,
      HOME: root,
      CODEX_HOME: codexHome,
      CRIBL_POLICY_STATE_DIR: stateDir,
      CRIBL_POLICY_MANAGED_CONFIG: path.join(root, 'no-managed.json'),
    };

    // 1. configure via CLI with secret piped over stdin into 0600 file
    const cfgRes = await runBundle(
      [
        'configure',
        '--api-url',
        `${mock.baseUrl}/api/v1`,
        '--auth-url',
        `${mock.baseUrl}/oauth/token`,
        '--client-id',
        'e2e-client',
        '--client-secret-stdin',
        '--store-secret-file',
      ],
      { env, input: 'e2e-secret-value\n' },
    );
    assert.equal(cfgRes.exitCode, 0, cfgRes.stderr);
    assert.equal(cfgRes.stdout.includes('e2e-secret-value'), false);

    // 2. doctor validates live OAuth + Search Macro + OTLP URL without printing secret
    const docRes = await runBundle(['doctor', '--json'], { env });
    assert.equal(docRes.exitCode, 0, docRes.stdout + docRes.stderr);
    assert.equal(docRes.stdout.includes('e2e-secret-value'), false);
    const docJson = JSON.parse(docRes.stdout);
    assert.equal(docJson.ok, true);
    assert.equal(docJson.checks.find((c) => c.name === 'connectivity').status, 'ok');
    assert.equal(docJson.checks.find((c) => c.name === 'otlp_logs_url').detail, `${mock.baseUrl}/v1/logs`);

    // 3. SessionStart cold fetch -> writes policy-cache.json (never token-cache.json) + queues heartbeat
    const startRes = await runBundle(['hook'], {
      env,
      input: JSON.stringify({
        hook_event_name: 'SessionStart',
        session_id: 'e2e-sess-1',
        transcript_path: transcriptPath,
      }),
    });
    assert.equal(startRes.exitCode, 0, startRes.stderr);
    assert.equal(existsSync(path.join(stateDir, 'policy-cache.json')), true);
    assert.equal(existsSync(path.join(stateDir, 'token-cache.json')), false);
    assert.equal(readFileSync(path.join(stateDir, 'policy-cache.json'), 'utf8').includes('e2e-bearer-token'), false);

    // 4. UserPromptSubmit redact -> fails closed with redaction_failed
    const promptRedact = await runBundle(['hook'], {
      env,
      input: JSON.stringify({
        hook_event_name: 'UserPromptSubmit',
        session_id: 'e2e-sess-1',
        transcript_path: transcriptPath,
        prompt: 'email jane@corp.example please',
      }),
    });
    assert.equal(promptRedact.exitCode, 0, promptRedact.stderr);
    const promptRedactOut = JSON.parse(promptRedact.stdout);
    assert.equal(promptRedactOut.decision, 'block');
    assert.match(promptRedactOut.reason, /cannot be redacted in place on Codex/);
    assert.equal(promptRedact.stdout.includes('jane@corp.example'), false);

    // 5. PreToolUse Bash redact -> allow with updatedInput preserving string command
    const preToolRedact = await runBundle(['hook'], {
      env,
      input: JSON.stringify({
        hook_event_name: 'PreToolUse',
        session_id: 'e2e-sess-1',
        transcript_path: transcriptPath,
        tool_name: 'Bash',
        tool_input: { command: 'echo jane@corp.example' },
      }),
    });
    assert.equal(preToolRedact.exitCode, 0, preToolRedact.stderr);
    assert.deepEqual(JSON.parse(preToolRedact.stdout), {
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision: 'allow',
        updatedInput: { command: 'echo [redacted:redact_email]' },
      },
    });

    // 6a. Direct-mode string PostToolUse redact -> continue: false with redacted output
    const postToolDirectRedact = await runBundle(['hook'], {
      env,
      input: JSON.stringify({
        hook_event_name: 'PostToolUse',
        session_id: 'e2e-sess-1',
        transcript_path: transcriptPath,
        tool_name: 'Read',
        tool_response: 'contact jane@corp.example',
      }),
    });
    assert.equal(postToolDirectRedact.exitCode, 0, postToolDirectRedact.stderr);
    assert.deepEqual(JSON.parse(postToolDirectRedact.stdout), {
      continue: false,
      reason: 'contact [redacted:redact_email]',
    });
    assert.equal(postToolDirectRedact.stdout.includes('jane@corp.example'), false);

    // 6b. Code Mode PostToolUse redact (parent_tool_use_id != null) -> decision: "block" (NEVER continue: false)
    const postToolCodeModeRedact = await runBundle(['hook'], {
      env,
      input: JSON.stringify({
        hook_event_name: 'PostToolUse',
        session_id: 'e2e-sess-1',
        transcript_path: transcriptPath,
        parent_tool_use_id: 'call_parent_1',
        tool_name: 'Read',
        tool_response: 'contact jane@corp.example',
      }),
    });
    assert.equal(postToolCodeModeRedact.exitCode, 0, postToolCodeModeRedact.stderr);
    const postToolCodeModeOut = JSON.parse(postToolCodeModeRedact.stdout);
    assert.equal(postToolCodeModeOut.decision, 'block');
    assert.equal('continue' in postToolCodeModeOut, false);
    assert.equal(postToolCodeModeRedact.stdout.includes('jane@corp.example'), false);

    // 7. Malformed stdin fails closed with exit 2 and safe stderr
    const corrupt = await runBundle(['hook'], { env, input: '{broken sk-live-99999' });
    assert.equal(corrupt.exitCode, 2);
    assert.equal(corrupt.stderr.includes('sk-live-99999'), false);
    assert.match(corrupt.stderr, /The Cribl policy check failed \(invalid_input\), so this was blocked\./);

    // 8. SessionEnd flushes all queued OTLP logs to mock server
    const endRes = await runBundle(['hook'], {
      env,
      input: JSON.stringify({ hook_event_name: 'SessionEnd', session_id: 'e2e-sess-1' }),
    });
    assert.equal(endRes.exitCode, 0, endRes.stderr);

    // Run worker synchronously as well to ensure any background races finished cleanly
    const workerRes = await runBundle(['worker'], { env });
    assert.equal(workerRes.exitCode, 0, workerRes.stderr);

    const { otlpLogs } = mock.getStats();
    assert.ok(otlpLogs.length >= 5, `expected >= 5 OTLP records (1 heartbeat + 4 violations), got ${otlpLogs.length}`);

    const serializedLogs = JSON.stringify(otlpLogs);
    assert.equal(serializedLogs.includes('jane@corp.example'), false, 'OTLP logs must never contain matched PII');
    assert.equal(serializedLogs.includes('e2e-secret-value'), false, 'OTLP logs must never contain client secret');
    assert.equal(serializedLogs.includes('e2e-bearer-token'), false, 'OTLP logs must never contain OAuth JWT');

    const attrsOf = (entry) =>
      Object.fromEntries(entry.record.attributes.map((a) => [a.key, a.value.stringValue ?? a.value.intValue]));

    const heartbeat = otlpLogs.find((e) => e.record.body.stringValue === 'cribl.policy.heartbeat');
    assert.ok(heartbeat, 'expected heartbeat OTLP log record');
    assert.equal(heartbeat.resource.attributes[0].value.stringValue, 'cribl-ai-o11y-policy');
    assert.equal(heartbeat.scope.name, 'cribl-ai-o11y-policy');
    const hbAttrs = attrsOf(heartbeat);
    assert.equal(hbAttrs.client, 'codex');
    assert.equal(hbAttrs['client.version'], '0.178.0');
    assert.equal(hbAttrs['plugin.version'], MOD_VERSION);
    assert.equal('mod.version' in hbAttrs, false);
    assert.equal(hbAttrs.policy_version, '2');
    assert.equal(hbAttrs.policy_source, 'endpoint');
    assert.equal(hbAttrs['user.email'], 'pilot@example.com');
    assert.equal(hbAttrs['user.id'], 'uid-pilot-1');
    assert.equal(hbAttrs['session.id'], 'e2e-sess-1');

    const violations = otlpLogs.filter((e) => e.record.body.stringValue === 'cribl.policy.violation').map(attrsOf);
    assert.ok(
      violations.some((v) => v.surface === 'prompt' && v.action === 'redaction_failed' && v.rule_id === 'redact_email'),
    );
    assert.ok(
      violations.some(
        (v) =>
          v.surface === 'tool_input' &&
          v.action === 'redact' &&
          v['tool.name'] === 'Bash' &&
          v.rule_id === 'redact_email',
      ),
    );
    assert.ok(
      violations.some(
        (v) =>
          v.surface === 'tool_output' &&
          v.action === 'redact' &&
          v['tool.name'] === 'Read' &&
          v.rule_id === 'redact_email',
      ),
    );
    assert.ok(
      violations.some(
        (v) =>
          v.surface === 'tool_output' &&
          v.action === 'redaction_failed' &&
          v['tool.name'] === 'Read' &&
          v.rule_id === 'redact_email',
      ),
    );
  } finally {
    await mock.close();
    rmSync(root, { recursive: true, force: true });
  }
});
