import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { REFRESH_INTERVAL_MS, violationRecord } from '../../policy-core/src/index.js';
import { readPolicyCache, writePolicyCache } from '../src/cache.js';
import { MOD_VERSION } from '../src/constants.js';
import { appendRecordsToQueue, countPendingQueueRecords } from '../src/fsQueueIo.js';
import { acquireWorkerLock, runWorker, WORKER_LOCK_FILE } from '../src/worker.js';

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'cribl-codex-worker-'));
}

function makePolicyDoc(version) {
  return {
    schema_version: 1,
    version,
    audience: 'org',
    generated_at: '2026-04-20T00:00:00.000Z',
    generated_by: 'test',
    rules: [
      {
        rule_id: `rule_v${version}`,
        description: `Rule v${version}`,
        pattern: 'secret',
        flags: '',
        context_keywords: [],
        actions: { prompt: 'block', tool_input: 'off', tool_output: 'off' },
      },
    ],
  };
}

function macroResponse(policyOrNone, otlpLogsUrl = 'https://collector.example/v1/logs') {
  return JSON.stringify({
    items: [
      {
        id: 'ai_o11y_policy',
        replacement: JSON.stringify({ policy: policyOrNone, otlp_logs_url: otlpLogsUrl }),
      },
    ],
  });
}

function baseEnv(root) {
  return {
    HOME: root,
    CODEX_HOME: path.join(root, '.codex'),
    CRIBL_POLICY_STATE_DIR: path.join(root, 'state'),
    CRIBL_POLICY_MANAGED_CONFIG: path.join(root, 'no-managed.json'),
    CRIBL_API_URL: 'https://tenant.cribl.cloud/api/v1',
    CRIBL_CLIENT_ID: 'cid',
    CRIBL_CLIENT_SECRET: 'csec',
    CRIBL_POLICY_USER_EMAIL: 'ada@example.com',
  };
}

test('worker lock prevents concurrent workers and takes over stale locks (> 2 min)', () => {
  const root = makeTempDir();
  try {
    const stateDir = path.join(root, 'state');
    const release1 = acquireWorkerLock(stateDir, 1_000_000);
    assert.ok(release1);

    // Live lock blocks second acquisition
    assert.equal(acquireWorkerLock(stateDir, 1_000_500), null);

    // Stale lock (> 2 minutes) is taken over cleanly
    const release2 = acquireWorkerLock(stateDir, 1_000_000 + 3 * 60 * 1000);
    assert.ok(release2);
    release2();
    assert.equal(existsSync(path.join(stateDir, WORKER_LOCK_FILE)), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('worker emits edge-triggered transition heartbeats (none->1, 1->2, 2->none) and skips unchanged/failed refreshes', async () => {
  const root = makeTempDir();
  try {
    const env = baseEnv(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const postedPayloads = [];

    // Seed cache as if SessionStart had failed and sent heartbeat with policy_version: none (from Codex Desktop)
    writePolicyCache(stateDir, {
      policy: null,
      otlp_logs_url: 'https://collector.example/v1/logs',
      policy_source: 'none',
      fetched_at: 1000,
      last_error: 'network error',
      last_heartbeat: {
        sent: true,
        policy_version: null,
        policy_source: 'none',
        session_id: 'sess-1',
        client: 'codex_desktop',
      },
      retry_attempts: 1,
      next_retry_at: 6000,
    });

    let macroPayload = macroResponse(makePolicyDoc(1));
    let failNext = false;

    const sourceIo = {
      fetch: async (url) => {
        if (url.includes('/oauth/token')) {
          return { status: 200, ok: true, text: JSON.stringify({ access_token: 'ephemeral-jwt', expires_in: 300 }) };
        }
        if (failNext) return { status: 503, ok: false, text: 'unavailable' };
        return { status: 200, ok: true, text: macroPayload };
      },
      readFile: async () => {
        throw new Error('unused');
      },
    };

    const queueIo = {
      read: async (p) => readFileSync(p, 'utf8'),
      write: async (p, text) => writeFileSync(p, text, 'utf8'),
      list: async () => [],
      post: async (url, body) => {
        postedPayloads.push({ url, payload: JSON.parse(body) });
        return { status: 200, ok: true };
      },
    };

    const baseOpts = { env, homeDir: root, sourceIo, queueIo, execCodexVersion: () => 'codex 0.178.0' };

    // 1. Transition none -> 1 emits transition heartbeat
    const r1 = await runWorker({ ...baseOpts, now: () => 10_000 });
    assert.equal(r1.policyVersion, 1);
    assert.equal(postedPayloads.length, 1);
    const hb1 = postedPayloads[0].payload.resourceLogs[0].scopeLogs[0].logRecords[0];
    assert.equal(hb1.body.stringValue, 'cribl.policy.heartbeat');
    assert.equal(hb1.attributes.find((a) => a.key === 'policy_version').value.intValue, '1');
    assert.equal(hb1.attributes.find((a) => a.key === 'client').value.stringValue, 'codex_desktop');
    assert.equal(hb1.attributes.find((a) => a.key === 'plugin.version').value.stringValue, MOD_VERSION);
    assert.equal(
      hb1.attributes.find((a) => a.key === 'mod.version'),
      undefined,
    );
    assert.equal(existsSync(path.join(stateDir, 'token-cache.json')), false, 'OAuth JWT must never be cached on disk');
    assert.equal(
      readFileSync(path.join(stateDir, 'policy-cache.json'), 'utf8').includes('ephemeral-jwt'),
      false,
      'policy-cache.json must never contain OAuth JWT',
    );

    // 2. Stale refresh with unchanged version 1 -> NO duplicate heartbeat
    const t2 = 10_000 + REFRESH_INTERVAL_MS + 1000;
    const r2 = await runWorker({ ...baseOpts, now: () => t2 });
    assert.equal(r2.refreshed, true);
    assert.equal(postedPayloads.length, 1, 'unchanged refresh must not emit duplicate heartbeat');

    // 3. Stale refresh that fails -> retains v1, NO duplicate heartbeat
    failNext = true;
    const t3 = t2 + REFRESH_INTERVAL_MS + 1000;
    const r3 = await runWorker({ ...baseOpts, now: () => t3 });
    assert.equal(r3.policyVersion, 1, 'failed refresh must keep last good policy');
    assert.equal(postedPayloads.length, 1, 'failed refresh must not emit duplicate heartbeat');

    // 4. Retry succeeds with v2 -> emits 1 -> 2 transition heartbeat
    failNext = false;
    macroPayload = macroResponse(makePolicyDoc(2));
    const t4 = t3 + 10_000;
    const r4 = await runWorker({ ...baseOpts, now: () => t4 });
    assert.equal(r4.policyVersion, 2);
    assert.equal(postedPayloads.length, 2);
    const hb2 = postedPayloads[1].payload.resourceLogs[0].scopeLogs[0].logRecords[0];
    assert.equal(hb2.attributes.find((a) => a.key === 'policy_version').value.intValue, '2');
    assert.equal(hb2.attributes.find((a) => a.key === 'client').value.stringValue, 'codex_desktop');
    assert.equal(hb2.attributes.find((a) => a.key === 'plugin.version').value.stringValue, MOD_VERSION);

    // 5. Refresh returns { status: "none" } -> clears cache AND emits 2 -> none transition heartbeat
    macroPayload = macroResponse({ status: 'none' });
    const t5 = t4 + REFRESH_INTERVAL_MS + 1000;
    const r5 = await runWorker({ ...baseOpts, now: () => t5 });
    assert.equal(r5.policyVersion, null);
    assert.equal(readPolicyCache(stateDir).compiledPolicy, null);
    assert.equal(postedPayloads.length, 3);
    const hb3 = postedPayloads[2].payload.resourceLogs[0].scopeLogs[0].logRecords[0];
    assert.equal(hb3.attributes.find((a) => a.key === 'policy_version').value.stringValue, 'none');
    assert.equal(hb3.attributes.find((a) => a.key === 'policy_source').value.stringValue, 'none');
    assert.equal(hb3.attributes.find((a) => a.key === 'client').value.stringValue, 'codex_desktop');
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('worker batches > 100 queued records into <= 100-record OTLP POSTs and retains records on failure', async () => {
  const root = makeTempDir();
  try {
    const env = baseEnv(root);
    const stateDir = env.CRIBL_POLICY_STATE_DIR;
    const queueDir = path.join(stateDir, 'queue');

    writePolicyCache(stateDir, {
      policy: makePolicyDoc(1),
      policy_source: 'endpoint',
      otlp_logs_url: 'https://collector.example/v1/logs',
      fetched_at: 1000,
    });

    const records = [];
    for (let i = 0; i < 135; i += 1) {
      records.push(
        violationRecord({
          timeMs: 2000 + i,
          ruleId: 'rule_v1',
          action: 'detect',
          surface: 'prompt',
          policyVersion: 1,
          client: 'codex',
          identity: { email: 'ada@example.com' },
          sessionId: 'sess-batch',
        }),
      );
    }
    appendRecordsToQueue(queueDir, {
      sessionId: 'sess-batch',
      records,
      otlpLogsUrl: 'https://collector.example/v1/logs',
      nowMs: 2500,
    });

    // First attempt fails -> records remain queued on disk
    const failRes = await runWorker({
      env,
      homeDir: root,
      now: () => 3000,
      queueIo: {
        read: async (p) => readFileSync(p, 'utf8'),
        write: async (p, text) => writeFileSync(p, text, 'utf8'),
        list: async () => [],
        post: async () => ({ status: 503, ok: false }),
      },
    });
    assert.equal(failRes.flushStatus, 'failed');
    assert.equal(failRes.remainingRecords, 135);
    assert.equal(countPendingQueueRecords(queueDir), 135);

    // Second attempt succeeds -> sent in 2 batches (100 + 35)
    const batchSizes = [];
    const okRes = await runWorker({
      env,
      homeDir: root,
      now: () => 4000,
      queueIo: {
        read: async (p) => readFileSync(p, 'utf8'),
        write: async (p, text) => writeFileSync(p, text, 'utf8'),
        list: async () => [],
        post: async (_url, body) => {
          const parsed = JSON.parse(body);
          batchSizes.push(parsed.resourceLogs[0].scopeLogs[0].logRecords.length);
          return { status: 200, ok: true };
        },
      },
    });
    assert.equal(okRes.flushStatus, 'sent');
    assert.equal(okRes.remainingRecords, 0);
    assert.deepEqual(batchSizes, [100, 35]);
    assert.equal(countPendingQueueRecords(queueDir), 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
