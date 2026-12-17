import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { runDoctor } from '../src/doctor.js';

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'cribl-codex-doc-'));
}

test('doctor fails when Codex version is below 0.173.0 and never prints cribl_client_secret', async () => {
  const root = makeTempDir();
  try {
    const policyFile = path.join(root, 'policy.json');
    writeFileSync(
      policyFile,
      JSON.stringify({
        schema_version: 1,
        version: 1,
        audience: 'org',
        generated_at: '2026-04-20T00:00:00.000Z',
        generated_by: 'test',
        rules: [
          {
            rule_id: 'r1',
            description: 'R1',
            pattern: 'abc',
            flags: '',
            context_keywords: [],
            actions: { prompt: 'detect', tool_input: 'off', tool_output: 'off' },
          },
        ],
      }),
    );

    const env = {
      HOME: root,
      CODEX_HOME: path.join(root, '.codex'),
      CRIBL_POLICY_STATE_DIR: path.join(root, 'state'),
      CRIBL_POLICY_MANAGED_CONFIG: path.join(root, 'no-managed.json'),
      CRIBL_POLICY_FILE: policyFile,
      CRIBL_CLIENT_SECRET: 'must-never-appear-in-doctor',
      CRIBL_OTLP_ENDPOINT: 'https://collector.example/v1/logs',
    };

    const tooOld = await runDoctor({
      env,
      homeDir: root,
      execCodexVersion: () => 'codex-cli 0.172.9',
    });
    assert.equal(tooOld.exitCode, 1);
    assert.equal(tooOld.report.checks.find((c) => c.name === 'codex_version').status, 'fail');
    assert.equal(tooOld.text.includes('must-never-appear-in-doctor'), false);

    const ok = await runDoctor({
      env,
      homeDir: root,
      execCodexVersion: () => 'codex-cli 0.173.0',
    });
    assert.equal(ok.exitCode, 0);
    assert.equal(ok.report.ok, true);
    assert.equal(ok.report.checks.find((c) => c.name === 'codex_version').status, 'ok');
    assert.equal(ok.text.includes('must-never-appear-in-doctor'), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
