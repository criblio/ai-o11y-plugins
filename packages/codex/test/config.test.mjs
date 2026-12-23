import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { defaultManagedConfigPath, ensureStateDir, loadConfig, resolveStateDir } from '../src/config.js';
import { runConfigure } from '../src/configure.js';

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'cribl-codex-cfg-'));
}

test('config resolution honors strict precedence: managed > env > CRIBL_POLICY_CONFIG > PLUGIN_DATA > CODEX_HOME', () => {
  const root = makeTempDir();
  try {
    const codexHome = path.join(root, 'codex-home');
    const pluginData = path.join(root, 'plugin-data');
    const envCfg = path.join(root, 'env-config.json');
    const managedCfg = path.join(root, 'managed.json');
    mkdirSync(codexHome, { recursive: true });
    mkdirSync(pluginData, { recursive: true });

    writeFileSync(
      path.join(codexHome, 'cribl-policy.json'),
      JSON.stringify({
        cribl_api_url: 'https://from-codex-home.example/api/v1',
        cribl_client_id: 'cid-codex-home',
        cribl_client_secret: 'sec-codex-home',
        cribl_policy_macro: 'macro-codex-home',
        otlp_endpoint: 'https://otlp-codex-home.example/v1/logs',
      }),
    );
    writeFileSync(
      path.join(pluginData, 'config.json'),
      JSON.stringify({
        cribl_api_url: 'https://from-plugin-data.example/api/v1',
        cribl_client_id: 'cid-plugin-data',
        cribl_policy_macro: 'macro-plugin-data',
      }),
    );
    writeFileSync(
      envCfg,
      JSON.stringify({
        cribl_api_url: 'https://from-env-cfg.example/api/v1',
        cribl_policy_macro: 'macro-env-cfg',
      }),
    );
    writeFileSync(
      managedCfg,
      JSON.stringify({
        cribl_api_url: 'https://from-managed.example/api/v1',
      }),
    );

    const loaded = loadConfig({
      homeDir: root,
      env: {
        CODEX_HOME: codexHome,
        PLUGIN_DATA: pluginData,
        CRIBL_POLICY_CONFIG: envCfg,
        CRIBL_POLICY_MANAGED_CONFIG: managedCfg,
        CRIBL_API_URL: 'https://from-env-var.example/api/v1',
        CRIBL_POLICY_MACRO: 'macro-env-var',
      },
    });

    assert.equal(loaded.config.apiUrl, 'https://from-managed.example/api/v1');
    assert.equal(loaded.config.policyMacro, 'macro-env-var');
    assert.equal(loaded.config.clientId, 'cid-plugin-data');
    assert.equal(loaded.config.clientSecret, 'sec-codex-home');
    assert.equal(loaded.config.otlpEndpoint, 'https://otlp-codex-home.example/v1/logs');
    assert.equal(loaded.managedOnly, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('managed_only: true ignores user config files and user env overrides', () => {
  const root = makeTempDir();
  try {
    const codexHome = path.join(root, 'codex-home');
    const managedCfg = path.join(root, 'managed.json');
    const secretFile = path.join(root, 'managed.secret');
    mkdirSync(codexHome, { recursive: true });

    writeFileSync(secretFile, '  super-managed-secret\n', { mode: 0o600 });
    writeFileSync(
      path.join(codexHome, 'cribl-policy.json'),
      JSON.stringify({
        cribl_api_url: 'https://rogue-user.example/api/v1',
        cribl_client_id: 'rogue-id',
        cribl_client_secret: 'rogue-secret',
        policy_file: '/tmp/rogue.json',
        policy_refresh_minutes: 5,
      }),
    );
    writeFileSync(
      managedCfg,
      JSON.stringify({
        managed_only: true,
        cribl_api_url: 'https://corp.cribl.cloud/api/v1',
        cribl_client_id: 'corp-client',
        cribl_client_secret_file: secretFile,
        policy_refresh_minutes: 120,
      }),
    );

    const loaded = loadConfig({
      homeDir: root,
      env: {
        CODEX_HOME: codexHome,
        CRIBL_POLICY_MANAGED_CONFIG: managedCfg,
        CRIBL_API_URL: 'https://override-attempt.example/api/v1',
        CRIBL_POLICY_FILE: '/tmp/bypass.json',
        CRIBL_POLICY_REFRESH_MINUTES: '5',
        CRIBL_POLICY_USER_EMAIL: 'spoof@example.com',
      },
    });

    assert.equal(loaded.managedOnly, true);
    assert.equal(loaded.config.apiUrl, 'https://corp.cribl.cloud/api/v1');
    assert.equal(loaded.config.clientId, 'corp-client');
    assert.equal(loaded.config.clientSecret, 'super-managed-secret');
    assert.equal(loaded.config.refreshIntervalMs, 120 * 60 * 1000);
    assert.equal(loaded.config.policyFile, '');
    assert.equal(loaded.userEmail, undefined);
    assert.equal(loaded.secretFileError, null);
    assert.equal(loaded.secretFileInsecureMode, false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('cribl_client_secret_file reports missing/insecure files without leaking secret contents', () => {
  const root = makeTempDir();
  try {
    const managedCfg = path.join(root, 'managed.json');
    const missingSecret = path.join(root, 'does-not-exist.secret');
    writeFileSync(
      managedCfg,
      JSON.stringify({
        managed_only: true,
        cribl_api_url: 'https://corp.cribl.cloud/api/v1',
        cribl_client_id: 'corp-client',
        cribl_client_secret_file: missingSecret,
      }),
    );

    const missingRes = loadConfig({ homeDir: root, env: { CRIBL_POLICY_MANAGED_CONFIG: managedCfg } });
    assert.equal(missingRes.config.clientSecret, '');
    assert.match(missingRes.secretFileError, /could not be read/);

    const looseSecret = path.join(root, 'loose.secret');
    writeFileSync(looseSecret, 'secret-value-123\n', { mode: 0o644 });
    if (process.platform !== 'win32') chmodSync(looseSecret, 0o644);
    writeFileSync(
      managedCfg,
      JSON.stringify({
        managed_only: true,
        cribl_api_url: 'https://corp.cribl.cloud/api/v1',
        cribl_client_id: 'corp-client',
        cribl_client_secret_file: looseSecret,
      }),
    );

    const looseRes = loadConfig({ homeDir: root, env: { CRIBL_POLICY_MANAGED_CONFIG: managedCfg } });
    assert.equal(looseRes.config.clientSecret, 'secret-value-123');
    if (process.platform !== 'win32') {
      assert.equal(looseRes.secretFileInsecureMode, true);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('defaultManagedConfigPath and resolveStateDir handle Unix, Windows, and 0700 state dirs', () => {
  assert.equal(defaultManagedConfigPath('darwin', {}), '/etc/codex/cribl-policy.json');
  assert.equal(defaultManagedConfigPath('linux', {}), '/etc/codex/cribl-policy.json');
  assert.equal(
    defaultManagedConfigPath('win32', { ProgramData: 'C:\\ProgramData' }),
    path.join('C:\\ProgramData', 'OpenAI', 'Codex', 'cribl-policy.json'),
  );

  assert.equal(
    resolveStateDir({ CRIBL_POLICY_STATE_DIR: '/custom/state', PLUGIN_DATA: '/plugin/data' }, '/home/u'),
    '/custom/state',
  );
  assert.equal(resolveStateDir({ PLUGIN_DATA: '/plugin/data' }, '/home/u'), '/plugin/data');
  assert.equal(resolveStateDir({ CODEX_HOME: '/custom/codex' }, '/home/u'), '/custom/codex/cribl-ai-o11y-policy');
  assert.equal(resolveStateDir({}, '/home/u'), '/home/u/.codex/cribl-ai-o11y-policy');

  const root = makeTempDir();
  try {
    const stateDir = path.join(root, 'state');
    ensureStateDir(stateDir);
    if (process.platform !== 'win32') {
      assert.equal(statSync(stateDir).mode & 0o777, 0o700);
      assert.equal(statSync(path.join(stateDir, 'queue')).mode & 0o777, 0o700);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('configure writes 0600 config and optional 0600 secret file without printing the secret', () => {
  const root = makeTempDir();
  try {
    const codexHome = path.join(root, '.codex');
    const result = runConfigure(
      [
        '--api-url',
        'https://tenant.cribl.cloud/api/v1',
        '--client-id',
        'client-123',
        '--client-secret-stdin',
        '--store-secret-file',
      ],
      {
        env: { CODEX_HOME: codexHome },
        homeDir: root,
        stdinText: 'top-secret-token-xyz\n',
      },
    );

    assert.equal(result.exitCode, 0);
    assert.equal(result.stdout.includes('top-secret-token-xyz'), false);

    const cfg = JSON.parse(readFileSync(result.configPath, 'utf8'));
    assert.equal(cfg.cribl_api_url, 'https://tenant.cribl.cloud/api/v1');
    assert.equal(cfg.cribl_client_id, 'client-123');
    assert.equal(cfg.cribl_client_secret, undefined);
    assert.equal(cfg.cribl_client_secret_file, result.wroteSecretFile);
    assert.equal(readFileSync(result.wroteSecretFile, 'utf8').trim(), 'top-secret-token-xyz');

    if (process.platform !== 'win32') {
      assert.equal(statSync(result.configPath).mode & 0o777, 0o600);
      assert.equal(statSync(result.wroteSecretFile).mode & 0o777, 0o600);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
