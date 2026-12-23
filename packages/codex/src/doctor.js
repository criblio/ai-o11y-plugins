import path from 'node:path';
import { describeError, fetchPolicy, logsUrl, policyUrl } from '../../policy-core/src/index.js';
import { isCacheStale, readPolicyCache } from './cache.js';
import { loadConfig } from './config.js';
import { CLIENT, MIN_CODEX_VERSION, MOD_VERSION } from './constants.js';
import { countPendingQueueRecords, createSourceIo } from './fsQueueIo.js';
import { compareSemver, resolveCodexVersion, resolveIdentity } from './identity.js';

/**
 * Validates configuration, identity, Codex CLI version (>= 0.173.0),
 * OAuth + Search Macro / policy file connectivity, `otlp_logs_url`, and local cache health.
 * Never prints `cribl_client_secret` or any OAuth token.
 */
export async function runDoctor(options = {}) {
  const nowMs = (options.now ?? Date.now)();
  const loadedConfig =
    options.loadedConfig ?? loadConfig({ env: options.env, platform: options.platform, homeDir: options.homeDir });
  const {
    config,
    managedOnly,
    managedFound,
    managedPath,
    codexHome,
    stateDir,
    userEmail,
    userId,
    secretFile,
    secretFileError,
    secretFileInsecureMode,
    configErrors,
    sources,
  } = loadedConfig;

  const checks = [];
  const addCheck = (name, status, detail) => checks.push({ name, status, detail });

  // 1. Config checks
  const hasPolicyFile = Boolean(config.policyFile);
  const hasEndpointCreds = Boolean(config.apiUrl && config.clientId && config.clientSecret);
  if (configErrors.length > 0) {
    addCheck('config', 'fail', configErrors.join('; '));
  } else if (secretFileError) {
    addCheck('config', 'fail', secretFileError);
  } else if (!hasPolicyFile && !hasEndpointCreds) {
    addCheck(
      'config',
      'fail',
      'Set policy_file or all of cribl_api_url, cribl_client_id, and cribl_client_secret (or cribl_client_secret_file).',
    );
  } else {
    const mode = hasPolicyFile
      ? `policy_file (${config.policyFile})`
      : `endpoint (${policyUrl(config.apiUrl, config.policyMacro)})`;
    addCheck(
      'config',
      'ok',
      `${mode}; managed_only=${managedOnly}; sources=${sources.length ? sources.join(', ') : 'none'}; secret_configured=${Boolean(config.clientSecret)}`,
    );
  }

  if (secretFile && secretFileInsecureMode) {
    addCheck('secret_file_permissions', 'warn', `${secretFile} is readable by group/others; set chmod 0600.`);
  }

  // 2. Identity checks
  const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome });
  if (identity.email || identity.id) {
    addCheck('identity', 'ok', `email=${identity.email ?? '(none)'}, id=${identity.id ?? '(none)'}`);
  } else {
    addCheck('identity', 'warn', 'No Codex user identity found; events will land unattributed.');
  }

  // 3. Codex CLI version check
  const codexVersion = resolveCodexVersion({
    transcriptMeta,
    stateDir,
    skipCache: true,
    execCodexVersion: options.execCodexVersion,
    nowMs,
  });
  if (!codexVersion) {
    addCheck('codex_version', 'warn', `Could not detect Codex CLI version (minimum required: ${MIN_CODEX_VERSION}).`);
  } else if (compareSemver(codexVersion, MIN_CODEX_VERSION) < 0) {
    addCheck(
      'codex_version',
      'fail',
      `Codex CLI ${codexVersion} is below minimum supported version ${MIN_CODEX_VERSION}.`,
    );
  } else {
    addCheck('codex_version', 'ok', `Codex CLI ${codexVersion} (>= ${MIN_CODEX_VERSION})`);
  }

  // 4. Local cache & queue health
  const { exists: cacheExists, cache, compiledPolicy } = readPolicyCache(stateDir);
  const queueCount = countPendingQueueRecords(path.join(stateDir, 'queue'));
  if (!cacheExists) {
    addCheck('cache', 'warn', `No policy-cache.json yet in ${stateDir} (pending_queue=${queueCount}).`);
  } else if (!compiledPolicy) {
    addCheck(
      'cache',
      'warn',
      `Cache present without active policy (last_error=${cache.last_error ?? 'none'}, pending_queue=${queueCount}).`,
    );
  } else {
    const stale = isCacheStale(cache, nowMs, config.refreshIntervalMs);
    addCheck(
      'cache',
      stale ? 'warn' : 'ok',
      `Cached policy v${compiledPolicy.version} (${cache.policy_source}, stale=${stale}, pending_queue=${queueCount}).`,
    );
  }

  // 5. Connectivity / policy fetch check
  let liveOtlpUrl = null;
  if (options.offline) {
    addCheck('connectivity', 'warn', 'Skipped live connectivity check (--offline).');
  } else if (hasPolicyFile || hasEndpointCreds) {
    const io = options.sourceIo ?? createSourceIo({ timeoutMs: 8000 });
    const tokens = { value: null, expiresAt: 0 };
    try {
      const result = await fetchPolicy(io, config, tokens, nowMs);
      liveOtlpUrl = result.otlpLogsUrl ?? null;
      if (result.response.kind === 'none') {
        addCheck(
          'connectivity',
          'fail',
          'Policy source returned {"status":"none"} — publish a policy in AI Observability.',
        );
      } else {
        addCheck(
          'connectivity',
          'ok',
          `Fetched policy v${result.response.document.version} (${result.response.document.rules.length} rules) from ${result.source}.`,
        );
      }
    } catch (error) {
      addCheck('connectivity', 'fail', `Policy fetch failed: ${describeError(error)}`);
    }
  } else {
    addCheck('connectivity', 'fail', 'Skipped policy fetch because config is incomplete.');
  }

  // 6. OTLP logs URL check
  const effectiveOtlpUrl = logsUrl(config.otlpEndpoint || liveOtlpUrl || cache.otlp_logs_url || '');
  if (effectiveOtlpUrl) {
    addCheck('otlp_logs_url', 'ok', effectiveOtlpUrl);
  } else {
    addCheck('otlp_logs_url', 'warn', 'No OTLP logs URL configured or discovered yet; reports will queue locally.');
  }

  const failed = checks.some((check) => check.status === 'fail');
  const report = {
    ok: !failed,
    client: CLIENT,
    mod_version: MOD_VERSION,
    min_codex_version: MIN_CODEX_VERSION,
    state_dir: stateDir,
    managed_config: { path: managedPath, found: managedFound, managed_only: managedOnly },
    checks,
  };

  const text = options.json ? `${JSON.stringify(report, null, 2)}\n` : formatDoctorText(report);

  return { exitCode: failed ? 1 : 0, report, text };
}

function formatDoctorText(report) {
  const lines = [
    `Cribl AI Observability Policy Doctor (${report.client} v${report.mod_version})`,
    `State dir: ${report.state_dir}`,
    '',
  ];
  for (const check of report.checks) {
    const tag = check.status === 'ok' ? 'OK  ' : check.status === 'warn' ? 'WARN' : 'FAIL';
    lines.push(`[${tag}] ${check.name}: ${check.detail}`);
  }
  lines.push('');
  lines.push(report.ok ? 'Result: PASS' : 'Result: FAIL');
  return `${lines.join('\n')}\n`;
}
