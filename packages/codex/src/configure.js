import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { resolveCodexHome, resolveHomeDir } from './config.js';
import { atomicWriteFileSync } from './fsQueueIo.js';

const VALUE_FLAGS = new Map([
  ['--api-url', 'cribl_api_url'],
  ['--policy-macro', 'cribl_policy_macro'],
  ['--client-id', 'cribl_client_id'],
  ['--client-secret', 'cribl_client_secret'],
  ['--secret-file', 'secret_file'],
  ['--auth-url', 'cribl_auth_url'],
  ['--auth-audience', 'cribl_auth_audience'],
  ['--policy-file', 'policy_file'],
  ['--otlp-endpoint', 'otlp_endpoint'],
  ['--user-email', 'user_email'],
  ['--user-id', 'user_id'],
  ['--config-path', 'config_path'],
]);

const BOOLEAN_FLAGS = new Set(['--client-secret-stdin', '--store-secret-file']);

export function parseConfigureArgs(args) {
  const parsed = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (BOOLEAN_FLAGS.has(arg)) {
      parsed[arg] = true;
      continue;
    }
    const key = VALUE_FLAGS.get(arg);
    if (!key) throw new Error(`Unknown configure option: ${arg}`);
    const value = args[i + 1];
    if (value === undefined || value.startsWith('--')) {
      throw new Error(`Missing value for ${arg}`);
    }
    parsed[key] = value;
    i += 1;
  }
  return parsed;
}

/**
 * Writes `$CODEX_HOME/cribl-policy.json` (`0600`) and optional secret file (`0600`)
 * for pilot users. Never prints the client secret.
 */
export function runConfigure(args, options = {}) {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? resolveHomeDir(env);
  const codexHome = resolveCodexHome(env, homeDir);
  const parsed = parseConfigureArgs(args);

  const configPath = parsed.config_path ? path.resolve(parsed.config_path) : path.join(codexHome, 'cribl-policy.json');

  let current = {};
  if (existsSync(configPath)) {
    try {
      const existing = JSON.parse(readFileSync(configPath, 'utf8'));
      if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
        current = existing;
      }
    } catch {
      current = {};
    }
  }

  let secret = parsed.cribl_client_secret;
  if (parsed['--client-secret-stdin']) {
    const stdinSecret = typeof options.stdinText === 'string' ? options.stdinText.trim() : '';
    if (!stdinSecret) throw new Error('--client-secret-stdin was specified but stdin was empty');
    secret = stdinSecret;
  }

  const copyKeys = [
    'cribl_api_url',
    'cribl_policy_macro',
    'cribl_client_id',
    'cribl_auth_url',
    'cribl_auth_audience',
    'policy_file',
    'otlp_endpoint',
    'user_email',
    'user_id',
  ];
  for (const key of copyKeys) {
    if (parsed[key] !== undefined) current[key] = parsed[key].trim();
  }

  let wroteSecretFile = null;
  if (parsed.secret_file || parsed['--store-secret-file']) {
    const secretPath = parsed.secret_file
      ? path.resolve(parsed.secret_file)
      : path.join(codexHome, 'cribl-policy.secret');
    if (secret) {
      atomicWriteFileSync(secretPath, `${secret}\n`, 0o600);
      wroteSecretFile = secretPath;
    }
    current.cribl_client_secret_file = secretPath;
    delete current.cribl_client_secret;
  } else if (secret) {
    current.cribl_client_secret = secret;
    delete current.cribl_client_secret_file;
  }

  atomicWriteFileSync(configPath, `${JSON.stringify(current, null, 2)}\n`, 0o600);

  const summaryLines = [`Wrote Codex policy config to ${configPath} (mode 0600).`];
  if (wroteSecretFile) summaryLines.push(`Wrote client secret to ${wroteSecretFile} (mode 0600).`);
  summaryLines.push('Run `doctor` to verify connectivity and policy loading.');

  return {
    exitCode: 0,
    configPath,
    wroteSecretFile,
    stdout: `${summaryLines.join('\n')}\n`,
  };
}
