import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readConfig } from '../../policy-core/src/index.js';
import { MAX_SECRET_FILE_BYTES } from './constants.js';

const STRING_KEYS = [
  'cribl_api_url',
  'cribl_policy_macro',
  'cribl_client_id',
  'cribl_client_secret',
  'cribl_client_secret_file',
  'cribl_auth_url',
  'cribl_auth_audience',
  'policy_file',
  'otlp_endpoint',
  'user_email',
  'user_id',
];

const ENV_MAP = [
  ['CRIBL_API_URL', 'cribl_api_url'],
  ['CRIBL_POLICY_MACRO', 'cribl_policy_macro'],
  ['CRIBL_CLIENT_ID', 'cribl_client_id'],
  ['CRIBL_CLIENT_SECRET', 'cribl_client_secret'],
  ['CRIBL_CLIENT_SECRET_FILE', 'cribl_client_secret_file'],
  ['CRIBL_AUTH_URL', 'cribl_auth_url'],
  ['CRIBL_AUTH_AUDIENCE', 'cribl_auth_audience'],
  ['CRIBL_POLICY_FILE', 'policy_file'],
  ['CRIBL_OTLP_ENDPOINT', 'otlp_endpoint'],
  ['CRIBL_POLICY_REFRESH_MINUTES', 'policy_refresh_minutes'],
  ['CRIBL_POLICY_USER_EMAIL', 'user_email'],
  ['CRIBL_POLICY_USER_ID', 'user_id'],
];

export function resolveHomeDir(env = process.env, fallbackHome = os.homedir()) {
  const fromEnv = nonEmpty(env.HOME) || nonEmpty(env.USERPROFILE);
  return fromEnv || fallbackHome;
}

export function resolveCodexHome(env = process.env, homeDir = resolveHomeDir(env)) {
  const explicit = nonEmpty(env.CODEX_HOME);
  if (explicit) return explicit;
  return path.join(homeDir, '.codex');
}

export function resolveStateDir(env = process.env, homeDir = resolveHomeDir(env)) {
  const explicit = nonEmpty(env.CRIBL_POLICY_STATE_DIR);
  if (explicit) return explicit;
  const pluginData = nonEmpty(env.PLUGIN_DATA);
  if (pluginData) return pluginData;
  return path.join(resolveCodexHome(env, homeDir), 'cribl-ai-o11y-policy');
}

export function defaultManagedConfigPath(platform = process.platform, env = process.env) {
  if (platform === 'win32') {
    const programData = nonEmpty(env.ProgramData) || nonEmpty(env.PROGRAMDATA) || 'C:\\ProgramData';
    return path.join(programData, 'OpenAI', 'Codex', 'cribl-policy.json');
  }
  return '/etc/codex/cribl-policy.json';
}

export function resolveManagedConfigPath(env = process.env, platform = process.platform) {
  const override = nonEmpty(env.CRIBL_POLICY_MANAGED_CONFIG);
  if (override) return override;
  return defaultManagedConfigPath(platform, env);
}

export function ensureStateDir(stateDir) {
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(path.join(stateDir, 'queue'), { recursive: true, mode: 0o700 });
  return stateDir;
}

function readJsonFile(filePath) {
  if (!filePath || !existsSync(filePath)) return { found: false, data: null, error: null };
  let text;
  try {
    text = readFileSync(filePath, 'utf8');
  } catch {
    return { found: true, data: null, error: `could not read config file ${filePath}` };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { found: true, data: null, error: `invalid JSON in config file ${filePath}` };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { found: true, data: null, error: `config file ${filePath} must contain a JSON object` };
  }
  return { found: true, data: parsed, error: null };
}

function applyLayer(target, layer) {
  if (!layer || typeof layer !== 'object') return;
  const hasSecret = typeof layer.cribl_client_secret === 'string' && layer.cribl_client_secret.length > 0;
  const hasSecretFile =
    typeof layer.cribl_client_secret_file === 'string' && layer.cribl_client_secret_file.trim().length > 0;
  if (hasSecret && !hasSecretFile) {
    delete target.cribl_client_secret_file;
  } else if (hasSecretFile && !hasSecret) {
    delete target.cribl_client_secret;
  }
  for (const key of STRING_KEYS) {
    const value = layer[key];
    if (typeof value !== 'string') continue;
    const normalized = key === 'cribl_client_secret' ? value : value.trim();
    if (normalized) target[key] = normalized;
  }
  const refresh = layer.policy_refresh_minutes;
  if (typeof refresh === 'number' && Number.isFinite(refresh) && refresh > 0) {
    target.policy_refresh_minutes = refresh;
  } else if (typeof refresh === 'string' && refresh.trim()) {
    const parsed = Number(refresh.trim());
    if (Number.isFinite(parsed) && parsed > 0) target.policy_refresh_minutes = parsed;
  }
}

function readEnvLayer(env) {
  const layer = {};
  for (const [envKey, configKey] of ENV_MAP) {
    const value = env[envKey];
    if (typeof value !== 'string') continue;
    const normalized = configKey === 'cribl_client_secret' ? value : value.trim();
    if (normalized) layer[configKey] = normalized;
  }
  return layer;
}

function readSecretFile(filePath, platform = process.platform) {
  try {
    const st = statSync(filePath);
    if (!st.isFile())
      return { secret: '', error: 'cribl_client_secret_file is not a regular file', insecureMode: false };
    if (st.size > MAX_SECRET_FILE_BYTES) {
      return { secret: '', error: 'cribl_client_secret_file exceeds maximum allowed size', insecureMode: false };
    }
    const insecureMode = platform !== 'win32' && (st.mode & 0o077) !== 0;
    const secret = readFileSync(filePath, 'utf8').trim();
    if (!secret) return { secret: '', error: 'cribl_client_secret_file is empty', insecureMode };
    return { secret, error: null, insecureMode };
  } catch {
    return { secret: '', error: 'cribl_client_secret_file could not be read', insecureMode: false };
  }
}

/**
 * Resolves Codex policy configuration with strict precedence (highest to lowest):
 * 1. Managed system config (`CRIBL_POLICY_MANAGED_CONFIG` -> `/etc/codex/cribl-policy.json`
 *    or `%ProgramData%\OpenAI\Codex\cribl-policy.json`). When `managed_only: true`, all
 *    user config files and user env overrides are ignored.
 * 2. Environment variables (`CRIBL_POLICY_CONFIG` file, then direct `CRIBL_*` vars).
 * 3. User config files (`$PLUGIN_DATA/config.json` -> `$CODEX_HOME/cribl-policy.json`).
 */
export function loadConfig(options = {}) {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const homeDir = options.homeDir ?? resolveHomeDir(env);
  const codexHome = resolveCodexHome(env, homeDir);
  const stateDir = resolveStateDir(env, homeDir);

  const managedPath = resolveManagedConfigPath(env, platform);
  const managedResult = readJsonFile(managedPath);
  const configErrors = [];
  const sources = [];
  const merged = {};

  if (managedResult.error) configErrors.push(managedResult.error);
  const managedOnly = managedResult.data?.managed_only === true;

  if (!managedOnly) {
    const codexUserPath = path.join(codexHome, 'cribl-policy.json');
    const codexUserResult = readJsonFile(codexUserPath);
    if (codexUserResult.error) configErrors.push(codexUserResult.error);
    if (codexUserResult.data) {
      applyLayer(merged, codexUserResult.data);
      sources.push(codexUserPath);
    }

    const pluginData = nonEmpty(env.PLUGIN_DATA);
    if (pluginData) {
      const pluginConfigPath = path.join(pluginData, 'config.json');
      const pluginConfigResult = readJsonFile(pluginConfigPath);
      if (pluginConfigResult.error) configErrors.push(pluginConfigResult.error);
      if (pluginConfigResult.data) {
        applyLayer(merged, pluginConfigResult.data);
        sources.push(pluginConfigPath);
      }
    }

    const envConfigPath = nonEmpty(env.CRIBL_POLICY_CONFIG);
    if (envConfigPath) {
      const envConfigResult = readJsonFile(envConfigPath);
      if (envConfigResult.error) configErrors.push(envConfigResult.error);
      if (envConfigResult.data) {
        applyLayer(merged, envConfigResult.data);
        sources.push(envConfigPath);
      }
    }

    const envLayer = readEnvLayer(env);
    if (Object.keys(envLayer).length > 0) {
      applyLayer(merged, envLayer);
      sources.push('env');
    }
  }

  if (managedResult.data) {
    applyLayer(merged, managedResult.data);
    sources.push(managedPath);
  }

  let secretFile = null;
  let secretFileError = null;
  let secretFileInsecureMode = false;

  if (merged.cribl_client_secret_file && !merged.cribl_client_secret) {
    secretFile = merged.cribl_client_secret_file;
    const loadedSecret = readSecretFile(secretFile, platform);
    secretFileError = loadedSecret.error;
    secretFileInsecureMode = loadedSecret.insecureMode;
    if (loadedSecret.secret) merged.cribl_client_secret = loadedSecret.secret;
  }

  const config = readConfig(merged);

  return {
    config,
    managedOnly,
    managedPath,
    managedFound: managedResult.found,
    codexHome,
    stateDir,
    userEmail: nonEmpty(merged.user_email),
    userId: nonEmpty(merged.user_id),
    secretFile,
    secretFileError,
    secretFileInsecureMode,
    configErrors,
    sources,
  };
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}
