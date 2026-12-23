// Policy source (Search Macro endpoint with OAuth client_credentials or local policy file)
// and state transitions for what enforcement hooks evaluate. Every I/O call goes through
// an injected `io` object:
//
// io.fetch(url, init) -> { status, ok, text }   io.readFile(path) -> text

import { compilePolicy, parsePolicyResponse } from './policy.js';

export { parsePolicyResponse };

export const DEFAULT_AUTH_URL = 'https://login.cribl.cloud/oauth/token';
export const DEFAULT_AUTH_AUDIENCE = 'https://api.cribl.cloud';
export const DEFAULT_REFRESH_MINUTES = 30;
export const MIN_REFRESH_MINUTES = 5;
export const MAX_REFRESH_MINUTES = 1440;
export const REFRESH_INTERVAL_MS = DEFAULT_REFRESH_MINUTES * 60 * 1000;
/** The Search Macro in `default_search` that AI Observability publishes the policy envelope to. */
export const DEFAULT_POLICY_MACRO = 'ai_o11y_policy';
/** A token is renewed this long before the expiry the server gave. */
const TOKEN_EARLY_MS = 60 * 1000;

/**
 * Parses an optional refresh interval in minutes, defaulting to 30 minutes and clamping
 * valid numeric values to `[5, 1440]` (5 minutes to 24 hours).
 */
export function parseRefreshIntervalMs(value) {
  let num = NaN;
  if (typeof value === 'number') {
    num = value;
  } else if (typeof value === 'string' && value.trim()) {
    num = Number(value.trim());
  }
  if (!Number.isFinite(num) || num <= 0) return REFRESH_INTERVAL_MS;
  const clamped = Math.min(MAX_REFRESH_MINUTES, Math.max(MIN_REFRESH_MINUTES, Math.round(num)));
  return clamped * 60 * 1000;
}

export function readConfig(options) {
  const text = (key, fallback = '') => {
    const value = options && typeof options[key] === 'string' ? options[key].trim() : '';
    return value || fallback;
  };
  return {
    apiUrl: text('cribl_api_url').replace(/\/+$/, ''),
    policyMacro: text('cribl_policy_macro', DEFAULT_POLICY_MACRO),
    clientId: text('cribl_client_id'),
    clientSecret: options && typeof options.cribl_client_secret === 'string' ? options.cribl_client_secret : '',
    authUrl: text('cribl_auth_url', DEFAULT_AUTH_URL),
    authAudience: text('cribl_auth_audience', DEFAULT_AUTH_AUDIENCE),
    policyFile: text('policy_file'),
    otlpEndpoint: text('otlp_endpoint'),
    refreshIntervalMs: parseRefreshIntervalMs(options?.policy_refresh_minutes),
  };
}

export const parseConfig = readConfig;

export function initialPolicyState() {
  return { policy: null, source: 'none', lastError: null };
}

/** `<api url>/m/default_search/search/macros/<macro id>`, with the macro id URL-encoded as one path segment. */
export function policyUrl(apiUrl, macroId = DEFAULT_POLICY_MACRO) {
  return `${apiUrl.replace(/\/+$/, '')}/m/default_search/search/macros/${encodeURIComponent(macroId)}`;
}

export class SourceError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'SourceError';
    this.status = status;
  }
}

/**
 * Reads and validates a policy JSON file via the injected I/O reader.
 */
export async function readPolicyFile(io, policyFile) {
  let text;
  try {
    text = await io.readFile(policyFile);
  } catch {
    throw new SourceError('the policy file could not be read');
  }
  return { source: 'file', response: parsePolicyResponse(parseJson(text, 'the policy file')) };
}

/**
 * Reads the policy from the file when one is set, else from the Search Macro endpoint.
 */
export async function fetchPolicy(io, config, tokens, nowMs) {
  if (config.policyFile) {
    return readPolicyFile(io, config.policyFile);
  }
  if (!config.apiUrl || !config.clientId || !config.clientSecret) {
    throw new SourceError('cribl_api_url, cribl_client_id, and cribl_client_secret are not all set');
  }
  const token = await bearerToken(io, config, tokens, nowMs);
  const response = await io.fetch(policyUrl(config.apiUrl, config.policyMacro), {
    method: 'GET',
    headers: { accept: 'application/json', authorization: `Bearer ${token}` },
  });
  if (response.status === 401 || response.status === 403) {
    tokens.value = null;
    tokens.expiresAt = 0;
  }
  if (!response.ok) throw new SourceError(`the policy endpoint answered ${response.status}`, response.status);
  const macroResponse = parseJson(response.text, 'the policy endpoint');
  const replacement = extractMacroReplacement(macroResponse);
  if (replacement === null) {
    throw new SourceError('the policy endpoint did not return a Search Macro replacement');
  }
  const envelope = parseJson(replacement, 'the policy macro replacement');
  if (!isDestinationEnvelope(envelope)) {
    throw new SourceError('the policy endpoint did not return a destination envelope');
  }
  return {
    source: 'endpoint',
    response: parsePolicyResponse(envelope.policy),
    otlpLogsUrl: httpUrlOrNull(envelope.otlp_logs_url),
  };
}

/** Extracts `items[0].replacement` from a Cribl Search Macro GET response, or null when absent/invalid. */
function extractMacroReplacement(body) {
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    !Array.isArray(body.items) ||
    body.items.length === 0
  ) {
    return null;
  }
  const first = body.items[0];
  if (!first || typeof first !== 'object' || typeof first.replacement !== 'string' || !first.replacement.trim()) {
    return null;
  }
  return first.replacement;
}

/** `{ policy, otlp_logs_url }` inside the Search Macro replacement string. Both keys are required. */
function isDestinationEnvelope(body) {
  return (
    Boolean(body) &&
    typeof body === 'object' &&
    !Array.isArray(body) &&
    Object.prototype.hasOwnProperty.call(body, 'policy') &&
    Object.prototype.hasOwnProperty.call(body, 'otlp_logs_url')
  );
}

function httpUrlOrNull(value) {
  const url = typeof value === 'string' ? value.trim() : '';
  return /^https?:\/\/\S+$/i.test(url) ? url : null;
}

/**
 * Remembers a logs URL the app reported. Null (no listener, or an endpoint that could not be read)
 * leaves the remembered URL alone, so a failed or empty answer never discards a working one.
 */
export function applyLogsUrl(state, url) {
  if (!url || state.otlpLogsUrl === url) return;
  state.otlpLogsUrl = url;
  state.dirty = true;
}

/**
 * Exchanges the client credentials for a bearer token, reusing one that hasn't expired.
 */
export async function bearerToken(io, config, tokens, nowMs) {
  if (tokens.value && nowMs < tokens.expiresAt) return tokens.value;
  const response = await io.fetch(config.authUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      grant_type: 'client_credentials',
      client_id: config.clientId,
      client_secret: config.clientSecret,
      audience: config.authAudience,
    }),
  });
  if (!response.ok) throw new SourceError(`the token exchange answered ${response.status}`);
  const body = parseJson(response.text, 'the token exchange');
  if (!body || typeof body.access_token !== 'string' || !body.access_token) {
    throw new SourceError('the token exchange returned no access_token');
  }
  const lifetimeMs = Number(body.expires_in) > 0 ? Number(body.expires_in) * 1000 : 5 * 60 * 1000;
  tokens.value = body.access_token;
  tokens.expiresAt = nowMs + Math.max(0, lifetimeMs - TOKEN_EARLY_MS);
  return tokens.value;
}

/**
 * The copy hooks enforce after a load. A failed load keeps the last copy; a
 * `{ status: 'none' }` answer clears it, so hooks block as if nothing had loaded.
 */
export function nextPolicyState(previous, loaded) {
  if ('error' in loaded) return { ...previous, lastError: describeError(loaded.error) };
  if (loaded.response.kind === 'none') {
    return { policy: null, source: 'none', lastError: `${loaded.source} answered {"status":"none"}` };
  }
  try {
    return { policy: compilePolicy(loaded.response.document), source: loaded.source, lastError: null };
  } catch (error) {
    return { ...previous, lastError: describeError(error) };
  }
}

/** Error text for the debug log: the message of our own errors, else the error's name. */
export function describeError(error) {
  if (
    error &&
    (error.name === 'SourceError' || error.name === 'PolicyError' || error.name === 'PolicyValidationError')
  ) {
    return error.message;
  }
  return error && error.name ? `${error.name}` : 'unknown error';
}

function parseJson(text, what) {
  try {
    return JSON.parse(text);
  } catch {
    throw new SourceError(`${what} did not return JSON`);
  }
}
