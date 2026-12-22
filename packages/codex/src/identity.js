import { execFileSync } from 'node:child_process';
import { closeSync, existsSync, openSync, readFileSync, readSync, statSync } from 'node:fs';
import path from 'node:path';
import {
  CLIENT,
  CLIENT_DESKTOP,
  CODEX_VERSION_CACHE_TTL_MS,
  MAX_AUTH_FILE_BYTES,
  MAX_TRANSCRIPT_FIRST_LINE_BYTES,
} from './constants.js';
import { atomicWriteFileSync } from './fsQueueIo.js';

const SEMVER_PATTERN = /\b(\d+\.\d+\.\d+)\b/;

/**
 * Decodes the payload (middle base64url segment) of a JWT without external deps.
 * Returns null if malformed.
 */
export function decodeJwtPayload(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length < 2 || !parts[1]) return null;
  try {
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padLength = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLength);
    const json = Buffer.from(padded, 'base64').toString('utf8');
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Extracts `email` and `id` from `$CODEX_HOME/auth.json` contents.
 */
export function identityFromAuthJson(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
  const tokens = parsed.tokens && typeof parsed.tokens === 'object' ? parsed.tokens : null;
  if (!tokens) return {};

  const payload = decodeJwtPayload(tokens.id_token);
  const authClaim =
    payload && payload['https://api.openai.com/auth'] && typeof payload['https://api.openai.com/auth'] === 'object'
      ? payload['https://api.openai.com/auth']
      : null;

  const email = nonEmpty(payload?.email);
  const id =
    nonEmpty(payload?.['https://api.openai.com/auth.user_id']) ??
    nonEmpty(authClaim?.user_id) ??
    nonEmpty(authClaim?.chatgpt_user_id) ??
    nonEmpty(payload?.chatgpt_user_id) ??
    nonEmpty(tokens.account_id) ??
    nonEmpty(payload?.sub);

  const out = {};
  if (email) out.email = email;
  if (id) out.id = id;
  return out;
}

/**
 * Reads only the first line of a file, bounded by `maxBytes`, so large session
 * transcripts are never loaded into memory.
 */
export function readFirstLine(filePath, maxBytes = MAX_TRANSCRIPT_FIRST_LINE_BYTES) {
  if (!filePath || typeof filePath !== 'string') return null;
  let fd;
  try {
    fd = openSync(filePath, 'r');
    const chunkSize = Math.min(64 * 1024, maxBytes);
    const buf = Buffer.allocUnsafe(chunkSize);
    const chunks = [];
    let total = 0;
    while (total < maxBytes) {
      const toRead = Math.min(chunkSize, maxBytes - total);
      const bytesRead = readSync(fd, buf, 0, toRead, total);
      if (bytesRead <= 0) break;
      const slice = buf.subarray(0, bytesRead);
      const nl = slice.indexOf(0x0a);
      if (nl !== -1) {
        chunks.push(Buffer.from(slice.subarray(0, nl)));
        break;
      }
      chunks.push(Buffer.from(slice));
      total += bytesRead;
    }
    if (chunks.length === 0) return null;
    return Buffer.concat(chunks).toString('utf8').replace(/\r$/, '');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

/**
 * Parses line 0 of a Codex session transcript (`session_meta` JSONL line).
 */
export function sessionMetaFromTranscript(firstLine) {
  if (typeof firstLine !== 'string' || !firstLine.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(firstLine);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
  if (parsed.type !== undefined && parsed.type !== 'session_meta') return {};
  const payload = parsed.payload && typeof parsed.payload === 'object' ? parsed.payload : null;
  if (!payload) return {};

  const userId = nonEmpty(payload.creator_user_id) ?? nonEmpty(payload.creator_account_id);
  const cliVersion = parseSemver(payload.cli_version);
  const originator = nonEmpty(payload.originator);
  const out = {};
  if (userId) out.userId = userId;
  if (cliVersion) out.cliVersion = cliVersion;
  if (originator) out.originator = originator;
  return out;
}

export function parseSemver(text) {
  if (typeof text !== 'string') return undefined;
  const match = text.match(SEMVER_PATTERN);
  return match ? match[1] : undefined;
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  const va = pa.split('.').map(Number);
  const vb = pb.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (va[i] !== vb[i]) return va[i] < vb[i] ? -1 : 1;
  }
  return 0;
}

function readAuthFileIdentity(codexHome) {
  if (!codexHome) return {};
  const authPath = path.join(codexHome, 'auth.json');
  try {
    const st = statSync(authPath);
    if (!st.isFile() || st.size > MAX_AUTH_FILE_BYTES) return {};
    return identityFromAuthJson(readFileSync(authPath, 'utf8'));
  } catch {
    return {};
  }
}

/**
 * Resolves `user.email` and `user.id` without ever using OS usernames (`$USER` / `os.userInfo()`).
 * Precedence:
 * 1. Operator overrides (`userEmail`, `userId` from config/env).
 * 2. `$CODEX_HOME/auth.json` (capped at 4 MiB).
 * 3. `transcript_path` line 0 `session_meta`.
 */
export function resolveIdentity(options = {}) {
  const overrideEmail = nonEmpty(options.userEmail);
  const overrideId = nonEmpty(options.userId);
  const auth = readAuthFileIdentity(options.codexHome);
  const transcriptMeta = options.transcriptMeta ?? sessionMetaFromTranscript(readFirstLine(options.transcriptPath));

  const email = overrideEmail ?? auth.email;
  const id = overrideId ?? auth.id ?? transcriptMeta.userId;

  const identity = {};
  if (email) identity.email = email;
  if (id) identity.id = id;
  return { identity, transcriptMeta };
}

/**
 * Resolves the Codex client identifier (`codex_desktop` vs `codex`).
 * Returns `codex_desktop` when `transcriptMeta?.originator` (or `event?.originator`)
 * starts with `Codex Desktop` (case-insensitive), otherwise `codex`.
 */
export function resolveCodexClient({ event, transcriptMeta } = {}) {
  const originator = nonEmpty(transcriptMeta?.originator) ?? nonEmpty(event?.originator);
  if (originator && originator.toLowerCase().startsWith('codex desktop')) {
    return CLIENT_DESKTOP;
  }
  return CLIENT;
}

function defaultExecCodexVersion() {
  try {
    return execFileSync('codex', ['--version'], {
      encoding: 'utf8',
      timeout: 1500,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return '';
  }
}

/**
 * Resolves Codex CLI semver:
 * 1. `transcript_path` line 0 `session_meta.payload.cli_version`.
 * 2. Cached `codex --version` result in `<stateDir>/codex-version.json` (1h TTL).
 * 3. Live `codex --version` invocation (cached on success).
 */
export function resolveCodexVersion(options = {}) {
  const fromTranscript = parseSemver(options.transcriptMeta?.cliVersion);
  if (fromTranscript) return fromTranscript;

  const nowMs = options.nowMs ?? Date.now();
  const cachePath = options.stateDir ? path.join(options.stateDir, 'codex-version.json') : null;
  if (cachePath && !options.skipCache && existsSync(cachePath)) {
    try {
      const cached = JSON.parse(readFileSync(cachePath, 'utf8'));
      const ver = parseSemver(cached?.version);
      if (ver && typeof cached.checked_at === 'number' && nowMs - cached.checked_at < CODEX_VERSION_CACHE_TTL_MS) {
        return ver;
      }
    } catch {
      // Ignore corrupt cache and refresh below.
    }
  }

  const execFn = options.execCodexVersion ?? defaultExecCodexVersion;
  const detected = parseSemver(execFn());
  if (detected && cachePath) {
    try {
      atomicWriteFileSync(cachePath, JSON.stringify({ version: detected, checked_at: nowMs }), 0o600);
    } catch {
      // Best-effort cache write.
    }
  }
  return detected;
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}
