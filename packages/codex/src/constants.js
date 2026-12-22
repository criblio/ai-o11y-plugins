export const CLIENT = 'codex';
export const CLIENT_DESKTOP = 'codex_desktop';
export const MOD_VERSION = '0.1.2';
export const PLUGIN_VERSION = MOD_VERSION;
export const MIN_CODEX_VERSION = '0.173.0';
export const NOT_LOADED = "Cribl policy hasn't loaded, so this was blocked.";

export const INITIAL_LOAD_TIMEOUT_MS = 5000;
export const HOOK_DEADLINE_MS = 8000;
export const SESSION_END_FLUSH_TIMEOUT_MS = 2000;
export const WORKER_HTTP_TIMEOUT_MS = 10000;
export const WORKER_LOCK_STALE_MS = 2 * 60 * 1000;
export const QUEUE_LOCK_STALE_MS = 5000;
export const CODEX_VERSION_CACHE_TTL_MS = 60 * 60 * 1000;

export const MAX_AUTH_FILE_BYTES = 4 * 1024 * 1024;
export const MAX_SECRET_FILE_BYTES = 64 * 1024;
export const MAX_TRANSCRIPT_FIRST_LINE_BYTES = 1024 * 1024;
export const MAX_STDIN_BYTES = 16 * 1024 * 1024;
export const MAX_DIRECT_POST_TOOL_REDACT_CHARS = 64_000;
