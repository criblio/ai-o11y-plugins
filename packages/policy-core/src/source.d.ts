import type { CompiledPolicy, ParsedPolicyResponse } from './policy.js';
import type { QueueState } from './queue.js';

export { parsePolicyResponse, type ParsedPolicyResponse } from './policy.js';

export declare const DEFAULT_AUTH_URL: string;
export declare const DEFAULT_AUTH_AUDIENCE: string;
export declare const DEFAULT_REFRESH_MINUTES: number;
export declare const MIN_REFRESH_MINUTES: number;
export declare const MAX_REFRESH_MINUTES: number;
export declare const REFRESH_INTERVAL_MS: number;
export declare const DEFAULT_POLICY_MACRO: string;

export interface RawPolicyConfig {
  cribl_api_url?: string;
  cribl_policy_macro?: string;
  cribl_client_id?: string;
  cribl_client_secret?: string;
  cribl_auth_url?: string;
  cribl_auth_audience?: string;
  policy_file?: string;
  otlp_endpoint?: string;
  policy_refresh_minutes?: number | string;
}

export interface PolicySourceConfig {
  apiUrl: string;
  policyMacro: string;
  clientId: string;
  clientSecret: string;
  authUrl: string;
  authAudience: string;
  policyFile: string;
  otlpEndpoint: string;
  refreshIntervalMs: number;
}

export interface PolicyState {
  policy: CompiledPolicy | null;
  source: 'endpoint' | 'file' | 'none';
  lastError: string | null;
}

export interface TokenCache {
  value: string | null;
  expiresAt: number;
}

export interface SourceFetchResponse {
  status: number;
  ok: boolean;
  text: string;
}

export interface SourceIo {
  fetch(
    url: string,
    init: { method: string; headers?: Record<string, string>; body?: string },
  ): Promise<SourceFetchResponse>;
  readFile(path: string): Promise<string>;
}

export interface LoadedPolicyResult {
  source: 'endpoint' | 'file';
  response: ParsedPolicyResponse;
  otlpLogsUrl?: string | null;
}

export declare class SourceError extends Error {
  status: number | undefined;
  constructor(message: string, status?: number);
}

export declare function parseRefreshIntervalMs(value?: number | string | null): number;
export declare function readConfig(options?: RawPolicyConfig | null): PolicySourceConfig;
export declare const parseConfig: typeof readConfig;
export declare function initialPolicyState(): PolicyState;
export declare function policyUrl(apiUrl: string, macroId?: string): string;
export declare function readPolicyFile(io: Pick<SourceIo, 'readFile'>, policyFile: string): Promise<LoadedPolicyResult>;
export declare function fetchPolicy(
  io: SourceIo,
  config: PolicySourceConfig,
  tokens: TokenCache,
  nowMs: number,
): Promise<LoadedPolicyResult>;
export declare function applyLogsUrl(state: QueueState, url: string | null): void;
export declare function bearerToken(
  io: Pick<SourceIo, 'fetch'>,
  config: PolicySourceConfig,
  tokens: TokenCache,
  nowMs: number,
): Promise<string>;
export declare function nextPolicyState(
  previous: PolicyState,
  loaded: LoadedPolicyResult | { error: unknown },
): PolicyState;
export declare function describeError(error: unknown): string;
