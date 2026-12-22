import type { ViolationAction } from './policy.js';
import type { PolicySurface } from './schema.js';

export declare const SERVICE_NAME = 'cribl-ai-o11y-policy';
export declare const SCOPE_NAME = 'cribl-ai-o11y-policy';
export declare const DEFAULT_CLIENT = 'claude_code';
export declare const VIOLATION_BODY = 'cribl.policy.violation';
export declare const HEARTBEAT_BODY = 'cribl.policy.heartbeat';

export interface Identity {
  email?: string;
  id?: string;
}

export interface ReportRecord {
  timeMs: number;
  body: string;
  attributes: Record<string, string | number>;
}

export interface ViolationRecordFields {
  timeMs: number;
  ruleId: string;
  action: ViolationAction;
  surface: PolicySurface;
  policyVersion: number;
  client?: string;
  identity: Identity;
  sessionId?: string;
  toolName?: string;
}

export interface HeartbeatRecordFields {
  timeMs: number;
  policyVersion: number | null;
  policySource: 'endpoint' | 'file' | 'none';
  client?: string;
  identity: Identity;
  sessionId?: string;
  clientVersion?: string;
  claudeCodeVersion?: string;
  pluginVersion?: string;
  /** @deprecated Use `pluginVersion` instead. */
  modVersion?: string;
}

export type OtlpAttributeValue = { stringValue: string } | { intValue: string } | { doubleValue: number };

export interface OtlpAttribute {
  key: string;
  value: OtlpAttributeValue;
}

export interface OtlpLogRecord {
  timeUnixNano: string;
  observedTimeUnixNano: string;
  severityNumber: number;
  severityText: 'WARN' | 'INFO';
  body: { stringValue: string };
  attributes: OtlpAttribute[];
}

export interface OtlpLogsPayload {
  resourceLogs: Array<{
    resource: { attributes: OtlpAttribute[] };
    scopeLogs: Array<{
      scope: { name: string; version: string };
      logRecords: OtlpLogRecord[];
    }>;
  }>;
}

export declare function violationRecord(fields: ViolationRecordFields): ReportRecord;
export declare function heartbeatRecord(fields: HeartbeatRecordFields): ReportRecord;
export declare function logsUrl(endpoint: string | null | undefined): string;
export declare function toOtlpLogs(records: ReportRecord[], pluginVersion: string): OtlpLogsPayload;
