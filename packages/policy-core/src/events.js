// OTLP/HTTP JSON report records for policy violations and heartbeats.
// A record never carries matched text or prompt content, only structured attributes.

export const SERVICE_NAME = 'cribl-ai-o11y-policy';
export const SCOPE_NAME = 'cribl-ai-o11y-policy';
export const DEFAULT_CLIENT = 'claude_code';
export const VIOLATION_BODY = 'cribl.policy.violation';
export const HEARTBEAT_BODY = 'cribl.policy.heartbeat';

function resolveClient(client) {
  return typeof client === 'string' && client.trim() ? client.trim() : DEFAULT_CLIENT;
}

/**
 * Builds a `cribl.policy.violation` report record.
 */
export function violationRecord(fields) {
  const attributes = {
    rule_id: fields.ruleId,
    action: fields.action,
    surface: fields.surface,
    policy_version: fields.policyVersion,
    client: resolveClient(fields.client),
    ...identityAttributes(fields.identity, fields.sessionId),
  };
  if (fields.surface !== 'prompt' && fields.toolName) attributes['tool.name'] = fields.toolName;
  return { timeMs: fields.timeMs, body: VIOLATION_BODY, attributes };
}

/**
 * Builds a `cribl.policy.heartbeat` report record.
 * Supports client-neutral `clientVersion` (`client.version`) as well as
 * `claudeCodeVersion` (`claude_code.version`) for backwards compatibility.
 */
export function heartbeatRecord(fields) {
  const pluginVersion = fields.pluginVersion ?? fields.modVersion;
  const attributes = {
    policy_version: fields.policyVersion ?? 'none',
    client: resolveClient(fields.client),
    ...identityAttributes(fields.identity, fields.sessionId),
    'plugin.version': pluginVersion,
    policy_source: fields.policyVersion == null ? 'none' : fields.policySource,
  };
  if (fields.claudeCodeVersion) attributes['claude_code.version'] = fields.claudeCodeVersion;
  if (fields.clientVersion) attributes['client.version'] = fields.clientVersion;
  return { timeMs: fields.timeMs, body: HEARTBEAT_BODY, attributes };
}

/** Identity attributes are left out when unknown, so the pack records the event unattributed. */
function identityAttributes(identity, sessionId) {
  const attributes = {};
  if (identity && identity.email) attributes['user.email'] = identity.email;
  if (identity && identity.id) attributes['user.id'] = identity.id;
  if (sessionId) attributes['session.id'] = sessionId;
  return attributes;
}

export function logsUrl(endpoint) {
  const base = String(endpoint ?? '')
    .trim()
    .replace(/\/+$/, '');
  if (!base) return '';
  if (base.endsWith('/v1/logs')) return base;
  return `${base}/v1/logs`;
}

export function toOtlpLogs(records, pluginVersion) {
  return {
    resourceLogs: [
      {
        resource: { attributes: [{ key: 'service.name', value: { stringValue: SERVICE_NAME } }] },
        scopeLogs: [
          {
            scope: { name: SCOPE_NAME, version: pluginVersion },
            logRecords: records.map(encodeRecord),
          },
        ],
      },
    ],
  };
}

function encodeRecord(record) {
  const nanos = `${Math.round(record.timeMs)}000000`;
  const isViolation = record.body === VIOLATION_BODY;
  return {
    timeUnixNano: nanos,
    observedTimeUnixNano: nanos,
    severityNumber: isViolation ? 13 : 9,
    severityText: isViolation ? 'WARN' : 'INFO',
    body: { stringValue: record.body },
    attributes: Object.entries(record.attributes).map(([key, value]) => ({ key, value: encodeValue(value) })),
  };
}

function encodeValue(value) {
  if (typeof value === 'number' && Number.isInteger(value)) return { intValue: String(value) };
  if (typeof value === 'number') return { doubleValue: value };
  return { stringValue: String(value) };
}
