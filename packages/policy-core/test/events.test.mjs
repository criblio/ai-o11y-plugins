import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  DEFAULT_CLIENT,
  HEARTBEAT_BODY,
  SCOPE_NAME,
  SERVICE_NAME,
  VIOLATION_BODY,
  heartbeatRecord,
  logsUrl,
  toOtlpLogs,
  violationRecord,
} from '../src/events.js';

const IDENTITY = { email: 'dev@example.com', id: 'device-1' };

function attributes(logRecord) {
  return Object.fromEntries(logRecord.attributes.map(({ key, value }) => [key, Object.values(value)[0]]));
}

test('a Claude Code violation carries the expected OTLP attributes and service metadata', () => {
  const record = violationRecord({
    timeMs: 1700000000123,
    ruleId: 'ai-o11y-email_llm',
    action: 'redact',
    surface: 'tool_input',
    policyVersion: 7,
    client: 'claude_code',
    identity: IDENTITY,
    sessionId: 'session-1',
    toolName: 'Bash',
  });
  const payload = toOtlpLogs([record], '0.1.1');
  const [resourceLog] = payload.resourceLogs;
  assert.deepEqual(resourceLog.resource.attributes, [{ key: 'service.name', value: { stringValue: SERVICE_NAME } }]);
  assert.equal(SERVICE_NAME, 'cribl-ai-o11y-policy');
  assert.equal(resourceLog.scopeLogs[0].scope.name, SCOPE_NAME);
  assert.equal(SCOPE_NAME, 'cribl-ai-o11y-policy');
  const [log] = resourceLog.scopeLogs[0].logRecords;
  assert.deepEqual(log.body, { stringValue: VIOLATION_BODY });
  assert.equal(log.timeUnixNano, '1700000000123000000');
  assert.deepEqual(attributes(log), {
    rule_id: 'ai-o11y-email_llm',
    action: 'redact',
    surface: 'tool_input',
    policy_version: '7',
    client: 'claude_code',
    'user.email': 'dev@example.com',
    'user.id': 'device-1',
    'session.id': 'session-1',
    'tool.name': 'Bash',
  });
});

test('violationRecord supports Codex client and falls back to DEFAULT_CLIENT when omitted', () => {
  const codex = violationRecord({
    timeMs: 1700000000999,
    ruleId: 'ai-o11y-aws_access_key_id_v1_llm',
    action: 'block',
    surface: 'tool_output',
    policyVersion: 3,
    client: 'codex',
    identity: IDENTITY,
    sessionId: 'codex-session-1',
    toolName: 'shell',
  });
  assert.equal(codex.attributes.client, 'codex');
  assert.equal(codex.attributes['tool.name'], 'shell');

  const defaulted = violationRecord({
    timeMs: 1,
    ruleId: 'r',
    action: 'detect',
    surface: 'prompt',
    policyVersion: 1,
    identity: {},
  });
  assert.equal(defaulted.attributes.client, DEFAULT_CLIENT);
  assert.equal(DEFAULT_CLIENT, 'claude_code');
});

test('a prompt violation has no tool.name, and unknown identity is left out', () => {
  const record = violationRecord({
    timeMs: 1,
    ruleId: 'r',
    action: 'block',
    surface: 'prompt',
    policyVersion: 2,
    client: 'claude_code',
    identity: {},
    sessionId: 's',
    toolName: 'Bash',
  });
  assert.deepEqual(Object.keys(record.attributes).sort(), [
    'action',
    'client',
    'policy_version',
    'rule_id',
    'session.id',
    'surface',
  ]);
});

test('a Claude Code heartbeat reports loaded version, none, plugin.version, and claude_code.version', () => {
  const loaded = heartbeatRecord({
    timeMs: 1,
    policyVersion: 7,
    policySource: 'file',
    client: 'claude_code',
    identity: IDENTITY,
    sessionId: 's',
    claudeCodeVersion: '2.1.330',
    pluginVersion: '0.1.2',
  });
  assert.equal(loaded.body, HEARTBEAT_BODY);
  assert.deepEqual(loaded.attributes, {
    policy_version: 7,
    client: 'claude_code',
    'user.email': 'dev@example.com',
    'user.id': 'device-1',
    'session.id': 's',
    'plugin.version': '0.1.2',
    policy_source: 'file',
    'claude_code.version': '2.1.330',
  });

  const none = heartbeatRecord({
    timeMs: 1,
    policyVersion: null,
    policySource: 'endpoint',
    client: 'claude_code',
    identity: {},
    modVersion: '0.1.2',
  });
  assert.equal(none.attributes.policy_version, 'none');
  assert.equal(none.attributes.policy_source, 'none');
  assert.equal(none.attributes['plugin.version'], '0.1.2');
  assert.equal('mod.version' in none.attributes, false);
  assert.equal('claude_code.version' in none.attributes, false);
  assert.equal('client.version' in none.attributes, false);
});

test('a Codex heartbeat emits client: codex, plugin.version, and client.version without claude_code.version', () => {
  const codex = heartbeatRecord({
    timeMs: 2,
    policyVersion: 4,
    policySource: 'endpoint',
    client: 'codex',
    identity: IDENTITY,
    sessionId: 'codex-s',
    clientVersion: '0.42.0',
    pluginVersion: '0.1.2',
  });
  assert.deepEqual(codex.attributes, {
    policy_version: 4,
    client: 'codex',
    'user.email': 'dev@example.com',
    'user.id': 'device-1',
    'session.id': 'codex-s',
    'plugin.version': '0.1.2',
    policy_source: 'endpoint',
    'client.version': '0.42.0',
  });
});

test('heartbeatRecord prefers pluginVersion over legacy modVersion and emits both version fields when supplied', () => {
  const both = heartbeatRecord({
    timeMs: 3,
    policyVersion: 1,
    policySource: 'endpoint',
    client: 'claude_code',
    identity: {},
    claudeCodeVersion: '2.1.330',
    clientVersion: '2.1.330',
    pluginVersion: '0.1.2',
    modVersion: '0.1.1',
  });
  assert.equal(both.attributes['plugin.version'], '0.1.2');
  assert.equal(both.attributes['claude_code.version'], '2.1.330');
  assert.equal(both.attributes['client.version'], '2.1.330');
});

test('logsUrl appends /v1/logs once', () => {
  assert.equal(logsUrl('https://default.tenant.example.com:20001'), 'https://default.tenant.example.com:20001/v1/logs');
  assert.equal(
    logsUrl('https://default.tenant.example.com:20001/'),
    'https://default.tenant.example.com:20001/v1/logs',
  );
  assert.equal(logsUrl('https://otel.example.com/v1/logs'), 'https://otel.example.com/v1/logs');
  assert.equal(logsUrl(''), '');
});
