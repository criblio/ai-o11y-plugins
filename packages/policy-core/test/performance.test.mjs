import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import { test } from 'node:test';
import { compilePolicy, evaluate, evaluateToolOutput, validatePolicyDocument } from '../src/policy.js';

/**
 * All 16 shipped Cribl AI Observability LLM Guard rules.
 */
const SHIPPED_LLM_GUARD_PATTERNS = [
  {
    rule_id: 'ai-o11y-email_llm',
    pattern: '\\b[a-zA-Z0-9._+-]{1,30}@[a-zA-Z0-9.-]{1,30}\\.[a-zA-Z]{2,6}\\b',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-generic_private_key_llm',
    pattern:
      '-----BEGIN (?:(?:DSA|EC|ENCRYPTED|RSA) )?PRIVATE KEY-----[A-Za-z0-9+/=\\r\\n\\s]{100,5000}-----END (?:(?:DSA|EC|ENCRYPTED|RSA) )?PRIVATE KEY-----',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-http_basic_authentication_header_llm',
    pattern: 'https?:\\/\\/[a-zA-Z0-9]+:[a-zA-Z0-9]+@[\\w\\.-]+(:\\d+)?\\/[\\w\\d]*',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-json_web_token_llm',
    pattern:
      '\\b[A-Za-z0-9_]{20}[A-Za-z0-9_-]{0,180}\\.[A-Za-z0-9_]{20}[A-Za-z0-9_-]{0,180}\\.[A-Za-z0-9_]{20}[A-Za-z0-9_-]{0,180}\\b',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-plaintext_private_key_llm',
    pattern: '^(?=.*[a-zA-Z])[A-Za-z\\d@$!%*?&\\/]{16,}$',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-ssh_dds_public_llm',
    pattern: '^(?=.*[a-zA-Z])(?=.*[\\d])[A-Za-z\\d@$!%*?&]{8,}$',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-us_social_security_number_llm',
    pattern: '\\b\\d{3}[-.\\s]?\\d{2}[-.\\s]?\\d{4}\\b',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-anthropic_admin_key_llm',
    pattern: 'sk-ant-admin01-[a-z0-9]{3}_[A-Za-z0-9_-]{64,}',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-google_gemini_api_key_llm',
    pattern: '(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{70}\\.(?![A-Za-z0-9_-])',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-openai_api_key_llm',
    pattern: 'sk-[a-zA-Z0-9]{32,}',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-aws_access_key_id_v1_llm',
    pattern: 'AKIA-?[0-9A-Z]{16}',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-aws_secret_key_v1_llm',
    pattern: '([A-Za-z0-9\\/+=]{40})',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-http_cookie_llm',
    pattern: '\\b[a-zA-Z0-9_]{1,50}=[a-zA-Z0-9]{1,200}\\b',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-claude_api_key_llm',
    pattern: 'sk-ant-api\\d{2}-[a-zA-Z0-9_\\-]+',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-okta_client_secret_llm',
    pattern: '[A-Za-z0-9_-]{40}',
    flags: 'gm',
  },
  {
    rule_id: 'ai-o11y-okta_client_id_llm',
    pattern: '0oa[A-Za-z0-9_-]{10,20}',
    flags: 'gm',
  },
];

// Budget well below gating hook timeouts.
const PERF_BUDGET_MS = 1000;

function makePolicy(action) {
  return compilePolicy(
    validatePolicyDocument({
      schema_version: 1,
      version: 1,
      audience: 'org',
      generated_at: '2026-04-20T00:00:00.000Z',
      generated_by: 'perf-test',
      rules: SHIPPED_LLM_GUARD_PATTERNS.map((rule) => ({
        ...rule,
        description: rule.rule_id,
        context_keywords: [],
        actions: { prompt: action, tool_input: action, tool_output: action },
      })),
    }),
  );
}

test('all 16 shipped LLM Guard rules evaluate a 200 KB clean prompt well within hook budget', () => {
  const policy = makePolicy('detect');
  const line = 'const status = "ok"; // ordinary source line without secrets or identifiers\n';
  const payload = line.repeat(Math.ceil(200_000 / line.length));

  const start = performance.now();
  const verdict = evaluate(policy, 'prompt', payload);
  const elapsedMs = performance.now() - start;

  assert.equal(verdict.outcome, 'pass');
  assert.equal(verdict.violations.length, 0);
  assert.ok(
    elapsedMs < PERF_BUDGET_MS,
    `clean 200 KB prompt took ${elapsedMs.toFixed(1)} ms (budget ${PERF_BUDGET_MS} ms)`,
  );
});

test('all 16 shipped LLM Guard rules redact a 200 KB tool output with embedded matches within budget', () => {
  const policy = makePolicy('redact');
  const chunk = 'log entry: worker healthy, latency 12ms, status 200\n'.repeat(200);
  const withMatches = `${chunk}\ncontact: ada@example.com\nkey: AKIAIOSFODNN7EXAMPLE\n${chunk.repeat(18)}`;

  const start = performance.now();
  const verdict = evaluateToolOutput(policy, { text: withMatches, result: withMatches });
  const elapsedMs = performance.now() - start;

  assert.equal(verdict.outcome, 'rewrite');
  assert.ok(verdict.violations.some((v) => v.rule_id === 'ai-o11y-email_llm'));
  assert.ok(verdict.violations.some((v) => v.rule_id === 'ai-o11y-aws_access_key_id_v1_llm'));
  assert.ok(
    elapsedMs < PERF_BUDGET_MS,
    `200 KB redact tool_output took ${elapsedMs.toFixed(1)} ms (budget ${PERF_BUDGET_MS} ms)`,
  );
});

test('all 16 shipped LLM Guard rules resist backtracking on pathological near-match inputs', () => {
  const policy = makePolicy('detect');
  const pathological = [
    `-----BEGIN RSA PRIVATE KEY-----\n${'A'.repeat(4900)}\n`,
    `${'a.b_c+d-e@host-name-segment.'.repeat(1000)}1234567`,
    `https://${'abc123:def456'.repeat(2000)}/path`,
    `${'A'.repeat(190)}.${'B'.repeat(190)}.${'C'.repeat(15)}!`,
    `${'1'.repeat(50_000)}\n${'a'.repeat(50_000)} \n`,
    `${'session_token='.repeat(2000)}`,
    `${'123-45-'.repeat(4000)}`,
  ].join('\n');

  const start = performance.now();
  const verdict = evaluate(policy, 'prompt', pathological);
  const elapsedMs = performance.now() - start;

  assert.equal(verdict.outcome, 'pass');
  assert.ok(
    elapsedMs < PERF_BUDGET_MS,
    `pathological near-match scan took ${elapsedMs.toFixed(1)} ms (budget ${PERF_BUDGET_MS} ms)`,
  );
});
