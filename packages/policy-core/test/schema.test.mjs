import assert from 'node:assert/strict';
import { test } from 'node:test';
import { rejectedPolicyDocuments, validPolicyDocuments } from './fixtures/schemaCases.mjs';
import {
  POLICY_ACTIONS,
  POLICY_SCHEMA_VERSION,
  POLICY_SURFACES,
  PolicyError,
  PolicyValidationError,
  parsePolicyDocument,
  validatePolicyDocument,
} from '../src/schema.js';

test('schema constants match the v1 policy contract', () => {
  assert.equal(POLICY_SCHEMA_VERSION, 1);
  assert.deepEqual(POLICY_SURFACES, ['prompt', 'tool_input', 'tool_output']);
  assert.deepEqual(POLICY_ACTIONS, ['off', 'detect', 'redact', 'block']);
  assert.equal(validatePolicyDocument, parsePolicyDocument);
});

test('parsePolicyDocument accepts every valid document in schemaCases.mjs and returns a fresh copy', () => {
  for (const document of validPolicyDocuments()) {
    const input = JSON.parse(JSON.stringify(document));
    const parsed = parsePolicyDocument(input);
    assert.deepEqual(parsed, input);
    assert.notEqual(parsed, input);
  }
});

test('parsePolicyDocument rejects every invalid document in schemaCases.mjs with PolicyValidationError', () => {
  for (const [label, value] of rejectedPolicyDocuments) {
    assert.throws(
      () => parsePolicyDocument(value),
      (error) => {
        assert.ok(error instanceof PolicyValidationError, `expected PolicyValidationError for ${label}`);
        assert.ok(error instanceof PolicyError, `expected PolicyError base class for ${label}`);
        return true;
      },
      `expected rejection for ${label}`,
    );
  }
});
