import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { SCOPE_NAME, SERVICE_NAME } from '../hooks/core.bundle.js';
import { CLIENT, MOD_VERSION } from '../hooks/register.js';
import { BUNDLE_PATH, renderCoreBundle } from '../scripts/build-core.mjs';

const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DUPLICATE_CORE_FILES = ['policy.js', 'events.js', 'queue.js', 'source.js', 'schema.js'];

test('hooks/core.bundle.js is in sync with packages/policy-core and has no external imports', async () => {
  const actual = readFileSync(BUNDLE_PATH, 'utf8');
  const expected = await renderCoreBundle();
  assert.equal(actual, expected, 'hooks/core.bundle.js is stale — run `npm run build` in packages/claude');
  assert.doesNotMatch(actual, /^\s*import\s+(?:[^'"]+\s+from\s+)?['"][^'"]+['"]/m);
});

test('hooks/ does not keep hand-maintained duplicate core modules', () => {
  for (const filename of DUPLICATE_CORE_FILES) {
    assert.equal(
      existsSync(join(PLUGIN_ROOT, 'hooks', filename)),
      false,
      `unexpected duplicate core module hooks/${filename}`,
    );
  }
});

test('plugin identity, OTLP service/scope names, and MOD_VERSION remain stable', () => {
  const manifest = JSON.parse(readFileSync(join(PLUGIN_ROOT, '.claude-plugin/plugin.json'), 'utf8'));
  assert.equal(manifest.name, 'cribl-ai-o11y-policy');
  assert.equal(MOD_VERSION, manifest.version);
  assert.equal(CLIENT, 'claude_code');
  assert.equal(SERVICE_NAME, 'cribl-ai-o11y-policy');
  assert.equal(SCOPE_NAME, 'cribl-ai-o11y-policy');
});
