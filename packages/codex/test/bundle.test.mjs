import assert from 'node:assert/strict';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { SCOPE_NAME, SERVICE_NAME } from '../../policy-core/src/index.js';
import { assertOnlyNodeBuiltinImports, BUNDLE_PATH, renderCodexBundle } from '../scripts/build.mjs';
import { CLIENT, MOD_VERSION } from '../src/constants.js';

const PLUGIN_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DUPLICATE_CORE_FILES = ['policy.js', 'events.js', 'queue.js', 'source.js', 'schema.js'];

test('dist/cribl-codex-policy.mjs is in sync, executable, and only imports node:* builtins', async () => {
  assert.equal(existsSync(BUNDLE_PATH), true, 'dist/cribl-codex-policy.mjs must exist');
  const actual = readFileSync(BUNDLE_PATH, 'utf8');
  const expected = await renderCodexBundle();
  assert.equal(
    actual,
    expected,
    'dist/cribl-codex-policy.mjs is stale — run `npm run build` in packages/codex',
  );
  assert.ok(actual.startsWith('#!/usr/bin/env node\n'), 'bundle must start with node shebang');
  assert.doesNotThrow(() => assertOnlyNodeBuiltinImports(actual));
  if (process.platform !== 'win32') {
    assert.notEqual(statSync(BUNDLE_PATH).mode & 0o111, 0, 'bundle must be executable (0755)');
  }
});

test('src/ does not duplicate packages/policy-core modules', () => {
  for (const filename of DUPLICATE_CORE_FILES) {
    assert.equal(
      existsSync(join(PLUGIN_ROOT, 'src', filename)),
      false,
      `unexpected duplicate core module src/${filename}`,
    );
  }
});

test('manifests, assets, setup skill, and hooks/hooks.json match Codex plugin contracts', () => {
  const pkg = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'package.json'), 'utf8'));
  const portable = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'plugin.json'), 'utf8'));
  const compat = JSON.parse(readFileSync(join(PLUGIN_ROOT, '.codex-plugin/plugin.json'), 'utf8'));
  const hooksDoc = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'hooks/hooks.json'), 'utf8'));

  assert.equal(pkg.name, 'cribl-ai-o11y-policy-codex');
  assert.equal(pkg.version, MOD_VERSION);
  assert.equal(portable.name, 'cribl-ai-o11y-policy');
  assert.equal(portable.version, MOD_VERSION);
  assert.equal(portable.extensions['com.openai'].hooks, './hooks/hooks.json');
  assert.equal(portable.extensions['com.openai'].onboardingSkill, './skills/setup/SKILL.md');
  assert.equal(portable.extensions['com.openai'].requires_local_executor, true);
  assert.equal(portable.extensions['com.openai'].interface.logo, './assets/icon.png');

  assert.equal(compat.name, 'cribl-ai-o11y-policy');
  assert.equal(compat.version, MOD_VERSION);
  assert.equal(compat.hooks, './hooks/hooks.json');
  assert.equal(compat.skills, './skills/');
  assert.equal(compat.interface.logo, './assets/icon.png');

  assert.equal(existsSync(join(PLUGIN_ROOT, 'assets/icon.png')), true);
  assert.equal(existsSync(join(PLUGIN_ROOT, 'skills/setup/SKILL.md')), true);

  assert.equal(CLIENT, 'codex');
  assert.equal(SERVICE_NAME, 'cribl-ai-o11y-policy');
  assert.equal(SCOPE_NAME, 'cribl-ai-o11y-policy');

  const hooks = hooksDoc.hooks;
  const sessionStart = hooks.SessionStart[0].hooks[0];
  assert.equal(sessionStart.timeout, 10);
  assert.equal('onFailure' in sessionStart, false, 'SessionStart must NOT set onFailure');

  const userPrompt = hooks.UserPromptSubmit[0].hooks[0];
  assert.equal(userPrompt.timeout, 10);
  assert.equal(userPrompt.onFailure, 'block');
  assert.equal(userPrompt.statusMessage, 'Checking Cribl policy');

  assert.equal(hooks.PreToolUse[0].matcher, '*');
  const preTool = hooks.PreToolUse[0].hooks[0];
  assert.equal(preTool.timeout, 10);
  assert.equal(preTool.onFailure, 'block');
  assert.equal(preTool.statusMessage, 'Checking Cribl policy');

  assert.equal(hooks.PostToolUse[0].matcher, '*');
  const postTool = hooks.PostToolUse[0].hooks[0];
  assert.equal(postTool.timeout, 10);
  assert.equal(postTool.onFailure, 'block');
  assert.equal(postTool.statusMessage, 'Checking Cribl policy');

  const sessionEnd = hooks.SessionEnd[0].hooks[0];
  assert.equal(sessionEnd.timeout, 3);
  assert.equal('onFailure' in sessionEnd, false, 'SessionEnd must NOT set onFailure');
});
