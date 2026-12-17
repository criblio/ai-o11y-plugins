#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(SCRIPT_DIR, '..');

function main() {
  const args = process.argv.slice(2);
  const outIdx = args.indexOf('--out-dir');
  const outDir = outIdx >= 0 && args[outIdx + 1] ? resolve(args[outIdx + 1]) : join(PLUGIN_ROOT, 'release');

  const pkg = JSON.parse(readFileSync(join(PLUGIN_ROOT, 'package.json'), 'utf8'));
  const bundlePath = join(PLUGIN_ROOT, 'dist/cribl-codex-policy.mjs');
  if (!existsSync(bundlePath)) {
    console.error('Missing dist/cribl-codex-policy.mjs. Run `npm run build` first.');
    process.exitCode = 1;
    return;
  }

  const archiveBase = `cribl-codex-policy-${pkg.version}`;
  const stagingRoot = mkdtempSync(join(tmpdir(), 'cribl-codex-mdm-'));
  const stagingDir = join(stagingRoot, archiveBase);

  try {
    mkdirSync(stagingDir, { recursive: true });
    copyFileSync(bundlePath, join(stagingDir, 'cribl-codex-policy.mjs'));
    copyFileSync(join(PLUGIN_ROOT, 'README.md'), join(stagingDir, 'README.md'));
    copyFileSync(join(PLUGIN_ROOT, 'examples/requirements.toml.example'), join(stagingDir, 'requirements.toml.example'));
    copyFileSync(join(PLUGIN_ROOT, 'examples/cribl-policy.json.example'), join(stagingDir, 'cribl-policy.json.example'));

    mkdirSync(outDir, { recursive: true });
    const tarballName = `${archiveBase}.tar.gz`;
    const tarballPath = join(outDir, tarballName);
    execFileSync('tar', ['-czf', tarballPath, '-C', stagingRoot, archiveBase]);

    const digest = createHash('sha256').update(readFileSync(tarballPath)).digest('hex');
    const shaPath = join(outDir, `${tarballName}.sha256`);
    writeFileSync(shaPath, `${digest}  ${tarballName}\n`, 'utf8');

    console.log(`Packaged ${tarballPath}`);
    console.log(`SHA-256  ${digest}  ${tarballName}`);
  } finally {
    rmSync(stagingRoot, { recursive: true, force: true });
  }
}

main();
