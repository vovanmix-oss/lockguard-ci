import assert from 'node:assert/strict';
import { test } from 'vitest';
import { validateSarifLog } from 'ci-report-kit';
import { auditLockfile, parseBunLock, parsePnpmLock } from '../src/index.js';

test('catches newly injected postinstall script, <72h worm release, untrusted registry URL, weak SHA-1, and typosquat with valid SARIF 2.1.0', async () => {
  const baseLock = JSON.stringify(
    {
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/axios': {
          version: '1.7.9',
          resolved: 'https://registry.npmjs.org/axios/-/axios-1.7.9.tgz',
          integrity: 'sha512-validbasehash==',
        },
      },
    },
    null,
    2,
  );

  // Compromised PR upgrades axios to a 2-hour-old worm release adding `hasInstallScript: true`,
  // adds typosquat `axois`, weak sha1 package, and untrusted tarball origin!
  const headLock = JSON.stringify(
    {
      name: 'demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'demo', version: '1.0.0' },
        'node_modules/axios': {
          version: '1.7.99',
          resolved: 'https://registry.npmjs.org/axios/-/axios-1.7.99.tgz',
          integrity: 'sha512-wormhash==',
          hasInstallScript: true,
        },
        'node_modules/axois': {
          version: '1.0.0',
          resolved: 'https://evil-mirror.example.com/axois-1.0.0.tgz',
          integrity: 'sha1-legacyweak==',
        },
      },
    },
    null,
    2,
  );

  const nowMs = Date.parse('2026-12-30T18:00:00Z');
  const res = await auditLockfile({
    headPath: 'package-lock.json',
    headContent: headLock,
    baseContent: baseLock,
    minAgeHours: 72,
    nowMs,
    resolvePublishTime: async (name, ver) => {
      if (name === 'axios' && ver === '1.7.99') return '2026-12-30T16:30:00Z'; // 1.5h old!
      return '2026-01-01T00:00:00Z';
    },
  });

  const rulesTriggered = new Set(res.findings.map((f) => f.ruleId));
  assert.deepEqual(
    Array.from(rulesTriggered).sort(),
    ['LG001', 'LG002', 'LG003', 'LG004', 'LG005'],
  );

  const sarifCheck = validateSarifLog(res.sarif);
  assert.equal(sarifCheck.valid, true, JSON.stringify(sarifCheck.errors));
});

test('parses pnpm-lock.yaml v9 and JSONC bun.lock cleanly with zero external parsers', () => {
  const pnpm = `lockfileVersion: '9.0'

packages:
  '@scope/sdk@2.1.0':
    resolution: {integrity: sha512-abc==}
  esbuild@0.25.0(typescript@5.8.2):
    resolution: {integrity: sha512-xyz==, tarball: https://registry.npmjs.org/esbuild/-/esbuild-0.25.0.tgz}
    requiresBuild: true
`;
  const pnpmPkgs = parsePnpmLock(pnpm);
  assert.equal(pnpmPkgs.length, 2);
  assert.equal(pnpmPkgs[0]?.name, '@scope/sdk');
  assert.equal(pnpmPkgs[1]?.name, 'esbuild');
  assert.equal(pnpmPkgs[1]?.hasInstallScript, true);

  const bunJsonc = `{
    // Bun JSONC lockfile with comments and trailing commas
    "lockfileVersion": 1,
    "trustedDependencies": ["sharp",],
    "packages": {
      "sharp": ["sharp@0.34.0", "", {}, "sha512-bunhash==",],
    },
  }`;
  const bunPkgs = parseBunLock(bunJsonc);
  assert.equal(bunPkgs.length, 1);
  assert.equal(bunPkgs[0]?.name, 'sharp');
  assert.equal(bunPkgs[0]?.version, '0.34.0');
  assert.equal(bunPkgs[0]?.hasInstallScript, true);
});


import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stripJsonc, parseYarnLock } from '../src/index.js';
import { runCli } from '../src/cli.js';

test('stripJsonc preserves commas inside strings and parsePnpmLock/parseYarnLock handle quoted integrity', () => {
  const jsonc = `{
    // comment
    "note": "keep, ] and , } intact",
    "arr": [1, 2,],
  }`;
  const parsed = JSON.parse(stripJsonc(jsonc)) as { note: string; arr: number[] };
  assert.equal(parsed.note, 'keep, ] and , } intact');
  assert.deepEqual(parsed.arr, [1, 2]);

  const pnpmQuoted = `lockfileVersion: '9.0'
packages:
  'safe-pkg@1.0.0':
    resolution: {integrity: 'sha512-quotedHash=='}
`;
  const pnpmPkgs = parsePnpmLock(pnpmQuoted);
  assert.equal(pnpmPkgs[0]?.integrity, 'sha512-quotedHash==');

  const yarnQuoted = `"safe-pkg@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/safe-pkg/-/safe-pkg-1.0.0.tgz"
  integrity "sha512-yarnQuoted=="
`;
  const yarnPkgs = parseYarnLock(yarnQuoted);
  assert.equal(yarnPkgs[0]?.integrity, 'sha512-yarnQuoted==');
});

test('LG003 blocks domain-prefix spoofing and git+https, and audits duplicate nested packages', async () => {
  const lock = JSON.stringify({
    name: 'demo',
    lockfileVersion: 3,
    packages: {
      '': { name: 'demo', version: '1.0.0' },
      'node_modules/safe': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org/safe/-/safe-1.0.0.tgz',
        integrity: 'sha512-ok==',
      },
      'node_modules/nested/node_modules/safe': {
        version: '1.0.0',
        resolved: 'https://registry.npmjs.org.spoofed/safe-1.0.0.tgz',
        integrity: 'sha512-evil==',
        hasInstallScript: true,
      },
      'node_modules/gitpkg': {
        version: '2.0.0',
        resolved: 'git+https://localhost/org/gitpkg.git',
        integrity: 'sha512-git==',
      },
    },
  });

  const res = await auditLockfile({
    headPath: 'package-lock.json',
    headContent: lock,
    allowlist: { allowedRegistries: ['https://registry.npmjs.org'] },
  });

  assert.ok(res.findings.some((f) => f.ruleId === 'LG003' && f.packageId === 'safe@1.0.0'));
  assert.ok(res.findings.some((f) => f.ruleId === 'LG001' && f.packageId === 'safe@1.0.0'));
  assert.ok(res.findings.some((f) => f.ruleId === 'LG003' && f.packageId === 'gitpkg@2.0.0'));
});

test('CLI supports --json and exits 2 on unknown flags or invalid arguments', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'lg-cli-'));
  try {
    const cleanLock = join(dir, 'package-lock.json');
    const outJson = join(dir, 'out.json');
    writeFileSync(
      cleanLock,
      JSON.stringify({
        name: 'demo',
        lockfileVersion: 3,
        packages: {
          '': { name: 'demo', version: '1.0.0' },
          'node_modules/zod': {
            version: '3.24.0',
            resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.0.tgz',
            integrity: 'sha512-clean==',
          },
        },
      }),
    );

    assert.equal(await runCli(['--unknown-flag']), 2);
    assert.equal(await runCli([cleanLock, '--format', 'xml']), 2);
    assert.equal(await runCli([cleanLock, '--min-age-hours', 'abc']), 2);
    assert.equal(await runCli([cleanLock, '--json', '-o', outJson]), 0);
    const parsedOut = JSON.parse(readFileSync(outJson, 'utf8')) as { ok: boolean; checkedPackages: number };
    assert.equal(parsedOut.ok, true);
    assert.equal(parsedOut.checkedPackages, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
