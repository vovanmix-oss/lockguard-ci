import assert from 'node:assert/strict';
import test from 'node:test';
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
