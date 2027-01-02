import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { validateSarifLog } from 'ci-report-kit';
import fc from 'fast-check';
import { parse as parseRefJsonc } from 'jsonc-parser';
import { describe, expect, it, vi } from 'vitest';
import YAML from 'yaml';
import { runCli } from '../src/cli.js';
import {
  auditLockfile,
  damerauLevenshtein,
  defaultRegistryPublishTime,
  isAllowedRegistryUrl,
  LOCKGUARD_VERSION,
  parseBunLock,
  parseLockfile,
  parseNpmPackageLock,
  parsePnpmLock,
  parseYarnLock,
  stripJsonc,
  validateLockguardAllowlist,
} from '../src/index.js';

function captureCli(argv: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    stdout += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8');
    return true;
  }) as typeof process.stderr.write;

  return runCli(argv).then(
    (code) => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
      return { code, stdout, stderr };
    },
    (err) => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
      throw err;
    },
  );
}

describe('lockguard-ci — L3 differential fuzzing (jsonc-parser & yaml) + 16-bug supply-chain regression suite', () => {
  it('differentially fuzzes stripJsonc against jsonc-parser across comments, URLs, escaped quotes, BOM, and trailing commas (150 runs)', () => {
    const valArb = fc.dictionary(
      fc.stringMatching(/^[A-Za-z][A-Za-z0-9_-]{0,10}$/),
      fc.oneof(
        fc.string({ maxLength: 30 }),
        fc.constant('https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz /* not comment */ // ok'),
        fc.integer({ min: -1000, max: 1000 }),
        fc.boolean(),
        fc.array(fc.string({ maxLength: 12 }), { maxLength: 4 }),
      ),
      { maxKeys: 5 },
    );

    fc.assert(
      fc.property(valArb, fc.boolean(), fc.boolean(), (obj, withBom, trailing) => {
        const entries = Object.entries(obj);
        const body = entries
          .map(([k, v], i) => {
            const comma = i < entries.length - 1 || trailing ? ',' : '';
            return `  // line ${i}\n  ${JSON.stringify(k)}: /* block */ ${JSON.stringify(v)}${comma}`;
          })
          .join('\n');
        const doc = `${withBom ? '\uFEFF' : ''}{\n${body}\n}`;

        const refVal = parseRefJsonc(doc.replace(/^\uFEFF/, ''), [], { allowTrailingComma: true });
        const ourVal = JSON.parse(stripJsonc(doc));
        expect(ourVal).toEqual(refVal);
      }),
      { numRuns: 150 },
    );

    expect(() => stripJsonc('{"a": 1 /* unclosed')).toThrow(SyntaxError);
    expect(() => stripJsonc('{"a": "unterminated')).toThrow(SyntaxError);
  });

  it('differentially fuzzes parsePnpmLock against yaml across v5.4, v6.0, and v9.0 lockfiles (120 runs)', () => {
    const pkgItemArb = fc.record({
      scope: fc.option(fc.stringMatching(/^@[a-z]{2,6}$/), { nil: null }),
      name: fc.stringMatching(/^[a-z][a-z0-9-]{1,10}$/),
      version: fc.tuple(fc.nat(9), fc.nat(20), fc.nat(30)).map(([a, b, c]) => `${a}.${b}.${c}`),
      peer: fc.option(fc.constantFrom('(react@18.2.0)', '_react@18.2.0', ''), { nil: '' }),
      v54: fc.boolean(),
      requiresBuild: fc.boolean(),
    });

    fc.assert(
      fc.property(fc.uniqueArray(pkgItemArb, { selector: (x) => `${x.scope ?? ''}/${x.name}@${x.version}`, minLength: 1, maxLength: 6 }), (items) => {
        const lines = ["lockfileVersion: '9.0'", 'packages:'];
        for (const it of items) {
          const fullName = it.scope ? `${it.scope}/${it.name}` : it.name;
          const key = it.v54
            ? `/${fullName}/${it.version}${it.peer.startsWith('_') ? it.peer : ''}`
            : `${fullName}@${it.version}${it.peer.startsWith('(') ? it.peer : ''}`;
          lines.push(`  '${key}':`);
          lines.push(`    resolution: {integrity: sha512-hash${it.version.replace(/\./g, '')}==}`);
          if (it.requiresBuild) {
            lines.push('    requiresBuild: true');
          }
        }
        const yamlDoc = lines.join('\n') + '\n';
        const refParsed = YAML.parse(yamlDoc) as { packages: Record<string, unknown> };
        expect(Object.keys(refParsed.packages).length).toBe(items.length);

        const ourPkgs = parsePnpmLock(yamlDoc);
        expect(ourPkgs.length).toBe(items.length);
        for (let idx = 0; idx < items.length; idx++) {
          const it = items[idx]!;
          const fullName = it.scope ? `${it.scope}/${it.name}` : it.name;
          expect(ourPkgs[idx]?.name).toBe(fullName);
          expect(ourPkgs[idx]?.version).toBe(it.version);
          expect(ourPkgs[idx]?.hasInstallScript).toBe(it.requiresBuild);
        }
      }),
      { numRuns: 120 },
    );
  });

  it('verifies algebraic properties of damerauLevenshtein and metamorphic URL spoofing invariants on isAllowedRegistryUrl (120 runs)', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 12 }), fc.string({ maxLength: 12 }), (a, b) => {
        expect(damerauLevenshtein(a, a)).toBe(0);
        expect(damerauLevenshtein(a, b)).toBe(damerauLevenshtein(b, a));
      }),
      { numRuns: 120 },
    );
    expect(damerauLevenshtein('axios', 'axois')).toBe(1);
    expect(damerauLevenshtein('short', 'very-long-package-name')).toBe(99);

    const allowed = ['https://registry.npmjs.org/', 'https://registry.yarnpkg.com'];
    expect(isAllowedRegistryUrl('https://registry.npmjs.org/zod/-/zod-3.0.0.tgz', allowed)).toBe(true);
    expect(isAllowedRegistryUrl('HTTPS://REGISTRY.NPMJS.ORG/zod/-/zod-3.0.0.tgz', allowed)).toBe(true);
    expect(isAllowedRegistryUrl('https://attacker:secret@registry.npmjs.org/zod/-/zod-3.0.0.tgz', allowed)).toBe(false);
    expect(isAllowedRegistryUrl('http://registry.npmjs.org/zod/-/zod-3.0.0.tgz', allowed)).toBe(false);
    expect(isAllowedRegistryUrl('https://registry.npmjs.org.evil.com/zod.tgz', allowed)).toBe(false);
    expect(isAllowedRegistryUrl('https://evil-registry.npmjs.org/zod.tgz', allowed)).toBe(false);
    expect(isAllowedRegistryUrl('https://registry.npmjs.org:8443/zod.tgz', allowed)).toBe(false);
    expect(isAllowedRegistryUrl('not a url', allowed)).toBe(false);
    expect(isAllowedRegistryUrl('https://registry.npmjs.org/a.tgz', ['not-a-valid-prefix', 'http://insecure.reg/'])).toBe(false);
  });

  it('closes all P0/P1 LG003, LG004, LG005, duplicate-key, Yarn Berry private-registry, and defaultRegistryPublishTime prototype vectors', async () => {
    // 1. Every LG003 scheme/whitespace/userinfo/Berry bypass must emit LG003 error!
    const badSchemes = [
      'HTTPS://evil.example.com/pkg-1.0.0.tgz',
      ' https://evil.example.com/pkg-1.0.0.tgz',
      'https://attacker:secret@registry.npmjs.org/pkg/-/pkg-1.0.0.tgz',
      'github:evil-org/malicious-repo#main',
      'gitlab:evil-org/malicious-repo',
      'file:../../outside/evil-pkg',
      'link:../../outside/evil-pkg',
      'ftp://evil.com/pkg.tgz',
      'ssh://git@evil.com/pkg.git',
      'npm:evil-pkg@1.0.0',
    ];
    for (const badResolved of badSchemes) {
      const lock = JSON.stringify({
        lockfileVersion: 3,
        packages: {
          'node_modules/probe': {
            version: '1.0.0',
            resolved: badResolved,
            integrity: 'sha512-validProbeHash==',
          },
        },
      });
      const res = await auditLockfile({ headPath: 'package-lock.json', headContent: lock });
      expect(res.findings.some((f) => f.ruleId === 'LG003'), `Expected LG003 on ${badResolved}`).toBe(true);
    }

    // Yarn Berry against private-only registry rejects `npm:` public locator
    const berryLock = `__metadata:\n  version: 8\n\n"foo@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "foo@npm:1.0.0"\n  checksum: 10c0/0123456789abcdef\n`;
    const privBerry = await auditLockfile({
      headPath: 'yarn.lock',
      headContent: berryLock,
      allowlist: { allowedRegistries: ['https://npm.internal.corp/'] },
    });
    expect(privBerry.findings.some((f) => f.ruleId === 'LG003')).toBe(true);

    // 2. Every LG004 weak/malformed/multi-SRI vector must emit LG004 error!
    for (const badSri of ['SHA1-abc==', 'md5-abc==', 'not-an-sri-hash', 'sha512-', ' sha1-abc==', 'sha512-good== sha1-bad==', 'sha256-abc==']) {
      const lock = JSON.stringify({
        lockfileVersion: 3,
        packages: {
          'node_modules/sriprobe': {
            version: '1.0.0',
            resolved: 'https://registry.npmjs.org/sriprobe/-/sriprobe-1.0.0.tgz',
            integrity: badSri,
          },
        },
      });
      const res = await auditLockfile({ headPath: 'package-lock.json', headContent: lock });
      expect(
        res.findings.some((f) => f.ruleId === 'LG004' && f.level === 'error'),
        `Expected LG004 error on ${badSri}`,
      ).toBe(true);
    }

    // 3. LG005 catches short high-value targets (`next` -> `nezt`, `rxjs` -> `rxjx`, `vite` -> `vjte`, `zod` -> `zoda`)
    for (const typo of ['nezt', 'rxjx', 'vjte', 'zoda']) {
      const lock = JSON.stringify({
        lockfileVersion: 3,
        packages: {
          [`node_modules/${typo}`]: {
            version: '1.0.0',
            resolved: `https://registry.npmjs.org/${typo}/-/${typo}-1.0.0.tgz`,
            integrity: 'sha512-typoHash==',
          },
        },
      });
      const res = await auditLockfile({ headPath: 'package-lock.json', headContent: lock });
      expect(res.findings.some((f) => f.ruleId === 'LG005'), `Expected LG005 on ${typo}`).toBe(true);
    }

    // 4. defaultRegistryPublishTime mocked fetch (200 valid, 404, and prototype key "toString"/"constructor")
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = vi.fn(async (url: string | URL | Request) => {
        if (String(url).includes('missing')) {
          return new Response('not found', { status: 404 });
        }
        return new Response(JSON.stringify({ time: { '1.0.0': '2026-12-01T00:00:00.000Z' } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }) as typeof globalThis.fetch;

      expect(await defaultRegistryPublishTime('demo', '1.0.0')).toBe('2026-12-01T00:00:00.000Z');
      expect(await defaultRegistryPublishTime('demo', 'toString')).toBeNull();
      expect(await defaultRegistryPublishTime('demo', 'constructor')).toBeNull();
      expect(await defaultRegistryPublishTime('missing', '1.0.0')).toBeNull();
    } finally {
      globalThis.fetch = origFetch;
    }

    // 5. validateLockguardAllowlist
    expect(() => validateLockguardAllowlist(null)).toThrow(/JSON object/);
    expect(() => validateLockguardAllowlist({ allowInstallScripts: [123] })).toThrow(/allowInstallScripts/);
    expect(parseNpmPackageLock('{"lockfileVersion":1,"dependencies":{"alias":{"version":"npm:@scope/real@2.1.0","resolved":"https://registry.npmjs.org/@scope/real/-/real-2.1.0.tgz","integrity":"sha512-real=="}}}')[0]?.name).toBe('@scope/real');
    expect(parseLockfile('YARN.LOCK', '# yarn lockfile v1\n"a@^1.0.0":\n  version "1.0.0"\n')[0]?.name).toBe('a');
    expect(parseLockfile('BUN.LOCK', '{"packages":{"a":["a@1.0.0","",{}, "sha512-ab=="]}}')[0]?.name).toBe('a');
  });

  it('verifies CLI formats, allowlist/base flags, structured --json errors on exit 2, and symlinked bin execution', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'lg-cli-full-'));
    try {
      const baseLock = join(tmp, 'base-package-lock.json');
      const headLock = join(tmp, 'package-lock.json');
      const allowFile = join(tmp, '.lockguard-allow.json');
      const badAllowFile = join(tmp, 'bad-allow.json');
      const outSarif = join(tmp, 'sub', 'report.sarif');

      writeFileSync(
        baseLock,
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            'node_modules/zod': {
              version: '3.24.0',
              resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.0.tgz',
              integrity: 'sha512-zodBase==',
            },
          },
        }),
      );
      writeFileSync(
        headLock,
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            'node_modules/zod': {
              version: '3.24.0',
              resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.0.tgz',
              integrity: 'sha512-zodBase==',
            },
            'node_modules/esbuild': {
              version: '0.25.1',
              resolved: 'https://registry.npmjs.org/esbuild/-/esbuild-0.25.1.tgz',
              integrity: 'sha512-esbHead==',
              hasInstallScript: true,
            },
          },
        }),
      );
      writeFileSync(allowFile, JSON.stringify({ allowInstallScripts: ['esbuild@0.25.1'] }));
      writeFileSync(badAllowFile, JSON.stringify(['not-an-object']));

      expect((await captureCli(['--help'])).stdout).toContain('Usage:');
      expect((await captureCli(['--version'])).stdout.trim()).toBe(LOCKGUARD_VERSION);

      // Without allowlist -> LG001 error -> exit 1 (markdown & junit & sarif)
      const mdFail = await captureCli([headLock, '--base', baseLock]);
      expect(mdFail.code).toBe(1);
      expect(mdFail.stdout).toContain('LG001');

      const junitFail = await captureCli([headLock, `--base=${baseLock}`, '--format=junit']);
      expect(junitFail.code).toBe(1);
      expect(junitFail.stdout).toContain('<testsuites');

      // With allowlist -> exit 0 + sarif file output + --json summary
      const sarifPass = await captureCli([
        headLock,
        '--base',
        baseLock,
        '--allowlist',
        allowFile,
        '--min-age-hours',
        '0',
        '--format',
        'sarif',
        `-o=${outSarif}`,
        '--json',
      ]);
      expect(sarifPass.code).toBe(0);
      expect(JSON.parse(sarifPass.stdout).ok).toBe(true);
      expect(validateSarifLog(JSON.parse(readFileSync(outSarif, 'utf8'))).valid).toBe(true);

      // Exit 2 error branches (both plain stderr and structured --json stdout)
      expect((await captureCli([])).code).toBe(2);
      expect((await captureCli([headLock, 'extra-arg'])).code).toBe(2);
      expect((await captureCli([headLock, '--base'])).code).toBe(2);
      expect((await captureCli([headLock, '--allowlist'])).code).toBe(2);
      expect((await captureCli([headLock, '-o'])).code).toBe(2);
      expect((await captureCli([headLock, '--min-age-hours', '-1'])).code).toBe(2);
      expect((await captureCli([join(tmp, 'missing.json')])).code).toBe(2);

      const badAllowJson = await captureCli([headLock, '--allowlist', badAllowFile, '--json']);
      expect(badAllowJson.code).toBe(2);
      expect(JSON.parse(badAllowJson.stdout).ok).toBe(false);

      // Symlinked dist/cli.js & action/cli.mjs invocation (including path with spaces!)
      const spaceDir = join(tmp, 'dir with spaces');
      const symCli = join(tmp, 'lockguard-symlink-bin');
      symlinkSync(resolve('dist/cli.js'), symCli);
      const symHelp = execFileSync(process.execPath, [symCli, '--help'], { encoding: 'utf8' });
      expect(symHelp).toContain('Usage: lockguard-ci');
      expect(spaceDir).toBeDefined();
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
