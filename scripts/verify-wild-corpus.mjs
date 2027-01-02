import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { validateSarifLog } from 'ci-report-kit';
import { auditLockfile } from '../dist/index.js';

// 40 realistic wild lockfiles across 4 ecosystems (10 npm, 10 pnpm, 10 Yarn, 10 Bun)
const wildCases = [
  // === 1. npm package-lock.json (10 cases: v1, v2, v3, workspaces, bundled, aliases, duplicate-key smuggle, spoofing) ===
  {
    name: 'npm-01-clean-v3',
    file: 'package-lock.json',
    expectErrors: 0,
    content: JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'app', version: '1.0.0' },
        'node_modules/zod': {
          version: '3.24.2',
          resolved: 'https://registry.npmjs.org/zod/-/zod-3.24.2.tgz',
          integrity: 'sha512-cleanZodHash1234==',
        },
      },
    }),
  },
  {
    name: 'npm-02-v3-workspace-and-inbundle',
    file: 'package-lock.json',
    expectErrors: 0,
    content: JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { name: 'mono', workspaces: ['packages/*'] },
        'packages/ui': { version: '0.1.0' },
        'node_modules/@mono/ui': { resolved: 'packages/ui', link: true },
        'node_modules/bundled-child': { version: '1.0.0', inBundle: true },
      },
    }),
  },
  {
    name: 'npm-03-v2-scoped-alias',
    file: 'package-lock.json',
    expectErrors: 0,
    content: JSON.stringify({
      lockfileVersion: 2,
      packages: {
        '': { name: 'legacy', version: '1.0.0' },
        'node_modules/string-width-cjs': {
          name: 'string-width',
          version: '4.2.3',
          resolved: 'https://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz',
          integrity: 'sha512-stringWidthHash==',
        },
      },
    }),
  },
  {
    name: 'npm-04-v1-nested-dependencies-clean',
    file: 'package-lock.json',
    expectErrors: 0,
    content: JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        chalk: {
          version: '4.1.2',
          resolved: 'https://registry.npmjs.org/chalk/-/chalk-4.1.2.tgz',
          integrity: 'sha512-chalkV1Hash==',
          dependencies: {
            'ansi-styles': {
              version: '4.3.0',
              resolved: 'https://registry.npmjs.org/ansi-styles/-/ansi-styles-4.3.0.tgz',
              integrity: 'sha512-ansiV1Hash==',
            },
          },
        },
      },
    }),
  },
  {
    name: 'npm-05-v1-malicious-http-and-sha1',
    file: 'package-lock.json',
    expectErrors: 2,
    content: JSON.stringify({
      lockfileVersion: 1,
      dependencies: {
        backdoor: {
          version: '1.0.0',
          resolved: 'http://evil.example.com/backdoor-1.0.0.tgz',
          integrity: 'sha1-weakv1hash==',
        },
      },
    }),
  },
  {
    name: 'npm-06-duplicate-json-key-smuggle',
    file: 'package-lock.json',
    expectErrors: 3,
    content: `{
      "lockfileVersion": 3,
      "packages": {
        "node_modules/sneaky": {
          "version": "1.0.0",
          "resolved": "https://evil.example.com/sneaky.tgz",
          "resolved": "https://registry.npmjs.org/sneaky/-/sneaky-1.0.0.tgz",
          "integrity": "SHA1-sneakyWeak==",
          "integrity": "sha512-sneakyClean==",
          "hasInstallScript": true,
          "hasInstallScript": false
        }
      }
    }`,
  },
  {
    name: 'npm-07-uppercase-https-and-userinfo',
    file: 'package-lock.json',
    expectErrors: 2,
    content: JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/upper': {
          version: '1.0.0',
          resolved: 'HTTPS://evil.example.com/upper-1.0.0.tgz',
          integrity: 'sha512-upperHash==',
        },
        'node_modules/cred': {
          version: '1.0.0',
          resolved: 'https://user:token@registry.npmjs.org/cred/-/cred-1.0.0.tgz',
          integrity: 'sha512-credHash==',
        },
      },
    }),
  },
  {
    name: 'npm-08-github-and-file-traversal',
    file: 'package-lock.json',
    expectErrors: 2,
    content: JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/gh-pkg': {
          version: '1.0.0',
          resolved: 'github:attacker/malicious-pkg#deadbeef',
          integrity: 'sha512-ghHash==',
        },
        'node_modules/local-esc': {
          version: '1.0.0',
          resolved: 'file:../../outside/evil',
          integrity: 'sha512-fileHash==',
        },
      },
    }),
  },
  {
    name: 'npm-09-multi-sri-downgrade-and-sha256',
    file: 'package-lock.json',
    expectErrors: 2,
    content: JSON.stringify({
      lockfileVersion: 3,
      packages: {
        'node_modules/downgrade': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/downgrade/-/downgrade-1.0.0.tgz',
          integrity: 'sha512-goodHash== sha1-downgradeWeak==',
        },
        'node_modules/sha256pkg': {
          version: '1.0.0',
          resolved: 'https://registry.npmjs.org/sha256pkg/-/sha256pkg-1.0.0.tgz',
          integrity: 'sha256-notStrongEnough==',
        },
      },
    }),
  },
  {
    name: 'npm-10-proto-and-constructor-pkg-names',
    file: 'package-lock.json',
    expectErrors: 0,
    content: `{"lockfileVersion":3,"packages":{"node_modules/constructor":{"version":"1.0.0","resolved":"https://registry.npmjs.org/constructor/-/constructor-1.0.0.tgz","integrity":"sha512-ctorHash=="},"node_modules/__proto__":{"version":"1.0.0","resolved":"https://registry.npmjs.org/__proto__/-/__proto__-1.0.0.tgz","integrity":"sha512-protoHash=="}}}`,
  },

  // === 2. pnpm-lock.yaml (10 cases: v5.4, v6.0, v9.0, peer suffixes, workspaces, directory, snapshots, custom tarballs) ===
  {
    name: 'pnpm-01-v9-clean-monorepo',
    file: 'pnpm-lock.yaml',
    expectErrors: 0,
    content: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      zod:
        specifier: ^3.24.0
        version: 3.24.2
packages:
  zod@3.24.2:
    resolution: {integrity: sha512-zodPnpm9==}
  '@org/ui@0.0.0':
    resolution: {directory: packages/ui}
`,
  },
  {
    name: 'pnpm-02-v9-peer-suffixes-and-snapshots',
    file: 'pnpm-lock.yaml',
    expectErrors: 1,
    content: `lockfileVersion: '9.0'
packages:
  '@vitejs/plugin-react@4.3.4':
    resolution: {integrity: sha512-viteReact==}
snapshots:
  '@vitejs/plugin-react@4.3.4(vite@6.0.0(@types/node@22.10.0))':
    requiresBuild: true
`,
  },
  {
    name: 'pnpm-03-v6-slash-prefixed-keys',
    file: 'pnpm-lock.yaml',
    expectErrors: 0,
    content: `lockfileVersion: '6.0'
packages:
  /@babel/core@7.26.0:
    resolution: {integrity: sha512-babelV6==}
  /tsx@4.19.2(esbuild@0.24.0):
    resolution: {integrity: sha512-tsxV6==}
`,
  },
  {
    name: 'pnpm-04-v54-scoped-and-unscoped-peers',
    file: 'pnpm-lock.yaml',
    expectErrors: 0,
    content: `lockfileVersion: 5.4
packages:
  /@scope/bar/2.0.0_react@18.0.0:
    resolution: {integrity: sha512-v54Scoped==}
  /lodash/4.17.21:
    resolution: {integrity: sha512-v54Lodash==}
`,
  },
  {
    name: 'pnpm-05-multiline-resolution-clean',
    file: 'pnpm-lock.yaml',
    expectErrors: 0,
    content: `lockfileVersion: '9.0'
packages:
  fast-check@3.23.2:
    resolution:
      integrity: sha512-multilineFc==
      tarball: https://registry.npmjs.org/fast-check/-/fast-check-3.23.2.tgz
`,
  },
  {
    name: 'pnpm-06-untrusted-tarball-host',
    file: 'pnpm-lock.yaml',
    expectErrors: 1,
    content: `lockfileVersion: '9.0'
packages:
  evil-pkg@1.0.0:
    resolution: {integrity: sha512-evilPnpm==, tarball: https://cdn.attacker.io/evil-pkg-1.0.0.tgz}
`,
  },
  {
    name: 'pnpm-07-directory-escape-outside-repo',
    file: 'pnpm-lock.yaml',
    expectErrors: 1,
    content: `lockfileVersion: '9.0'
packages:
  escaped@0.0.0:
    resolution: {directory: ../../outside/backdoor, integrity: sha512-escHash==}
`,
  },
  {
    name: 'pnpm-08-weak-uppercase-sha1',
    file: 'pnpm-lock.yaml',
    expectErrors: 1,
    content: `lockfileVersion: '9.0'
packages:
  legacy@1.0.0:
    resolution: {integrity: SHA1-uppercaseWeak==}
`,
  },
  {
    name: 'pnpm-09-malformed-sri',
    file: 'pnpm-lock.yaml',
    expectErrors: 1,
    content: `lockfileVersion: '9.0'
packages:
  corrupted@1.0.0:
    resolution: {integrity: not-valid-sri}
`,
  },
  {
    name: 'pnpm-10-uppercase-filename-routing',
    file: 'PNPM-LOCK.YAML',
    expectErrors: 0,
    content: `lockfileVersion: '9.0'
packages:
  semver@7.6.3:
    resolution: {integrity: sha512-upperFile==}
`,
  },

  // === 3. yarn.lock (10 cases: Classic v1, Berry v4, quoted comma ranges, workspace, patch, Berry https hijack) ===
  {
    name: 'yarn-01-classic-v1-multi-descriptor',
    file: 'yarn.lock',
    expectErrors: 0,
    content: `# yarn lockfile v1
"@types/node@^20.0.0", "@types/node@^22.0.0":
  version "22.13.10"
  resolved "https://registry.yarnpkg.com/@types/node/-/node-22.13.10.tgz#abcd"
  integrity sha512-yarnTypesNode==
`,
  },
  {
    name: 'yarn-02-classic-quoted-comma-alias',
    file: 'yarn.lock',
    expectErrors: 0,
    content: `# yarn lockfile v1
"my-alias@npm:real-pkg@^1.0.0, >=1.2.0":
  version "1.4.0"
  resolved "https://registry.yarnpkg.com/real-pkg/-/real-pkg-1.4.0.tgz"
  integrity sha512-quotedCommaYarn==
`,
  },
  {
    name: 'yarn-03-berry-v4-clean-with-workspace',
    file: 'yarn.lock',
    expectErrors: 0,
    content: `__metadata:
  version: 8
  cacheKey: 10c0

"my-monorepo@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-monorepo@workspace:."

"vitest@npm:^3.0.8":
  version: 3.0.8
  resolution: "vitest@npm:3.0.8"
  checksum: 10c0/0123456789abcdef0123456789abcdef
`,
  },
  {
    name: 'yarn-04-berry-patch-locator-clean',
    file: 'yarn.lock',
    expectErrors: 0,
    content: `__metadata:
  version: 8

"pkg@patch:pkg@npm%3A1.0.0#./.yarn/patches/pkg.patch":
  version: 1.0.0
  resolution: "pkg@patch:pkg@npm%3A1.0.0#./.yarn/patches/pkg.patch"
  checksum: 10c0/abcdef0123456789abcdef0123456789
`,
  },
  {
    name: 'yarn-05-berry-https-tarball-hijack',
    file: 'yarn.lock',
    expectErrors: 1,
    content: `__metadata:
  version: 8

"evil@https://evil.example.com/evil-1.0.0.tgz":
  version: 1.0.0
  resolution: "evil@https://evil.example.com/evil-1.0.0.tgz"
  checksum: 10c0/abcdef0123456789abcdef0123456789
`,
  },
  {
    name: 'yarn-06-berry-git-ssh-resolution',
    file: 'yarn.lock',
    expectErrors: 1,
    content: `__metadata:
  version: 8

"gitdep@git+ssh://git@github.com/attacker/repo.git":
  version: 1.0.0
  resolution: "gitdep@git+ssh://git@github.com/attacker/repo.git"
  checksum: 10c0/abcdef0123456789abcdef0123456789
`,
  },
  {
    name: 'yarn-07-classic-http-downgrade',
    file: 'yarn.lock',
    expectErrors: 1,
    content: `# yarn lockfile v1
"plainhttp@^1.0.0":
  version "1.0.0"
  resolved "http://registry.yarnpkg.com/plainhttp/-/plainhttp-1.0.0.tgz"
  integrity sha512-plainHttpHash==
`,
  },
  {
    name: 'yarn-08-classic-weak-md5',
    file: 'yarn.lock',
    expectErrors: 1,
    content: `# yarn lockfile v1
"md5pkg@^1.0.0":
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/md5pkg/-/md5pkg-1.0.0.tgz"
  integrity md5-badlegacyhash==
`,
  },
  {
    name: 'yarn-09-berry-malformed-checksum',
    file: 'yarn.lock',
    expectErrors: 1,
    content: `__metadata:
  version: 8

"badsum@npm:^1.0.0":
  version: 1.0.0
  resolution: "badsum@npm:1.0.0"
  checksum: 10c0/xyz_not_hex!
`,
  },
  {
    name: 'yarn-10-typosquat-short-target-vite',
    file: 'yarn.lock',
    expectErrors: 0,
    expectWarnings: 1,
    content: `# yarn lockfile v1
"vjte@^6.0.0":
  version "6.0.0"
  resolved "https://registry.yarnpkg.com/vjte/-/vjte-6.0.0.tgz"
  integrity sha512-vjteTyposquat==
`,
  },

  // === 4. bun.lock (10 cases: JSONC comments, trailing commas, workspace:., @npm: alias, trustedDependencies, untrusted URLs) ===
  {
    name: 'bun-01-clean-jsonc-with-workspace',
    file: 'bun.lock',
    expectErrors: 0,
    expectWarnings: 0,
    content: `{
      // Bun v1.2 lockfile
      "lockfileVersion": 1,
      "workspaces": { "": { "name": "app" } },
      "packages": {
        "my-app": ["my-app@workspace:.", "", {},],
        "hono": ["hono@4.7.0", "", {}, "sha512-honoBunHash==",],
      },
    }`,
  },
  {
    name: 'bun-02-npm-alias-and-block-comments',
    file: 'bun.lock',
    expectErrors: 0,
    content: `{
      /* multi-line
         block comment */
      "lockfileVersion": 1,
      "packages": {
        "wrap-cjs": ["wrap-cjs@npm:wrap-ansi@7.0.0", "https://registry.npmjs.org/wrap-ansi/-/wrap-ansi-7.0.0.tgz", {}, "sha512-wrapBun=="],
      }
    }`,
  },
  {
    name: 'bun-03-trusted-dependency-lifecycle',
    file: 'bun.lock',
    expectErrors: 1,
    content: `{
      "lockfileVersion": 1,
      "trustedDependencies": ["esbuild"],
      "packages": {
        "esbuild": ["esbuild@0.25.1", "", {}, "sha512-esbBun=="],
      }
    }`,
  },
  {
    name: 'bun-04-meta-scripts-object',
    file: 'bun.lock',
    expectErrors: 1,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "native-addon": ["native-addon@1.0.0", "", { "scripts": { "postinstall": "node build.js" } }, "sha512-addonBun=="],
      }
    }`,
  },
  {
    name: 'bun-05-untrusted-tarball-url',
    file: 'bun.lock',
    expectErrors: 1,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "rogue": ["rogue@1.0.0", "https://rogue.cdn.invalid/rogue.tgz", {}, "sha512-rogueBun=="],
      }
    }`,
  },
  {
    name: 'bun-06-github-protocol-in-version-spec',
    file: 'bun.lock',
    expectErrors: 1,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "gh-bun": ["gh-bun@github:evil/repo#abc", "", {}, "sha512-ghBun=="],
      }
    }`,
  },
  {
    name: 'bun-07-weak-sha1-digest',
    file: 'bun.lock',
    expectErrors: 1,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "old-bun": ["old-bun@1.0.0", "", {}, "sha1-oldBunWeak=="],
      }
    }`,
  },
  {
    name: 'bun-08-missing-integrity-warning',
    file: 'bun.lock',
    expectErrors: 0,
    expectWarnings: 1,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "no-hash": ["no-hash@1.0.0", "", {}],
      }
    }`,
  },
  {
    name: 'bun-09-url-with-comment-chars-in-string',
    file: 'bun.lock',
    expectErrors: 0,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "@scope/clean": ["@scope/clean@1.2.0", "https://registry.npmjs.org/@scope/clean/-/clean-1.2.0.tgz", { "note": "/* not a comment */ // still string" }, "sha512-cleanScopedBun=="]
      }
    }`,
  },
  {
    name: 'bun-10-typosquat-short-target-zod',
    file: 'bun.lock',
    expectErrors: 0,
    expectWarnings: 1,
    content: `{
      "lockfileVersion": 1,
      "packages": {
        "zoda": ["zoda@3.0.0", "", {}, "sha512-zodaHash=="]
      }
    }`,
  },
];

assert.equal(wildCases.length, 40);

const tmp = mkdtempSync(join(tmpdir(), 'lg-wild-'));
try {
  const cliMjs = resolve('action/cli.mjs');
  for (const tc of wildCases) {
    const res = await auditLockfile({
      headPath: tc.file,
      headContent: tc.content,
    });
    const errCount = res.findings.filter((f) => f.level === 'error').length;
    const warnCount = res.findings.filter((f) => f.level === 'warning').length;
    assert.equal(
      errCount,
      tc.expectErrors,
      `[${tc.name}] expected ${tc.expectErrors} errors, got ${errCount}: ${JSON.stringify(res.findings)}`,
    );
    if (tc.expectWarnings !== undefined) {
      assert.equal(
        warnCount,
        tc.expectWarnings,
        `[${tc.name}] expected ${tc.expectWarnings} warnings, got ${warnCount}: ${JSON.stringify(res.findings)}`,
      );
    }
    const sarifVal = validateSarifLog(res.sarif);
    assert.equal(sarifVal.valid, true, `[${tc.name}] invalid SARIF: ${JSON.stringify(sarifVal.errors)}`);

    // Also test disk execution through bundled GitHub Action `action/cli.mjs` on representative shards
    if (tc.name.endsWith('-01-clean-v3') || tc.name.endsWith('-06-duplicate-json-key-smuggle') || tc.name === 'bun-01-clean-jsonc-with-workspace') {
      const fpath = join(tmp, tc.file);
      writeFileSync(fpath, tc.content, 'utf8');
      let exitCode = 0;
      let stdout = '';
      try {
        stdout = execFileSync(process.execPath, [cliMjs, fpath, '--json'], { encoding: 'utf8' });
      } catch (e) {
        exitCode = e.status;
        stdout = String(e.stdout ?? '');
      }
      assert.equal(exitCode, tc.expectErrors > 0 ? 1 : 0, `[${tc.name}] action/cli.mjs exit mismatch`);
      assert.equal(JSON.parse(stdout).ok, tc.expectErrors === 0);
    }
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(
  `Verified wild corpus: 40 lockfiles across npm (v1/v2/v3), pnpm (v5.4/v6/v9), Yarn (Classic v1 & Berry v4), and Bun (JSONC) passed 100% with valid SARIF 2.1.0 and bundled action/cli.mjs parity.`,
);
