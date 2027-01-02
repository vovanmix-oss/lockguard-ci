# lockguard-ci

Supply-chain lockfile gate with zero-dependency parsers for **`package-lock.json` (v1/v2/v3)**, **`pnpm-lock.yaml` (v5.4/v6/v9)**, **`yarn.lock` (Classic v1 & Berry v2–v4)**, and **`bun.lock` (JSONC)**, built on [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) and engineered around modern npm supply-chain compromise postmortems:

- **`LG001` Newly-Added Lifecycle Script Diff Gate**: Blocks PRs when a newly added or upgraded dependency introduces `hasInstallScript: true` / `requiresBuild: true` (`preinstall` / `install` / `postinstall`) not present in the base lockfile or explicit `.lockguard-allow.json` allowlist.
- **`LG002` Minimum Release-Age Cool-Off (`--min-age-hours 72`)**: Verifies package `time[version]` against the npm registry so compromised zero-day releases are quarantined before entering CI builds.
- **`LG003` Tarball Registry Origin & Protocol Gate**: Rejects non-HTTPS schemes (`http://`, `git+ssh://`, `github:`, `file:`), URL userinfo credentials, or unexpected third-party tarball origins substituting `registry.npmjs.org` / `registry.yarnpkg.com`.
- **`LG004` SHA-512 Integrity Enforcement**: Flags missing integrity hashes (`warning`) and weak (`sha1-`, `md5-`, `sha256-`) or malformed SRI digests (`error`).
- **`LG005` High-Target Typosquat Detection**: Flags Damerau-Levenshtein distance-1 typosquats against top npm packages on newly introduced dependencies.

## Usage

```bash
npx lockguard-ci package-lock.json \
  --base main-package-lock.json \
  --allowlist .lockguard-allow.json \
  --min-age-hours 72 \
  --format sarif \
  -o lockguard.sarif
```

```bash
npx lockguard-ci pnpm-lock.yaml --json
```

Exit codes: `0` clean (or warnings only), `1` error-level findings detected, `2` invalid CLI usage or unreadable/malformed input.

## License

MIT
