# lockguard-ci

Zero-external-dependency supply-chain lockfile gate for **`package-lock.json` (v2/v3)**, **`pnpm-lock.yaml` (v6/v9)**, and **`bun.lock` (JSONC)**, built on [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) and engineered directly around the 2026 npm supply-chain compromise postmortems:

- **`LG001` Newly-Added Lifecycle Script Diff Gate**: Blocks PRs when a newly added or upgraded dependency introduces `hasInstallScript: true` (`preinstall` / `install` / `postinstall`) not present in the base lockfile or explicit `.lockguard-allow.json` allowlist.
- **`LG002` Minimum Release-Age Cool-Off (`--min-age-hours 72`)**: Verifies package `time[version]` against the npm registry so compromised zero-day releases are quarantined before entering CI builds.
- **`LG003` Tarball Registry Origin & Protocol Gate**: Rejects unencrypted `http://`, `git+http://`, or unexpected third-party tarball origins substituting `registry.npmjs.org`.
- **`LG004` SHA-512 Integrity Enforcement**: Flags missing integrity hashes or weak legacy `sha1-` digests.
- **`LG005` High-Target Typosquat Detection**: Flags Damerau-Levenshtein distance-1 typosquats against top npm packages on newly introduced dependencies.

## Usage

```bash
npx lockguard-ci package-lock.json --base main-package-lock.json --min-age-hours 72 --format sarif -o lockguard.sarif
```

## License

MIT
