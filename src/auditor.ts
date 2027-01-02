import { SarifBuilder, type SarifLevel, type SarifLog } from 'ci-report-kit';
import { parseLockfile, type LockedPackage } from './parsers.js';

export const LOCKGUARD_VERSION = '0.1.1';

export interface LockguardAllowlist {
  allowInstallScripts?: string[]; // e.g. ["esbuild@0.25.0"]
  allowFreshPackages?: string[];  // e.g. ["@myorg/sdk@1.2.0"]
  allowedRegistries?: string[];   // default: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"]
}

export interface AuditLockfileOptions {
  headPath: string;
  headContent: string;
  baseContent?: string;
  basePath?: string;
  minAgeHours?: number;
  nowMs?: number;
  allowlist?: LockguardAllowlist;
  /**
   * Resolves ISO publish timestamp for `name@version`. Defaults to querying `registry.npmjs.org`.
   */
  resolvePublishTime?: (name: string, version: string) => Promise<string | null>;
}

export interface LockguardFinding {
  ruleId: 'LG001' | 'LG002' | 'LG003' | 'LG004' | 'LG005';
  level: SarifLevel;
  packageId: string;
  line: number;
  message: string;
}

const HIGH_VALUE_TARGETS = [
  'axios',
  'chalk',
  'commander',
  'debug',
  'dotenv',
  'eslint',
  'express',
  'fastify',
  'lodash',
  'moment',
  'next',
  'openai',
  'playwright',
  'prettier',
  'react',
  'react-dom',
  'rxjs',
  'semver',
  'typescript',
  'undici',
  'vite',
  'vitest',
  'webpack',
  'zod',
];

export function validateLockguardAllowlist(raw: unknown): LockguardAllowlist {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error('Invalid LockGuard allowlist: expected a JSON object');
  }
  const rec = raw as Record<string, unknown>;
  for (const field of ['allowInstallScripts', 'allowFreshPackages', 'allowedRegistries'] as const) {
    if (rec[field] !== undefined) {
      if (!Array.isArray(rec[field]) || !rec[field].every((x) => typeof x === 'string')) {
        throw new Error(`Invalid LockGuard allowlist field "${field}": expected an array of strings`);
      }
    }
  }
  return rec as LockguardAllowlist;
}

export function damerauLevenshtein(a: string, b: string): number {
  const al = a.length;
  const bl = b.length;
  if (Math.abs(al - bl) > 2) return 99;
  const dp: number[][] = Array.from({ length: al + 1 }, () => Array<number>(bl + 1).fill(0));
  for (let i = 0; i <= al; i++) dp[i]![0] = i;
  for (let j = 0; j <= bl; j++) dp[0]![j] = j;

  for (let i = 1; i <= al; i++) {
    for (let j = 1; j <= bl; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        (dp[i - 1]?.[j] ?? 99) + 1,
        (dp[i]?.[j - 1] ?? 99) + 1,
        (dp[i - 1]?.[j - 1] ?? 99) + cost,
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, (dp[i - 2]?.[j - 2] ?? 99) + 1);
      }
      dp[i]![j] = val;
    }
  }
  return dp[al]![bl]!;
}

export function isAllowedRegistryUrl(resolvedUrl: string, allowedPrefixes: readonly string[]): boolean {
  let target: URL;
  try {
    target = new URL(resolvedUrl.trim());
  } catch {
    return false;
  }
  if (target.protocol !== 'https:') {
    return false;
  }
  if (target.username !== '' || target.password !== '') {
    return false;
  }
  for (const rawPrefix of allowedPrefixes) {
    try {
      const allowed = new URL(rawPrefix.trim());
      if (allowed.protocol !== 'https:') continue;
      if (target.protocol !== allowed.protocol || target.host !== allowed.host) {
        continue;
      }
      const normAllowedPath = allowed.pathname.endsWith('/') ? allowed.pathname : `${allowed.pathname}/`;
      if (target.pathname === allowed.pathname || target.pathname.startsWith(normAllowedPath)) {
        return true;
      }
    } catch {
      continue;
    }
  }
  return false;
}

function classifyResolvedOrigin(
  pkg: LockedPackage,
  allowedRegistries: readonly string[],
): { ok: true } | { ok: false; reason: 'protocol' | 'origin'; display: string } {
  if (!pkg.resolved) return { ok: true };
  let candidate = pkg.resolved.trim();
  if (!candidate) return { ok: true };

  // Unwrap Yarn Berry locators: `<pkgName>@<locator>` (e.g. `foo@npm:1.0.0`, `foo@https://evil.com/foo.tgz`, `foo@patch:foo@npm%3A1.0.0#...`)
  if (pkg.isYarnBerry) {
    const unwrapBerry = (spec: string): string => {
      const atIdx = spec.startsWith('@') ? spec.indexOf('@', 1) : spec.indexOf('@');
      return atIdx > 0 ? spec.slice(atIdx + 1) : spec;
    };
    let locator = unwrapBerry(candidate);
    if (locator.startsWith('patch:')) {
      const hashIdx = locator.indexOf('#');
      const inner = decodeURIComponent(hashIdx > 0 ? locator.slice(6, hashIdx) : locator.slice(6));
      locator = unwrapBerry(inner);
    }
    if (locator.startsWith('workspace:') || locator.startsWith('portal:')) {
      return { ok: true };
    }
    if (locator.startsWith('npm:')) {
      const allowsPublicNpmOrYarn = allowedRegistries.some((r) => {
        try {
          const u = new URL(r.trim());
          return u.protocol === 'https:' && (u.host === 'registry.npmjs.org' || u.host === 'registry.yarnpkg.com');
        } catch {
          return false;
        }
      });
      return allowsPublicNpmOrYarn
        ? { ok: true }
        : { ok: false, reason: 'origin', display: candidate };
    }
    candidate = locator;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, reason: 'protocol', display: candidate };
  }

  if (parsed.protocol !== 'https:') {
    return { ok: false, reason: 'protocol', display: candidate };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return { ok: false, reason: 'origin', display: candidate };
  }
  if (!isAllowedRegistryUrl(candidate, allowedRegistries)) {
    return { ok: false, reason: 'origin', display: candidate };
  }
  return { ok: true };
}

const VALID_SHA512_SRI_RE = /^sha512-[A-Za-z0-9+/]{2,}={0,2}(?:\?[^\s]+)?$/;
const WEAK_DIGEST_RE = /^(?:sha1|md5)-/i;
const SUB_SHA512_SRI_RE = /^sha(?:224|256|384)-/i;
const VALID_YARN_BERRY_CHECKSUM_RE = /^(?:[0-9a-z]+\/)?[0-9a-f]{8,128}$/i;

function classifyIntegrity(
  pkg: LockedPackage,
): { ok: true } | { ok: false; level: SarifLevel; message: string } {
  const id = `${pkg.name}@${pkg.version}`;
  const raw = pkg.integrity?.trim() ?? '';
  if (!raw) {
    if (pkg.inBundle && !pkg.resolved) {
      return { ok: true };
    }
    return {
      ok: false,
      level: 'warning',
      message: `Package '${id}' is missing a cryptographic subresource integrity hash.`,
    };
  }

  const tokens = raw.split(/\s+/).filter(Boolean);
  for (const tok of tokens) {
    if (WEAK_DIGEST_RE.test(tok)) {
      return {
        ok: false,
        level: 'error',
        message: `Package '${id}' uses deprecated weak integrity digest ('${tok.slice(0, 16)}...'). Require sha512-.`,
      };
    }
    if (SUB_SHA512_SRI_RE.test(tok)) {
      return {
        ok: false,
        level: 'error',
        message: `Package '${id}' uses non-SHA-512 integrity digest ('${tok.slice(0, 16)}...'). Require sha512-.`,
      };
    }
  }

  if (pkg.isYarnBerry && tokens.length === 1 && VALID_YARN_BERRY_CHECKSUM_RE.test(tokens[0]!)) {
    return { ok: true };
  }

  for (const tok of tokens) {
    if (!VALID_SHA512_SRI_RE.test(tok)) {
      return {
        ok: false,
        level: 'error',
        message: `Package '${id}' has malformed integrity digest ('${tok.slice(0, 24)}'). Expected valid sha512- SRI.`,
      };
    }
  }

  return { ok: true };
}

export async function defaultRegistryPublishTime(name: string, version: string): Promise<string | null> {
  const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) return null;
  const data = (await res.json()) as { time?: Record<string, unknown> };
  if (!data || typeof data.time !== 'object' || data.time === null) return null;
  if (!Object.hasOwn(data.time, version)) return null;
  const val = data.time[version];
  return typeof val === 'string' ? val : null;
}

export async function auditLockfile(options: AuditLockfileOptions): Promise<{
  findings: LockguardFinding[];
  sarif: SarifLog;
  checkedPackages: number;
  addedOrUpdatedPackages: number;
}> {
  if (options.allowlist !== undefined) {
    validateLockguardAllowlist(options.allowlist);
  }
  const headPkgs = parseLockfile(options.headPath, options.headContent);
  const basePkgs =
    options.baseContent !== undefined
      ? parseLockfile(options.basePath ?? options.headPath, options.baseContent)
      : null;

  const baseIds = new Set<string>();
  const baseNames = new Set<string>();
  const baseScriptIds = new Set<string>();
  if (basePkgs) {
    for (const p of basePkgs) {
      const id = `${p.name}@${p.version}`;
      baseIds.add(id);
      baseNames.add(p.name);
      if (p.hasInstallScript) baseScriptIds.add(id);
    }
  }

  const allowScripts = new Set(options.allowlist?.allowInstallScripts ?? []);
  const allowFresh = new Set(options.allowlist?.allowFreshPackages ?? []);
  const allowedRegistries = options.allowlist?.allowedRegistries ?? [
    'https://registry.npmjs.org/',
    'https://registry.yarnpkg.com/',
  ];

  const findings: LockguardFinding[] = [];
  const findingKeys = new Set<string>();
  const pushFinding = (f: LockguardFinding): void => {
    const fk =
      f.ruleId === 'LG001' || f.ruleId === 'LG002' || f.ruleId === 'LG005'
        ? `${f.ruleId}|${f.packageId}`
        : `${f.ruleId}|${f.packageId}|${f.line}|${f.message}`;
    if (!findingKeys.has(fk)) {
      findingKeys.add(fk);
      findings.push(f);
    }
  };
  const seenIds = new Set<string>();
  const newlyIntroduced: LockedPackage[] = [];

  for (const pkg of headPkgs) {
    const id = `${pkg.name}@${pkg.version}`;
    const firstSeen = !seenIds.has(id);
    seenIds.add(id);

    const isNewVersion = basePkgs ? !baseIds.has(id) : true;
    const isBrandNewName = basePkgs ? !baseNames.has(pkg.name) : true;
    if (firstSeen && isNewVersion) newlyIntroduced.push(pkg);

    // LG001: Newly introduced lifecycle install script
    if (pkg.hasInstallScript && !allowScripts.has(id) && !allowScripts.has(pkg.name)) {
      if (!basePkgs || !baseScriptIds.has(id)) {
        pushFinding({
          ruleId: 'LG001',
          level: 'error',
          packageId: id,
          line: pkg.line,
          message: `Package '${id}' declares lifecycle install scripts (preinstall/install/postinstall) not approved in base lockfile or allowlist.`,
        });
      }
    }

    // LG003: Complete tarball origin, userinfo, and protocol/scheme gate
    const originCheck = classifyResolvedOrigin(pkg, allowedRegistries);
    if (!originCheck.ok) {
      pushFinding({
        ruleId: 'LG003',
        level: 'error',
        packageId: id,
        line: pkg.line,
        message:
          originCheck.reason === 'protocol'
            ? `Package '${id}' uses insecure or mutable non-HTTPS source '${originCheck.display}'.`
            : `Package '${id}' resolves from untrusted or credential-bearing registry origin '${originCheck.display}'.`,
      });
    }

    // LG004: Missing, weak (SHA-1/MD5/SHA-256), or malformed integrity hash
    const intCheck = classifyIntegrity(pkg);
    if (!intCheck.ok) {
      pushFinding({
        ruleId: 'LG004',
        level: intCheck.level,
        packageId: id,
        line: pkg.line,
        message: intCheck.message,
      });
    }

    // LG005: Typosquat check on newly added unscoped package names (length >= 4 protects next, rxjs, vite, zod)
    if (
      isBrandNewName &&
      !pkg.name.startsWith('@') &&
      pkg.name.length >= 3 &&
      !HIGH_VALUE_TARGETS.includes(pkg.name)
    ) {
      for (const target of HIGH_VALUE_TARGETS) {
        const minLen = target.length >= 4 ? 3 : 4;
        if (pkg.name.length >= minLen && damerauLevenshtein(pkg.name, target) === 1) {
          pushFinding({
            ruleId: 'LG005',
            level: 'warning',
            packageId: id,
            line: pkg.line,
            message: `Newly added package '${pkg.name}' is edit-distance 1 from popular package '${target}' (potential typosquat).`,
          });
          break;
        }
      }
    }
  }

  // LG002: Minimum release-age cool-off gate
  const minAgeHours = options.minAgeHours ?? 0;
  if (minAgeHours > 0 && newlyIntroduced.length > 0) {
    const nowMs = options.nowMs ?? Date.now();
    const resolver = options.resolvePublishTime ?? defaultRegistryPublishTime;
    for (const pkg of newlyIntroduced) {
      const id = `${pkg.name}@${pkg.version}`;
      if (allowFresh.has(id) || allowFresh.has(pkg.name)) continue;
      const pubIso = await resolver(pkg.name, pkg.version);
      if (!pubIso) continue;
      const pubMs = Date.parse(pubIso);
      if (!Number.isFinite(pubMs)) continue;
      const ageHours = (nowMs - pubMs) / 3_600_000;
      if (ageHours < minAgeHours) {
        pushFinding({
          ruleId: 'LG002',
          level: 'error',
          packageId: id,
          line: pkg.line,
          message: `Package '${id}' was published ${ageHours.toFixed(1)}h ago (${pubIso}), violating the ${minAgeHours}h supply-chain cool-off threshold.`,
        });
      }
    }
  }

  const builder = new SarifBuilder({
    toolName: 'lockguard-ci',
    toolVersion: LOCKGUARD_VERSION,
    informationUri: 'https://github.com/vovanmix-oss/lockguard-ci',
  });
  builder.addRule({
    id: 'LG001',
    shortDescription: { text: 'Unapproved lifecycle install script (preinstall/install/postinstall)' },
    defaultConfiguration: { level: 'error' },
  });
  builder.addRule({
    id: 'LG002',
    shortDescription: { text: 'Package version younger than minimum release-age cool-off window' },
    defaultConfiguration: { level: 'error' },
  });
  builder.addRule({
    id: 'LG003',
    shortDescription: { text: 'Untrusted registry origin or unencrypted/mutable tarball URL' },
    defaultConfiguration: { level: 'error' },
  });
  builder.addRule({
    id: 'LG004',
    shortDescription: {
      text: 'Missing lockfile integrity hash (warning) or weak/malformed non-SHA-512 integrity digest (error)',
    },
    defaultConfiguration: { level: 'warning' },
  });
  builder.addRule({
    id: 'LG005',
    shortDescription: { text: 'Potential typosquat of high-target npm package' },
    defaultConfiguration: { level: 'warning' },
  });

  for (const f of findings) {
    builder.addFinding({
      ruleId: f.ruleId,
      level: f.level,
      message: f.message,
      file: options.headPath,
      startLine: Math.max(1, f.line),
      lineContentForFingerprint: `${f.ruleId}:${f.packageId}:${f.line}`,
    });
  }

  return {
    findings,
    sarif: builder.build(),
    checkedPackages: seenIds.size,
    addedOrUpdatedPackages: newlyIntroduced.length,
  };
}
