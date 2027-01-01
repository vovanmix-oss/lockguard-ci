import { SarifBuilder, type SarifLevel, type SarifLog } from 'ci-report-kit';
import { parseLockfile, type LockedPackage } from './parsers.js';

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
  'ws',
  'zod',
];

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

function isAllowedRegistryUrl(resolvedUrl: string, allowedPrefixes: readonly string[]): boolean {
  let target: URL;
  try {
    target = new URL(resolvedUrl);
  } catch {
    return false;
  }
  for (const rawPrefix of allowedPrefixes) {
    try {
      const allowed = new URL(rawPrefix);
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

export async function defaultRegistryPublishTime(name: string, version: string): Promise<string | null> {
  const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) return null;
  const data = (await res.json()) as { time?: Record<string, string> };
  return data.time?.[version] ?? null;
}

export async function auditLockfile(options: AuditLockfileOptions): Promise<{
  findings: LockguardFinding[];
  sarif: SarifLog;
  checkedPackages: number;
  addedOrUpdatedPackages: number;
}> {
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
    const fk = `${f.ruleId}|${f.packageId}|${f.line}`;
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

    // LG003: Tarball origin & unencrypted transport gate
    if (pkg.resolved) {
      if (/^(http:\/\/|git\+http:\/\/|git\+https:\/\/|git:\/\/|git\+ssh:\/\/)/i.test(pkg.resolved)) {
        pushFinding({
          ruleId: 'LG003',
          level: 'error',
          packageId: id,
          line: pkg.line,
          message: `Package '${id}' uses insecure or mutable git/HTTP tarball source '${pkg.resolved}'.`,
        });
      } else if (
        pkg.resolved.startsWith('https://') &&
        !isAllowedRegistryUrl(pkg.resolved, allowedRegistries)
      ) {
        pushFinding({
          ruleId: 'LG003',
          level: 'error',
          packageId: id,
          line: pkg.line,
          message: `Package '${id}' resolves from untrusted registry origin '${pkg.resolved}'.`,
        });
      }
    }

    // LG004: Missing or weak SHA-1 integrity hash
    if (!pkg.integrity) {
      pushFinding({
        ruleId: 'LG004',
        level: 'warning',
        packageId: id,
        line: pkg.line,
        message: `Package '${id}' is missing a cryptographic subresource integrity hash.`,
      });
    } else if (pkg.integrity.startsWith('sha1-')) {
      pushFinding({
        ruleId: 'LG004',
        level: 'error',
        packageId: id,
        line: pkg.line,
        message: `Package '${id}' uses deprecated weak SHA-1 integrity digest ('${pkg.integrity.slice(0, 16)}...'). Require sha512-.`,
      });
    }

    // LG005: Typosquat check on newly added unscoped package names
    if (isBrandNewName && !pkg.name.startsWith('@') && !HIGH_VALUE_TARGETS.includes(pkg.name)) {
      for (const target of HIGH_VALUE_TARGETS) {
        if (target.length >= 5 && damerauLevenshtein(pkg.name, target) === 1) {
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
    toolVersion: '0.1.1',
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
    shortDescription: { text: 'Missing or weak (SHA-1) lockfile integrity hash' },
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
      startLine: f.line,
      lineContentForFingerprint: `${f.ruleId}:${f.packageId}`,
    });
  }

  return {
    findings,
    sarif: builder.build(),
    checkedPackages: seenIds.size,
    addedOrUpdatedPackages: newlyIntroduced.length,
  };
}
