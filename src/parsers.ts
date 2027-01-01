export interface LockedPackage {
  name: string;
  version: string;
  resolved?: string;
  integrity?: string;
  hasInstallScript: boolean;
  line: number;
}

function findLineNumber(raw: string, searchNeedle: string): number {
  const idx = raw.indexOf(searchNeedle);
  if (idx < 0) return 1;
  let line = 1;
  for (let i = 0; i < idx; i++) {
    if (raw.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Strips JSONC `//` line comments, `/* ... * /` block comments, and trailing commas
 * so `bun.lock` parses cleanly via standard `JSON.parse` with zero dependencies.
 */
export function stripJsonc(raw: string): string {
  let out = '';
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    const next = raw[i + 1];
    if (inStr) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
    } else if (ch === '/' && next === '/') {
      while (i < raw.length && raw[i] !== '\n') i++;
      out += '\n';
    } else if (ch === '/' && next === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) {
        if (raw[i] === '\n') out += '\n';
        i++;
      }
      i++; // skip '/'
    } else {
      out += ch;
    }
  }
  // String-aware trailing-comma removal (never mutates commas inside string literals)
  let cleaned = '';
  inStr = false;
  escaped = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i]!;
    if (inStr) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      cleaned += ch;
    } else if (ch === ',') {
      let j = i + 1;
      while (j < out.length && (out[j] === ' ' || out[j] === '\t' || out[j] === '\r' || out[j] === '\n')) {
        j++;
      }
      if (out[j] === '}' || out[j] === ']') {
        continue;
      }
      cleaned += ch;
    } else {
      cleaned += ch;
    }
  }
  return cleaned;
}

function extractPkgNameFromNodeModulesKey(pathKey: string): string | null {
  const idx = pathKey.lastIndexOf('node_modules/');
  if (idx === -1) return null;
  const tail = pathKey.slice(idx + 'node_modules/'.length).trim();
  return tail || null;
}

export function parseNpmPackageLock(raw: string): LockedPackage[] {
  const data = JSON.parse(raw) as {
    packages?: Record<
      string,
      {
        name?: string;
        version?: string;
        resolved?: string;
        integrity?: string;
        hasInstallScript?: boolean;
        link?: boolean;
      }
    >;
  };

  const out: LockedPackage[] = [];
  for (const [key, entry] of Object.entries(data.packages ?? {})) {
    if (key === '' || entry.link) continue;
    const name = entry.name ?? extractPkgNameFromNodeModulesKey(key);
    if (!name || !entry.version) continue;
    out.push({
      name,
      version: entry.version,
      ...(entry.resolved ? { resolved: entry.resolved } : {}),
      ...(entry.integrity ? { integrity: entry.integrity } : {}),
      hasInstallScript: Boolean(entry.hasInstallScript),
      line: findLineNumber(raw, `"${key}"`),
    });
  }
  return out;
}

export function parseBunLock(raw: string): LockedPackage[] {
  const cleaned = stripJsonc(raw);
  const data = JSON.parse(cleaned) as {
    packages?: Record<string, unknown[]>;
    trustedDependencies?: string[];
  };
  const trusted = new Set(data.trustedDependencies ?? []);
  const out: LockedPackage[] = [];

  for (const [alias, tuple] of Object.entries(data.packages ?? {})) {
    if (!Array.isArray(tuple) || typeof tuple[0] !== 'string') continue;
    // Tuple format: ["pkg@1.2.3", "registry_url", { ...meta }, "sha512-..."]
    const idStr = tuple[0];
    const npmAliasIdx = idStr.indexOf('@npm:');
    const normalizedId = npmAliasIdx > 0 ? idStr.slice(npmAliasIdx + 5) : idStr;
    const atIdx = normalizedId.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const name = normalizedId.slice(0, atIdx);
    const version = normalizedId.slice(atIdx + 1);
    const resolved = typeof tuple[1] === 'string' && tuple[1] ? tuple[1] : undefined;
    const meta = typeof tuple[2] === 'object' && tuple[2] !== null ? (tuple[2] as Record<string, unknown>) : {};
    const integrity = typeof tuple[3] === 'string' && tuple[3] ? tuple[3] : undefined;
    const hasLifecycle =
      Boolean(meta.hasInstallScript) ||
      Boolean(meta.scripts && typeof meta.scripts === 'object') ||
      trusted.has(name);

    out.push({
      name,
      version,
      ...(resolved ? { resolved } : {}),
      ...(integrity ? { integrity } : {}),
      hasInstallScript: hasLifecycle,
      line: findLineNumber(raw, `"${alias}"`),
    });
  }
  return out;
}

export function parsePnpmLock(raw: string): LockedPackage[] {
  // Zero-dependency state-machine parser for pnpm-lock.yaml v6 & v9 `packages:` / `snapshots:` sections
  const lines = raw.split(/\r?\n/);
  const pkgMap = new Map<string, LockedPackage>();

  let section: 'none' | 'packages' | 'snapshots' = 'none';
  let currentKey: string | null = null;

  const parseKeySpec = (spec: string): { name: string; version: string } | null => {
    // Strip quotes, leading '/', and peer-dep suffixes '(react@18.0.0)'
    let s = spec.trim().replace(/^['"]|['"]$/g, '').replace(/:$/, '').trim();
    if (s.startsWith('/')) s = s.slice(1);
    const paren = s.indexOf('(');
    if (paren > 0) s = s.slice(0, paren);
    const atIdx = s.lastIndexOf('@');
    if (atIdx <= 0) return null;
    return { name: s.slice(0, atIdx), version: s.slice(atIdx + 1) };
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^[a-zA-Z]/.test(line)) {
      if (line.startsWith('packages:')) section = 'packages';
      else if (line.startsWith('snapshots:')) section = 'snapshots';
      else section = 'none';
      currentKey = null;
      continue;
    }
    if (section === 'none') continue;

    // 2-space indent package header: `  '@scope/pkg@1.2.3':` or `  /foo@1.0.0:`
    const hdr = /^  ([^\s][^:]*|\'[^']+\'|\"[^"]+\"):\s*(\{\})?$/.exec(line);
    if (hdr) {
      const parsed = parseKeySpec(hdr[1]!);
      if (parsed) {
        const id = `${parsed.name}@${parsed.version}`;
        currentKey = id;
        if (!pkgMap.has(id)) {
          pkgMap.set(id, {
            name: parsed.name,
            version: parsed.version,
            hasInstallScript: false,
            line: i + 1,
          });
        }
      } else {
        currentKey = null;
      }
      continue;
    }

    if (!currentKey) continue;
    const entry = pkgMap.get(currentKey)!;

    const intMatch = /integrity:\s*['"]?(sha\d+-[A-Za-z0-9+/=]+|[A-Za-z0-9+/=-]+)['"]?/.exec(line);
    if (intMatch) {
      entry.integrity = intMatch[1]!.replace(/^['"]|['"]$/g, '');
    }
    const tarMatch = /tarball:\s*([^,\s}]+)/.exec(line);
    if (tarMatch) {
      entry.resolved = tarMatch[1]!.replace(/^['"]|['"]$/g, '');
    }
    if (/hasBin:|requiresBuild:\s*true/.test(line)) {
      if (/requiresBuild:\s*true/.test(line)) {
        entry.hasInstallScript = true;
      }
    }
  }

  return Array.from(pkgMap.values());
}


/**
 * Zero-dependency parser for Yarn Classic (v1) and Yarn Berry (v2/v3/v4) `yarn.lock` files.
 */
export function parseYarnLock(raw: string): LockedPackage[] {
  const lines = raw.split(/\r?\n/);
  const isBerry = lines.some((l) => /^__metadata:/.test(l.trim()));
  const pkgMap = new Map<string, LockedPackage>();

  let currentHeaders: string[] = [];
  let headerLine = 1;
  let version = '';
  let resolved = '';
  let integrity = '';

  const extractNameFromDescriptor = (desc: string): string | null => {
    let s = desc.trim().replace(/^['"]|['"]$/g, '');
    if (!s || s === '__metadata') return null;
    if (/@(?:workspace|link|portal):/.test(s)) return null;
    const atIdx = s.startsWith('@') ? s.indexOf('@', 1) : s.indexOf('@');
    if (atIdx <= 0) return null;
    const rangePart = s.slice(atIdx + 1);
    if (rangePart.startsWith('npm:')) {
      const sub = rangePart.slice(4);
      const subAt = sub.startsWith('@') ? sub.indexOf('@', 1) : sub.indexOf('@');
      if (subAt > 0) return sub.slice(0, subAt);
    }
    return s.slice(0, atIdx);
  };

  const flushBlock = (): void => {
    if (currentHeaders.length === 0 || !version) return;
    for (const h of currentHeaders) {
      const name = extractNameFromDescriptor(h);
      if (!name) continue;
      const key = `${name}@${version}`;
      if (!pkgMap.has(key)) {
        pkgMap.set(key, {
          name,
          version,
          ...(resolved ? { resolved } : {}),
          ...(integrity ? { integrity } : {}),
          hasInstallScript: false,
          line: headerLine,
        });
      }
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!line.startsWith(' ') && !line.startsWith('\t') && trimmed.endsWith(':')) {
      flushBlock();
      const rawHdr = trimmed.slice(0, -1);
      currentHeaders = rawHdr.split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, ''));
      headerLine = i + 1;
      version = '';
      resolved = '';
      integrity = '';
      continue;
    }

    if (currentHeaders.length === 0) continue;

    if (isBerry) {
      const vm = /^version:\s*["']?([^"']+)["']?$/.exec(trimmed);
      if (vm) version = vm[1]!.trim();
      const rm = /^resolution:\s*["']?([^"']+)["']?$/.exec(trimmed);
      if (rm) resolved = rm[1]!.trim();
      const cm = /^checksum:\s*["']?([^"']+)["']?$/.exec(trimmed);
      if (cm) integrity = cm[1]!.trim();
    } else {
      const vm = /^version\s+["']([^"']+)["']$/.exec(trimmed);
      if (vm) version = vm[1]!.trim();
      const rm = /^resolved\s+["']([^"']+)["']$/.exec(trimmed);
      if (rm) resolved = rm[1]!.trim();
      const im = /^integrity\s+["']?([^\s"']+)["']?$/.exec(trimmed);
      if (im) integrity = im[1]!.trim();
    }
  }
  flushBlock();

  return Array.from(pkgMap.values());
}

export function parseLockfile(filePath: string, rawContent: string): LockedPackage[] {
  if (filePath.endsWith('yarn.lock')) {
    return parseYarnLock(rawContent);
  }
  if (filePath.endsWith('pnpm-lock.yaml') || filePath.endsWith('.yaml') || filePath.endsWith('.yml')) {
    return parsePnpmLock(rawContent);
  }
  if (filePath.endsWith('bun.lock')) {
    return parseBunLock(rawContent);
  }
  return parseNpmPackageLock(rawContent);
}
