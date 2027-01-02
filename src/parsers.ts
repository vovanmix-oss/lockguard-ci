export interface LockedPackage {
  name: string;
  version: string;
  resolved?: string;
  integrity?: string;
  hasInstallScript: boolean;
  line: number;
  inBundle?: boolean;
  isYarnBerry?: boolean;
}

/**
 * Strips JSONC `//` line comments, `/* ... * /` block comments, and trailing commas
 * so `bun.lock` parses cleanly via standard `JSON.parse` with zero dependencies.
 * Throws `SyntaxError` on unterminated block comments or string literals.
 */
export function stripJsonc(raw: string): string {
  const cleanedRaw = raw.startsWith('\uFEFF') ? raw.slice(1) : raw;
  let out = '';
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < cleanedRaw.length; i++) {
    const ch = cleanedRaw[i]!;
    const next = cleanedRaw[i + 1];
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
      while (i < cleanedRaw.length && cleanedRaw[i] !== '\n') i++;
      if (i < cleanedRaw.length) out += '\n';
    } else if (ch === '/' && next === '*') {
      i += 2;
      let closed = false;
      while (i < cleanedRaw.length) {
        if (cleanedRaw[i] === '*' && cleanedRaw[i + 1] === '/') {
          i++; // advance onto '/'
          closed = true;
          break;
        }
        if (cleanedRaw[i] === '\n') out += '\n';
        i++;
      }
      if (!closed) {
        throw new SyntaxError('Unterminated block comment in JSONC lockfile');
      }
    } else {
      out += ch;
    }
  }
  if (inStr) {
    throw new SyntaxError('Unterminated string literal in JSONC lockfile');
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

type JsonAstNode =
  | { kind: 'object'; line: number; properties: Array<{ key: string; keyLine: number; value: JsonAstNode }> }
  | { kind: 'array'; line: number; items: JsonAstNode[] }
  | { kind: 'string'; line: number; value: string }
  | { kind: 'number'; line: number; value: number }
  | { kind: 'boolean'; line: number; value: boolean }
  | { kind: 'null'; line: number; value: null };

/**
 * Minimal zero-dependency JSON AST parser that preserves ALL duplicate object keys
 * and exact 1-based line numbers so duplicate-key smuggling in `package-lock.json`
 * or `bun.lock` cannot hide malicious `resolved`, `integrity`, or `hasInstallScript` fields.
 */
function parseJsonAstPreservingDuplicates(rawInput: string): JsonAstNode {
  // Validate strict RFC 8259 JSON compliance first via native JSON.parse
  const raw = rawInput.startsWith('\uFEFF') ? rawInput.slice(1) : rawInput;
  JSON.parse(raw);

  let pos = 0;
  let line = 1;

  const skipWs = (): void => {
    while (pos < raw.length) {
      const c = raw.charCodeAt(pos);
      if (c === 10) {
        line++;
        pos++;
      } else if (c === 32 || c === 9 || c === 13) {
        pos++;
      } else {
        break;
      }
    }
  };

  const readString = (): { value: string; line: number } => {
    const startLine = line;
    const start = pos;
    pos++; // skip opening '"'
    while (pos < raw.length) {
      const ch = raw[pos]!;
      if (ch === '\\') {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos++;
        return { value: JSON.parse(raw.slice(start, pos)) as string, line: startLine };
      }
      pos++;
    }
    throw new SyntaxError('Unexpected end of JSON string');
  };

  const readValue = (depth: number): JsonAstNode => {
    if (depth > 128) {
      throw new RangeError('Lockfile JSON exceeds maximum nesting depth (128)');
    }
    skipWs();
    const startLine = line;
    const ch = raw[pos];
    if (ch === '{') {
      pos++;
      skipWs();
      const properties: Array<{ key: string; keyLine: number; value: JsonAstNode }> = [];
      if (raw[pos] === '}') {
        pos++;
        return { kind: 'object', line: startLine, properties };
      }
      while (pos < raw.length) {
        skipWs();
        const k = readString();
        skipWs();
        pos++; // ':'
        const val = readValue(depth + 1);
        properties.push({ key: k.value, keyLine: k.line, value: val });
        skipWs();
        if (raw[pos] === ',') {
          pos++;
          continue;
        }
        if (raw[pos] === '}') {
          pos++;
          break;
        }
      }
      return { kind: 'object', line: startLine, properties };
    }
    if (ch === '[') {
      pos++;
      skipWs();
      const items: JsonAstNode[] = [];
      if (raw[pos] === ']') {
        pos++;
        return { kind: 'array', line: startLine, items };
      }
      while (pos < raw.length) {
        items.push(readValue(depth + 1));
        skipWs();
        if (raw[pos] === ',') {
          pos++;
          continue;
        }
        if (raw[pos] === ']') {
          pos++;
          break;
        }
      }
      return { kind: 'array', line: startLine, items };
    }
    if (ch === '"') {
      const s = readString();
      return { kind: 'string', line: s.line, value: s.value };
    }
    if (raw.startsWith('true', pos)) {
      pos += 4;
      return { kind: 'boolean', line: startLine, value: true };
    }
    if (raw.startsWith('false', pos)) {
      pos += 5;
      return { kind: 'boolean', line: startLine, value: false };
    }
    if (raw.startsWith('null', pos)) {
      pos += 4;
      return { kind: 'null', line: startLine, value: null };
    }
    const numStart = pos;
    while (pos < raw.length && !/[\s,\}\]]/.test(raw[pos]!)) pos++;
    return { kind: 'number', line: startLine, value: Number(raw.slice(numStart, pos)) };
  };

  return readValue(1);
}

function getAllObjectProps(
  obj: Extract<JsonAstNode, { kind: 'object' }>,
  propName: string,
): Array<{ keyLine: number; value: JsonAstNode }> {
  return obj.properties.filter((p) => p.key === propName);
}

function getLastStringProp(obj: Extract<JsonAstNode, { kind: 'object' }>, propName: string): string | undefined {
  const matches = getAllObjectProps(obj, propName);
  for (let i = matches.length - 1; i >= 0; i--) {
    const v = matches[i]!.value;
    if (v.kind === 'string') return v.value;
  }
  return undefined;
}

function anyBooleanTrueProp(obj: Extract<JsonAstNode, { kind: 'object' }>, propName: string): boolean {
  return getAllObjectProps(obj, propName).some((p) => p.value.kind === 'boolean' && p.value.value === true);
}

function extractPkgNameFromNodeModulesKey(pathKey: string): string | null {
  const norm = pathKey.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('node_modules/');
  if (idx === -1) return null;
  const tail = norm.slice(idx + 'node_modules/'.length).trim();
  return tail || null;
}

function emitPackagesFromEntryObject(
  name: string,
  version: string,
  entryLine: number,
  entryObj: Extract<JsonAstNode, { kind: 'object' }>,
  out: LockedPackage[],
): void {
  const hasInstallScript = anyBooleanTrueProp(entryObj, 'hasInstallScript');
  const inBundle = anyBooleanTrueProp(entryObj, 'inBundle') || anyBooleanTrueProp(entryObj, 'bundled');
  const resolvedProps = getAllObjectProps(entryObj, 'resolved').filter((p) => p.value.kind === 'string');
  const integrityProps = getAllObjectProps(entryObj, 'integrity').filter((p) => p.value.kind === 'string');

  const count = Math.max(1, resolvedProps.length, integrityProps.length);
  for (let idx = 0; idx < count; idx++) {
    const resItem = resolvedProps[idx] ?? resolvedProps[resolvedProps.length - 1];
    const intItem = integrityProps[idx] ?? integrityProps[integrityProps.length - 1];
    const resolvedVal = resItem && resItem.value.kind === 'string' && resItem.value.value ? resItem.value.value : undefined;
    const integrityVal = intItem && intItem.value.kind === 'string' && intItem.value.value ? intItem.value.value : undefined;
    const line = resItem?.keyLine ?? intItem?.keyLine ?? entryLine;

    out.push({
      name,
      version,
      ...(resolvedVal !== undefined ? { resolved: resolvedVal } : {}),
      ...(integrityVal !== undefined ? { integrity: integrityVal } : {}),
      hasInstallScript,
      ...(inBundle ? { inBundle: true } : {}),
      line,
    });
  }
}

export function parseNpmPackageLock(raw: string): LockedPackage[] {
  const root = parseJsonAstPreservingDuplicates(raw);
  if (root.kind !== 'object') return [];

  const out: LockedPackage[] = [];
  const packagesBlocks = getAllObjectProps(root, 'packages');

  for (const pkgBlock of packagesBlocks) {
    if (pkgBlock.value.kind !== 'object') continue;
    for (const prop of pkgBlock.value.properties) {
      if (prop.key === '' || prop.value.kind !== 'object') continue;
      const entryObj = prop.value;
      const isLink = anyBooleanTrueProp(entryObj, 'link');
      const hasResolved = getAllObjectProps(entryObj, 'resolved').some(
        (p) => p.value.kind === 'string' && p.value.value.length > 0,
      );
      if (isLink && !hasResolved && !anyBooleanTrueProp(entryObj, 'hasInstallScript')) {
        continue;
      }
      const explicitName = getLastStringProp(entryObj, 'name');
      const name = explicitName ?? extractPkgNameFromNodeModulesKey(prop.key);
      const version = getLastStringProp(entryObj, 'version');
      if (!name || !version) continue;
      emitPackagesFromEntryObject(name, version, prop.keyLine, entryObj, out);
    }
  }

  // Support package-lock.json v1 (`dependencies` nested tree when `packages` map is absent)
  if (out.length === 0) {
    const walkV1Deps = (depsObj: Extract<JsonAstNode, { kind: 'object' }>, depth: number): void => {
      if (depth > 64) return;
      for (const prop of depsObj.properties) {
        if (prop.value.kind !== 'object') continue;
        const depNode = prop.value;
        const rawVer = getLastStringProp(depNode, 'version');
        if (rawVer) {
          let name = prop.key;
          let version = rawVer;
          if (rawVer.startsWith('npm:')) {
            const sub = rawVer.slice(4);
            const atIdx = sub.startsWith('@') ? sub.indexOf('@', 1) : sub.indexOf('@');
            if (atIdx > 0) {
              name = sub.slice(0, atIdx);
              version = sub.slice(atIdx + 1);
            }
          } else if (/^(?:file|link|git|http|https|ssh|github|gitlab):/i.test(rawVer)) {
            emitPackagesFromEntryObject(name, rawVer, prop.keyLine, depNode, out);
            out[out.length - 1]!.resolved = out[out.length - 1]!.resolved ?? rawVer;
            for (const nested of getAllObjectProps(depNode, 'dependencies')) {
              if (nested.value.kind === 'object') walkV1Deps(nested.value, depth + 1);
            }
            continue;
          }
          emitPackagesFromEntryObject(name, version, prop.keyLine, depNode, out);
        }
        for (const nested of getAllObjectProps(depNode, 'dependencies')) {
          if (nested.value.kind === 'object') walkV1Deps(nested.value, depth + 1);
        }
      }
    };

    for (const depBlock of getAllObjectProps(root, 'dependencies')) {
      if (depBlock.value.kind === 'object') {
        walkV1Deps(depBlock.value, 1);
      }
    }
  }

  return out;
}

export function parseBunLock(raw: string): LockedPackage[] {
  const cleaned = stripJsonc(raw);
  const root = parseJsonAstPreservingDuplicates(cleaned);
  if (root.kind !== 'object') return [];

  const trusted = new Set<string>();
  for (const tdProp of getAllObjectProps(root, 'trustedDependencies')) {
    if (tdProp.value.kind === 'array') {
      for (const item of tdProp.value.items) {
        if (item.kind === 'string') trusted.add(item.value);
      }
    }
  }

  const out: LockedPackage[] = [];
  for (const pkgBlock of getAllObjectProps(root, 'packages')) {
    if (pkgBlock.value.kind !== 'object') continue;
    for (const prop of pkgBlock.value.properties) {
      if (prop.key === '' || prop.value.kind !== 'array') continue;
      const tuple = prop.value.items;
      const idNode = tuple[0];
      if (!idNode || idNode.kind !== 'string') continue;

      const idStr = idNode.value;
      const npmAliasIdx = idStr.indexOf('@npm:');
      const normalizedId = npmAliasIdx > 0 ? idStr.slice(npmAliasIdx + 5) : idStr;
      const atIdx = normalizedId.startsWith('@') ? normalizedId.indexOf('@', 1) : normalizedId.indexOf('@');
      if (atIdx <= 0) continue;

      const name = normalizedId.slice(0, atIdx);
      const version = normalizedId.slice(atIdx + 1);
      if (
        version.startsWith('workspace:') ||
        version.startsWith('link:') ||
        version.startsWith('portal:')
      ) {
        continue;
      }

      const resolvedNode = tuple[1];
      const metaNode = tuple[2];
      const integrityNode = tuple[3];

      let resolved =
        resolvedNode && resolvedNode.kind === 'string' && resolvedNode.value ? resolvedNode.value : undefined;
      if (!resolved && /^(?:https?:|git\+|git:|ssh:|file:|github:|gitlab:|ftp:)/i.test(version)) {
        resolved = version;
      }
      const integrity =
        integrityNode && integrityNode.kind === 'string' && integrityNode.value ? integrityNode.value : undefined;

      let hasMetaLifecycle = false;
      if (metaNode && metaNode.kind === 'object') {
        hasMetaLifecycle =
          anyBooleanTrueProp(metaNode, 'hasInstallScript') ||
          getAllObjectProps(metaNode, 'scripts').some((s) => s.value.kind === 'object');
      }

      out.push({
        name,
        version,
        ...(resolved !== undefined ? { resolved } : {}),
        ...(integrity !== undefined ? { integrity } : {}),
        hasInstallScript: hasMetaLifecycle || trusted.has(name),
        line: prop.keyLine,
      });
    }
  }
  return out;
}

export function parsePnpmLock(raw: string): LockedPackage[] {
  // Zero-dependency state-machine parser for pnpm-lock.yaml v5.4, v6 & v9 `packages:` / `snapshots:` sections
  const lines = raw.split(/\r?\n/);
  const pkgMap = new Map<string, LockedPackage>();
  const localWorkspaceKeys = new Set<string>();

  let section: 'none' | 'packages' | 'snapshots' = 'none';
  let currentKey: string | null = null;

  const parseKeySpec = (spec: string): { name: string; version: string; nonRegistrySpec?: string } | null => {
    // Strip quotes, trailing ':', leading '/', and v6/v9 peer-dep suffixes '(react@18.0.0)'
    let s = spec.trim();
    if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
      s = s.slice(1, -1).trim();
    }
    if (s.startsWith('/')) s = s.slice(1);
    const paren = s.indexOf('(');
    if (paren > 0) s = s.slice(0, paren);
    if (!s) return null;

    const firstSlash = s.indexOf('/');
    const nameEndSlash = s.startsWith('@')
      ? firstSlash > 0
        ? s.indexOf('/', firstSlash + 1)
        : -1
      : firstSlash;
    const verAt = s.startsWith('@') ? s.indexOf('@', 1) : s.indexOf('@');

    let name = '';
    let rawVer = '';
    if (verAt > 0 && (nameEndSlash === -1 || verAt < nameEndSlash)) {
      name = s.slice(0, verAt);
      rawVer = s.slice(verAt + 1);
    } else if (nameEndSlash > 0) {
      name = s.slice(0, nameEndSlash);
      rawVer = s.slice(nameEndSlash + 1);
    } else {
      return null;
    }

    if (!name || !rawVer) return null;
    if (rawVer.startsWith('workspace:') || rawVer.startsWith('link:')) {
      const targetPath = rawVer.slice(rawVer.indexOf(':') + 1);
      if (!targetPath.includes('..')) {
        return null;
      }
      return { name, version: rawVer, nonRegistrySpec: rawVer };
    }
    if (/^(?:file:|https?:|git\+|git:|ssh:|github:|gitlab:)/i.test(rawVer)) {
      return { name, version: rawVer, nonRegistrySpec: rawVer };
    }

    const under = rawVer.indexOf('_');
    const version = under > 0 ? rawVer.slice(0, under) : rawVer;
    return version ? { name, version } : null;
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

    // 2-space indent package header: `  '@scope/pkg@1.2.3':` or `  /@scope/pkg/1.2.3_peer@1.0.0:`
    const hdr = /^  ('[^']+'|"[^"]+"|[^\s][^:]*):\s*(\{\})?$/.exec(line);
    if (hdr) {
      const parsed = parseKeySpec(hdr[1]!);
      if (parsed) {
        const id = `${parsed.name}@${parsed.version}`;
        currentKey = id;
        if (!pkgMap.has(id)) {
          pkgMap.set(id, {
            name: parsed.name,
            version: parsed.version,
            ...(parsed.nonRegistrySpec ? { resolved: parsed.nonRegistrySpec } : {}),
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

    // Detect pnpm local workspace directory resolutions: `resolution: {directory: packages/foo}`
    const dirMatch = /directory:\s*['"]?([^,'"\s}]+)['"]?/.exec(line);
    if (dirMatch) {
      const dirPath = dirMatch[1]!;
      if (dirPath.includes('..') || dirPath.startsWith('/')) {
        entry.resolved = `file:${dirPath}`;
      } else {
        localWorkspaceKeys.add(currentKey);
      }
    }

    const intMatch = /integrity:\s*('[^']+'|"[^"]+"|[^,}\s]+)/.exec(line);
    if (intMatch) {
      entry.integrity = intMatch[1]!.trim().replace(/^['"]|['"]$/g, '');
    }
    const tarMatch = /tarball:\s*('[^']+'|"[^"]+"|[^,\s}]+)/.exec(line);
    if (tarMatch) {
      entry.resolved = tarMatch[1]!.trim().replace(/^['"]|['"]$/g, '');
    }
    if (/requiresBuild:\s*true/.test(line)) {
      entry.hasInstallScript = true;
    }
  }

  for (const wsKey of localWorkspaceKeys) {
    const e = pkgMap.get(wsKey);
    if (e && !e.hasInstallScript) {
      pkgMap.delete(wsKey);
    }
  }

  return Array.from(pkgMap.values());
}

function splitQuoteAwareCommas(rawHdr: string): string[] {
  const parts: string[] = [];
  let cur = '';
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < rawHdr.length; i++) {
    const ch = rawHdr[i]!;
    if (quote) {
      if (ch === '\\' && i + 1 < rawHdr.length) {
        cur += ch + rawHdr[++i]!;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
    } else if (ch === ',') {
      if (cur.trim()) parts.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts.map((s) => s.replace(/^['"]|['"]$/g, '').trim()).filter(Boolean);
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
    const s = desc.trim().replace(/^['"]|['"]$/g, '');
    if (!s || s === '__metadata') return null;
    if (/@(?:workspace|portal):/.test(s)) return null;
    if (/@link:/.test(s) && !s.includes('..')) return null;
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
    if (isBerry && resolved && /@(?:workspace|portal):/.test(resolved)) return;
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
          ...(isBerry ? { isYarnBerry: true } : {}),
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
      currentHeaders = splitQuoteAwareCommas(rawHdr);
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
      const im = /^integrity\s+["']?(.+?)["']?$/.exec(trimmed);
      if (im) integrity = im[1]!.trim();
    }
  }
  flushBlock();

  return Array.from(pkgMap.values());
}

export function parseLockfile(filePath: string, rawContent: string): LockedPackage[] {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('yarn.lock')) {
    return parseYarnLock(rawContent);
  }
  if (lower.endsWith('pnpm-lock.yaml') || lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    return parsePnpmLock(rawContent);
  }
  if (lower.endsWith('bun.lock')) {
    return parseBunLock(rawContent);
  }
  return parseNpmPackageLock(rawContent);
}
