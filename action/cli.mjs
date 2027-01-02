#!/usr/bin/env node

// src/cli.ts
import { realpathSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// node_modules/ci-report-kit/dist/fingerprint.js
var FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function fnv1a64Hex(input) {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}
function computeLineFingerprint(input) {
  const opts = typeof input === "string" ? { lineContent: input } : input;
  const canonicalLine = opts.lineContent.trim().replace(/\s+/g, " ");
  const payload = opts.ruleId ? `${opts.ruleId}\0${canonicalLine}` : canonicalLine;
  const scope = opts.scopeIndex ?? 1;
  return `${fnv1a64Hex(payload)}:${scope}`;
}
function stripFileScheme(raw) {
  let s = raw.trim().replace(/^file:\/\/localhost(?=\/|$)/i, "file://");
  if (s.startsWith("file:///")) {
    s = s.slice("file:///".length);
    if (!/^[A-Za-z]:/.test(s)) {
      s = "/" + s;
    }
  } else if (s.startsWith("file://")) {
    s = s.slice("file://".length);
  }
  return s;
}
function normalizeArtifactUri(rawPath, workspaceRoot) {
  let cleaned = stripFileScheme(rawPath).replace(/\\/g, "/");
  if (workspaceRoot) {
    let root = stripFileScheme(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
    if (root.length > 0 && cleaned.startsWith(root + "/")) {
      cleaned = cleaned.slice(root.length + 1);
    } else if (cleaned === root) {
      cleaned = ".";
    }
  }
  cleaned = cleaned.replace(/^[A-Za-z]:\//, "");
  cleaned = cleaned.replace(/^\/+/, "");
  const parts = cleaned.split("/");
  const resolved = [];
  for (const part of parts) {
    if (!part || part === ".")
      continue;
    if (part === "..") {
      if (resolved.length > 0) {
        resolved.pop();
      }
      continue;
    }
    resolved.push(encodeUriSegment(part));
  }
  return resolved.length > 0 ? resolved.join("/") : "unknown";
}
function encodeUriSegment(segment) {
  let raw = segment;
  try {
    raw = decodeURIComponent(segment);
  } catch {
  }
  return encodeURIComponent(raw).replace(/%3A/gi, ":").replace(/%40/gi, "@");
}

// node_modules/ci-report-kit/dist/xml.js
function stripInvalidXml10Chars(input) {
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 55296 && code <= 56319) {
      const next = i + 1 < input.length ? input.charCodeAt(i + 1) : 0;
      if (next >= 56320 && next <= 57343) {
        out += input[i] + input[i + 1];
        i++;
      }
      continue;
    }
    if (code >= 56320 && code <= 57343) {
      continue;
    }
    if (code === 9 || code === 10 || code === 13 || code >= 32 && code <= 55295 || code >= 57344 && code <= 65533) {
      out += input[i];
    }
  }
  return out;
}
function escapeXmlText(input) {
  const clean = stripInvalidXml10Chars(input);
  return clean.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}
function escapeXmlAttr(input) {
  return escapeXmlText(input).replace(/"/g, "&quot;").replace(/'/g, "&apos;").replace(/\n/g, "&#10;").replace(/\r/g, "&#13;").replace(/\t/g, "&#9;");
}

// node_modules/ci-report-kit/dist/sarif.js
var SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
var SarifBuilder = class {
  opts;
  rulesMap = /* @__PURE__ */ new Map();
  artifactsMap = /* @__PURE__ */ new Map();
  results = [];
  invocations = [];
  constructor(options) {
    if (!options.toolName || options.toolName.trim().length === 0) {
      throw new Error("SarifBuilder requires a non-empty toolName");
    }
    this.opts = options;
  }
  addRule(descriptor) {
    const existing = this.rulesMap.get(descriptor.id);
    if (existing) {
      existing.descriptor = { ...existing.descriptor, ...descriptor };
      return this;
    }
    this.rulesMap.set(descriptor.id, {
      index: this.rulesMap.size,
      descriptor: { ...descriptor }
    });
    return this;
  }
  addArtifact(uri, metadata) {
    const normalized = normalizeArtifactUri(uri, this.opts.workspaceRoot);
    const existing = this.artifactsMap.get(normalized);
    if (existing) {
      if (metadata) {
        existing.artifact = { ...existing.artifact, ...metadata, location: existing.artifact.location };
      }
      return existing.index;
    }
    const index = this.artifactsMap.size;
    this.artifactsMap.set(normalized, {
      index,
      artifact: {
        location: { uri: normalized, uriBaseId: "%SRCROOT%", index },
        ...metadata
      }
    });
    return index;
  }
  addInvocation(invocation) {
    this.invocations.push(invocation);
    return this;
  }
  addFinding(input) {
    let ruleEntry = this.rulesMap.get(input.ruleId);
    if (!ruleEntry) {
      this.addRule({ id: input.ruleId });
      ruleEntry = this.rulesMap.get(input.ruleId);
    }
    const result = {
      ruleId: input.ruleId,
      ruleIndex: ruleEntry.index,
      level: input.level ?? ruleEntry.descriptor.defaultConfiguration?.level ?? "warning",
      message: {
        text: input.message,
        ...input.markdownMessage ? { markdown: input.markdownMessage } : {}
      }
    };
    if (input.kind) {
      result.kind = input.kind;
    }
    if (input.file) {
      const normalizedUri = normalizeArtifactUri(input.file, this.opts.workspaceRoot);
      const artifactIndex = this.addArtifact(normalizedUri);
      const startLine = input.startLine !== void 0 ? Math.max(1, Math.trunc(input.startLine)) : void 0;
      const startColumn = input.startColumn !== void 0 ? Math.max(1, Math.trunc(input.startColumn)) : void 0;
      const endLine = input.endLine !== void 0 && startLine !== void 0 ? Math.max(startLine, Math.trunc(input.endLine)) : void 0;
      const endColumn = input.endColumn !== void 0 ? Math.max(endLine !== void 0 && startLine !== void 0 && endLine === startLine && startColumn !== void 0 ? startColumn : 1, Math.trunc(input.endColumn)) : void 0;
      result.locations = [
        {
          physicalLocation: {
            artifactLocation: {
              uri: normalizedUri,
              uriBaseId: "%SRCROOT%",
              index: artifactIndex
            },
            ...startLine !== void 0 ? {
              region: {
                startLine,
                ...startColumn !== void 0 ? { startColumn } : {},
                ...endLine !== void 0 ? { endLine } : {},
                ...endColumn !== void 0 ? { endColumn } : {},
                ...input.snippet !== void 0 ? { snippet: { text: input.snippet } } : {}
              }
            } : {}
          }
        }
      ];
    }
    const lineSource = input.lineContentForFingerprint ?? input.snippet;
    const partialFingerprints = {
      ...input.partialFingerprints ?? {}
    };
    if (!partialFingerprints["primaryLocationLineHash"] && lineSource !== void 0) {
      partialFingerprints["primaryLocationLineHash"] = computeLineFingerprint({
        lineContent: lineSource,
        ruleId: input.ruleId
      });
    }
    if (Object.keys(partialFingerprints).length > 0) {
      result.partialFingerprints = partialFingerprints;
    }
    if (input.fixes && input.fixes.length > 0) {
      result.fixes = input.fixes;
    }
    if (input.suppressions && input.suppressions.length > 0) {
      result.suppressions = input.suppressions;
    }
    if (input.properties && Object.keys(input.properties).length > 0) {
      result.properties = input.properties;
    }
    this.results.push(result);
    return this;
  }
  buildRun() {
    const rules = Array.from(this.rulesMap.values()).sort((a, b) => a.index - b.index).map((r) => r.descriptor);
    const artifacts = Array.from(this.artifactsMap.values()).sort((a, b) => a.index - b.index).map((a) => a.artifact);
    const run = {
      tool: {
        driver: {
          name: this.opts.toolName,
          ...this.opts.toolVersion ? {
            version: this.opts.toolVersion,
            .../^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(this.opts.toolVersion) ? { semanticVersion: this.opts.toolVersion } : {}
          } : {},
          ...this.opts.informationUri ? { informationUri: this.opts.informationUri } : {},
          ...this.opts.organization ? { organization: this.opts.organization } : {},
          ...rules.length > 0 ? { rules } : {}
        }
      },
      results: this.results.map((r) => structuredClone(r)),
      columnKind: "utf16CodeUnits"
    };
    if (artifacts.length > 0) {
      run.artifacts = artifacts;
      run.originalUriBaseIds = {
        "%SRCROOT%": {
          description: { text: "Repository root directory" }
        }
      };
    }
    if (this.invocations.length > 0) {
      run.invocations = this.invocations.map((inv) => structuredClone(inv));
    }
    if (this.opts.automationId) {
      run.automationDetails = { id: this.opts.automationId };
    }
    return run;
  }
  build() {
    return {
      $schema: SARIF_SCHEMA_URL,
      version: "2.1.0",
      runs: [this.buildRun()]
    };
  }
};
function resolveEffectiveResultLevel(res, run, rulesById) {
  if (res.level !== void 0)
    return res.level;
  const indexedRule = res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex] : void 0;
  const rule = indexedRule ?? (res.ruleId ? rulesById ? rulesById.get(res.ruleId) : run.tool.driver.rules?.find((r) => r.id === res.ruleId) : void 0);
  return rule?.defaultConfiguration?.level ?? "warning";
}

// node_modules/ci-report-kit/dist/junit.js
var JUnitBuilder = class {
  name;
  suites = [];
  constructor(name) {
    this.name = name;
  }
  addSuite(input) {
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let computedTime = 0;
    for (const tc of input.testcases) {
      if (tc.failures && tc.failures.length > 0)
        failures++;
      if (tc.errors && tc.errors.length > 0)
        errors++;
      if (tc.skipped)
        skipped++;
      if (typeof tc.time === "number" && Number.isFinite(tc.time)) {
        computedTime += tc.time;
      }
    }
    this.suites.push({
      name: input.name,
      tests: input.testcases.length,
      failures,
      errors,
      skipped,
      time: input.time ?? Number(computedTime.toFixed(6)),
      ...input.timestamp ? { timestamp: input.timestamp } : {},
      ...input.hostname ? { hostname: input.hostname } : {},
      ...input.file ? { file: input.file } : {},
      ...input.properties ? { properties: input.properties } : {},
      testcases: input.testcases.map((tc) => structuredClone(tc)),
      ...input.systemOut !== void 0 ? { systemOut: input.systemOut } : {},
      ...input.systemErr !== void 0 ? { systemErr: input.systemErr } : {}
    });
    return this;
  }
  build() {
    let tests = 0;
    let failures = 0;
    let errors = 0;
    let skipped = 0;
    let time = 0;
    for (const s of this.suites) {
      tests += s.tests;
      failures += s.failures;
      errors += s.errors;
      skipped += s.skipped;
      time += s.time ?? 0;
    }
    return {
      ...this.name ? { name: this.name } : {},
      tests,
      failures,
      errors,
      skipped,
      time: Number(time.toFixed(6)),
      suites: this.suites.map((s) => structuredClone(s))
    };
  }
  toXml() {
    return serializeJUnit(this.build());
  }
};
function serializeJUnit(report) {
  const lines = ['<?xml version="1.0" encoding="UTF-8"?>'];
  const rootAttrs = [];
  if (report.name)
    rootAttrs.push(`name="${escapeXmlAttr(report.name)}"`);
  rootAttrs.push(`tests="${report.tests}"`);
  rootAttrs.push(`failures="${report.failures}"`);
  rootAttrs.push(`errors="${report.errors}"`);
  rootAttrs.push(`skipped="${report.skipped}"`);
  if (report.time !== void 0)
    rootAttrs.push(`time="${formatSeconds(report.time)}"`);
  lines.push(`<testsuites ${rootAttrs.join(" ")}>`);
  for (const suite of report.suites) {
    const suiteAttrs = [
      `name="${escapeXmlAttr(suite.name)}"`,
      `tests="${suite.tests}"`,
      `failures="${suite.failures}"`,
      `errors="${suite.errors}"`,
      `skipped="${suite.skipped}"`
    ];
    if (suite.time !== void 0)
      suiteAttrs.push(`time="${formatSeconds(suite.time)}"`);
    if (suite.timestamp)
      suiteAttrs.push(`timestamp="${escapeXmlAttr(suite.timestamp)}"`);
    if (suite.hostname)
      suiteAttrs.push(`hostname="${escapeXmlAttr(suite.hostname)}"`);
    if (suite.file)
      suiteAttrs.push(`file="${escapeXmlAttr(suite.file)}"`);
    lines.push(`  <testsuite ${suiteAttrs.join(" ")}>`);
    if (suite.properties && suite.properties.length > 0) {
      lines.push("    <properties>");
      for (const prop of suite.properties) {
        lines.push(`      <property name="${escapeXmlAttr(prop.name)}" value="${escapeXmlAttr(prop.value)}"/>`);
      }
      lines.push("    </properties>");
    }
    for (const tc of suite.testcases) {
      const tcAttrs = [`name="${escapeXmlAttr(tc.name)}"`];
      if (tc.classname)
        tcAttrs.push(`classname="${escapeXmlAttr(tc.classname)}"`);
      if (tc.time !== void 0)
        tcAttrs.push(`time="${formatSeconds(tc.time)}"`);
      if (tc.file)
        tcAttrs.push(`file="${escapeXmlAttr(tc.file)}"`);
      if (tc.line !== void 0)
        tcAttrs.push(`line="${tc.line}"`);
      if (tc.assertions !== void 0)
        tcAttrs.push(`assertions="${tc.assertions}"`);
      const hasChildren = Boolean(tc.skipped) || tc.failures !== void 0 && tc.failures.length > 0 || tc.errors !== void 0 && tc.errors.length > 0 || tc.systemOut !== void 0 || tc.systemErr !== void 0;
      if (!hasChildren) {
        lines.push(`    <testcase ${tcAttrs.join(" ")}/>`);
        continue;
      }
      lines.push(`    <testcase ${tcAttrs.join(" ")}>`);
      if (tc.skipped) {
        if (typeof tc.skipped === "object" && tc.skipped.message) {
          lines.push(`      <skipped message="${escapeXmlAttr(tc.skipped.message)}"/>`);
        } else {
          lines.push("      <skipped/>");
        }
      }
      for (const fail of tc.failures ?? []) {
        lines.push(renderFailureTag("failure", fail));
      }
      for (const err of tc.errors ?? []) {
        lines.push(renderFailureTag("error", err));
      }
      if (tc.systemOut !== void 0) {
        lines.push(`      <system-out>${escapeXmlText(tc.systemOut)}</system-out>`);
      }
      if (tc.systemErr !== void 0) {
        lines.push(`      <system-err>${escapeXmlText(tc.systemErr)}</system-err>`);
      }
      lines.push("    </testcase>");
    }
    if (suite.systemOut !== void 0) {
      lines.push(`    <system-out>${escapeXmlText(suite.systemOut)}</system-out>`);
    }
    if (suite.systemErr !== void 0) {
      lines.push(`    <system-err>${escapeXmlText(suite.systemErr)}</system-err>`);
    }
    lines.push("  </testsuite>");
  }
  lines.push("</testsuites>");
  return lines.join("\n") + "\n";
}
function renderFailureTag(tag, item) {
  const attrs = [`message="${escapeXmlAttr(item.message)}"`];
  if (item.type)
    attrs.push(`type="${escapeXmlAttr(item.type)}"`);
  if (item.details !== void 0 && item.details.length > 0) {
    return `      <${tag} ${attrs.join(" ")}>${escapeXmlText(item.details)}</${tag}>`;
  }
  return `      <${tag} ${attrs.join(" ")}/>`;
}
function formatSeconds(sec) {
  if (!Number.isFinite(sec) || sec < 0)
    return "0";
  return Number(sec.toFixed(6)).toString();
}

// node_modules/ci-report-kit/dist/convert.js
var LEVEL_RANK = {
  error: 3,
  warning: 2,
  note: 1,
  none: 0
};
var VALID_FAIL_ON_LEVELS = /* @__PURE__ */ new Set(["error", "warning", "note"]);
function sarifToJUnit(log, options) {
  const failOn = options?.failOnLevel ?? "warning";
  if (!VALID_FAIL_ON_LEVELS.has(failOn)) {
    throw new RangeError(`Invalid failOnLevel "${String(failOn)}"; expected "error", "warning", or "note"`);
  }
  const thresholdRank = LEVEL_RANK[failOn];
  const includePassing = options?.includePassingRules ?? true;
  const builder = new JUnitBuilder("SARIF Static Analysis");
  for (const run of log.runs) {
    const toolName = run.tool.driver.name;
    const rulesById = new Map((run.tool.driver.rules ?? []).map((r) => [r.id, r]));
    const cases = [];
    const triggeredRules = /* @__PURE__ */ new Set();
    for (const res of run.results) {
      const effectiveRuleId = res.ruleId ?? (res.ruleIndex !== void 0 ? run.tool.driver.rules?.[res.ruleIndex]?.id : void 0) ?? "unknown-rule";
      triggeredRules.add(effectiveRuleId);
      const loc = res.locations?.[0]?.physicalLocation;
      const uri = loc?.artifactLocation?.uri;
      const line = loc?.region?.startLine;
      const col = loc?.region?.startColumn;
      const locLabel = uri ? `${uri}${line ? `:${line}` : ""}${col ? `:${col}` : ""}` : "global";
      const level = resolveEffectiveResultLevel(res, run, rulesById);
      const isSuppressed = Boolean(res.suppressions && res.suppressions.length > 0);
      if (isSuppressed) {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          skipped: { message: "Suppressed finding" }
        });
        continue;
      }
      const shouldFail = LEVEL_RANK[level] >= thresholdRank && res.kind !== "pass" && res.kind !== "notApplicable";
      if (shouldFail) {
        const detailsLines = [
          `Rule: ${effectiveRuleId}`,
          `Severity: ${level}`,
          `Location: ${locLabel}`,
          `Message: ${res.message?.text ?? res.message?.id ?? ""}`
        ];
        if (loc?.region?.snippet?.text) {
          detailsLines.push(`Snippet: ${loc.region.snippet.text}`);
        }
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {},
          failures: [
            {
              message: res.message?.text ?? res.message?.id ?? "",
              type: `${level}:${effectiveRuleId}`,
              details: detailsLines.join("\n")
            }
          ]
        });
      } else {
        cases.push({
          name: `[${effectiveRuleId}] ${locLabel}`,
          classname: `${toolName}.${effectiveRuleId}`,
          ...uri ? { file: uri } : {},
          ...line !== void 0 ? { line } : {}
        });
      }
    }
    if (includePassing) {
      for (const rule of run.tool.driver.rules ?? []) {
        if (!triggeredRules.has(rule.id)) {
          cases.push({
            name: `[${rule.id}] 0 findings`,
            classname: `${toolName}.${rule.id}`
          });
        }
      }
    }
    builder.addSuite({
      name: toolName,
      testcases: cases
    });
  }
  return builder.build();
}

// src/parsers.ts
function stripJsonc(raw) {
  const cleanedRaw = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  let out = "";
  let inStr = false;
  let escaped = false;
  for (let i = 0; i < cleanedRaw.length; i++) {
    const ch = cleanedRaw[i];
    const next = cleanedRaw[i + 1];
    if (inStr) {
      out += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
    } else if (ch === "/" && next === "/") {
      while (i < cleanedRaw.length && cleanedRaw[i] !== "\n") i++;
      if (i < cleanedRaw.length) out += "\n";
    } else if (ch === "/" && next === "*") {
      i += 2;
      let closed = false;
      while (i < cleanedRaw.length) {
        if (cleanedRaw[i] === "*" && cleanedRaw[i + 1] === "/") {
          i++;
          closed = true;
          break;
        }
        if (cleanedRaw[i] === "\n") out += "\n";
        i++;
      }
      if (!closed) {
        throw new SyntaxError("Unterminated block comment in JSONC lockfile");
      }
    } else {
      out += ch;
    }
  }
  if (inStr) {
    throw new SyntaxError("Unterminated string literal in JSONC lockfile");
  }
  let cleaned = "";
  inStr = false;
  escaped = false;
  for (let i = 0; i < out.length; i++) {
    const ch = out[i];
    if (inStr) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inStr = false;
      }
      continue;
    }
    if (ch === '"') {
      inStr = true;
      cleaned += ch;
    } else if (ch === ",") {
      let j = i + 1;
      while (j < out.length && (out[j] === " " || out[j] === "	" || out[j] === "\r" || out[j] === "\n")) {
        j++;
      }
      if (out[j] === "}" || out[j] === "]") {
        continue;
      }
      cleaned += ch;
    } else {
      cleaned += ch;
    }
  }
  return cleaned;
}
function parseJsonAstPreservingDuplicates(rawInput) {
  const raw = rawInput.startsWith("\uFEFF") ? rawInput.slice(1) : rawInput;
  JSON.parse(raw);
  let pos = 0;
  let line = 1;
  const skipWs = () => {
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
  const readString = () => {
    const startLine = line;
    const start = pos;
    pos++;
    while (pos < raw.length) {
      const ch = raw[pos];
      if (ch === "\\") {
        pos += 2;
        continue;
      }
      if (ch === '"') {
        pos++;
        return { value: JSON.parse(raw.slice(start, pos)), line: startLine };
      }
      pos++;
    }
    throw new SyntaxError("Unexpected end of JSON string");
  };
  const readValue = (depth) => {
    if (depth > 128) {
      throw new RangeError("Lockfile JSON exceeds maximum nesting depth (128)");
    }
    skipWs();
    const startLine = line;
    const ch = raw[pos];
    if (ch === "{") {
      pos++;
      skipWs();
      const properties = [];
      if (raw[pos] === "}") {
        pos++;
        return { kind: "object", line: startLine, properties };
      }
      while (pos < raw.length) {
        skipWs();
        const k = readString();
        skipWs();
        pos++;
        const val = readValue(depth + 1);
        properties.push({ key: k.value, keyLine: k.line, value: val });
        skipWs();
        if (raw[pos] === ",") {
          pos++;
          continue;
        }
        if (raw[pos] === "}") {
          pos++;
          break;
        }
      }
      return { kind: "object", line: startLine, properties };
    }
    if (ch === "[") {
      pos++;
      skipWs();
      const items = [];
      if (raw[pos] === "]") {
        pos++;
        return { kind: "array", line: startLine, items };
      }
      while (pos < raw.length) {
        items.push(readValue(depth + 1));
        skipWs();
        if (raw[pos] === ",") {
          pos++;
          continue;
        }
        if (raw[pos] === "]") {
          pos++;
          break;
        }
      }
      return { kind: "array", line: startLine, items };
    }
    if (ch === '"') {
      const s = readString();
      return { kind: "string", line: s.line, value: s.value };
    }
    if (raw.startsWith("true", pos)) {
      pos += 4;
      return { kind: "boolean", line: startLine, value: true };
    }
    if (raw.startsWith("false", pos)) {
      pos += 5;
      return { kind: "boolean", line: startLine, value: false };
    }
    if (raw.startsWith("null", pos)) {
      pos += 4;
      return { kind: "null", line: startLine, value: null };
    }
    const numStart = pos;
    while (pos < raw.length && !/[\s,\}\]]/.test(raw[pos])) pos++;
    return { kind: "number", line: startLine, value: Number(raw.slice(numStart, pos)) };
  };
  return readValue(1);
}
function getAllObjectProps(obj, propName) {
  return obj.properties.filter((p) => p.key === propName);
}
function getLastStringProp(obj, propName) {
  const matches = getAllObjectProps(obj, propName);
  for (let i = matches.length - 1; i >= 0; i--) {
    const v = matches[i].value;
    if (v.kind === "string") return v.value;
  }
  return void 0;
}
function anyBooleanTrueProp(obj, propName) {
  return getAllObjectProps(obj, propName).some((p) => p.value.kind === "boolean" && p.value.value === true);
}
function extractPkgNameFromNodeModulesKey(pathKey) {
  const norm = pathKey.replace(/\\/g, "/");
  const idx = norm.lastIndexOf("node_modules/");
  if (idx === -1) return null;
  const tail = norm.slice(idx + "node_modules/".length).trim();
  return tail || null;
}
function emitPackagesFromEntryObject(name, version, entryLine, entryObj, out) {
  const hasInstallScript = anyBooleanTrueProp(entryObj, "hasInstallScript");
  const inBundle = anyBooleanTrueProp(entryObj, "inBundle") || anyBooleanTrueProp(entryObj, "bundled");
  const resolvedProps = getAllObjectProps(entryObj, "resolved").filter((p) => p.value.kind === "string");
  const integrityProps = getAllObjectProps(entryObj, "integrity").filter((p) => p.value.kind === "string");
  const count = Math.max(1, resolvedProps.length, integrityProps.length);
  for (let idx = 0; idx < count; idx++) {
    const resItem = resolvedProps[idx] ?? resolvedProps[resolvedProps.length - 1];
    const intItem = integrityProps[idx] ?? integrityProps[integrityProps.length - 1];
    const resolvedVal = resItem && resItem.value.kind === "string" && resItem.value.value ? resItem.value.value : void 0;
    const integrityVal = intItem && intItem.value.kind === "string" && intItem.value.value ? intItem.value.value : void 0;
    const line = resItem?.keyLine ?? intItem?.keyLine ?? entryLine;
    out.push({
      name,
      version,
      ...resolvedVal !== void 0 ? { resolved: resolvedVal } : {},
      ...integrityVal !== void 0 ? { integrity: integrityVal } : {},
      hasInstallScript,
      ...inBundle ? { inBundle: true } : {},
      line
    });
  }
}
function parseNpmPackageLock(raw) {
  const root = parseJsonAstPreservingDuplicates(raw);
  if (root.kind !== "object") return [];
  const out = [];
  const packagesBlocks = getAllObjectProps(root, "packages");
  for (const pkgBlock of packagesBlocks) {
    if (pkgBlock.value.kind !== "object") continue;
    for (const prop of pkgBlock.value.properties) {
      if (prop.key === "" || prop.value.kind !== "object") continue;
      const entryObj = prop.value;
      const isLink = anyBooleanTrueProp(entryObj, "link");
      const hasResolved = getAllObjectProps(entryObj, "resolved").some(
        (p) => p.value.kind === "string" && p.value.value.length > 0
      );
      if (isLink && !hasResolved && !anyBooleanTrueProp(entryObj, "hasInstallScript")) {
        continue;
      }
      const explicitName = getLastStringProp(entryObj, "name");
      const name = explicitName ?? extractPkgNameFromNodeModulesKey(prop.key);
      const version = getLastStringProp(entryObj, "version");
      if (!name || !version) continue;
      emitPackagesFromEntryObject(name, version, prop.keyLine, entryObj, out);
    }
  }
  if (out.length === 0) {
    const walkV1Deps = (depsObj, depth) => {
      if (depth > 64) return;
      for (const prop of depsObj.properties) {
        if (prop.value.kind !== "object") continue;
        const depNode = prop.value;
        const rawVer = getLastStringProp(depNode, "version");
        if (rawVer) {
          let name = prop.key;
          let version = rawVer;
          if (rawVer.startsWith("npm:")) {
            const sub = rawVer.slice(4);
            const atIdx = sub.startsWith("@") ? sub.indexOf("@", 1) : sub.indexOf("@");
            if (atIdx > 0) {
              name = sub.slice(0, atIdx);
              version = sub.slice(atIdx + 1);
            }
          } else if (/^(?:file|link|git|http|https|ssh|github|gitlab):/i.test(rawVer)) {
            emitPackagesFromEntryObject(name, rawVer, prop.keyLine, depNode, out);
            out[out.length - 1].resolved = out[out.length - 1].resolved ?? rawVer;
            for (const nested of getAllObjectProps(depNode, "dependencies")) {
              if (nested.value.kind === "object") walkV1Deps(nested.value, depth + 1);
            }
            continue;
          }
          emitPackagesFromEntryObject(name, version, prop.keyLine, depNode, out);
        }
        for (const nested of getAllObjectProps(depNode, "dependencies")) {
          if (nested.value.kind === "object") walkV1Deps(nested.value, depth + 1);
        }
      }
    };
    for (const depBlock of getAllObjectProps(root, "dependencies")) {
      if (depBlock.value.kind === "object") {
        walkV1Deps(depBlock.value, 1);
      }
    }
  }
  return out;
}
function parseBunLock(raw) {
  const cleaned = stripJsonc(raw);
  const root = parseJsonAstPreservingDuplicates(cleaned);
  if (root.kind !== "object") return [];
  const trusted = /* @__PURE__ */ new Set();
  for (const tdProp of getAllObjectProps(root, "trustedDependencies")) {
    if (tdProp.value.kind === "array") {
      for (const item of tdProp.value.items) {
        if (item.kind === "string") trusted.add(item.value);
      }
    }
  }
  const out = [];
  for (const pkgBlock of getAllObjectProps(root, "packages")) {
    if (pkgBlock.value.kind !== "object") continue;
    for (const prop of pkgBlock.value.properties) {
      if (prop.key === "" || prop.value.kind !== "array") continue;
      const tuple = prop.value.items;
      const idNode = tuple[0];
      if (!idNode || idNode.kind !== "string") continue;
      const idStr = idNode.value;
      const npmAliasIdx = idStr.indexOf("@npm:");
      const normalizedId = npmAliasIdx > 0 ? idStr.slice(npmAliasIdx + 5) : idStr;
      const atIdx = normalizedId.startsWith("@") ? normalizedId.indexOf("@", 1) : normalizedId.indexOf("@");
      if (atIdx <= 0) continue;
      const name = normalizedId.slice(0, atIdx);
      const version = normalizedId.slice(atIdx + 1);
      if (version.startsWith("workspace:") || version.startsWith("link:") || version.startsWith("portal:")) {
        continue;
      }
      const resolvedNode = tuple[1];
      const metaNode = tuple[2];
      const integrityNode = tuple[3];
      let resolved = resolvedNode && resolvedNode.kind === "string" && resolvedNode.value ? resolvedNode.value : void 0;
      if (!resolved && /^(?:https?:|git\+|git:|ssh:|file:|github:|gitlab:|ftp:)/i.test(version)) {
        resolved = version;
      }
      const integrity = integrityNode && integrityNode.kind === "string" && integrityNode.value ? integrityNode.value : void 0;
      let hasMetaLifecycle = false;
      if (metaNode && metaNode.kind === "object") {
        hasMetaLifecycle = anyBooleanTrueProp(metaNode, "hasInstallScript") || getAllObjectProps(metaNode, "scripts").some((s) => s.value.kind === "object");
      }
      out.push({
        name,
        version,
        ...resolved !== void 0 ? { resolved } : {},
        ...integrity !== void 0 ? { integrity } : {},
        hasInstallScript: hasMetaLifecycle || trusted.has(name),
        line: prop.keyLine
      });
    }
  }
  return out;
}
function parsePnpmLock(raw) {
  const lines = raw.split(/\r?\n/);
  const pkgMap = /* @__PURE__ */ new Map();
  const localWorkspaceKeys = /* @__PURE__ */ new Set();
  let section = "none";
  let currentKey = null;
  const parseKeySpec = (spec) => {
    let s = spec.trim();
    if (s.startsWith("'") && s.endsWith("'") || s.startsWith('"') && s.endsWith('"')) {
      s = s.slice(1, -1).trim();
    }
    if (s.startsWith("/")) s = s.slice(1);
    const paren = s.indexOf("(");
    if (paren > 0) s = s.slice(0, paren);
    if (!s) return null;
    const firstSlash = s.indexOf("/");
    const nameEndSlash = s.startsWith("@") ? firstSlash > 0 ? s.indexOf("/", firstSlash + 1) : -1 : firstSlash;
    const verAt = s.startsWith("@") ? s.indexOf("@", 1) : s.indexOf("@");
    let name = "";
    let rawVer = "";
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
    if (rawVer.startsWith("workspace:") || rawVer.startsWith("link:")) {
      const targetPath = rawVer.slice(rawVer.indexOf(":") + 1);
      if (!targetPath.includes("..")) {
        return null;
      }
      return { name, version: rawVer, nonRegistrySpec: rawVer };
    }
    if (/^(?:file:|https?:|git\+|git:|ssh:|github:|gitlab:)/i.test(rawVer)) {
      return { name, version: rawVer, nonRegistrySpec: rawVer };
    }
    const under = rawVer.indexOf("_");
    const version = under > 0 ? rawVer.slice(0, under) : rawVer;
    return version ? { name, version } : null;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^[a-zA-Z]/.test(line)) {
      if (line.startsWith("packages:")) section = "packages";
      else if (line.startsWith("snapshots:")) section = "snapshots";
      else section = "none";
      currentKey = null;
      continue;
    }
    if (section === "none") continue;
    const hdr = /^  ('[^']+'|"[^"]+"|[^\s][^:]*):\s*(\{\})?$/.exec(line);
    if (hdr) {
      const parsed = parseKeySpec(hdr[1]);
      if (parsed) {
        const id = `${parsed.name}@${parsed.version}`;
        currentKey = id;
        if (!pkgMap.has(id)) {
          pkgMap.set(id, {
            name: parsed.name,
            version: parsed.version,
            ...parsed.nonRegistrySpec ? { resolved: parsed.nonRegistrySpec } : {},
            hasInstallScript: false,
            line: i + 1
          });
        }
      } else {
        currentKey = null;
      }
      continue;
    }
    if (!currentKey) continue;
    const entry = pkgMap.get(currentKey);
    const dirMatch = /directory:\s*['"]?([^,'"\s}]+)['"]?/.exec(line);
    if (dirMatch) {
      const dirPath = dirMatch[1];
      if (dirPath.includes("..") || dirPath.startsWith("/")) {
        entry.resolved = `file:${dirPath}`;
      } else {
        localWorkspaceKeys.add(currentKey);
      }
    }
    const intMatch = /integrity:\s*('[^']+'|"[^"]+"|[^,}\s]+)/.exec(line);
    if (intMatch) {
      entry.integrity = intMatch[1].trim().replace(/^['"]|['"]$/g, "");
    }
    const tarMatch = /tarball:\s*('[^']+'|"[^"]+"|[^,\s}]+)/.exec(line);
    if (tarMatch) {
      entry.resolved = tarMatch[1].trim().replace(/^['"]|['"]$/g, "");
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
function splitQuoteAwareCommas(rawHdr) {
  const parts = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < rawHdr.length; i++) {
    const ch = rawHdr[i];
    if (quote) {
      if (ch === "\\" && i + 1 < rawHdr.length) {
        cur += ch + rawHdr[++i];
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      cur += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
    } else if (ch === ",") {
      if (cur.trim()) parts.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts.map((s) => s.replace(/^['"]|['"]$/g, "").trim()).filter(Boolean);
}
function parseYarnLock(raw) {
  const lines = raw.split(/\r?\n/);
  const isBerry = lines.some((l) => /^__metadata:/.test(l.trim()));
  const pkgMap = /* @__PURE__ */ new Map();
  let currentHeaders = [];
  let headerLine = 1;
  let version = "";
  let resolved = "";
  let integrity = "";
  const extractNameFromDescriptor = (desc) => {
    const s = desc.trim().replace(/^['"]|['"]$/g, "");
    if (!s || s === "__metadata") return null;
    if (/@(?:workspace|portal):/.test(s)) return null;
    if (/@link:/.test(s) && !s.includes("..")) return null;
    const atIdx = s.startsWith("@") ? s.indexOf("@", 1) : s.indexOf("@");
    if (atIdx <= 0) return null;
    const rangePart = s.slice(atIdx + 1);
    if (rangePart.startsWith("npm:")) {
      const sub = rangePart.slice(4);
      const subAt = sub.startsWith("@") ? sub.indexOf("@", 1) : sub.indexOf("@");
      if (subAt > 0) return sub.slice(0, subAt);
    }
    return s.slice(0, atIdx);
  };
  const flushBlock = () => {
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
          ...resolved ? { resolved } : {},
          ...integrity ? { integrity } : {},
          hasInstallScript: false,
          ...isBerry ? { isYarnBerry: true } : {},
          line: headerLine
        });
      }
    }
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (!line.startsWith(" ") && !line.startsWith("	") && trimmed.endsWith(":")) {
      flushBlock();
      const rawHdr = trimmed.slice(0, -1);
      currentHeaders = splitQuoteAwareCommas(rawHdr);
      headerLine = i + 1;
      version = "";
      resolved = "";
      integrity = "";
      continue;
    }
    if (currentHeaders.length === 0) continue;
    if (isBerry) {
      const vm = /^version:\s*["']?([^"']+)["']?$/.exec(trimmed);
      if (vm) version = vm[1].trim();
      const rm = /^resolution:\s*["']?([^"']+)["']?$/.exec(trimmed);
      if (rm) resolved = rm[1].trim();
      const cm = /^checksum:\s*["']?([^"']+)["']?$/.exec(trimmed);
      if (cm) integrity = cm[1].trim();
    } else {
      const vm = /^version\s+["']([^"']+)["']$/.exec(trimmed);
      if (vm) version = vm[1].trim();
      const rm = /^resolved\s+["']([^"']+)["']$/.exec(trimmed);
      if (rm) resolved = rm[1].trim();
      const im = /^integrity\s+["']?(.+?)["']?$/.exec(trimmed);
      if (im) integrity = im[1].trim();
    }
  }
  flushBlock();
  return Array.from(pkgMap.values());
}
function parseLockfile(filePath, rawContent) {
  const lower = filePath.toLowerCase();
  if (lower.endsWith("yarn.lock")) {
    return parseYarnLock(rawContent);
  }
  if (lower.endsWith("pnpm-lock.yaml") || lower.endsWith(".yaml") || lower.endsWith(".yml")) {
    return parsePnpmLock(rawContent);
  }
  if (lower.endsWith("bun.lock")) {
    return parseBunLock(rawContent);
  }
  return parseNpmPackageLock(rawContent);
}

// src/auditor.ts
var LOCKGUARD_VERSION = "0.1.1";
var HIGH_VALUE_TARGETS = [
  "axios",
  "chalk",
  "commander",
  "debug",
  "dotenv",
  "eslint",
  "express",
  "fastify",
  "lodash",
  "moment",
  "next",
  "openai",
  "playwright",
  "prettier",
  "react",
  "react-dom",
  "rxjs",
  "semver",
  "typescript",
  "undici",
  "vite",
  "vitest",
  "webpack",
  "zod"
];
function validateLockguardAllowlist(raw) {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("Invalid LockGuard allowlist: expected a JSON object");
  }
  const rec = raw;
  for (const field of ["allowInstallScripts", "allowFreshPackages", "allowedRegistries"]) {
    if (rec[field] !== void 0) {
      if (!Array.isArray(rec[field]) || !rec[field].every((x) => typeof x === "string")) {
        throw new Error(`Invalid LockGuard allowlist field "${field}": expected an array of strings`);
      }
    }
  }
  return rec;
}
function damerauLevenshtein(a, b) {
  const al = a.length;
  const bl = b.length;
  if (Math.abs(al - bl) > 2) return 99;
  const dp = Array.from({ length: al + 1 }, () => Array(bl + 1).fill(0));
  for (let i = 0; i <= al; i++) dp[i][0] = i;
  for (let j = 0; j <= bl; j++) dp[0][j] = j;
  for (let i = 1; i <= al; i++) {
    for (let j = 1; j <= bl; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        (dp[i - 1]?.[j] ?? 99) + 1,
        (dp[i]?.[j - 1] ?? 99) + 1,
        (dp[i - 1]?.[j - 1] ?? 99) + cost
      );
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        val = Math.min(val, (dp[i - 2]?.[j - 2] ?? 99) + 1);
      }
      dp[i][j] = val;
    }
  }
  return dp[al][bl];
}
function isAllowedRegistryUrl(resolvedUrl, allowedPrefixes) {
  let target;
  try {
    target = new URL(resolvedUrl.trim());
  } catch {
    return false;
  }
  if (target.protocol !== "https:") {
    return false;
  }
  if (target.username !== "" || target.password !== "") {
    return false;
  }
  for (const rawPrefix of allowedPrefixes) {
    try {
      const allowed = new URL(rawPrefix.trim());
      if (allowed.protocol !== "https:") continue;
      if (target.protocol !== allowed.protocol || target.host !== allowed.host) {
        continue;
      }
      const normAllowedPath = allowed.pathname.endsWith("/") ? allowed.pathname : `${allowed.pathname}/`;
      if (target.pathname === allowed.pathname || target.pathname.startsWith(normAllowedPath)) {
        return true;
      }
    } catch {
      continue;
    }
  }
  return false;
}
function classifyResolvedOrigin(pkg, allowedRegistries) {
  if (!pkg.resolved) return { ok: true };
  let candidate = pkg.resolved.trim();
  if (!candidate) return { ok: true };
  if (pkg.isYarnBerry) {
    const unwrapBerry = (spec) => {
      const atIdx = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
      return atIdx > 0 ? spec.slice(atIdx + 1) : spec;
    };
    let locator = unwrapBerry(candidate);
    if (locator.startsWith("patch:")) {
      const hashIdx = locator.indexOf("#");
      const inner = decodeURIComponent(hashIdx > 0 ? locator.slice(6, hashIdx) : locator.slice(6));
      locator = unwrapBerry(inner);
    }
    if (locator.startsWith("workspace:") || locator.startsWith("portal:")) {
      return { ok: true };
    }
    if (locator.startsWith("npm:")) {
      const allowsPublicNpmOrYarn = allowedRegistries.some((r) => {
        try {
          const u = new URL(r.trim());
          return u.protocol === "https:" && (u.host === "registry.npmjs.org" || u.host === "registry.yarnpkg.com");
        } catch {
          return false;
        }
      });
      return allowsPublicNpmOrYarn ? { ok: true } : { ok: false, reason: "origin", display: candidate };
    }
    candidate = locator;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, reason: "protocol", display: candidate };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "protocol", display: candidate };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "origin", display: candidate };
  }
  if (!isAllowedRegistryUrl(candidate, allowedRegistries)) {
    return { ok: false, reason: "origin", display: candidate };
  }
  return { ok: true };
}
var VALID_SHA512_SRI_RE = /^sha512-[A-Za-z0-9+/]{2,}={0,2}(?:\?[^\s]+)?$/;
var WEAK_DIGEST_RE = /^(?:sha1|md5)-/i;
var SUB_SHA512_SRI_RE = /^sha(?:224|256|384)-/i;
var VALID_YARN_BERRY_CHECKSUM_RE = /^(?:[0-9a-z]+\/)?[0-9a-f]{8,128}$/i;
function classifyIntegrity(pkg) {
  const id = `${pkg.name}@${pkg.version}`;
  const raw = pkg.integrity?.trim() ?? "";
  if (!raw) {
    if (pkg.inBundle && !pkg.resolved) {
      return { ok: true };
    }
    return {
      ok: false,
      level: "warning",
      message: `Package '${id}' is missing a cryptographic subresource integrity hash.`
    };
  }
  const tokens = raw.split(/\s+/).filter(Boolean);
  for (const tok of tokens) {
    if (WEAK_DIGEST_RE.test(tok)) {
      return {
        ok: false,
        level: "error",
        message: `Package '${id}' uses deprecated weak integrity digest ('${tok.slice(0, 16)}...'). Require sha512-.`
      };
    }
    if (SUB_SHA512_SRI_RE.test(tok)) {
      return {
        ok: false,
        level: "error",
        message: `Package '${id}' uses non-SHA-512 integrity digest ('${tok.slice(0, 16)}...'). Require sha512-.`
      };
    }
  }
  if (pkg.isYarnBerry && tokens.length === 1 && VALID_YARN_BERRY_CHECKSUM_RE.test(tokens[0])) {
    return { ok: true };
  }
  for (const tok of tokens) {
    if (!VALID_SHA512_SRI_RE.test(tok)) {
      return {
        ok: false,
        level: "error",
        message: `Package '${id}' has malformed integrity digest ('${tok.slice(0, 24)}'). Expected valid sha512- SRI.`
      };
    }
  }
  return { ok: true };
}
async function defaultRegistryPublishTime(name, version) {
  const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, {
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(1e4)
  });
  if (!res.ok) return null;
  const data = await res.json();
  if (!data || typeof data.time !== "object" || data.time === null) return null;
  if (!Object.hasOwn(data.time, version)) return null;
  const val = data.time[version];
  return typeof val === "string" ? val : null;
}
async function auditLockfile(options) {
  if (options.allowlist !== void 0) {
    validateLockguardAllowlist(options.allowlist);
  }
  const headPkgs = parseLockfile(options.headPath, options.headContent);
  const basePkgs = options.baseContent !== void 0 ? parseLockfile(options.basePath ?? options.headPath, options.baseContent) : null;
  const baseIds = /* @__PURE__ */ new Set();
  const baseNames = /* @__PURE__ */ new Set();
  const baseScriptIds = /* @__PURE__ */ new Set();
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
    "https://registry.npmjs.org/",
    "https://registry.yarnpkg.com/"
  ];
  const findings = [];
  const findingKeys = /* @__PURE__ */ new Set();
  const pushFinding = (f) => {
    const fk = f.ruleId === "LG001" || f.ruleId === "LG002" || f.ruleId === "LG005" ? `${f.ruleId}|${f.packageId}` : `${f.ruleId}|${f.packageId}|${f.line}|${f.message}`;
    if (!findingKeys.has(fk)) {
      findingKeys.add(fk);
      findings.push(f);
    }
  };
  const seenIds = /* @__PURE__ */ new Set();
  const newlyIntroduced = [];
  for (const pkg of headPkgs) {
    const id = `${pkg.name}@${pkg.version}`;
    const firstSeen = !seenIds.has(id);
    seenIds.add(id);
    const isNewVersion = basePkgs ? !baseIds.has(id) : true;
    const isBrandNewName = basePkgs ? !baseNames.has(pkg.name) : true;
    if (firstSeen && isNewVersion) newlyIntroduced.push(pkg);
    if (pkg.hasInstallScript && !allowScripts.has(id) && !allowScripts.has(pkg.name)) {
      if (!basePkgs || !baseScriptIds.has(id)) {
        pushFinding({
          ruleId: "LG001",
          level: "error",
          packageId: id,
          line: pkg.line,
          message: `Package '${id}' declares lifecycle install scripts (preinstall/install/postinstall) not approved in base lockfile or allowlist.`
        });
      }
    }
    const originCheck = classifyResolvedOrigin(pkg, allowedRegistries);
    if (!originCheck.ok) {
      pushFinding({
        ruleId: "LG003",
        level: "error",
        packageId: id,
        line: pkg.line,
        message: originCheck.reason === "protocol" ? `Package '${id}' uses insecure or mutable non-HTTPS source '${originCheck.display}'.` : `Package '${id}' resolves from untrusted or credential-bearing registry origin '${originCheck.display}'.`
      });
    }
    const intCheck = classifyIntegrity(pkg);
    if (!intCheck.ok) {
      pushFinding({
        ruleId: "LG004",
        level: intCheck.level,
        packageId: id,
        line: pkg.line,
        message: intCheck.message
      });
    }
    if (isBrandNewName && !pkg.name.startsWith("@") && pkg.name.length >= 3 && !HIGH_VALUE_TARGETS.includes(pkg.name)) {
      for (const target of HIGH_VALUE_TARGETS) {
        const minLen = target.length >= 4 ? 3 : 4;
        if (pkg.name.length >= minLen && damerauLevenshtein(pkg.name, target) === 1) {
          pushFinding({
            ruleId: "LG005",
            level: "warning",
            packageId: id,
            line: pkg.line,
            message: `Newly added package '${pkg.name}' is edit-distance 1 from popular package '${target}' (potential typosquat).`
          });
          break;
        }
      }
    }
  }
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
      const ageHours = (nowMs - pubMs) / 36e5;
      if (ageHours < minAgeHours) {
        pushFinding({
          ruleId: "LG002",
          level: "error",
          packageId: id,
          line: pkg.line,
          message: `Package '${id}' was published ${ageHours.toFixed(1)}h ago (${pubIso}), violating the ${minAgeHours}h supply-chain cool-off threshold.`
        });
      }
    }
  }
  const builder = new SarifBuilder({
    toolName: "lockguard-ci",
    toolVersion: LOCKGUARD_VERSION,
    informationUri: "https://github.com/vovanmix-oss/lockguard-ci"
  });
  builder.addRule({
    id: "LG001",
    shortDescription: { text: "Unapproved lifecycle install script (preinstall/install/postinstall)" },
    defaultConfiguration: { level: "error" }
  });
  builder.addRule({
    id: "LG002",
    shortDescription: { text: "Package version younger than minimum release-age cool-off window" },
    defaultConfiguration: { level: "error" }
  });
  builder.addRule({
    id: "LG003",
    shortDescription: { text: "Untrusted registry origin or unencrypted/mutable tarball URL" },
    defaultConfiguration: { level: "error" }
  });
  builder.addRule({
    id: "LG004",
    shortDescription: {
      text: "Missing lockfile integrity hash (warning) or weak/malformed non-SHA-512 integrity digest (error)"
    },
    defaultConfiguration: { level: "warning" }
  });
  builder.addRule({
    id: "LG005",
    shortDescription: { text: "Potential typosquat of high-target npm package" },
    defaultConfiguration: { level: "warning" }
  });
  for (const f of findings) {
    builder.addFinding({
      ruleId: f.ruleId,
      level: f.level,
      message: f.message,
      file: options.headPath,
      startLine: Math.max(1, f.line),
      lineContentForFingerprint: `${f.ruleId}:${f.packageId}:${f.line}`
    });
  }
  return {
    findings,
    sarif: builder.build(),
    checkedPackages: seenIds.size,
    addedOrUpdatedPackages: newlyIntroduced.length
  };
}

// src/cli.ts
var USAGE = "Usage: lockguard-ci <lockfile> [--base <base-lockfile>] [--min-age-hours <N>] [--allowlist <.lockguard-allow.json>] [--format markdown|json|sarif|junit] [--json] [-o <out>]\n";
function normalizeArgv(rawArgs) {
  const out = [];
  for (const arg of rawArgs) {
    if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else if (arg.startsWith("-o=")) {
      out.push("-o", arg.slice(3));
    } else {
      out.push(arg);
    }
  }
  return out;
}
function wantsJsonOutput(argv) {
  const norm = normalizeArgv(argv);
  for (let i = 0; i < norm.length; i++) {
    if (norm[i] === "--json") return true;
    if (norm[i] === "--format" && norm[i + 1] === "json") return true;
  }
  return false;
}
function reportCliError(msg, asJson) {
  if (asJson) {
    process.stdout.write(JSON.stringify({ ok: false, error: msg }, null, 2) + "\n");
  } else {
    process.stderr.write(`Error: ${msg}
`);
  }
  return 2;
}
async function runCli(rawArgv) {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${LOCKGUARD_VERSION}
`);
    return 0;
  }
  if (argv.includes("-h") || argv.includes("--help")) {
    process.stdout.write(USAGE);
    return 0;
  }
  const jsonErr = wantsJsonOutput(argv);
  let headPath = "";
  let basePath = "";
  let allowPath = "";
  let minAgeHours = 0;
  let format = "markdown";
  let jsonFlag = false;
  let outputPath = "";
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--base") {
      basePath = argv[++i] ?? "";
      if (!basePath) {
        return reportCliError("--base requires a file path.", jsonErr);
      }
    } else if (a === "--allowlist") {
      allowPath = argv[++i] ?? "";
      if (!allowPath) {
        return reportCliError("--allowlist requires a file path.", jsonErr);
      }
    } else if (a === "--min-age-hours") {
      const rawAge = argv[++i];
      const parsedAge = rawAge !== void 0 && rawAge.trim() !== "" ? Number(rawAge) : Number.NaN;
      if (!Number.isFinite(parsedAge) || parsedAge < 0) {
        return reportCliError(`--min-age-hours must be a non-negative number, got '${rawAge ?? ""}'.`, jsonErr);
      }
      minAgeHours = parsedAge;
    } else if (a === "--json") {
      jsonFlag = true;
      if (!argv.includes("--format")) {
        format = "json";
      }
    } else if (a === "--format") {
      const f = argv[++i];
      if (f === "markdown" || f === "json" || f === "sarif" || f === "junit") {
        format = f;
      } else {
        return reportCliError(
          `unsupported --format '${f ?? ""}'. Expected markdown, json, sarif, or junit.`,
          jsonErr
        );
      }
    } else if (a === "-o" || a === "--output") {
      outputPath = argv[++i] ?? "";
      if (!outputPath) {
        return reportCliError("--output requires a file path.", jsonErr);
      }
    } else if (a.startsWith("-")) {
      return reportCliError(`unknown option '${a}'.
${USAGE.trim()}`, jsonErr);
    } else if (!headPath) {
      headPath = a;
    } else {
      return reportCliError(`unexpected positional argument '${a}'.
${USAGE.trim()}`, jsonErr);
    }
  }
  if (!headPath) {
    return reportCliError("lockfile path required.", jsonErr);
  }
  try {
    const headContent = await readFile(headPath, "utf8");
    const baseContent = basePath ? await readFile(basePath, "utf8") : void 0;
    const allowlist = allowPath ? validateLockguardAllowlist(JSON.parse(await readFile(allowPath, "utf8"))) : void 0;
    const res = await auditLockfile({
      headPath,
      headContent,
      ...baseContent !== void 0 ? { baseContent, basePath } : {},
      minAgeHours,
      ...allowlist ? { allowlist } : {}
    });
    const hasError = res.findings.some((f) => f.level === "error");
    let rendered = "";
    if (format === "sarif") {
      rendered = JSON.stringify(res.sarif, null, 2) + "\n";
    } else if (format === "junit") {
      rendered = serializeJUnit(sarifToJUnit(res.sarif)) + "\n";
    } else if (format === "json") {
      rendered = JSON.stringify(
        {
          ok: !hasError,
          checkedPackages: res.checkedPackages,
          addedOrUpdatedPackages: res.addedOrUpdatedPackages,
          findings: res.findings
        },
        null,
        2
      ) + "\n";
    } else {
      const lines = [
        `### LockGuard Supply-Chain Audit (\`${headPath}\`)`,
        `- **Packages audited**: ${res.checkedPackages} (${res.addedOrUpdatedPackages} new/updated)`,
        `- **Findings**: ${res.findings.length}`
      ];
      for (const f of res.findings) {
        lines.push(`- **[${f.level.toUpperCase()}] ${f.ruleId}** (\`${f.packageId}\`, line ${f.line}): ${f.message}`);
      }
      rendered = lines.join("\n") + "\n";
    }
    if (outputPath) {
      await mkdir(dirname(resolve(outputPath)), { recursive: true });
      await writeFile(outputPath, rendered, "utf8");
      if (jsonFlag && format !== "json") {
        process.stdout.write(
          JSON.stringify(
            {
              ok: !hasError,
              output: resolve(outputPath),
              format,
              checkedPackages: res.checkedPackages,
              addedOrUpdatedPackages: res.addedOrUpdatedPackages,
              findings: res.findings
            },
            null,
            2
          ) + "\n"
        );
      }
    } else {
      process.stdout.write(rendered);
    }
    return hasError ? 1 : 0;
  } catch (err) {
    return reportCliError(err instanceof Error ? err.message : String(err), jsonErr);
  }
}
function isDirectCliExecution(metaUrl, argv1) {
  if (!argv1) return false;
  try {
    return realpathSync(fileURLToPath(metaUrl)) === realpathSync(resolve(argv1));
  } catch {
    return metaUrl === pathToFileURL(resolve(argv1)).href;
  }
}
if (isDirectCliExecution(import.meta.url, process.argv[1])) {
  runCli(process.argv.slice(2)).then((c) => {
    process.exitCode = c;
  });
}
export {
  runCli
};
