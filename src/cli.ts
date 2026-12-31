#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import { sarifToJUnit, serializeJUnit } from 'ci-report-kit';
import { auditLockfile, type LockguardAllowlist } from './auditor.js';

export async function runCli(argv: readonly string[]): Promise<number> {
  let headPath = '';
  let basePath = '';
  let allowPath = '';
  let minAgeHours = 0;
  let format: 'markdown' | 'json' | 'sarif' | 'junit' = 'markdown';
  let outputPath = '';

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '-h' || a === '--help') {
      process.stdout.write(
        'Usage: lockguard-ci <lockfile> [--base <base-lockfile>] [--min-age-hours <N>] [--allowlist <.lockguard-allow.json>] [--format markdown|json|sarif|junit] [-o <out>]\n',
      );
      return 0;
    } else if (a === '--base') {
      basePath = argv[++i] ?? '';
    } else if (a === '--allowlist') {
      allowPath = argv[++i] ?? '';
    } else if (a === '--min-age-hours') {
      minAgeHours = Number(argv[++i] ?? '0');
    } else if (a === '--format') {
      const f = argv[++i];
      if (f === 'markdown' || f === 'json' || f === 'sarif' || f === 'junit') format = f;
    } else if (a === '-o' || a === '--output') {
      outputPath = argv[++i] ?? '';
    } else if (!a.startsWith('-')) {
      headPath = a;
    }
  }

  if (!headPath) {
    process.stderr.write('Error: lockfile path required.\n');
    return 2;
  }

  const headContent = await readFile(headPath, 'utf8');
  const baseContent = basePath ? await readFile(basePath, 'utf8') : undefined;
  const allowlist = allowPath ? (JSON.parse(await readFile(allowPath, 'utf8')) as LockguardAllowlist) : undefined;

  const res = await auditLockfile({
    headPath,
    headContent,
    ...(baseContent !== undefined ? { baseContent, basePath } : {}),
    minAgeHours,
    ...(allowlist ? { allowlist } : {}),
  });

  let rendered = '';
  if (format === 'sarif') {
    rendered = JSON.stringify(res.sarif, null, 2) + '\n';
  } else if (format === 'junit') {
    rendered = serializeJUnit(sarifToJUnit(res.sarif)) + '\n';
  } else if (format === 'json') {
    rendered = JSON.stringify({ checkedPackages: res.checkedPackages, findings: res.findings }, null, 2) + '\n';
  } else {
    const lines = [
      `### LockGuard Supply-Chain Audit (\`${headPath}\`)`,
      `- **Packages audited**: ${res.checkedPackages} (${res.addedOrUpdatedPackages} new/updated)`,
      `- **Findings**: ${res.findings.length}`,
    ];
    for (const f of res.findings) {
      lines.push(`- **[${f.level.toUpperCase()}] ${f.ruleId}** (\`${f.packageId}\`, line ${f.line}): ${f.message}`);
    }
    rendered = lines.join('\n') + '\n';
  }

  if (outputPath) {
    await writeFile(outputPath, rendered, 'utf8');
  } else {
    process.stdout.write(rendered);
  }

  return res.findings.some((f) => f.level === 'error') ? 1 : 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((c) => {
    process.exitCode = c;
  });
}
