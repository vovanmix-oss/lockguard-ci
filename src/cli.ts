#!/usr/bin/env node
import { readFile, writeFile } from 'node:fs/promises';
import { sarifToJUnit, serializeJUnit } from 'ci-report-kit';
import { auditLockfile, type LockguardAllowlist } from './auditor.js';

const USAGE =
  'Usage: lockguard-ci <lockfile> [--base <base-lockfile>] [--min-age-hours <N>] [--allowlist <.lockguard-allow.json>] [--format markdown|json|sarif|junit] [--json] [-o <out>]\n';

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
      process.stdout.write(USAGE);
      return 0;
    } else if (a === '--base') {
      basePath = argv[++i] ?? '';
      if (!basePath) {
        process.stderr.write('Error: --base requires a file path.\n');
        return 2;
      }
    } else if (a === '--allowlist') {
      allowPath = argv[++i] ?? '';
      if (!allowPath) {
        process.stderr.write('Error: --allowlist requires a file path.\n');
        return 2;
      }
    } else if (a === '--min-age-hours') {
      const rawAge = argv[++i];
      const parsedAge = Number(rawAge);
      if (rawAge === undefined || !Number.isFinite(parsedAge) || parsedAge < 0) {
        process.stderr.write(`Error: --min-age-hours must be a non-negative number, got '${rawAge ?? ''}'.\n`);
        return 2;
      }
      minAgeHours = parsedAge;
    } else if (a === '--json') {
      format = 'json';
    } else if (a === '--format') {
      const f = argv[++i];
      if (f === 'markdown' || f === 'json' || f === 'sarif' || f === 'junit') {
        format = f;
      } else {
        process.stderr.write(`Error: unsupported --format '${f ?? ''}'. Expected markdown, json, sarif, or junit.\n`);
        return 2;
      }
    } else if (a === '-o' || a === '--output') {
      outputPath = argv[++i] ?? '';
      if (!outputPath) {
        process.stderr.write('Error: --output requires a file path.\n');
        return 2;
      }
    } else if (a.startsWith('-')) {
      process.stderr.write(`Error: unknown option '${a}'.\n${USAGE}`);
      return 2;
    } else if (!headPath) {
      headPath = a;
    } else {
      process.stderr.write(`Error: unexpected positional argument '${a}'.\n${USAGE}`);
      return 2;
    }
  }

  if (!headPath) {
    process.stderr.write('Error: lockfile path required.\n');
    return 2;
  }

  let headContent: string;
  let baseContent: string | undefined;
  let allowlist: LockguardAllowlist | undefined;
  try {
    headContent = await readFile(headPath, 'utf8');
    baseContent = basePath ? await readFile(basePath, 'utf8') : undefined;
    allowlist = allowPath ? (JSON.parse(await readFile(allowPath, 'utf8')) as LockguardAllowlist) : undefined;
  } catch (err) {
    process.stderr.write(`Error: ${(err as Error).message}\n`);
    return 2;
  }

  const res = await auditLockfile({
    headPath,
    headContent,
    ...(baseContent !== undefined ? { baseContent, basePath } : {}),
    minAgeHours,
    ...(allowlist ? { allowlist } : {}),
  });

  const hasError = res.findings.some((f) => f.level === 'error');
  let rendered = '';
  if (format === 'sarif') {
    rendered = JSON.stringify(res.sarif, null, 2) + '\n';
  } else if (format === 'junit') {
    rendered = serializeJUnit(sarifToJUnit(res.sarif)) + '\n';
  } else if (format === 'json') {
    rendered =
      JSON.stringify(
        {
          ok: !hasError,
          checkedPackages: res.checkedPackages,
          addedOrUpdatedPackages: res.addedOrUpdatedPackages,
          findings: res.findings,
        },
        null,
        2,
      ) + '\n';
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

  return hasError ? 1 : 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((c) => {
    process.exitCode = c;
  });
}
