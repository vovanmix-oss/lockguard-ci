#!/usr/bin/env node
import { realpathSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sarifToJUnit, serializeJUnit } from 'ci-report-kit';
import {
  auditLockfile,
  LOCKGUARD_VERSION,
  validateLockguardAllowlist,
  type LockguardAllowlist,
} from './auditor.js';

const USAGE =
  'Usage: lockguard-ci <lockfile> [--base <base-lockfile>] [--min-age-hours <N>] [--allowlist <.lockguard-allow.json>] [--format markdown|json|sarif|junit] [--json] [-o <out>]\n';

function normalizeArgv(rawArgs: readonly string[]): string[] {
  const out: string[] = [];
  for (const arg of rawArgs) {
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else if (arg.startsWith('-o=')) {
      out.push('-o', arg.slice(3));
    } else {
      out.push(arg);
    }
  }
  return out;
}

function wantsJsonOutput(argv: readonly string[]): boolean {
  const norm = normalizeArgv(argv);
  for (let i = 0; i < norm.length; i++) {
    if (norm[i] === '--json') return true;
    if (norm[i] === '--format' && norm[i + 1] === 'json') return true;
  }
  return false;
}

function reportCliError(msg: string, asJson: boolean): number {
  if (asJson) {
    process.stdout.write(JSON.stringify({ ok: false, error: msg }, null, 2) + '\n');
  } else {
    process.stderr.write(`Error: ${msg}\n`);
  }
  return 2;
}

export async function runCli(rawArgv: readonly string[]): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${LOCKGUARD_VERSION}\n`);
    return 0;
  }
  if (argv.includes('-h') || argv.includes('--help')) {
    process.stdout.write(USAGE);
    return 0;
  }

  const jsonErr = wantsJsonOutput(argv);
  let headPath = '';
  let basePath = '';
  let allowPath = '';
  let minAgeHours = 0;
  let format: 'markdown' | 'json' | 'sarif' | 'junit' = 'markdown';
  let jsonFlag = false;
  let outputPath = '';

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === '--base') {
      basePath = argv[++i] ?? '';
      if (!basePath) {
        return reportCliError('--base requires a file path.', jsonErr);
      }
    } else if (a === '--allowlist') {
      allowPath = argv[++i] ?? '';
      if (!allowPath) {
        return reportCliError('--allowlist requires a file path.', jsonErr);
      }
    } else if (a === '--min-age-hours') {
      const rawAge = argv[++i];
      const parsedAge = rawAge !== undefined && rawAge.trim() !== '' ? Number(rawAge) : Number.NaN;
      if (!Number.isFinite(parsedAge) || parsedAge < 0) {
        return reportCliError(`--min-age-hours must be a non-negative number, got '${rawAge ?? ''}'.`, jsonErr);
      }
      minAgeHours = parsedAge;
    } else if (a === '--json') {
      jsonFlag = true;
      if (!argv.includes('--format')) {
        format = 'json';
      }
    } else if (a === '--format') {
      const f = argv[++i];
      if (f === 'markdown' || f === 'json' || f === 'sarif' || f === 'junit') {
        format = f;
      } else {
        return reportCliError(
          `unsupported --format '${f ?? ''}'. Expected markdown, json, sarif, or junit.`,
          jsonErr,
        );
      }
    } else if (a === '-o' || a === '--output') {
      outputPath = argv[++i] ?? '';
      if (!outputPath) {
        return reportCliError('--output requires a file path.', jsonErr);
      }
    } else if (a.startsWith('-')) {
      return reportCliError(`unknown option '${a}'.\n${USAGE.trim()}`, jsonErr);
    } else if (!headPath) {
      headPath = a;
    } else {
      return reportCliError(`unexpected positional argument '${a}'.\n${USAGE.trim()}`, jsonErr);
    }
  }

  if (!headPath) {
    return reportCliError('lockfile path required.', jsonErr);
  }

  try {
    const headContent = await readFile(headPath, 'utf8');
    const baseContent = basePath ? await readFile(basePath, 'utf8') : undefined;
    const allowlist: LockguardAllowlist | undefined = allowPath
      ? validateLockguardAllowlist(JSON.parse(await readFile(allowPath, 'utf8')))
      : undefined;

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
      await mkdir(dirname(resolve(outputPath)), { recursive: true });
      await writeFile(outputPath, rendered, 'utf8');
      if (jsonFlag && format !== 'json') {
        process.stdout.write(
          JSON.stringify(
            {
              ok: !hasError,
              output: resolve(outputPath),
              format,
              checkedPackages: res.checkedPackages,
              addedOrUpdatedPackages: res.addedOrUpdatedPackages,
              findings: res.findings,
            },
            null,
            2,
          ) + '\n',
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

/* v8 ignore start */
function isDirectCliExecution(metaUrl: string, argv1: string | undefined): boolean {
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
/* v8 ignore stop */
