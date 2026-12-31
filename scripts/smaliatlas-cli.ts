/**
 * SmaliAtlas command line interface: offline heuristic analysis of one
 * APK, DEX, ELF or raw file. It runs the same pure TypeScript core as the
 * app, makes no network request and is not part of the Android APK.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { analyzeSource, formatBytes, type Project } from '../src/core/analyze';
import { buildAnalysisReport, type ReportFormat } from '../src/core/report';
import { scanDisclaimer, type ScanSeverity, type ScanStats } from '../src/core/scan';
import { setLocale, type Locale } from '../src/i18n/locale';
import { openFileSource, type NodeFileSource } from './node-file-source';

export type OutputFormat = 'text' | 'json' | 'markdown';
export type FailThreshold = 'critical' | 'high' | 'medium' | 'low' | 'none';

export interface ScanCommand {
  kind: 'scan';
  file: string;
  format: OutputFormat;
  output?: string;
  lang: Locale;
  failOn: FailThreshold;
}

export type CliCommand = { kind: 'help' } | { kind: 'version' } | ScanCommand;

export type ParseResult =
  | { ok: true; command: CliCommand }
  | { ok: false; error: string };

export interface CliIo {
  stdout(text: string): void;
  stderr(text: string): void;
}

const OUTPUT_FORMATS: OutputFormat[] = ['text', 'json', 'markdown'];
const FAIL_THRESHOLDS: FailThreshold[] = ['critical', 'high', 'medium', 'low', 'none'];
const SEVERITY_RANK: Record<ScanSeverity, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const THRESHOLD_RANK: Record<Exclude<FailThreshold, 'none'>, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const TEXT_FINDING_LIMIT = 20;

export const HELP_TEXT = `SmaliAtlas CLI ${appVersion()} — offline heuristic analysis for APK, DEX, ELF and raw files

Usage:
  smaliatlas scan <file> [options]
  smaliatlas --version | --help

Options:
  --json                         Write the JSON analysis report
  --format <text|json|markdown>  Output format (default: text)
  -o, --output <file>            Write the output to a file instead of stdout
  --lang <en|tr>                 Report language (default: en)
  --fail-on <level>              Exit 1 when a finding has this severity or higher
                                 (critical|high|medium|low|none; default: high)

Exit codes: 0 = done, 1 = finding at or above --fail-on, 2 = usage or file error.
The scan is heuristic and is not an antivirus; it makes no network request.
`;

function appVersion(): string {
  return typeof __APP_VERSION__ === 'string' && __APP_VERSION__.length > 0 ? __APP_VERSION__ : 'unknown';
}

/** Parses CLI arguments without touching the file system. */
export function parseCliArgs(argv: string[]): ParseResult {
  if (argv.length === 0) return { ok: false, error: 'missing command' };
  if (argv[0] === '--help' || argv[0] === '-h') return { ok: true, command: { kind: 'help' } };
  if (argv[0] === '--version' || argv[0] === '-v') return { ok: true, command: { kind: 'version' } };
  if (argv[0] !== 'scan') return { ok: false, error: `unknown command: ${argv[0]}` };

  let file: string | undefined;
  let format: OutputFormat = 'text';
  let output: string | undefined;
  let lang: Locale = 'en';
  let failOn: FailThreshold = 'high';
  let optionsEnded = false;

  for (let i = 1; i < argv.length; i++) {
    const arg = argv[i];
    if (!optionsEnded && arg === '--') {
      optionsEnded = true;
      continue;
    }
    if (!optionsEnded && (arg === '--help' || arg === '-h')) return { ok: true, command: { kind: 'help' } };
    if (!optionsEnded && (arg === '--version' || arg === '-v')) return { ok: true, command: { kind: 'version' } };
    if (!optionsEnded && arg.startsWith('-') && arg.length > 1) {
      let name = arg;
      let inline: string | undefined;
      const eq = arg.indexOf('=');
      if (eq > 0) {
        name = arg.slice(0, eq);
        inline = arg.slice(eq + 1);
      }
      const readValue = (): string | null => {
        if (inline !== undefined) return inline;
        if (i + 1 >= argv.length) return null;
        i++;
        return argv[i];
      };
      switch (name) {
        case '--json': {
          if (inline !== undefined) return { ok: false, error: '--json does not take a value' };
          format = 'json';
          break;
        }
        case '--format': {
          const value = readValue();
          if (value === null) return { ok: false, error: '--format needs a value: text, json or markdown' };
          if (!OUTPUT_FORMATS.includes(value as OutputFormat)) {
            return { ok: false, error: `invalid format: ${value} (use text, json or markdown)` };
          }
          format = value as OutputFormat;
          break;
        }
        case '--output':
        case '-o': {
          const value = readValue();
          if (value === null || value.length === 0) return { ok: false, error: `${name} needs a file path` };
          output = value;
          break;
        }
        case '--lang': {
          const value = readValue();
          if (value !== 'en' && value !== 'tr') {
            return { ok: false, error: `invalid language: ${value ?? ''} (use en or tr)` };
          }
          lang = value;
          break;
        }
        case '--fail-on': {
          const value = readValue();
          if (value === null || !FAIL_THRESHOLDS.includes(value as FailThreshold)) {
            return { ok: false, error: `invalid --fail-on value: ${value ?? ''} (use critical, high, medium, low or none)` };
          }
          failOn = value as FailThreshold;
          break;
        }
        default:
          return { ok: false, error: `unknown option: ${arg}` };
      }
      continue;
    }
    if (file !== undefined) return { ok: false, error: `unexpected argument: ${arg}` };
    file = arg;
  }

  if (file === undefined || file.length === 0) return { ok: false, error: 'missing file to scan' };
  return { ok: true, command: { kind: 'scan', file, format, output, lang, failOn } };
}

/** Number of findings at or above the `--fail-on` threshold. */
export function countAtOrAbove(stats: ScanStats, threshold: FailThreshold): number {
  if (threshold === 'none') return 0;
  const minimum = THRESHOLD_RANK[threshold];
  return (Object.keys(SEVERITY_RANK) as ScanSeverity[])
    .filter((severity) => SEVERITY_RANK[severity] >= minimum)
    .reduce((total, severity) => total + stats[severity], 0);
}

/** Compact, greppable text summary for terminal use. */
export function formatTextSummary(project: Project, lang: Locale): string {
  const scan = project.scan;
  const stats = scan.stats;
  const signature = scan.signatureScan;
  const lines: string[] = [
    `SmaliAtlas ${appVersion()} — heuristic scan summary`,
    `File: ${project.name} (${project.formatLabel}, ${formatBytes(project.size)})`,
    `Verdict: ${scan.verdict}  Risk score: ${scan.riskScore}/100`,
    `Findings: ${stats.total} total — ${stats.critical} critical, ${stats.high} high, ${stats.medium} medium, ${stats.low} low, ${stats.info} info`,
    `Dropper signatures: ${signature.matches}/${signature.indicators} indicators matched (SHA-256 checked: ${signature.hashChecked ? 'yes' : 'no'})`,
  ];
  const findings = scan.findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => SEVERITY_RANK[b.finding.severity] - SEVERITY_RANK[a.finding.severity] || a.index - b.index)
    .map(({ finding }) => finding);
  if (findings.length > 0) {
    lines.push('');
    for (const finding of findings.slice(0, TEXT_FINDING_LIMIT)) {
      lines.push(`[${finding.severity.toUpperCase()}] ${finding.title} (${finding.id})`);
    }
    if (findings.length > TEXT_FINDING_LIMIT) {
      lines.push(`... and ${findings.length - TEXT_FINDING_LIMIT} more findings (use --json for the full report)`);
    }
  }
  lines.push('', `Note: ${scanDisclaimer(lang)}`);
  return `${lines.join('\n')}\n`;
}

const defaultIo: CliIo = {
  stdout: (text) => {
    process.stdout.write(text);
  },
  stderr: (text) => {
    process.stderr.write(text);
  },
};

/** Runs one CLI command and resolves with the process exit code. */
export async function runCli(argv: string[], io: CliIo = defaultIo): Promise<number> {
  const parsed = parseCliArgs(argv);
  if (!parsed.ok) {
    io.stderr(`smaliatlas: ${parsed.error}\nRun "smaliatlas --help" for usage.\n`);
    return 2;
  }
  const command = parsed.command;
  if (command.kind === 'help') {
    io.stdout(HELP_TEXT);
    return 0;
  }
  if (command.kind === 'version') {
    io.stdout(`smaliatlas ${appVersion()}\n`);
    return 0;
  }

  const filePath = path.resolve(command.file);
  let source: NodeFileSource | undefined;
  try {
    const stat = await fs.stat(filePath).catch(() => null);
    if (stat === null) {
      io.stderr(`smaliatlas: file not found: ${command.file}\n`);
      return 2;
    }
    setLocale(command.lang);
    source = await openFileSource(filePath, path.basename(filePath));
    const project = await analyzeSource(source.name, source);
    const options = { locale: command.lang, appVersion: appVersion() };
    let output: string;
    if (command.format === 'text') {
      output = formatTextSummary(project, command.lang);
    } else {
      output = buildAnalysisReport(project, command.format as ReportFormat, options);
    }
    if (command.output !== undefined) {
      await fs.writeFile(path.resolve(command.output), output, 'utf8');
      io.stderr(`smaliatlas: wrote ${command.output}\n`);
    } else {
      io.stdout(output);
    }
    return countAtOrAbove(project.scan.stats, command.failOn) > 0 ? 1 : 0;
  } catch (err) {
    io.stderr(`smaliatlas: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  } finally {
    if (source !== undefined) {
      try {
        await source.close();
      } catch (err) {
        io.stderr(`smaliatlas: could not close file: ${err instanceof Error ? err.message : String(err)}\n`);
      }
    }
  }
}

const entry = process.argv[1];
if (entry !== undefined && import.meta.url === pathToFileURL(path.resolve(entry)).href) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      process.stderr.write(`smaliatlas: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 2;
    },
  );
}
