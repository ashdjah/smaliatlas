import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { countAtOrAbove, parseCliArgs, runCli, type CliIo } from '../scripts/smaliatlas-cli';

const packageVersion = (JSON.parse(fs.readFileSync(path.resolve('package.json'), 'utf8')) as { version: string }).version;

function captureIo(): { io: CliIo; stdout: () => string; stderr: () => string } {
  let out = '';
  let err = '';
  return {
    io: {
      stdout: (text) => {
        out += text;
      },
      stderr: (text) => {
        err += text;
      },
    },
    stdout: () => out,
    stderr: () => err,
  };
}

interface CliReport {
  schema: string;
  meta: { fileName: string; appVersion: string; locale: string; generatedAt: string };
  file: { format: string };
  summary: { counts: { findingsTotal: number } };
  elf: { machineLabel: string; functions: number } | null;
  scan: { stats: { critical: number; high: number; medium: number; low: number; info: number; total: number }; findingsTotal: number };
}

describe('CLI argument parsing', () => {
  it('uses text, English and high threshold by default', () => {
    const parsed = parseCliArgs(['scan', 'app.apk']);
    expect(parsed).toEqual({
      ok: true,
      command: { kind: 'scan', file: 'app.apk', format: 'text', lang: 'en', failOn: 'high' },
    });
  });

  it('parses --json and all options with separate or inline values', () => {
    expect(parseCliArgs(['scan', 'app.apk', '--json', '--lang', 'tr', '--fail-on', 'none', '--output', 'out.json'])).toEqual({
      ok: true,
      command: { kind: 'scan', file: 'app.apk', format: 'json', lang: 'tr', failOn: 'none', output: 'out.json' },
    });
    expect(parseCliArgs(['scan', '--format=markdown', '--fail-on=critical', '-o', 'report.md', 'file.apk'])).toEqual({
      ok: true,
      command: { kind: 'scan', file: 'file.apk', format: 'markdown', lang: 'en', failOn: 'critical', output: 'report.md' },
    });
  });

  it('treats arguments after -- as the file name', () => {
    expect(parseCliArgs(['scan', '--', '-dash.apk'])).toEqual({
      ok: true,
      command: { kind: 'scan', file: '-dash.apk', format: 'text', lang: 'en', failOn: 'high' },
    });
  });

  it('returns help and version commands', () => {
    expect(parseCliArgs(['--help'])).toEqual({ ok: true, command: { kind: 'help' } });
    expect(parseCliArgs(['scan', 'app.apk', '-h'])).toEqual({ ok: true, command: { kind: 'help' } });
    expect(parseCliArgs(['-v'])).toEqual({ ok: true, command: { kind: 'version' } });
  });

  it('rejects missing or invalid arguments', () => {
    const invalid: string[][] = [
      [],
      ['scan'],
      ['analyze', 'app.apk'],
      ['scan', 'a.apk', 'b.apk'],
      ['scan', 'a.apk', '--bogus'],
      ['scan', 'a.apk', '--format'],
      ['scan', 'a.apk', '--format', 'xml'],
      ['scan', 'a.apk', '--lang', 'de'],
      ['scan', 'a.apk', '--fail-on', 'info'],
      ['scan', 'a.apk', '--json=1'],
      ['scan', 'a.apk', '--output'],
    ];
    for (const argv of invalid) {
      const parsed = parseCliArgs(argv);
      expect(parsed.ok, JSON.stringify(argv)).toBe(false);
    }
  });
});

describe('CLI fail threshold', () => {
  it('counts findings at or above the threshold', () => {
    const stats = { critical: 1, high: 2, medium: 3, low: 4, info: 5, total: 15 };
    expect(countAtOrAbove(stats, 'critical')).toBe(1);
    expect(countAtOrAbove(stats, 'high')).toBe(3);
    expect(countAtOrAbove(stats, 'medium')).toBe(6);
    expect(countAtOrAbove(stats, 'low')).toBe(10);
    expect(countAtOrAbove(stats, 'none')).toBe(0);
  });
});

describe('CLI commands', () => {
  it('prints help and version without touching files', async () => {
    const help = captureIo();
    expect(await runCli(['--help'], help.io)).toBe(0);
    expect(help.stdout()).toContain('Usage:');
    expect(help.stdout()).toContain('--fail-on');
    expect(help.stderr()).toBe('');

    const version = captureIo();
    expect(await runCli(['--version'], version.io)).toBe(0);
    expect(version.stdout().trim()).toBe(`smaliatlas ${packageVersion}`);
  });

  it('returns exit code 2 for usage errors and missing files', async () => {
    const usage = captureIo();
    expect(await runCli(['scan'], usage.io)).toBe(2);
    expect(usage.stderr()).toContain('missing file');

    const missing = captureIo();
    expect(await runCli(['scan', 'samples/does-not-exist-cli-test.apk', '--fail-on', 'none'], missing.io)).toBe(2);
    expect(missing.stderr()).toContain('file not found');
  });

  it('writes the JSON analysis report for the demo APK', async () => {
    const cap = captureIo();
    const code = await runCli(['scan', 'samples/demo.apk', '--json', '--fail-on', 'none'], cap.io);
    expect(code).toBe(0);
    expect(cap.stderr()).toBe('');
    const report = JSON.parse(cap.stdout()) as CliReport;
    expect(report.schema).toBe('smaliatlas-report/1');
    expect(report.meta.fileName).toBe('demo.apk');
    expect(report.meta.appVersion).toBe(packageVersion);
    expect(report.meta.locale).toBe('en');
    expect(Number.isNaN(Date.parse(report.meta.generatedAt))).toBe(false);
    expect(report.scan.stats.total).toBeGreaterThan(0);
    expect(report.scan.stats.total).toBe(report.scan.findingsTotal);
    expect(report.summary.counts.findingsTotal).toBe(report.scan.findingsTotal);
  });

  it('analyzes the demo ELF with Capstone function summaries', async () => {
    const cap = captureIo();
    const code = await runCli(['scan', 'samples/libdemo.so', '--json', '--fail-on', 'none'], cap.io);
    expect(code).toBe(0);
    expect(cap.stderr()).toBe('');
    const report = JSON.parse(cap.stdout()) as CliReport;
    expect(report.file.format).toBe('elf');
    expect(report.elf).not.toBeNull();
    expect(report.elf?.functions).toBeGreaterThan(0);
  });

  it('prints a text summary and applies --fail-on to the exit code', async () => {
    const cap = captureIo();
    const code = await runCli(['scan', 'samples/demo.apk', '--fail-on', 'none'], cap.io);
    expect(code).toBe(0);
    expect(cap.stderr()).toBe('');
    const text = cap.stdout();
    expect(text).toContain('File: demo.apk');
    expect(text).toContain('Verdict:');
    expect(text).toContain('Risk score:');
    expect(text).toContain('Note:');
    expect(text).toContain('not an antivirus');

    const json = captureIo();
    expect(await runCli(['scan', 'samples/demo.apk', '--json', '--fail-on', 'none', '--lang', 'tr'], json.io)).toBe(0);
    const report = JSON.parse(json.stdout()) as CliReport;
    expect(report.meta.locale).toBe('tr');
    const atOrAbove = (threshold: 'critical' | 'high' | 'medium' | 'low') => {
      const rank = { critical: 4, high: 3, medium: 2, low: 1 } as const;
      const min = rank[threshold];
      return (['critical', 'high', 'medium', 'low'] as const)
        .filter((severity) => rank[severity] >= min)
        .reduce((total, severity) => total + report.scan.stats[severity], 0);
    };
    for (const threshold of ['critical', 'high', 'low'] as const) {
      const run = captureIo();
      const expected = atOrAbove(threshold) > 0 ? 1 : 0;
      expect(await runCli(['scan', 'samples/demo.apk', '--json', '--fail-on', threshold], run.io), threshold).toBe(expected);
    }
  });

  it('writes output to a file with --output and keeps stdout empty', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'smaliatlas-cli-'));
    try {
      const outPath = path.join(dir, 'report.json');
      const cap = captureIo();
      const code = await runCli(['scan', 'samples/demo.apk', '--json', '--fail-on', 'none', '--output', outPath], cap.io);
      expect(code).toBe(0);
      expect(cap.stdout()).toBe('');
      expect(cap.stderr()).toContain('wrote');
      const written = JSON.parse(fs.readFileSync(outPath, 'utf8')) as CliReport;
      expect(written.schema).toBe('smaliatlas-report/1');
      expect(written.meta.fileName).toBe('demo.apk');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
