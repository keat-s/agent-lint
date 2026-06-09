#!/usr/bin/env node
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { scan } from './index.js';
import { rules } from './rules/index.js';
import { toJson } from './reporters/json.js';
import { toSarif } from './reporters/sarif.js';
import { toText } from './reporters/text.js';
import type { Severity } from './types.js';

const HELP = `agentlint — static configuration linter for AI agent tool permissions

Usage:
  agentlint scan [path]        Scan a directory or file (default: .)
  agentlint list-rules         Print the rule table
  agentlint --help | --version

Scan options:
  --format <text|json|sarif>      Output format (default: text)
  --severity-threshold <high|medium|low>
                                  Exit non-zero when findings at/above this
                                  severity remain (default: medium)
  --config <file>                 Config file (default: agentlint.config.yaml|json in scan root)
  --baseline <file>               Baseline file of accepted finding fingerprints
  --update-baseline               Write current findings to the baseline file and exit 0
  --output <file>                 Write the report to a file instead of stdout
  --no-color                      Disable ANSI colors in text output

Exit codes: 0 no findings at/above threshold · 1 findings · 2 usage/config error`;

function version(): string {
  const pkgPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'package.json');
  return (JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version: string }).version;
}

function fail(message: string): never {
  process.stderr.write(`agentlint: ${message}\n`);
  process.exit(2);
}

function listRules(): string {
  const header = 'ID     Severity  Confidence  Default  OWASP                  Description';
  const rows = rules.map((r) => {
    const m = r.meta;
    return [
      m.id.padEnd(6),
      m.severity.padEnd(9),
      m.confidence.padEnd(11),
      (m.defaultEnabled ? 'on' : 'off').padEnd(8),
      m.owasp.map((o) => o.split(' ')[0]).join(',').padEnd(22),
      m.shortDescription,
    ].join(' ');
  });
  return [header, ...rows].join('\n');
}

function main(): void {
  const argv = process.argv.slice(2);
  const command = argv[0] && !argv[0].startsWith('-') ? argv[0] : undefined;
  const rest = command ? argv.slice(1) : argv;

  let parsed;
  try {
    parsed = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        format: { type: 'string', default: 'text' },
        'severity-threshold': { type: 'string' },
        config: { type: 'string' },
        baseline: { type: 'string' },
        'update-baseline': { type: 'boolean', default: false },
        output: { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false },
      },
    });
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }
  const { values, positionals } = parsed;

  if (values.help || command === 'help') {
    console.log(HELP);
    return;
  }
  if (values.version || command === 'version') {
    console.log(version());
    return;
  }
  if (command === 'list-rules') {
    console.log(listRules());
    return;
  }
  if (command !== undefined && command !== 'scan') {
    fail(`unknown command "${command}". Try: agentlint scan <path>`);
  }

  const format = values.format as string;
  if (!['text', 'json', 'sarif'].includes(format)) {
    fail(`invalid --format "${format}" (expected text, json, or sarif)`);
  }
  const threshold = values['severity-threshold'] as string | undefined;
  if (threshold !== undefined && !['high', 'medium', 'low'].includes(threshold)) {
    fail(`invalid --severity-threshold "${threshold}" (expected high, medium, or low)`);
  }

  const target = positionals[0] ?? '.';
  let result;
  try {
    result = scan(target, {
      configPath: values.config as string | undefined,
      baselinePath: values.baseline as string | undefined,
      severityThreshold: threshold as Severity | undefined,
    });
  } catch (err) {
    fail(err instanceof Error ? err.message : String(err));
  }

  if (values['update-baseline']) {
    const baselineFile = (values.baseline as string | undefined) ?? result.config.baseline ?? '.agentlint-baseline.json';
    const fingerprints = [...result.findings, ...result.suppressed].map((f) => f.fingerprint).sort();
    fs.writeFileSync(baselineFile, JSON.stringify({ fingerprints }, null, 2) + '\n');
    process.stderr.write(`agentlint: wrote ${fingerprints.length} fingerprint(s) to ${baselineFile}\n`);
    return;
  }

  for (const pe of result.parseErrors) {
    process.stderr.write(`agentlint: warning: skipped unparseable JSON ${pe.file}: ${pe.error}\n`);
  }

  const useColor = !values['no-color'] && process.stdout.isTTY === true && values.output === undefined;
  const report =
    format === 'sarif'
      ? toSarif(result.findings, version())
      : format === 'json'
        ? toJson(result.findings, result.filesScanned)
        : toText(result.findings, result.filesScanned, useColor);

  if (values.output) {
    fs.writeFileSync(values.output as string, report + '\n');
  } else {
    console.log(report);
  }

  if (result.suppressed.length > 0) {
    process.stderr.write(`agentlint: ${result.suppressed.length} finding(s) suppressed by baseline\n`);
  }
  process.exit(result.failed ? 1 : 0);
}

main();
