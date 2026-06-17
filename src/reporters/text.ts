import type { Finding, Severity } from '../types.js';

const COLORS: Record<Severity, string> = { high: '\x1b[31m', medium: '\x1b[33m', low: '\x1b[36m' };
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';

/** Human-readable terminal report. `color: false` yields plain markdown-ish text. */
export function toText(findings: Finding[], filesScanned: number, color: boolean): string {
  const paint = (code: string, s: string) => (color ? `${code}${s}${RESET}` : s);
  const lines: string[] = [];

  for (const f of findings) {
    const where = f.location.line !== undefined ? `${f.location.file}:${f.location.line}` : f.location.file;
    lines.push(
      `${paint(COLORS[f.severity], `${f.severity.toUpperCase()}`)} ${paint(BOLD, f.ruleId)} (${f.ruleName}) ${where}`,
    );
    lines.push(`  ${f.message}`);
    lines.push(`  ${paint(BOLD, 'fix:')} ${f.remediation}`);
    lines.push(`  owasp: ${f.owasp.join(', ')} | confidence: ${f.confidence} | fingerprint: ${f.fingerprint}`);
    lines.push('');
  }

  const counts: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity]++;
  const summary =
    findings.length === 0
      ? `No findings. Scanned ${filesScanned} config file${filesScanned === 1 ? '' : 's'}.`
      : `${findings.length} finding${findings.length === 1 ? '' : 's'} (${counts.high} high, ${counts.medium} medium, ${counts.low} low) across ${filesScanned} config file${filesScanned === 1 ? '' : 's'}.`;
  lines.push(paint(BOLD, summary));
  return lines.join('\n');
}
