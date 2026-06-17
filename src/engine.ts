import { createHash } from 'node:crypto';
import type { Finding, Rule, ScanModel, Severity } from './types.js';
import { rules as allRules } from './rules/index.js';

/** Per-rule overrides resolved from the config file. */
export interface RuleSettings {
  enabled?: boolean;
  severity?: Severity;
}

export interface EngineOptions {
  ruleSettings?: Record<string, RuleSettings>;
  rules?: Rule[];
}

const SEVERITY_ORDER: Record<Severity, number> = { high: 0, medium: 1, low: 2 };

/**
 * Run every enabled rule over the model and return findings sorted by
 * file, line, then rule ID — a deterministic order for stable output.
 */
export function runRules(model: ScanModel, options: EngineOptions = {}): Finding[] {
  const rules = options.rules ?? allRules;
  const settings = options.ruleSettings ?? {};
  const findings: Finding[] = [];

  for (const rule of rules) {
    const override = settings[rule.meta.id];
    const enabled = override?.enabled ?? rule.meta.defaultEnabled;
    if (!enabled) continue;
    const severity = override?.severity ?? rule.meta.severity;
    for (const partial of rule.check(model)) {
      findings.push({
        ruleId: rule.meta.id,
        ruleName: rule.meta.name,
        severity,
        confidence: rule.meta.confidence,
        owasp: rule.meta.owasp,
        message: partial.message,
        remediation: partial.remediation,
        location: partial.location,
        fingerprint: fingerprint(rule.meta.id, partial.location.file, partial.location.jsonPath),
      });
    }
  }

  findings.sort(
    (a, b) =>
      a.location.file.localeCompare(b.location.file) ||
      (a.location.line ?? 0) - (b.location.line ?? 0) ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.location.jsonPath.localeCompare(b.location.jsonPath),
  );
  return findings;
}

/** Stable identity for a finding, used by baseline suppression. */
export function fingerprint(ruleId: string, file: string, jsonPath: string): string {
  return createHash('sha256').update(`${ruleId}|${file}|${jsonPath}`).digest('hex').slice(0, 16);
}

export function meetsThreshold(severity: Severity, threshold: Severity): boolean {
  return SEVERITY_ORDER[severity] <= SEVERITY_ORDER[threshold];
}
