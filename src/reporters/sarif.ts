import type { Finding, Severity } from '../types.js';
import { rules } from '../rules/index.js';

const SARIF_LEVEL: Record<Severity, string> = { high: 'error', medium: 'warning', low: 'note' };
const SECURITY_SEVERITY: Record<Severity, string> = { high: '8.0', medium: '5.0', low: '3.0' };

/**
 * Render findings as a SARIF 2.1.0 log, suitable for GitHub code scanning
 * upload. Output is deterministic for a given input.
 */
export function toSarif(findings: Finding[], toolVersion: string): string {
  const usedRuleIds = [...new Set(findings.map((f) => f.ruleId))].sort();
  const ruleIndex = new Map(usedRuleIds.map((id, i) => [id, i]));

  const sarifRules = usedRuleIds.map((id) => {
    const rule = rules.find((r) => r.meta.id === id);
    const meta = rule!.meta;
    return {
      id: meta.id,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
      helpUri: `https://github.com/keat-s/agent-lint#${meta.id.toLowerCase()}`,
      defaultConfiguration: { level: SARIF_LEVEL[meta.severity] },
      properties: {
        'security-severity': SECURITY_SEVERITY[meta.severity],
        confidence: meta.confidence,
        owasp: meta.owasp,
        tags: ['security', ...meta.owasp.map((o) => o.split(' ')[0])],
      },
    };
  });

  const results = findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: ruleIndex.get(f.ruleId),
    level: SARIF_LEVEL[f.severity],
    message: { text: `${f.message} Remediation: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.location.file.split('\\').join('/'), uriBaseId: 'SRCROOT' },
          region: { startLine: f.location.line ?? 1 },
        },
        logicalLocations: [{ fullyQualifiedName: f.location.jsonPath }],
      },
    ],
    partialFingerprints: { agentlintFingerprint: f.fingerprint },
    properties: { confidence: f.confidence, owasp: f.owasp },
  }));

  const log = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'agentlint',
            version: toolVersion,
            informationUri: 'https://github.com/keat-s/agent-lint',
            rules: sarifRules,
          },
        },
        originalUriBaseIds: { SRCROOT: { uri: 'file:///' } },
        results,
      },
    ],
  };
  return JSON.stringify(log, null, 2);
}
