import type { Rule } from '../types.js';

const STATE_CHANGING = new Set(['write', 'destructive', 'exec']);
const WILDCARD_PATTERN = /^(\*|\*\*|\/|\.\/?)$/;

/** AL005 — state-changing tool with no resource filter: it can act on anything. */
export const al005: Rule = {
  meta: {
    id: 'AL005',
    name: 'unbounded-resource-scope',
    shortDescription: 'State-changing tool has no resource filter or pattern',
    severity: 'medium',
    confidence: 'medium',
    owasp: ['LLM06 Excessive Agency'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const tool of model.tools) {
      if (!STATE_CHANGING.has(tool.sideEffect)) continue;
      const hasBoundedPattern =
        tool.resourcePattern !== undefined && !WILDCARD_PATTERN.test(tool.resourcePattern);
      const hasBoundedScope = tool.scopes.some((s) => !s.includes('*'));
      if (hasBoundedPattern || hasBoundedScope) continue;
      const reason =
        tool.resourcePattern !== undefined
          ? `its resource pattern is the wildcard "${tool.resourcePattern}"`
          : 'no resource pattern or scope restricts what it may act on';
      findings.push({
        message: `Tool "${tool.name}" can change state but ${reason}. An agent acting on the wrong target has nothing to stop it.`,
        remediation: `Add a resource pattern (path glob, table name, repo, bucket prefix, ...) to "${tool.name}" that bounds it to the resources this agent's task actually requires.`,
        location: tool.source,
      });
    }
    return findings;
  },
};
