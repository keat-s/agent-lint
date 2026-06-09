import type { Rule } from '../types.js';

const WILDCARD = /^(\*|\*\*|all|admin)$/i;
const WILDCARD_SUFFIX = /[:./]\*$/;

/** AL001 — tool granted `*`, `read:*`, `write:*` etc. where a narrow scope would do. */
export const al001: Rule = {
  meta: {
    id: 'AL001',
    name: 'wildcard-scope',
    shortDescription: 'Tool granted a wildcard or over-broad permission scope',
    severity: 'high',
    confidence: 'high',
    owasp: ['LLM06 Excessive Agency'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const tool of model.tools) {
      const broad = tool.scopes.filter((s) => WILDCARD.test(s) || WILDCARD_SUFFIX.test(s));
      if (broad.length === 0) continue;
      findings.push({
        message: `Tool "${tool.name}" is granted over-broad scope${broad.length > 1 ? 's' : ''} ${broad
          .map((s) => `"${s}"`)
          .join(', ')}. Wildcard permissions let a confused or hijacked agent act far beyond its task.`,
        remediation: `Replace ${broad.map((s) => `"${s}"`).join(', ')} with the narrowest scopes the tool actually needs (e.g. "read:issues" instead of "read:*").`,
        location: tool.source,
      });
    }
    return findings;
  },
};
