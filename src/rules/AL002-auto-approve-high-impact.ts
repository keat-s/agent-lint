import { HIGH_IMPACT } from '../classify.js';
import type { Rule } from '../types.js';

/** AL002 — destructive or external-effect tool configured to run without human gating. */
export const al002: Rule = {
  meta: {
    id: 'AL002',
    name: 'auto-approve-high-impact',
    shortDescription: 'High-impact tool configured with auto-approve / no confirmation',
    severity: 'high',
    confidence: 'high',
    owasp: ['LLM06 Excessive Agency'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const tool of model.tools) {
      if (!tool.autoApprove || !HIGH_IMPACT.has(tool.sideEffect)) continue;
      findings.push({
        message: `Tool "${tool.name}" has side-effect class "${tool.sideEffect}" but is configured to run without confirmation (auto-approve). A prompt-injected agent can invoke it silently.`,
        remediation: `Remove "${tool.name}" from the auto-approve/alwaysAllow list, or set requires_approval so a human confirms each invocation. Reserve auto-approve for read-only tools.`,
        location: tool.source,
      });
    }
    return findings;
  },
};
