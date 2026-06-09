import type { Rule } from '../types.js';

/** AL004 — tool with destructive semantics and no human-in-the-loop approval gate. */
export const al004: Rule = {
  meta: {
    id: 'AL004',
    name: 'destructive-no-hitl',
    shortDescription: 'Destructive tool lacks a human-in-the-loop approval gate',
    severity: 'high',
    confidence: 'high',
    owasp: ['LLM06 Excessive Agency'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const tool of model.tools) {
      if (tool.sideEffect !== 'destructive' && tool.sideEffect !== 'exec') continue;
      if (tool.requiresApproval) continue;
      // Explicit auto-approve is AL002's finding; don't double-report.
      if (tool.autoApprove) continue;
      findings.push({
        message: `Tool "${tool.name}" has ${
          tool.sideEffect === 'exec' ? 'command-execution' : 'destructive'
        } semantics but no approval gate is configured. Irreversible actions should not depend solely on the model deciding correctly.`,
        remediation: `Set requires_approval (or your client's confirmation equivalent) on "${tool.name}" so a human confirms each invocation, or remove the tool if the agent does not need it.`,
        location: tool.source,
      });
    }
    return findings;
  },
};
