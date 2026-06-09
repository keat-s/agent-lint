import type { Rule, ToolRecord } from '../types.js';

function isBroadRead(tool: ToolRecord): boolean {
  if (tool.sideEffect !== 'read') return false;
  const wildcardScope = tool.scopes.some((s) => s.includes('*'));
  const unbounded = tool.scopes.length === 0 && tool.resourcePattern === undefined;
  return wildcardScope || unbounded;
}

function isOpenEgress(tool: ToolRecord): boolean {
  return tool.sideEffect === 'network-egress' && !tool.requiresApproval;
}

/** AL010 — one agent holds both broad data-read and ungated network-egress tools. */
export const al010: Rule = {
  meta: {
    id: 'AL010',
    name: 'exfiltration-composite',
    shortDescription: 'Agent combines broad data-read tools with ungated network egress',
    severity: 'medium',
    confidence: 'medium',
    owasp: ['LLM06 Excessive Agency'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    const byFile = new Map<string, ToolRecord[]>();
    for (const tool of model.tools) {
      const list = byFile.get(tool.source.file) ?? [];
      list.push(tool);
      byFile.set(tool.source.file, list);
    }
    for (const tools of byFile.values()) {
      const reads = tools.filter(isBroadRead);
      const egress = tools.filter(isOpenEgress);
      if (reads.length === 0 || egress.length === 0) continue;
      for (const out of egress) {
        const readNames = reads.map((t) => `"${t.name}"`).join(', ');
        findings.push({
          message: `This agent grants broad data-read tool${reads.length > 1 ? 's' : ''} ${readNames} alongside network-egress tool "${out.name}" with no approval gate between them — a complete, unattended exfiltration path if the agent is prompt-injected.`,
          remediation: `Break the path: narrow the read tools' scope, require approval on "${out.name}", or split read and egress capabilities into separate agents/sessions.`,
          location: out.source,
        });
      }
    }
    return findings;
  },
};
