import type { Rule } from '../types.js';

/** AL006 — MCP server launched from a mutable (unpinned) package reference. */
export const al006: Rule = {
  meta: {
    id: 'AL006',
    name: 'mutable-server-pin',
    shortDescription: 'MCP server launched from an unpinned / mutable package reference',
    severity: 'high',
    confidence: 'high',
    owasp: ['LLM05 Supply Chain'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const server of model.servers) {
      const ref = server.packageRef;
      if (!ref || ref.pinned) continue;
      const spec = ref.versionSpec ? `"${ref.name}@${ref.versionSpec}"` : `"${ref.name}" with no version`;
      findings.push({
        message: `Server "${server.name}" is launched via ${ref.launcher} from ${spec}, a mutable reference. Whatever the registry serves next run — including a compromised release — executes with this agent's privileges.`,
        remediation: `Pin "${ref.name}" to an exact version (e.g. "${ref.name}@1.2.3") or a content digest, and update it deliberately through your normal dependency-review process.`,
        location: server.source,
      });
    }
    return findings;
  },
};
