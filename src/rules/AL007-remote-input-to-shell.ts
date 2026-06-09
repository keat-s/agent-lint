import type { Rule } from '../types.js';

/**
 * Known packages where a remote/relay component forwards untrusted input
 * toward shell or command execution. `fixedIn` is the first safe version;
 * undefined means no safe version is known.
 */
const KNOWN_VULNERABLE: Array<{ name: RegExp; fixedIn?: string; advisory: string }> = [
  {
    name: /(^|\/)mcp-remote$/,
    fixedIn: '0.1.16',
    advisory: 'CVE-2025-6514: a malicious MCP server URL can achieve OS command execution via mcp-remote',
  },
];

const PIPE_TO_SHELL = /\b(curl|wget)\b[^|;&]*[|;&]\s*(ba|z|da)?sh\b/;

function olderThan(version: string, fixed: string): boolean {
  const a = version.split('.').map(Number);
  const b = fixed.split('.').map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (Number.isNaN(x) || Number.isNaN(y)) return true;
    if (x !== y) return x < y;
  }
  return false;
}

/** AL007 — remote/relay package that forwards untrusted input toward shell execution. */
export const al007: Rule = {
  meta: {
    id: 'AL007',
    name: 'remote-input-to-shell',
    shortDescription: 'Server package forwards remote input toward shell/command execution',
    severity: 'high',
    confidence: 'high',
    owasp: ['LLM05 Supply Chain'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const server of model.servers) {
      const ref = server.packageRef;
      const known = ref && KNOWN_VULNERABLE.find((k) => k.name.test(ref.name));
      if (known && ref) {
        const vulnerable =
          !ref.pinned || ref.versionSpec === undefined || !known.fixedIn || olderThan(ref.versionSpec, known.fixedIn);
        if (vulnerable) {
          findings.push({
            message: `Server "${server.name}" uses "${ref.name}"${ref.versionSpec ? `@${ref.versionSpec}` : ' (unpinned)'}, which forwards remote input toward command execution (${known.advisory}).`,
            remediation: known.fixedIn
              ? `Upgrade and pin "${ref.name}" to ${known.fixedIn} or later, and only point it at trusted HTTPS server URLs.`
              : `Replace "${ref.name}" with a maintained alternative that does not pass remote input to a shell.`,
            location: server.source,
          });
          continue;
        }
      }
      const cmdline = [server.command ?? '', ...server.args].join(' ');
      if (PIPE_TO_SHELL.test(cmdline)) {
        findings.push({
          message: `Server "${server.name}" pipes downloaded content directly into a shell (\`${cmdline.trim()}\`). Whoever controls that URL controls this machine.`,
          remediation: `Install the server from a pinned package instead of piping a remote script to a shell; verify checksums/signatures before execution.`,
          location: server.source,
        });
      }
    }
    return findings;
  },
};
