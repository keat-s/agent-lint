import { isLoopbackHost } from '../classify.js';
import type { Rule } from '../types.js';

const UNSPECIFIED_BIND = new Set(['0.0.0.0', '::', '[::]', '*']);

/** AL008 — HTTP/SSE MCP server reachable beyond loopback without an origin/host allow-list. */
export const al008: Rule = {
  meta: {
    id: 'AL008',
    name: 'network-exposed-no-origin-validation',
    shortDescription: 'Network-exposed MCP server lacks origin/host validation',
    severity: 'medium',
    confidence: 'medium',
    owasp: ['LLM05 Supply Chain', 'DNS rebinding (CVE-2025-66414 class)'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const server of model.servers) {
      if (server.transport !== 'http' && server.transport !== 'sse') continue;
      if (server.allowedOrigins && server.allowedOrigins.length > 0) continue;
      const host = server.host;
      if (!host) continue;

      let exposure: string | undefined;
      if (UNSPECIFIED_BIND.has(host)) {
        exposure = `binds to "${host}", accepting connections from any interface`;
      } else if (!isLoopbackHost(host) && server.url?.startsWith('http://')) {
        exposure = `uses cleartext HTTP to non-loopback host "${host}"`;
      }
      if (!exposure) continue;

      findings.push({
        message: `Server "${server.name}" (${server.transport} transport) ${exposure} with no origin/host allow-list configured. Local HTTP MCP servers without origin validation are exploitable from the browser via DNS rebinding (CVE-2025-66414 class).`,
        remediation: `Bind "${server.name}" to 127.0.0.1, or configure an explicit allowedOrigins/allowedHosts list and require authentication; use HTTPS for any non-loopback endpoint.`,
        location: server.source,
      });
    }
    return findings;
  },
};
