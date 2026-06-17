import { isPlaceholder } from '../classify.js';
import type { Rule } from '../types.js';

const CREDENTIAL_KEY = /(api[_-]?key|token|secret|password|credential)/i;
const EXPIRY_KEY = /(expir|ttl|lifetime|max[_-]?age|valid[_-]?(until|for)|duration)/i;

/**
 * AL011 — credentials configured with no expiry / lifetime bound.
 * Low confidence (configs rarely encode lifetimes even when tokens have them),
 * so this rule is opt-in.
 */
export const al011: Rule = {
  meta: {
    id: 'AL011',
    name: 'no-credential-expiry',
    shortDescription: 'Credential configured without an expiry or lifetime bound',
    severity: 'low',
    confidence: 'low',
    owasp: ['LLM06 Excessive Agency'],
    defaultEnabled: false,
  },
  check(model) {
    const findings = [];
    for (const server of model.servers) {
      const keys = Object.keys(server.env);
      const credKeys = keys.filter((k) => CREDENTIAL_KEY.test(k) && server.env[k] !== undefined && !isPlaceholder(server.env[k]!));
      if (credKeys.length === 0) continue;
      if (keys.some((k) => EXPIRY_KEY.test(k))) continue;
      findings.push({
        message: `Server "${server.name}" is configured with credential${credKeys.length > 1 ? 's' : ''} ${credKeys
          .map((k) => `"${k}"`)
          .join(', ')} and no expiry/lifetime bound. Long-lived tokens turn any leak into permanent access.`,
        remediation: `Issue short-lived, scope-limited tokens for "${server.name}" (OAuth with refresh, cloud STS, fine-grained PATs with expiry) instead of static long-lived credentials.`,
        location: server.source,
      });
    }
    return findings;
  },
};
