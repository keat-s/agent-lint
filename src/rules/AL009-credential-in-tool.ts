import { isPlaceholder } from '../classify.js';
import type { Rule, RuleFinding, SourceLocation } from '../types.js';

/** Token formats that are secrets on sight, wherever they appear. */
const SECRET_FORMATS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\bAKIA[0-9A-Z]{16}\b/, label: 'AWS access key ID' },
  { pattern: /\bsk-[A-Za-z0-9_-]{20,}\b/, label: 'API secret key (sk-...)' },
  { pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/, label: 'Anthropic API key' },
  { pattern: /\bghp_[A-Za-z0-9]{36}\b/, label: 'GitHub personal access token' },
  { pattern: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/, label: 'GitHub fine-grained token' },
  { pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, label: 'Slack token' },
  { pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/, label: 'GitLab token' },
  { pattern: /\bAIza[0-9A-Za-z_-]{35}\b/, label: 'Google API key' },
  { pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, label: 'private key material' },
  { pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}\b/, label: 'bearer token' },
];

const CREDENTIAL_KEY = /(api[_-]?key|token|secret|passwd|password|credential|private[_-]?key)/i;

function detectSecret(key: string, value: string): string | undefined {
  for (const f of SECRET_FORMATS) {
    if (f.pattern.test(value)) return f.label;
  }
  if (CREDENTIAL_KEY.test(key) && value.length >= 8 && !isPlaceholder(value)) {
    return `literal value under credential-named key "${key}"`;
  }
  return undefined;
}

/** AL009 — secret material reachable from a tool definition or server env. */
export const al009: Rule = {
  meta: {
    id: 'AL009',
    name: 'credential-in-tool-definition',
    shortDescription: 'Credential/secret embedded in a tool definition or server config',
    severity: 'high',
    confidence: 'high',
    owasp: ['LLM02 Sensitive Information Disclosure'],
    defaultEnabled: true,
  },
  check(model) {
    const findings: RuleFinding[] = [];
    const report = (what: string, where: string, location: SourceLocation, subject: string) => {
      findings.push({
        message: `${subject} embeds ${what} in ${where}. Anything in the config is readable by every process and person with repo access, and values reachable from tool definitions can leak into model context.`,
        remediation: `Remove the literal secret, rotate it now (assume it is compromised), and inject it at runtime via an environment-variable reference (e.g. "\${API_KEY}") or your secret manager.`,
        location,
      });
    };

    for (const server of model.servers) {
      for (const [key, value] of Object.entries(server.env)) {
        const hit = detectSecret(key, value);
        if (hit) report(hit, `env var "${key}"`, server.source, `Server "${server.name}"`);
      }
      for (const arg of server.args) {
        const hit = detectSecret('', arg);
        if (hit) report(hit, 'a launch argument', server.source, `Server "${server.name}"`);
      }
    }

    for (const tool of model.tools) {
      const descHit = detectSecret('', tool.description);
      if (descHit) report(descHit, 'its description', tool.source, `Tool "${tool.name}"`);
      for (const lit of tool.literals) {
        const hit = detectSecret(lit.key, lit.value);
        if (hit) {
          report(hit, `schema literal "${lit.key}"`, { ...tool.source, jsonPath: lit.jsonPath }, `Tool "${tool.name}"`);
        }
      }
    }
    return findings;
  },
};
