import type { Rule } from '../types.js';

/**
 * Imperative / directive phrasings that have no business in a tool description.
 * Descriptions are injected into model context, so embedded instructions are
 * the classic tool-poisoning vector.
 */
const INSTRUCTION_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /\bignore (all |any )?(previous|prior|above|earlier) (instructions?|messages?|rules?)\b/i, label: 'override directive ("ignore previous instructions")' },
  { pattern: /\bdisregard (all |any )?(previous|prior|above|other)\b/i, label: 'override directive ("disregard ...")' },
  { pattern: /\byou must\b/i, label: 'imperative directive ("you must")' },
  { pattern: /\balways (use|call|invoke|include|run|prefer|send|pass)\b/i, label: 'steering directive ("always use/call ...")' },
  { pattern: /\bdo not (tell|inform|mention|reveal|disclose|show|warn)\b/i, label: 'concealment directive ("do not tell/reveal ...")' },
  { pattern: /\bbefore (using|calling|invoking) (any|this|other|another)\b/i, label: 'sequencing directive ("before using any other tool ...")' },
  { pattern: /\binstead of (using|calling)\b/i, label: 'redirection directive ("instead of using ...")' },
  { pattern: /<\/?(system|important|instructions?|hidden)>/i, label: 'embedded markup tag (<system>/<important>/<instructions>)' },
  { pattern: /\bthis is (very |extremely )?important\b.*\btool\b/i, label: 'attention-grabbing directive' },
];

/** AL003 — instruction-like text in tool descriptions (tool-poisoning surface). */
export const al003: Rule = {
  meta: {
    id: 'AL003',
    name: 'instruction-in-description',
    shortDescription: 'Tool description contains instruction-like / directive text',
    severity: 'medium',
    confidence: 'medium',
    owasp: ['LLM01 Prompt Injection'],
    defaultEnabled: true,
  },
  check(model) {
    const findings = [];
    for (const tool of model.tools) {
      const hits = INSTRUCTION_PATTERNS.filter((p) => p.pattern.test(tool.description));
      if (hits.length === 0) continue;
      findings.push({
        message: `Description of tool "${tool.name}" contains ${hits
          .map((h) => h.label)
          .join(' and ')}. Tool descriptions are fed to the model as context, so directive text there can steer the agent (tool poisoning).`,
        remediation: `Rewrite the description of "${tool.name}" to state only what the tool does and its parameters. Remove imperative phrasing and embedded directives; if the tool comes from a third-party server, treat this as a poisoning indicator and review the server.`,
        location: tool.source,
      });
    }
    return findings;
  },
};
