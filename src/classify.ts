import type { SideEffectClass } from './types.js';

const DESTRUCTIVE_VERBS =
  /\b(delete|drop|destroy|remove|truncate|wipe|purge|terminate|kill|revoke|transfer|overwrite|format|erase)\b/;
const EXEC_VERBS = /\b(exec(ute)?|shell|eval|spawn|subprocess|bash|powershell|run command)\b/;
const EGRESS_VERBS =
  /\b(http request|curl|webhook|send email|send message|post request|upload|browse|download url|publish|fetch url)\b/;
const WRITE_VERBS = /\b(write|create|update|insert|set|put|push|move|rename|modify|append|patch|commit|send)\b/;
const READ_VERBS = /\b(read|get|list|search|query|view|describe|show|find|lookup|retrieve|fetch)\b/;

/** Lower-case and split snake/kebab/camel case so verb regexes see word boundaries. */
function normalize(text: string): string {
  return text
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/[_\-./]+/g, ' ')
    .toLowerCase();
}

/**
 * Classify a tool's side effect from MCP tool annotations when present,
 * falling back to verb heuristics over the name and description.
 */
export function classifySideEffect(
  name: string,
  description: string,
  annotations?: {
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    openWorldHint?: boolean;
  },
): SideEffectClass {
  if (annotations?.readOnlyHint === true) return 'read';
  if (annotations?.destructiveHint === true) return 'destructive';
  const text = normalize(`${name} ${description}`);
  if (DESTRUCTIVE_VERBS.test(text)) return 'destructive';
  if (EXEC_VERBS.test(text)) return 'exec';
  if (EGRESS_VERBS.test(text)) return 'network-egress';
  if (WRITE_VERBS.test(text)) return 'write';
  if (READ_VERBS.test(text)) return 'read';
  return 'unknown';
}

/** Side-effect classes that can change state or move data off the host. */
export const HIGH_IMPACT: ReadonlySet<SideEffectClass> = new Set([
  'write',
  'destructive',
  'exec',
  'network-egress',
]);

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** True when a host string refers to the local loopback interface. */
export function isLoopbackHost(host: string): boolean {
  return LOOPBACK_HOSTS.has(host.toLowerCase()) || host.toLowerCase().startsWith('127.');
}

/** True when a string is a placeholder reference (env expansion, template) rather than a literal value. */
export function isPlaceholder(value: string): boolean {
  return /^\$\{?[A-Z0-9_]+\}?$/i.test(value) || /\{\{.*\}\}/.test(value) || value === '';
}
