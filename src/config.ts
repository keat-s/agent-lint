import * as fs from 'node:fs';
import * as path from 'node:path';
import { parse as parseYaml } from 'yaml';
import type { RuleSettings } from './engine.js';
import type { Severity } from './types.js';

export interface AgentlintConfig {
  /** Per-rule overrides: enable/disable and severity. */
  rules: Record<string, RuleSettings>;
  /** Findings at or above this severity make the scan exit non-zero. */
  severityThreshold: Severity;
  /** Path to a baseline file of accepted finding fingerprints. */
  baseline?: string;
}

export const DEFAULT_CONFIG: AgentlintConfig = {
  rules: {},
  severityThreshold: 'medium',
};

const CONFIG_NAMES = [
  'agentlint.config.yaml',
  'agentlint.config.yml',
  'agentlint.config.json',
  '.agentlintrc.yaml',
  '.agentlintrc.json',
];

const SEVERITIES = new Set<string>(['high', 'medium', 'low']);

/**
 * Load config from an explicit path, or search the scan root for a default
 * config file. Zero-config: returns defaults when nothing is found.
 */
export function loadConfig(scanRoot: string, explicitPath?: string): AgentlintConfig {
  let file: string | undefined = explicitPath;
  if (!file) {
    const rootDir = fs.statSync(scanRoot).isDirectory() ? scanRoot : path.dirname(scanRoot);
    file = CONFIG_NAMES.map((n) => path.join(rootDir, n)).find((p) => fs.existsSync(p));
  }
  if (!file) return { ...DEFAULT_CONFIG };
  const text = fs.readFileSync(file, 'utf8');
  const raw: unknown = file.endsWith('.json') ? JSON.parse(text) : parseYaml(text);
  return normalize(raw, file);
}

function normalize(raw: unknown, file: string): AgentlintConfig {
  if (typeof raw !== 'object' || raw === null) {
    throw new Error(`Invalid config in ${file}: expected a mapping at the top level`);
  }
  const obj = raw as Record<string, unknown>;
  const config: AgentlintConfig = { ...DEFAULT_CONFIG, rules: {} };

  const threshold = obj['severityThreshold'] ?? obj['severity_threshold'];
  if (threshold !== undefined) {
    if (typeof threshold !== 'string' || !SEVERITIES.has(threshold)) {
      throw new Error(`Invalid config in ${file}: severityThreshold must be high|medium|low`);
    }
    config.severityThreshold = threshold as Severity;
  }

  const baseline = obj['baseline'];
  if (typeof baseline === 'string') {
    config.baseline = path.resolve(path.dirname(file), baseline);
  }

  const rules = obj['rules'];
  if (rules !== undefined) {
    if (typeof rules !== 'object' || rules === null) {
      throw new Error(`Invalid config in ${file}: "rules" must be a mapping of rule ID to settings`);
    }
    for (const [id, value] of Object.entries(rules as Record<string, unknown>)) {
      const settings: RuleSettings = {};
      if (typeof value === 'boolean') {
        settings.enabled = value;
      } else if (typeof value === 'object' && value !== null) {
        const v = value as Record<string, unknown>;
        if (typeof v['enabled'] === 'boolean') settings.enabled = v['enabled'];
        const sev = v['severity'];
        if (sev !== undefined) {
          if (typeof sev !== 'string' || !SEVERITIES.has(sev)) {
            throw new Error(`Invalid config in ${file}: rules.${id}.severity must be high|medium|low`);
          }
          settings.severity = sev as Severity;
        }
      } else {
        throw new Error(`Invalid config in ${file}: rules.${id} must be a boolean or {enabled, severity}`);
      }
      config.rules[id] = settings;
    }
  }
  return config;
}

/** Baseline file shape: fingerprints of accepted findings. */
export interface Baseline {
  fingerprints: string[];
}

export function loadBaseline(file: string): Baseline {
  const raw: unknown = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (typeof raw !== 'object' || raw === null || !Array.isArray((raw as Record<string, unknown>)['fingerprints'])) {
    throw new Error(`Invalid baseline file ${file}: expected {"fingerprints": [...]}`);
  }
  return { fingerprints: ((raw as Record<string, unknown>)['fingerprints'] as unknown[]).filter(
    (f): f is string => typeof f === 'string',
  ) };
}
