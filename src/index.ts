import * as fs from 'node:fs';
import { loadBaseline, loadConfig, type AgentlintConfig } from './config.js';
import { discover, type DiscoveryResult } from './discovery.js';
import { meetsThreshold, runRules } from './engine.js';
import type { Finding, Severity } from './types.js';

export interface ScanOptions {
  configPath?: string;
  baselinePath?: string;
  severityThreshold?: Severity;
}

export interface ScanResult {
  findings: Finding[];
  /** Findings suppressed by the baseline file. */
  suppressed: Finding[];
  filesScanned: number;
  parseErrors: DiscoveryResult['parseErrors'];
  config: AgentlintConfig;
  /** True when findings at/above the threshold remain after suppression. */
  failed: boolean;
}

/**
 * Scan a file or directory: discover configs, run rules, apply baseline and
 * threshold. Pure local computation — no network access on any path.
 */
export function scan(target: string, options: ScanOptions = {}): ScanResult {
  if (!fs.existsSync(target)) {
    throw new Error(`Path not found: ${target}`);
  }
  const config = loadConfig(target, options.configPath);
  if (options.severityThreshold) config.severityThreshold = options.severityThreshold;
  if (options.baselinePath) config.baseline = options.baselinePath;

  const { model, parseErrors } = discover(target);
  const all = runRules(model, { ruleSettings: config.rules });

  let findings = all;
  let suppressed: Finding[] = [];
  if (config.baseline && fs.existsSync(config.baseline)) {
    const baseline = new Set(loadBaseline(config.baseline).fingerprints);
    suppressed = all.filter((f) => baseline.has(f.fingerprint));
    findings = all.filter((f) => !baseline.has(f.fingerprint));
  }

  const failed = findings.some((f) => meetsThreshold(f.severity, config.severityThreshold));
  return { findings, suppressed, filesScanned: model.files.length, parseErrors, config, failed };
}

export { discover } from './discovery.js';
export { runRules, fingerprint, meetsThreshold } from './engine.js';
export { rules } from './rules/index.js';
export { adapters, parseFile, type Adapter } from './adapters/index.js';
export { toSarif } from './reporters/sarif.js';
export { toText } from './reporters/text.js';
export { toJson } from './reporters/json.js';
export { loadConfig, loadBaseline, DEFAULT_CONFIG, type AgentlintConfig } from './config.js';
export * from './types.js';
