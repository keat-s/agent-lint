import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { DEFAULT_CONFIG, loadBaseline, loadConfig } from '../src/config.js';
import { runRules } from '../src/engine.js';
import { makeServer, makeTool, modelOf } from './helpers.js';

function tmpDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'agentlint-test-'));
}

describe('config loader', () => {
  it('returns defaults when no config file exists', () => {
    const dir = tmpDir();
    const config = loadConfig(dir);
    assert.deepEqual(config, DEFAULT_CONFIG);
  });

  it('loads YAML config with rule overrides, threshold, and baseline', () => {
    const dir = tmpDir();
    fs.writeFileSync(
      path.join(dir, 'agentlint.config.yaml'),
      [
        'severityThreshold: high',
        'baseline: ./accepted.json',
        'rules:',
        '  AL011: true',
        '  AL003: false',
        '  AL005:',
        '    severity: low',
      ].join('\n'),
    );
    const config = loadConfig(dir);
    assert.equal(config.severityThreshold, 'high');
    assert.equal(config.baseline, path.join(dir, 'accepted.json'));
    assert.deepEqual(config.rules['AL011'], { enabled: true });
    assert.deepEqual(config.rules['AL003'], { enabled: false });
    assert.deepEqual(config.rules['AL005'], { severity: 'low' });
  });

  it('loads JSON config', () => {
    const dir = tmpDir();
    fs.writeFileSync(
      path.join(dir, 'agentlint.config.json'),
      JSON.stringify({ severityThreshold: 'low', rules: { AL001: { enabled: false } } }),
    );
    const config = loadConfig(dir);
    assert.equal(config.severityThreshold, 'low');
    assert.deepEqual(config.rules['AL001'], { enabled: false });
  });

  it('rejects invalid severities', () => {
    const dir = tmpDir();
    fs.writeFileSync(path.join(dir, 'agentlint.config.yaml'), 'severityThreshold: catastrophic');
    assert.throws(() => loadConfig(dir), /severityThreshold/);
  });
});

describe('engine + config integration', () => {
  it('rule overrides enable opt-in rules and disable defaults', () => {
    const model = modelOf({
      servers: [makeServer({ env: { API_TOKEN: 'static-token-value-123' } })],
      tools: [makeTool({ scopes: ['*'] })],
    });
    const defaults = runRules(model);
    assert.ok(defaults.some((f) => f.ruleId === 'AL001'));
    assert.ok(!defaults.some((f) => f.ruleId === 'AL011'), 'AL011 must be off by default');

    const overridden = runRules(model, {
      ruleSettings: { AL011: { enabled: true }, AL001: { enabled: false } },
    });
    assert.ok(overridden.some((f) => f.ruleId === 'AL011'));
    assert.ok(!overridden.some((f) => f.ruleId === 'AL001'));
  });

  it('severity overrides flow into findings', () => {
    const model = modelOf({ tools: [makeTool({ scopes: ['*'] })] });
    const findings = runRules(model, { ruleSettings: { AL001: { severity: 'low' } } });
    assert.equal(findings[0]!.severity, 'low');
  });
});

describe('baseline', () => {
  it('round-trips fingerprints', () => {
    const dir = tmpDir();
    const file = path.join(dir, 'baseline.json');
    fs.writeFileSync(file, JSON.stringify({ fingerprints: ['abc123', 'def456'] }));
    assert.deepEqual(loadBaseline(file).fingerprints, ['abc123', 'def456']);
  });

  it('rejects malformed baseline files', () => {
    const dir = tmpDir();
    const file = path.join(dir, 'baseline.json');
    fs.writeFileSync(file, JSON.stringify({ nope: true }));
    assert.throws(() => loadBaseline(file), /Invalid baseline/);
  });
});
