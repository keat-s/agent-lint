import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { REPO_ROOT } from './helpers.js';

const CLI = path.join(REPO_ROOT, 'dist', 'src', 'cli.js');

function run(args: string[], cwd = REPO_ROOT) {
  const result = spawnSync(process.execPath, [CLI, ...args], { cwd, encoding: 'utf8' });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

describe('CLI', () => {
  it('scan fixtures/vulnerable exits 1 and flags the expected rules', () => {
    const { code, stdout } = run(['scan', 'fixtures/vulnerable', '--format', 'json']);
    assert.equal(code, 1);
    const report = JSON.parse(stdout);
    const ruleIds = new Set(report.findings.map((f: { ruleId: string }) => f.ruleId));
    for (const expected of ['AL001', 'AL002', 'AL003', 'AL004', 'AL005', 'AL006', 'AL007', 'AL008', 'AL009', 'AL010']) {
      assert.ok(ruleIds.has(expected), `expected ${expected} to fire on fixtures/vulnerable`);
    }
    assert.ok(!ruleIds.has('AL011'), 'opt-in AL011 must not fire by default');
  });

  it('scan fixtures/clean exits 0 with zero findings', () => {
    const { code, stdout } = run(['scan', 'fixtures/clean', '--format', 'json']);
    assert.equal(code, 0);
    const report = JSON.parse(stdout);
    assert.equal(report.findings.length, 0);
    assert.equal(report.filesScanned, 3);
  });

  it('respects --severity-threshold', () => {
    // The vulnerable set has high findings, so even a high threshold fails...
    assert.equal(run(['scan', 'fixtures/vulnerable', '--severity-threshold', 'high']).code, 1);
    // ...but a clean set passes at any threshold.
    assert.equal(run(['scan', 'fixtures/clean', '--severity-threshold', 'low']).code, 0);
  });

  it('emits SARIF with --format sarif', () => {
    const { code, stdout } = run(['scan', 'fixtures/vulnerable', '--format', 'sarif']);
    assert.equal(code, 1);
    const log = JSON.parse(stdout);
    assert.equal(log.version, '2.1.0');
    assert.ok(log.runs[0].results.length > 0);
  });

  it('baseline suppresses accepted findings and --update-baseline writes them', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentlint-cli-'));
    fs.copyFileSync(path.join(REPO_ROOT, 'fixtures', 'vulnerable', 'mcp.json'), path.join(dir, 'mcp.json'));
    const baseline = path.join(dir, 'baseline.json');

    const update = run(['scan', dir, '--baseline', baseline, '--update-baseline']);
    assert.equal(update.code, 0);
    assert.ok(fs.existsSync(baseline));

    const second = run(['scan', dir, '--baseline', baseline, '--format', 'json']);
    assert.equal(second.code, 0, 'all findings should be suppressed by the baseline');
    assert.equal(JSON.parse(second.stdout).findings.length, 0);
    assert.match(second.stderr, /suppressed by baseline/);
  });

  it('honors a config file that enables opt-in rules', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentlint-cli-'));
    fs.copyFileSync(path.join(REPO_ROOT, 'fixtures', 'vulnerable', 'mcp.json'), path.join(dir, 'mcp.json'));
    fs.writeFileSync(path.join(dir, 'agentlint.config.yaml'), 'rules:\n  AL011: true\n');
    const { stdout } = run(['scan', dir, '--format', 'json']);
    const ruleIds = new Set(JSON.parse(stdout).findings.map((f: { ruleId: string }) => f.ruleId));
    assert.ok(ruleIds.has('AL011'), 'config should enable AL011');
  });

  it('list-rules prints every rule with its default state', () => {
    const { code, stdout } = run(['list-rules']);
    assert.equal(code, 0);
    for (const id of ['AL001', 'AL006', 'AL011']) assert.match(stdout, new RegExp(id));
    assert.match(stdout, /AL011.*off/);
  });

  it('exits 2 on usage errors', () => {
    assert.equal(run(['scan', '.', '--format', 'xml']).code, 2);
    assert.equal(run(['scan', '/nonexistent/path']).code, 2);
    assert.equal(run(['frobnicate']).code, 2);
  });

  it('scans a single file target', () => {
    const { code, stdout } = run(['scan', 'fixtures/vulnerable/mcp.json', '--format', 'json']);
    assert.equal(code, 1);
    assert.ok(JSON.parse(stdout).findings.length > 0);
  });
});
