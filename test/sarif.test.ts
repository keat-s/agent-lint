import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { createRequire } from 'node:module';
import { scan } from '../src/index.js';
import { toSarif } from '../src/reporters/sarif.js';
import { FIXTURES, REPO_ROOT } from './helpers.js';

interface AjvLike {
  new (opts: object): {
    compile(schema: unknown): ((data: unknown) => boolean) & { errors?: unknown[] | null };
  };
}
const require = createRequire(import.meta.url);
const ajvModule = require('ajv-draft-04') as { default?: AjvLike };
const Ajv04 = (ajvModule.default ?? ajvModule) as AjvLike;

const SNAPSHOT = path.join(REPO_ROOT, 'test', 'snapshots', 'vulnerable.sarif.json');
const SCHEMA = path.join(REPO_ROOT, 'test', 'schemas', 'sarif-schema-2.1.0.json');

// Fixed version string so snapshots don't churn on releases.
function sarifForVulnerableFixtures(): string {
  const result = scan(path.join(FIXTURES, 'vulnerable'));
  return toSarif(result.findings, '0.0.0-test');
}

describe('SARIF reporter', () => {
  it('validates against the SARIF 2.1.0 schema', () => {
    const schema = JSON.parse(fs.readFileSync(SCHEMA, 'utf8'));
    const ajv = new Ajv04({ strict: false, allErrors: true });
    const validate = ajv.compile(schema);
    const log = JSON.parse(sarifForVulnerableFixtures());
    const valid = validate(log);
    assert.ok(valid, `SARIF schema violations: ${JSON.stringify(validate.errors?.slice(0, 5), null, 2)}`);
  });

  it('has the structure GitHub code scanning requires', () => {
    const log = JSON.parse(sarifForVulnerableFixtures());
    assert.equal(log.version, '2.1.0');
    const run = log.runs[0];
    assert.equal(run.tool.driver.name, 'agentlint');
    assert.ok(run.tool.driver.rules.length > 0);
    for (const result of run.results) {
      assert.ok(result.ruleId);
      assert.ok(['error', 'warning', 'note'].includes(result.level));
      assert.ok(result.message.text.length > 0);
      assert.ok(result.locations[0].physicalLocation.artifactLocation.uri);
      assert.ok(result.locations[0].physicalLocation.region.startLine >= 1);
      const rule = run.tool.driver.rules[result.ruleIndex];
      assert.equal(rule.id, result.ruleId);
    }
  });

  it('matches the committed snapshot (set UPDATE_SNAPSHOTS=1 to regenerate)', () => {
    const actual = sarifForVulnerableFixtures();
    if (process.env['UPDATE_SNAPSHOTS'] === '1') {
      fs.writeFileSync(SNAPSHOT, actual + '\n');
      return;
    }
    assert.ok(fs.existsSync(SNAPSHOT), 'snapshot missing — run tests once with UPDATE_SNAPSHOTS=1');
    const expected = fs.readFileSync(SNAPSHOT, 'utf8').trimEnd();
    assert.equal(actual, expected);
  });

  it('is deterministic across runs', () => {
    assert.equal(sarifForVulnerableFixtures(), sarifForVulnerableFixtures());
  });
});
