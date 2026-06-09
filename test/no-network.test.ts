import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, it } from 'node:test';
import { scan } from '../src/index.js';
import { FIXTURES, REPO_ROOT } from './helpers.js';

describe('offline guarantee', () => {
  it('completes a scan with all network entry points booby-trapped', () => {
    const trap = () => {
      throw new Error('network access attempted during scan');
    };
    const originalFetch = globalThis.fetch;
    (globalThis as Record<string, unknown>)['fetch'] = trap;
    try {
      const vulnerable = scan(path.join(FIXTURES, 'vulnerable'));
      const clean = scan(path.join(FIXTURES, 'clean'));
      assert.ok(vulnerable.findings.length > 0);
      assert.equal(clean.findings.length, 0);
    } finally {
      (globalThis as Record<string, unknown>)['fetch'] = originalFetch;
    }
  });

  it('ships no network-capable imports in the analysis path', () => {
    const dir = path.join(REPO_ROOT, 'dist', 'src');
    const offenders: string[] = [];
    const visit = (p: string) => {
      for (const entry of fs.readdirSync(p)) {
        const full = path.join(p, entry);
        if (fs.statSync(full).isDirectory()) visit(full);
        else if (entry.endsWith('.js')) {
          const text = fs.readFileSync(full, 'utf8');
          if (/from\s+['"](node:)?(https?|net|dns|tls|dgram)['"]/.test(text)) {
            offenders.push(path.relative(dir, full));
          }
        }
      }
    };
    visit(dir);
    assert.deepEqual(offenders, [], `network modules imported by: ${offenders.join(', ')}`);
  });

  it('scans a typical repo in well under a second', () => {
    const start = performance.now();
    scan(FIXTURES);
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 1000, `scan took ${elapsed.toFixed(0)}ms`);
  });
});
