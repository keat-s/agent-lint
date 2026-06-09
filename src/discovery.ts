import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseFile } from './adapters/index.js';
import type { ScanModel } from './types.js';

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.venv', 'venv']);
const SKIP_FILES = new Set(['package.json', 'package-lock.json', 'tsconfig.json', 'deno.json']);
const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** Result of scanning a path: the normalized model plus skipped-file notes. */
export interface DiscoveryResult {
  model: ScanModel;
  /** Files that looked like JSON but failed to parse. */
  parseErrors: Array<{ file: string; error: string }>;
}

/**
 * Walk `target` (file or directory), parse every candidate JSON config with
 * the adapter registry, and merge the results into one ScanModel. Purely
 * local file I/O — no network.
 */
export function discover(target: string, root = target): DiscoveryResult {
  const model: ScanModel = { servers: [], tools: [], files: [] };
  const parseErrors: DiscoveryResult['parseErrors'] = [];
  const rootDir = fs.statSync(root).isDirectory() ? root : path.dirname(root);

  const visit = (p: string): void => {
    const stat = fs.statSync(p);
    if (stat.isDirectory()) {
      if (SKIP_DIRS.has(path.basename(p))) return;
      for (const entry of fs.readdirSync(p).sort()) visit(path.join(p, entry));
      return;
    }
    if (!p.endsWith('.json') || SKIP_FILES.has(path.basename(p))) return;
    if (path.basename(p).startsWith('.agentlint')) return;
    if (stat.size > MAX_FILE_BYTES) return;

    const rel = path.relative(rootDir, p) || path.basename(p);
    const text = fs.readFileSync(p, 'utf8');
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch (err) {
      parseErrors.push({ file: rel, error: err instanceof Error ? err.message : String(err) });
      return;
    }
    const parsed = parseFile(json, rel, text);
    if (!parsed) return;
    model.files.push(rel);
    model.servers.push(...parsed.servers);
    model.tools.push(...parsed.tools);
  };

  visit(target);
  return { model, parseErrors };
}
