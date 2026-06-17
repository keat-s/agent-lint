import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { ScanModel, ServerRecord, ToolRecord } from '../src/types.js';

/** Repo root, resolved from the compiled test location (dist/test/). */
export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const FIXTURES = path.join(REPO_ROOT, 'fixtures');

export function makeTool(overrides: Partial<ToolRecord> = {}): ToolRecord {
  return {
    name: 'sample_tool',
    description: 'A sample tool.',
    scopes: [],
    sideEffect: 'unknown',
    dataSource: 'unknown',
    credentialRefs: [],
    literals: [],
    autoApprove: false,
    requiresApproval: false,
    source: { file: 'test.json', jsonPath: '/tools/0', line: 1 },
    ...overrides,
  };
}

export function makeServer(overrides: Partial<ServerRecord> = {}): ServerRecord {
  return {
    name: 'sample-server',
    args: [],
    transport: 'stdio',
    env: {},
    autoApproveTools: [],
    tools: [],
    source: { file: 'test.json', jsonPath: '/mcpServers/sample-server', line: 1 },
    ...overrides,
  };
}

export function modelOf(parts: { tools?: ToolRecord[]; servers?: ServerRecord[] } = {}): ScanModel {
  return {
    tools: parts.tools ?? [],
    servers: parts.servers ?? [],
    files: ['test.json'],
  };
}
