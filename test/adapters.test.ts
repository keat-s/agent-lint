import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { parseFile } from '../src/adapters/index.js';
import { parsePackageRef } from '../src/adapters/mcp.js';
import { classifySideEffect } from '../src/classify.js';

function parse(json: unknown) {
  const text = JSON.stringify(json, null, 2);
  const result = parseFile(json, 'input.json', text);
  assert.ok(result, 'expected an adapter to match');
  return result;
}

describe('mcp adapter', () => {
  it('parses servers, env, transport, and nested tools', () => {
    const result = parse({
      mcpServers: {
        files: {
          command: 'npx',
          args: ['-y', 'pkg@1.0.0'],
          env: { TOKEN: '${TOKEN}' },
          alwaysAllow: ['delete_file'],
          tools: [
            { name: 'delete_file', description: 'Delete a file.' },
            { name: 'read_file', description: 'Read a file.', scopes: ['fs:read'] },
          ],
        },
        remote: { type: 'sse', url: 'http://0.0.0.0:9000/sse' },
      },
    });
    assert.equal(result.adapter, 'mcp');
    assert.equal(result.servers.length, 2);
    const files = result.servers[0]!;
    assert.equal(files.transport, 'stdio');
    assert.deepEqual(files.env, { TOKEN: '${TOKEN}' });
    assert.equal(files.tools.length, 2);
    assert.equal(files.tools[0]!.autoApprove, true, 'alwaysAllow propagates to the tool');
    assert.equal(files.tools[1]!.autoApprove, false);
    assert.equal(files.tools[0]!.sideEffect, 'destructive');
    const remote = result.servers[1]!;
    assert.equal(remote.transport, 'sse');
    assert.equal(remote.host, '0.0.0.0');
  });

  it('records best-effort line numbers', () => {
    const json = { mcpServers: { alpha: { command: 'npx', args: ['x@1.0.0'] } } };
    const result = parseFile(json, 'f.json', JSON.stringify(json, null, 2));
    assert.ok(result!.servers[0]!.source.line! >= 2);
  });
});

describe('parsePackageRef pinning', () => {
  const cases: Array<[string, string[], boolean | undefined]> = [
    ['npx', ['-y', 'pkg@1.2.3'], true],
    ['npx', ['-y', 'pkg'], false],
    ['npx', ['-y', 'pkg@latest'], false],
    ['npx', ['-y', 'pkg@^1.2.3'], false],
    ['npx', ['-y', '@scope/pkg@2.0.1'], true],
    ['npx', ['-y', '@scope/pkg'], false],
    ['uvx', ['some-tool@0.5.0'], true],
    ['docker', ['run', '-i', 'ghcr.io/x/y:1.0.0'], true],
    ['docker', ['run', '-i', 'ghcr.io/x/y:latest'], false],
    ['docker', ['run', '-i', 'ghcr.io/x/y@sha256:abc123'], true],
    ['npx', ['github:owner/repo#main'], false],
    ['node', ['./server.js'], true],
  ];
  for (const [command, args, pinned] of cases) {
    it(`${command} ${args.join(' ')} → pinned=${pinned}`, () => {
      assert.equal(parsePackageRef(command, args)?.pinned, pinned);
    });
  }
});

describe('anthropic adapter', () => {
  it('parses tools arrays with input_schema and collects schema literals', () => {
    const result = parse({
      tools: [
        {
          name: 'lookup',
          description: 'Look up a record.',
          scopes: ['db:read'],
          input_schema: {
            type: 'object',
            properties: { api_key: { type: 'string', default: 'sk-live-aaaabbbbccccddddeeee' } },
          },
        },
      ],
    });
    assert.equal(result.adapter, 'anthropic');
    assert.equal(result.tools.length, 1);
    const tool = result.tools[0]!;
    assert.deepEqual(tool.scopes, ['db:read']);
    assert.equal(tool.literals.length, 1);
    assert.equal(tool.literals[0]!.key, 'api_key');
  });

  it('parses bare arrays of tool definitions', () => {
    const result = parse([{ name: 't', description: 'd', input_schema: { type: 'object' } }]);
    assert.equal(result.adapter, 'anthropic');
    assert.equal(result.tools.length, 1);
  });
});

describe('openai adapter', () => {
  it('parses tools-with-function wrappers', () => {
    const result = parse({
      tools: [
        {
          type: 'function',
          function: {
            name: 'run_query',
            description: 'Run a SQL query.',
            parameters: { type: 'object', properties: { sql: { type: 'string' } } },
          },
        },
      ],
    });
    assert.equal(result.adapter, 'openai');
    assert.equal(result.tools.length, 1);
    assert.equal(result.tools[0]!.name, 'run_query');
  });

  it('parses legacy functions arrays', () => {
    const result = parse({
      functions: [{ name: 'f1', description: 'd', parameters: { type: 'object' } }],
    });
    assert.equal(result.adapter, 'openai');
    assert.equal(result.tools.length, 1);
  });
});

describe('side-effect classification', () => {
  const cases: Array<[string, string, string]> = [
    ['delete_file', 'Removes a file.', 'destructive'],
    ['dropTable', '', 'destructive'],
    ['execute_shell_command', '', 'exec'],
    ['send_http_request', '', 'network-egress'],
    ['send_email', '', 'network-egress'],
    ['write_file', '', 'write'],
    ['create_ticket', '', 'write'],
    ['get_weather', '', 'read'],
    ['search_docs', '', 'read'],
    ['frobnicate', 'Does something opaque.', 'unknown'],
  ];
  for (const [name, description, expected] of cases) {
    it(`${name} → ${expected}`, () => {
      assert.equal(classifySideEffect(name, description), expected);
    });
  }

  it('honors MCP tool annotations over verbs', () => {
    assert.equal(classifySideEffect('delete_file', '', { readOnlyHint: true }), 'read');
    assert.equal(classifySideEffect('get_info', '', { destructiveHint: true }), 'destructive');
  });
});

describe('adapter registry', () => {
  it('returns null for JSON no adapter recognizes', () => {
    assert.equal(parseFile({ hello: 'world' }, 'x.json', '{}'), null);
  });
});
