import type { PackageRef, ScanModel, ServerRecord, ToolRecord } from '../types.js';
import type { Adapter } from './index.js';
import { asRecord, asStringArray, buildTool, extractToolFields, makeLocation, pick } from './common.js';

/**
 * Adapter for MCP client configs: `mcp.json`, `.mcp.json`,
 * `claude_desktop_config.json`-style files with an `mcpServers` (or `servers`)
 * map of server definitions, optionally listing the tools each server exposes.
 */
export const mcpAdapter: Adapter = {
  name: 'mcp',
  detect(json) {
    const root = asRecord(json);
    if (!root) return false;
    return asRecord(root['mcpServers']) !== undefined || asRecord(root['servers']) !== undefined;
  },
  parse(json, file, fileText) {
    const root = asRecord(json)!;
    const serversKey = asRecord(root['mcpServers']) ? 'mcpServers' : 'servers';
    const serverMap = asRecord(root[serversKey]) ?? {};
    const servers: ServerRecord[] = [];
    const tools: ToolRecord[] = [];

    for (const [name, value] of Object.entries(serverMap)) {
      const def = asRecord(value);
      if (!def) continue;
      const basePath = `/${serversKey}/${name}`;
      const command = typeof def['command'] === 'string' ? def['command'] : undefined;
      const args = asStringArray(def['args']);
      const env = parseEnv(def['env']);
      const url = typeof def['url'] === 'string' ? def['url'] : undefined;
      const autoApproveTools = asStringArray(pick(def, 'autoApprove', 'alwaysAllow', 'auto_approve'));
      const allowedOriginsRaw = pick(def, 'allowedOrigins', 'allowed_origins', 'allowedHosts', 'allowed_hosts');
      const allowedOrigins = allowedOriginsRaw === undefined ? undefined : asStringArray(allowedOriginsRaw);

      const server: ServerRecord = {
        name,
        command,
        args,
        packageRef: command ? parsePackageRef(command, args) : undefined,
        transport: detectTransport(def, command, url),
        url,
        host: hostOf(def, url),
        allowedOrigins,
        env,
        autoApproveTools,
        tools: [],
        source: makeLocation(file, fileText, basePath),
      };

      const toolList = def['tools'];
      if (Array.isArray(toolList)) {
        toolList.forEach((entry, i) => {
          const t = asRecord(entry);
          if (!t || typeof t['name'] !== 'string') return;
          const jsonPath = `${basePath}/tools/${i}`;
          const tool = buildTool(
            {
              name: t['name'],
              description: typeof t['description'] === 'string' ? t['description'] : undefined,
              ...extractToolFields(t),
            },
            makeLocation(file, fileText, jsonPath),
            name,
          );
          if (autoApproveTools.includes(tool.name) || autoApproveTools.includes('*')) {
            tool.autoApprove = true;
          }
          server.tools.push(tool);
          tools.push(tool);
        });
      }

      servers.push(server);
    }

    return { servers, tools };
  },
};

function parseEnv(value: unknown): Record<string, string> {
  const rec = asRecord(value);
  if (!rec) return {};
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(rec)) {
    if (typeof v === 'string') env[k] = v;
  }
  return env;
}

function detectTransport(
  def: Record<string, unknown>,
  command: string | undefined,
  url: string | undefined,
): ServerRecord['transport'] {
  const declared = pick(def, 'transport', 'type');
  if (typeof declared === 'string') {
    const t = declared.toLowerCase();
    if (t === 'stdio') return 'stdio';
    if (t === 'sse') return 'sse';
    if (t === 'http' || t === 'streamable-http' || t === 'streamablehttp') return 'http';
    if (t === 'websocket' || t === 'ws') return 'websocket';
  }
  if (url) return url.startsWith('ws') ? 'websocket' : 'http';
  if (command) return 'stdio';
  return 'unknown';
}

function hostOf(def: Record<string, unknown>, url: string | undefined): string | undefined {
  const bind = pick(def, 'host', 'bindHost', 'bind_host', 'listen');
  if (typeof bind === 'string') return bind.toLowerCase();
  if (!url) return undefined;
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return undefined;
  }
}

const EXACT_SEMVER = /^\d+\.\d+\.\d+([-+][\w.]+)?$/;
const LAUNCHERS = new Set(['npx', 'uvx', 'pnpm', 'bunx', 'docker', 'pipx']);

/**
 * Parse the package reference an MCP server launches from. A ref is "pinned"
 * only when it resolves to one immutable artifact: an exact semver version or
 * a content digest. Missing versions, `latest`, ranges, and branch refs are
 * mutable (LLM05 supply-chain surface).
 */
export function parsePackageRef(command: string, args: string[]): PackageRef | undefined {
  const launcher = command.split('/').pop() ?? command;
  if (!LAUNCHERS.has(launcher)) {
    // Direct binary or script: a local path is as pinned as the repo it lives in.
    return { launcher, name: command, pinned: true };
  }

  if (launcher === 'docker') {
    const image = args.find((a) => !a.startsWith('-') && a !== 'run' && a !== 'pull');
    if (!image) return undefined;
    if (image.includes('@sha256:')) {
      const [name, digest] = image.split('@');
      return { launcher, name: name ?? image, versionSpec: digest, pinned: true };
    }
    const tagIdx = image.lastIndexOf(':');
    const name = tagIdx > 0 ? image.slice(0, tagIdx) : image;
    const tag = tagIdx > 0 ? image.slice(tagIdx + 1) : undefined;
    const pinned = tag !== undefined && tag !== 'latest' && EXACT_SEMVER.test(tag.replace(/^v/, ''));
    return { launcher, name, versionSpec: tag, pinned };
  }

  const spec = args.find((a) => !a.startsWith('-'));
  if (!spec) return undefined;
  if (spec.includes('#')) {
    // git ref: pinned only when the fragment is a full commit SHA.
    const [name, ref] = spec.split('#');
    return { launcher, name: name ?? spec, versionSpec: ref, pinned: /^[0-9a-f]{40}$/.test(ref ?? '') };
  }
  const at = spec.lastIndexOf('@');
  if (at <= 0) {
    return { launcher, name: spec, pinned: false };
  }
  const name = spec.slice(0, at);
  const version = spec.slice(at + 1);
  return { launcher, name, versionSpec: version, pinned: EXACT_SEMVER.test(version) };
}

export type { ScanModel };
