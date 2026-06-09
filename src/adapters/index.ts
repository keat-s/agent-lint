import type { ScanModel, ServerRecord, ToolRecord } from '../types.js';
import { anthropicAdapter } from './anthropic.js';
import { mcpAdapter } from './mcp.js';
import { openaiAdapter } from './openai.js';

/**
 * An adapter turns one config format into the normalized model.
 *
 * Extension point: to support another format (LangChain tool manifests,
 * custom agent frameworks, ...), implement this interface and add the adapter
 * to the `adapters` array below — nothing else needs to change.
 */
export interface Adapter {
  name: string;
  /** Cheap structural sniff: does this parsed JSON look like my format? */
  detect(json: unknown, filename: string): boolean;
  /** Parse into normalized records. `fileText` enables best-effort line numbers. */
  parse(
    json: unknown,
    file: string,
    fileText: string,
  ): { servers: ServerRecord[]; tools: ToolRecord[] };
}

/** Registered adapters, tried in order; the first `detect` match wins. */
export const adapters: Adapter[] = [mcpAdapter, anthropicAdapter, openaiAdapter];

/** Parse one file with the first matching adapter, or null if none match. */
export function parseFile(
  json: unknown,
  file: string,
  fileText: string,
): { adapter: string; servers: ServerRecord[]; tools: ToolRecord[] } | null {
  for (const adapter of adapters) {
    if (adapter.detect(json, file)) {
      return { adapter: adapter.name, ...adapter.parse(json, file, fileText) };
    }
  }
  return null;
}

export type { ScanModel };
