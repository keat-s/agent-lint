import type { ToolRecord } from '../types.js';
import type { Adapter } from './index.js';
import { asRecord, buildTool, extractToolFields, makeLocation } from './common.js';

/**
 * Adapter for Anthropic tool-use definitions: a `tools` array (or bare array)
 * of entries with `name` and `input_schema` (JSON Schema).
 */
export const anthropicAdapter: Adapter = {
  name: 'anthropic',
  detect(json) {
    return toolEntries(json).some((e) => {
      const t = asRecord(e.value);
      return t !== undefined && typeof t['name'] === 'string' && asRecord(t['input_schema']) !== undefined;
    });
  },
  parse(json, file, fileText) {
    const tools: ToolRecord[] = [];
    for (const entry of toolEntries(json)) {
      const t = asRecord(entry.value);
      if (!t || typeof t['name'] !== 'string') continue;
      const literals = collectSchemaLiterals(asRecord(t['input_schema']), `${entry.jsonPath}/input_schema`);
      tools.push(
        buildTool(
          {
            name: t['name'],
            description: typeof t['description'] === 'string' ? t['description'] : undefined,
            ...extractToolFields(t),
            literals,
          },
          makeLocation(file, fileText, entry.jsonPath),
        ),
      );
    }
    return { servers: [], tools };
  },
};

function toolEntries(json: unknown): Array<{ value: unknown; jsonPath: string }> {
  if (Array.isArray(json)) {
    return json.map((value, i) => ({ value, jsonPath: `/${i}` }));
  }
  const root = asRecord(json);
  const list = root?.['tools'];
  if (Array.isArray(list)) {
    return list.map((value, i) => ({ value, jsonPath: `/tools/${i}` }));
  }
  return [];
}

/**
 * Collect string defaults/enums/consts baked into an input schema — the spots
 * where credentials get hard-coded into tool definitions.
 */
export function collectSchemaLiterals(
  schema: Record<string, unknown> | undefined,
  jsonPath: string,
): Array<{ key: string; value: string; jsonPath: string }> {
  if (!schema) return [];
  const out: Array<{ key: string; value: string; jsonPath: string }> = [];
  const props = asRecord(schema['properties']);
  if (!props) return out;
  for (const [propName, propValue] of Object.entries(props)) {
    const prop = asRecord(propValue);
    if (!prop) continue;
    const propPath = `${jsonPath}/properties/${propName}`;
    for (const key of ['default', 'const'] as const) {
      if (typeof prop[key] === 'string') {
        out.push({ key: propName, value: prop[key], jsonPath: `${propPath}/${key}` });
      }
    }
    if (Array.isArray(prop['enum'])) {
      for (const v of prop['enum']) {
        if (typeof v === 'string') out.push({ key: propName, value: v, jsonPath: `${propPath}/enum` });
      }
    }
    // Nested objects: one level is enough for the common shapes.
    out.push(...collectSchemaLiterals(prop, propPath));
  }
  return out;
}
