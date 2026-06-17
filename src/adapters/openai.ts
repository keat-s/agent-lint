import type { ToolRecord } from '../types.js';
import type { Adapter } from './index.js';
import { collectSchemaLiterals } from './anthropic.js';
import { asRecord, buildTool, extractToolFields, makeLocation } from './common.js';

/**
 * Adapter for OpenAI function-calling definitions: a `tools` array of
 * `{ type: "function", function: {...} }` entries, or a legacy `functions`
 * array of bare function objects with `parameters`.
 */
export const openaiAdapter: Adapter = {
  name: 'openai',
  detect(json) {
    return functionEntries(json).length > 0;
  },
  parse(json, file, fileText) {
    const tools: ToolRecord[] = [];
    for (const entry of functionEntries(json)) {
      const fn = entry.fn;
      if (typeof fn['name'] !== 'string') continue;
      const literals = collectSchemaLiterals(asRecord(fn['parameters']), `${entry.jsonPath}/parameters`);
      tools.push(
        buildTool(
          {
            name: fn['name'],
            description: typeof fn['description'] === 'string' ? fn['description'] : undefined,
            // Permission-ish extension fields may sit on the wrapper or the function.
            ...extractToolFields({ ...entry.wrapper, ...fn }),
            literals,
          },
          makeLocation(file, fileText, entry.jsonPath),
        ),
      );
    }
    return { servers: [], tools };
  },
};

function functionEntries(
  json: unknown,
): Array<{ fn: Record<string, unknown>; wrapper: Record<string, unknown>; jsonPath: string }> {
  const root = asRecord(json);
  const out: Array<{ fn: Record<string, unknown>; wrapper: Record<string, unknown>; jsonPath: string }> = [];
  const tools = root?.['tools'];
  if (Array.isArray(tools)) {
    tools.forEach((entry, i) => {
      const wrapper = asRecord(entry);
      const fn = wrapper && wrapper['type'] === 'function' ? asRecord(wrapper['function']) : undefined;
      if (wrapper && fn) out.push({ fn, wrapper, jsonPath: `/tools/${i}/function` });
    });
  }
  const functions = root?.['functions'];
  if (Array.isArray(functions)) {
    functions.forEach((entry, i) => {
      const fn = asRecord(entry);
      if (fn && asRecord(fn['parameters'])) out.push({ fn, wrapper: fn, jsonPath: `/functions/${i}` });
    });
  }
  return out;
}
