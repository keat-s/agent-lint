import type { DataSourceClass, SourceLocation, ToolRecord } from '../types.js';
import { classifySideEffect } from '../classify.js';
import { lineForJsonPath } from '../location.js';

/** Raw key/value pairs adapters may find on a tool definition, shape-agnostic. */
export interface RawToolFields {
  name: string;
  description?: string;
  scopes?: unknown;
  resourcePattern?: unknown;
  autoApprove?: unknown;
  requiresApproval?: unknown;
  sideEffect?: unknown;
  dataSource?: unknown;
  credentialRefs?: unknown;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean; openWorldHint?: boolean };
  literals?: Array<{ key: string; value: string; jsonPath: string }>;
}

export function asRecord(value: unknown): Record<string, unknown> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

export function asStringArray(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  return [];
}

/** Pick the first present key from a record, for tolerating snake/camel case. */
export function pick(obj: Record<string, unknown>, ...keys: string[]): unknown {
  for (const key of keys) {
    if (key in obj) return obj[key];
  }
  return undefined;
}

export function makeLocation(file: string, fileText: string, jsonPath: string): SourceLocation {
  return { file, jsonPath, line: lineForJsonPath(fileText, jsonPath) };
}

const VALID_SIDE_EFFECTS = new Set(['read', 'write', 'destructive', 'exec', 'network-egress']);

/** Build a normalized ToolRecord from raw adapter fields. */
export function buildTool(raw: RawToolFields, location: SourceLocation, serverName?: string): ToolRecord {
  const description = raw.description ?? '';
  const declared = typeof raw.sideEffect === 'string' ? raw.sideEffect : undefined;
  const sideEffect =
    declared && VALID_SIDE_EFFECTS.has(declared)
      ? (declared as ToolRecord['sideEffect'])
      : classifySideEffect(raw.name, description, raw.annotations);
  const dataSource: DataSourceClass =
    raw.dataSource === 'internal' || raw.dataSource === 'external' ? raw.dataSource : 'unknown';
  const resourcePattern = typeof raw.resourcePattern === 'string' ? raw.resourcePattern : undefined;
  return {
    name: raw.name,
    description,
    scopes: asStringArray(raw.scopes),
    resourcePattern,
    sideEffect,
    dataSource,
    credentialRefs: asStringArray(raw.credentialRefs),
    literals: raw.literals ?? [],
    autoApprove: raw.autoApprove === true,
    requiresApproval: raw.requiresApproval === true,
    serverName,
    source: location,
  };
}

/** Extract the common permission-ish fields from a tool-shaped object. */
export function extractToolFields(obj: Record<string, unknown>): Omit<RawToolFields, 'name' | 'description'> {
  const annotations = asRecord(obj['annotations']);
  return {
    scopes: pick(obj, 'scopes', 'permissions', 'scope'),
    resourcePattern: pick(obj, 'resource_pattern', 'resourcePattern', 'resource', 'resources', 'target'),
    autoApprove: pick(obj, 'auto_approve', 'autoApprove', 'autoApproved'),
    requiresApproval: pick(obj, 'requires_approval', 'requiresApproval', 'human_approval', 'confirm'),
    sideEffect: pick(obj, 'side_effect', 'sideEffect'),
    dataSource: pick(obj, 'data_source', 'dataSource'),
    credentialRefs: pick(obj, 'credentials', 'credential_refs', 'credentialRefs'),
    annotations: annotations as RawToolFields['annotations'],
  };
}
