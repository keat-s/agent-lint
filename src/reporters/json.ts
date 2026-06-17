import type { Finding } from '../types.js';

/** Machine-readable JSON report (stable key order via the Finding shape). */
export function toJson(findings: Finding[], filesScanned: number): string {
  return JSON.stringify({ findings, filesScanned }, null, 2);
}
