/**
 * Best-effort line lookup: walk the JSON path segments and find the line of
 * the deepest key that can be located in the raw file text. Array indices are
 * skipped since they have no literal key to search for.
 */
export function lineForJsonPath(fileText: string, jsonPath: string): number | undefined {
  const segments = jsonPath.split('/').filter((s) => s.length > 0);
  let offset = 0;
  let found: number | undefined;
  for (const segment of segments) {
    if (/^\d+$/.test(segment)) continue;
    const needle = `"${segment}"`;
    const idx = fileText.indexOf(needle, offset);
    if (idx === -1) continue;
    offset = idx + needle.length;
    found = idx;
  }
  if (found === undefined) return undefined;
  let line = 1;
  for (let i = 0; i < found; i++) {
    if (fileText.charCodeAt(i) === 10) line++;
  }
  return line;
}
