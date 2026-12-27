// Sensitive regions are explicit module-like functions: no lexical captures.
// Comments inside strings never act as directives.
function splitHybrid(source) {
  const tokens = /--\[(=*)\[[\s\S]*?\]\1\]|--[^\r\n]*|\[(=*)\[[\s\S]*?\]\2\]|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`(?:\\[\s\S]|[^`\\])*`/g;
  const regions = [];
  let active = null;
  let cursor = 0;
  let native = '';
  const names = new Set();
  for (const match of source.matchAll(tokens)) {
    const token = match[0];
    const lineStart = source.lastIndexOf('\n', match.index - 1) + 1;
    if (source.slice(lineStart, match.index).trim()) continue;
    const begin = /^--!(?:xor-vm|protect)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(token);
    const end = /^--!(?:xor-end|protect-end)\s*$/.test(token);
    if (begin) {
      if (active) throw new Error('Nested sensitive regions are not supported.');
      if (names.has(begin[1])) throw new Error('Duplicate sensitive region: ' + begin[1]);
      names.add(begin[1]);
      native += source.slice(cursor, lineStart);
      active = { name: begin[1], start: match.index + token.length };
    } else if (end) {
      if (!active) throw new Error('Sensitive region end without a beginning.');
      const body = source.slice(active.start, lineStart);
      if (!body.trim()) throw new Error('Empty sensitive region: ' + active.name);
      regions.push(body);
      native += `local function ${active.name}(...) return __xor_bridge(${regions.length},...) end\n`;
      cursor = match.index + token.length;
      active = null;
    }
  }
  if (active) throw new Error('Unclosed sensitive region: ' + active.name);
  native += source.slice(cursor);
  if (/\b__xor_bridge\b/.test(source.replace(tokens, ''))) throw new Error('__xor_bridge is reserved for hybrid execution.');
  return { native, regions };
}
module.exports = { splitHybrid };
