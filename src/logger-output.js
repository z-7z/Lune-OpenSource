'use strict';

/**
 * Post-processing for Lune Logger output: Lune branding, semantic
 * variable names, and compact Roblox datatype literals.
 * Source-only output: one header comment, then recorded Luau.
 */

const HEADER = '-- Lune Project Open Source https://github.com/z-7z/Lune-OpenSource';

function camel(name) {
  const clean = String(name).replace(/[^A-Za-z0-9_]/g, '');
  if (!clean) return null;
  return clean[0].toLowerCase() + clean.slice(1);
}

// Rename v1, v2, ... from what they were assigned:
//   local v1 = game:GetService("Players")   -> players
//   local v2 = Instance.new("ScreenGui")    -> screenGui
//   local v3 = x:WaitForChild("PlayerGui")  -> playerGui
//   local v4 = x:FindFirstChild("Handle")   -> handle
function semanticNames(output) {
  const renames = new Map();
  const used = new Set();
  const claim = (base) => {
    if (!base) return null;
    let name = base;
    let n = 2;
    while (used.has(name)) name = base + (n++);
    used.add(name);
    return name;
  };
  for (const line of output.split('\n')) {
    const m = line.match(/^\s*local\s+(v\d+)\s*=\s*(.+)$/);
    if (!m || renames.has(m[1])) continue;
    const rhs = m[2];
    let base = null;
    let hit;
    if ((hit = rhs.match(/:GetService\(\s*"([A-Za-z0-9_]+)"/))) base = camel(hit[1]);
    else if ((hit = rhs.match(/Instance\.new\(\s*"([A-Za-z0-9_]+)"/))) base = camel(hit[1]);
    else if ((hit = rhs.match(/:(?:WaitForChild|FindFirstChild|FindFirstChildOfClass)\(\s*"([A-Za-z0-9_]+)"/))) base = camel(hit[1]);
    else if ((hit = rhs.match(/\.LocalPlayer\b/))) base = 'localPlayer';
    else if ((hit = rhs.match(/\.Character\b/))) base = 'character';
    else if ((hit = rhs.match(/:Clone\(\)/))) base = 'clone';
    if (base) {
      const name = claim(base);
      if (name && name !== m[1]) renames.set(m[1], name);
    }
  }
  if (!renames.size) return output;
  // Replace outside string literals only.
  return output.split('\n').map((line) => {
    const chunks = line.split(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')/g);
    return chunks.map((chunk, idx) => {
      if (idx % 2 === 1) return chunk; // string literal
      return chunk.replace(/\bv\d+\b/g, (word) => renames.get(word) || word);
    }).join('');
  }).join('\n');
}

// Collapse recorded datatype tables back into constructor calls:
//   { X = { Scale = 0, Offset = 120 }, Y = { Scale = 0, Offset = 40 } }
//     -> UDim2.new(0, 120, 0, 40)
//   { X = 1, Y = 2, Z = 3 } -> Vector3.new(1, 2, 3)
//   { R = 1, G = 0, B = 0 } -> Color3.new(1, 0, 0)
function compactDatatypes(output) {
  // UDim2 table in either key order, Scale/Offset in either order.
  const axis = (name) =>
    name + '\\s*=\\s*\\{\\s*(?:Scale\\s*=\\s*(-?[\\d.]+),\\s*Offset\\s*=\\s*(-?[\\d.]+)|Offset\\s*=\\s*(-?[\\d.]+),\\s*Scale\\s*=\\s*(-?[\\d.]+))\\s*\\}';
  let out = output.replace(
    new RegExp('\\{\\s*(?:' + axis('X') + ',\\s*' + axis('Y') + '|' + axis('Y') + ',\\s*' + axis('X') + ')\\s*\\}', 'g'),
    (m, xs, xo, xo2, xs2, ys, yo, yo2, ys2, ys3, yo3, yo4, ys4, xs3, xo3, xo4, xs4) => {
      const X = [xs ?? xs2 ?? xs3 ?? xs4, xo ?? xo2 ?? xo3 ?? xo4];
      const Y = [ys ?? ys2 ?? ys3 ?? ys4, yo ?? yo2 ?? yo3 ?? yo4];
      return `UDim2.new(${X[0]}, ${X[1]}, ${Y[0]}, ${Y[1]})`;
    });
  out = out.replace(
    /\{\s*X\s*=\s*(-?[\d.]+),\s*Y\s*=\s*(-?[\d.]+),\s*Z\s*=\s*(-?[\d.]+)\s*\}/g,
    'Vector3.new($1, $2, $3)');
  out = out.replace(
    /\{\s*R\s*=\s*(-?[\d.]+),\s*G\s*=\s*(-?[\d.]+),\s*B\s*=\s*(-?[\d.]+)\s*\}/g,
    'Color3.new($1, $2, $3)');
  return out;
}

function processLoggerOutput(output) {
  let out = String(output || '');
  // Drop any legacy banner/comment header lines from the old logger.
  out = out.split('\n').filter((line) => !/^\s*--.*\b(Kolenv|Kol)\b/i.test(line)).join('\n');
  out = compactDatatypes(out);
  out = semanticNames(out);
  out = out.replace(/\n{3,}/g, '\n\n').trim();
  return HEADER + '\n' + out + '\n';
}

module.exports = { processLoggerOutput, HEADER };
