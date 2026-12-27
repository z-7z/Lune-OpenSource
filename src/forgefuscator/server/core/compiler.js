const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { tool } = require('./tools');
function compile(source) {
  if (typeof source !== 'string' || !source.trim()) throw new Error('Expected nonempty Luau source.');
  if (Buffer.byteLength(source, 'utf8') > 8 * 1024 * 1024) throw new Error('Source exceeds 8 MiB.');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'luau-compile-'));
  try {
    const input = path.join(dir, 'input.luau');
    fs.writeFileSync(input, source);
    const result = spawnSync(tool('luau-compile'), ['--binary', '-O1', '-g0', '-t0', input], { timeout: 60000, maxBuffer: 64 * 1024 * 1024, windowsHide: true });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(result.stderr?.toString().trim() || 'Luau compilation failed.');
    const bytes = result.stdout;
    if (!bytes?.length || bytes[0] !== 14) throw new Error('Unsupported bytecode version: ' + bytes?.[0] + '; this runtime requires pinned Luau bytecode 14.');
    return bytes;
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
module.exports = { compile };
