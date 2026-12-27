'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { obfuscate, ensureTools, WATERMARK } = require('../src/obfuscate');

const SAMPLE = `
local greeting = "hello"
local function add(a, b)
  return a + b
end
local total = 0
for i = 1, 5 do
  total = total + add(i, 10)
end
print(greeting, total)
`;

const LUAU_BIN = path.join(__dirname, '..', 'src', 'forgefuscator', '.tools',
  process.platform === 'win32' ? 'luau.exe' : 'luau');

function runLuau(code) {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'lune-test-')), 'out.luau');
  fs.writeFileSync(file, code);
  return execFileSync(LUAU_BIN, [file], { encoding: 'utf8', timeout: 30000 });
}

test.before(async () => {
  await ensureTools();
  // The test runner only needs luau to execute outputs; fetch it via the
  // same pinned archive if setup did not provide it.
  if (!fs.existsSync(LUAU_BIN)) {
    const manifest = require('../src/forgefuscator/toolchain.json');
    const assetName = process.platform === 'linux' ? 'luau-ubuntu.zip'
      : process.platform === 'darwin' ? 'luau-macos.zip' : 'luau-windows.zip';
    const asset = manifest.assets[assetName];
    const data = Buffer.from(await (await fetch(asset.url)).arrayBuffer());
    const crypto = require('node:crypto');
    assert.equal(crypto.createHash('sha256').update(data).digest('hex'), asset.sha256);
    const zip = path.join(os.tmpdir(), assetName);
    fs.writeFileSync(zip, data);
    execFileSync('unzip', ['-o', '-q', zip, '-d', path.dirname(LUAU_BIN)]);
    fs.chmodSync(LUAU_BIN, 0o755);
  }
});

test('all levels seal the script and hide the source', () => {
  for (const level of ['minimum', 'normal', 'maximum']) {
    const out = obfuscate('-- secret comment\n' + SAMPLE, { level });
    assert.ok(!out.includes('secret comment'));
    assert.ok(!out.includes('greeting'));
    assert.ok(!out.includes('hello'));
    assert.ok(out.length > 10000, level + ' output should be a sealed shell');
  }
});

test('watermark is first line and removing it still runs', () => {
  for (const level of ['minimum', 'normal', 'maximum']) {
    const out = obfuscate(SAMPLE, { level });
    const lines = out.split('\n');
    assert.equal(lines[0], WATERMARK);
    assert.equal(runLuau(out).trim(), 'hello\t65');
    assert.equal(runLuau(lines.slice(1).join('\n')).trim(), 'hello\t65');
  }
});

test('closures, tables and loops survive sealing', () => {
  const src = `
local function counter(start)
  local n = start
  return function(step) n = n + step return n end
end
local c = counter(10)
local t = { a = 1, b = 2 }
local s = 0
for _, v in pairs(t) do s = s + v end
print(c(5), c(7), s, "x--y")
`;
  for (const level of ['minimum', 'normal', 'maximum']) {
    assert.equal(runLuau(obfuscate(src, { level })).trim(), '15\t22\t3\tx--y');
  }
});

test('unknown level falls back to normal', () => {
  const out = obfuscate('print("hi")', { level: 'nope' });
  assert.equal(runLuau(out).trim(), 'hi');
});

test('lua and luajit dialects are rejected clearly (Luau-only engine)', () => {
  assert.throws(() => obfuscate('print("hi")', { dialect: 'lua' }), /Luau-only/);
  assert.throws(() => obfuscate('print("hi")', { dialect: 'luajit' }), /Luau-only/);
});

test('every build is seeded differently', () => {
  const a = obfuscate(SAMPLE, { level: 'normal' });
  const b = obfuscate(SAMPLE, { level: 'normal' });
  assert.notEqual(a, b);
  assert.equal(runLuau(a).trim(), 'hello\t65');
  assert.equal(runLuau(b).trim(), 'hello\t65');
});
