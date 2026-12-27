'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { obfuscate } = require('../src/obfuscate');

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

test('minimum renames locals and strips comments', () => {
  const out = obfuscate('-- secret comment\n' + SAMPLE, { level: 'minimum', seed: 1 });
  assert.ok(!out.includes('secret comment'));
  assert.ok(!/\bgreeting\b/.test(out));
  assert.ok(!/\btotal\b/.test(out));
  assert.ok(out.includes('"hello"'));
});

test('normal encrypts strings', () => {
  const out = obfuscate(SAMPLE, { level: 'normal', seed: 2 });
  assert.ok(!out.includes('hello'));
  assert.ok(out.includes('string.char'));
});

test('maximum adds dead code and longer names', () => {
  const out = obfuscate(SAMPLE, { level: 'maximum', seed: 3 });
  assert.ok(out.includes('if (1==2)'));
  assert.ok(!out.includes('hello'));
});

test('globals and fields are not renamed', () => {
  const out = obfuscate('local t = { name = "x" }\nprint(t.name, game)', { level: 'minimum', seed: 4 });
  assert.ok(out.includes('.name'));
  assert.ok(out.includes('game'));
  assert.ok(out.includes('name='));
});

test('local x = x reads the outer x', () => {
  const out = obfuscate('local print = print\nprint("hi")', { level: 'minimum', seed: 5 });
  // RHS stays the global `print`, the new local gets a fresh name.
  assert.match(out, /local _[A-Za-z0-9_]+=print/);
});

test('unknown level falls back to normal', () => {
  const out = obfuscate('print("hi")', { level: 'nope', seed: 6 });
  // normal encrypts strings; the only comment is the watermark
  assert.ok(out.includes('string.char'));
  assert.ok(!out.includes('level:'));
});

test('dialects produce dialect-specific decoders', () => {
  const src = 'print("hi")';
  assert.ok(obfuscate(src, { level: 'normal', dialect: 'luau', seed: 1 }).includes('bit32.bxor'));
  assert.ok(obfuscate(src, { level: 'normal', dialect: 'luajit', seed: 1 }).includes('bit.bxor'));
  const lua = obfuscate(src, { level: 'normal', dialect: 'lua', seed: 1 });
  assert.ok(!lua.includes('bit32') && !lua.includes('bit.bxor'));
});

test('maximum includes the simplified integrity check', () => {
  const out = obfuscate('print("hi")', { level: 'maximum', dialect: 'luau', seed: 1 });
  assert.ok(out.includes('integrity check failed'));
});

test('watermark is first line and only comment', () => {
  for (const level of ['minimum', 'normal', 'maximum']) {
    const out = obfuscate('-- secret comment\nlocal s = "-- not a comment"\nprint(s)', { level, seed: 7 });
    const lines = out.split('\n');
    assert.equal(lines[0], '-- Lune Project Open Source https://github.com/z-7z/Lune-OpenSource');
    assert.ok(!out.includes('secret comment'));
    // removing the watermark line leaves runnable code (no dangling comment)
    assert.ok(!lines.slice(1).join('\n').trimStart().startsWith('--'));
  }
});
