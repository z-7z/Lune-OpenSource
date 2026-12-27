'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { runLogger } = require('../src/logger');
const { preprocessLuau } = require('../src/luau-preprocess');
const { processLoggerOutput, HEADER } = require('../src/logger-output');

test('preprocess lowers compound assignment, types, interpolation, continue', () => {
  assert.match(preprocessLuau('local s = 0\ns += 5'), /s = s \+ \(5\)/);
  assert.equal(
    preprocessLuau('local x: number = 5').trim(),
    'local x = 5');
  assert.match(
    preprocessLuau('local function f(a: string): string return a end'),
    /function f\(a\) return a end/);
  assert.match(preprocessLuau('print(`hi {name}`)'), /tostring\(name\)/);
  assert.match(
    preprocessLuau('for i = 1, 3 do continue end'),
    /do repeat\s+break\s+until true end/);
  assert.equal(
    preprocessLuau('print(1) type T = {x: number} local v = 2').trim(),
    'print(1)  local v = 2');
  assert.match(
    preprocessLuau('local s = 0 for i = 1, 3 do if i == 2 then continue end s += i end'),
    /s = s \+ \(i\)/);
  // strings and method calls are never rewritten
  assert.equal(preprocessLuau('print("a += b")'), 'print("a += b")');
  assert.equal(preprocessLuau('obj:Method()'), 'obj:Method()');
});

test('logger output gets Lune header and semantic names', () => {
  const out = processLoggerOutput(
    'local v1 = game:GetService("Players")\nlocal v2 = Instance.new("ScreenGui")\nv2.Parent = v1');
  assert.ok(out.startsWith(HEADER));
  assert.match(out, /local players = game:GetService\("Players"\)/);
  assert.match(out, /local screenGui = Instance\.new\("ScreenGui"\)/);
  assert.match(out, /screenGui\.Parent = players/);
  assert.ok(!/kol/i.test(out));
});

test('logger records GUI, services and Luau syntax samples', async () => {
  const gui = await runLogger(`
    local Players = game:GetService("Players")
    local gui = Instance.new("ScreenGui")
    gui.Parent = Players.LocalPlayer:WaitForChild("PlayerGui")
    local btn = Instance.new("TextButton")
    btn.Size = UDim2.new(0, 120, 0, 40)
    btn.Parent = gui
  `);
  assert.ok(gui.startsWith(HEADER));
  assert.match(gui, /local players =/);
  assert.match(gui, /UDim2\.new\(0, 120, 0, 40\)/);

  const luau = await runLogger(`
    local total: number = 0
    for i = 1, 5 do total += i end
    print(\`total {total}\`, math.clamp(total, 0, 10), string.split("a,b", ",")[2])
  `);
  assert.match(luau, /total 15/);
  assert.match(luau, /10/);
});
