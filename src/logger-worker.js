'use strict';

// Runs the Lune Logger (legacy Kolenv base, community edition) inside a wasmoon (Lua WASM)
// engine in a worker thread. The target script only ever sees the WASM
// virtual filesystem — no host files, no network. The parent enforces a
// hard timeout and terminates this worker if it overruns.

const fs = require('node:fs');
const path = require('node:path');
const { parentPort, workerData } = require('node:worker_threads');
const { LuaFactory } = require('wasmoon');
const { preprocessLuau } = require('./luau-preprocess');
const { processLoggerOutput } = require('./logger-output');

async function main() {
  // Lower Luau-only syntax (compound assignment, types, interpolation,
  // continue) so the plain Lua VM can record the script at all.
  const source = preprocessLuau(workerData.source);
  const engine = await new LuaFactory().createEngine();
  const FS = engine.cmodule.module.FS;

  // Syntax check first so errors are clear, not an empty dump.
  let eq = '=';
  while (source.includes(`]${eq}]`)) eq += '=';
  const check = await engine.doString(
    `local c, e = load([${eq}[\n${source}\n]${eq}], "@target"); if not c then return "ERR:" .. tostring(e) end return "OK"`,
  );
  if (typeof check === 'string' && check.startsWith('ERR:')) {
    parentPort.postMessage({ ok: false, error: `Syntax error: ${check.slice(4)}` });
    return;
  }

  FS.writeFile('/target.lua', source);
  engine.global.set('arg', ['/target.lua', '/out.lua']);

  const loggerDir = path.join(__dirname, '..', 'logger');
  for (const file of ['compat.lua', 'Kolenv.lua']) {
    await engine.doString(fs.readFileSync(path.join(loggerDir, file), 'utf8'));
  }

  let output = '';
  try {
    output = FS.readFile('/out.lua', { encoding: 'utf8' }) || '';
  } catch {
    output = '';
  }
  if (!output.trim()) {
    parentPort.postMessage({
      ok: false,
      error: 'No observable behaviour recorded. The script did not touch its environment at the top level.',
    });
    return;
  }
  parentPort.postMessage({ ok: true, output: processLoggerOutput(output) });
}

main().catch((error) => {
  parentPort.postMessage({ ok: false, error: String(error && error.message || error) });
});
