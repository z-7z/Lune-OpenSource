'use strict';

/**
 * Lune-Bot obfuscator: ForgeFuscator (the old engine, now open source),
 * vendored under src/forgefuscator/.
 *
 * ForgeFuscator compiles Luau to bytecode with the pinned official
 * luau-compile and seals it in its VM/anti-tamper shell. It is
 * Luau-only: the output uses Luau syntax and does not run on plain
 * Lua or LuaJIT (verified by execution).
 *
 * Levels map to the ForgeFuscator fortress configurations, hardened
 * further with the engine's anti-dumper / anti-hook / anti-logger /
 * control-flow options (measured: each executes identically on Luau;
 * randomVM was evaluated and rejected — it adds ~120 KB of shell,
 * breaks closure-heavy scripts, and blows the internal size cap on
 * large inputs):
 *   minimum -> cipherRounds 10, quadrupleEncryption off, anti-dumper
 *   normal  -> cipherRounds 11, quadrupleEncryption on, full anti-*
 *   maximum -> cipherRounds 16, quadrupleEncryption on, full anti-*,
 *              proto vault, more shards
 * Every build gets a fresh random seed, so sealing the same script
 * twice produces different output.
 *
 * The pinned tools (luau-compile + darklua, official releases,
 * sha256-verified against src/forgefuscator/toolchain.json) are
 * downloaded into src/forgefuscator/.tools on first use; they are
 * not committed to the repo.
 */

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');

const LEVELS = ['minimum', 'normal', 'maximum'];
const DIALECTS = ['luau'];
const WATERMARK = '-- Lune Project Open Source https://github.com/z-7z/Lune-OpenSource';

const HARDENING = {
  antiHook: true,
  antiDumper: true,
  antiLogger: true,
  dumperGuard: true,
  controlFlow: true,
  controlFlowPartial: true,
  coroutineIsolate: true,
};

const LEVEL_CONFIGS = {
  minimum: {
    protection: 'fortress', cipherRounds: 10, quadrupleEncryption: false,
    antiDumper: true, controlFlow: true,
  },
  normal: {
    protection: 'fortress', cipherRounds: 11, quadrupleEncryption: true,
    ...HARDENING, shardCount: 16, shardDecoys: 8,
  },
  maximum: {
    protection: 'fortress', cipherRounds: 16, quadrupleEncryption: true,
    ...HARDENING, protoVault: true, shardCount: 32, shardDecoys: 16,
  },
};


const FORGE_ROOT = path.join(__dirname, 'forgefuscator');
const TOOLS_DIR = path.join(FORGE_ROOT, '.tools');
const EXE = process.platform === 'win32' ? '.exe' : '';

function toolsPresent() {
  return ['luau-compile', 'darklua'].every((name) =>
    fs.existsSync(process.env[name === 'darklua' ? 'DARKLUA' : 'LUAU_COMPILE'] || path.join(TOOLS_DIR, name + EXE)));
}

// Minimal zip reader (store + deflate) so first-run setup needs no
// external unzip binary on the host.
function unzipEntry(buffer, wanted) {
  let eocd = -1;
  for (let i = buffer.length - 22; i >= 0; i--) {
    if (buffer.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd === -1) throw new Error('Downloaded tool archive is not a zip file.');
  const count = buffer.readUInt16LE(eocd + 10);
  let offset = buffer.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (buffer.readUInt32LE(offset) !== 0x02014b50) break;
    const method = buffer.readUInt16LE(offset + 10);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.toString('utf8', offset + 46, offset + 46 + nameLength);
    if (path.basename(name) === wanted) {
      const localNameLength = buffer.readUInt16LE(localOffset + 26);
      const localExtraLength = buffer.readUInt16LE(localOffset + 28);
      const dataStart = localOffset + 30 + localNameLength + localExtraLength;
      const data = buffer.subarray(dataStart, dataStart + compressedSize);
      if (method === 0) return Buffer.from(data);
      if (method === 8) return zlib.inflateRawSync(data);
      throw new Error('Unsupported zip compression method: ' + method);
    }
    offset += 46 + nameLength + extraLength + commentLength;
  }
  throw new Error('Tool binary not found in downloaded archive: ' + wanted);
}

let ensurePromise = null;

async function ensureTools() {
  if (toolsPresent()) return;
  if (!ensurePromise) {
    ensurePromise = (async () => {
      const manifest = require('./forgefuscator/toolchain.json');
      const platform = process.platform;
      const arch = process.arch;
      const luauAsset = platform === 'linux' ? 'luau-ubuntu.zip'
        : platform === 'darwin' ? 'luau-macos.zip'
        : platform === 'win32' ? 'luau-windows.zip' : null;
      const darkAsset = platform === 'linux'
        ? (arch === 'arm64' ? 'darklua-linux-aarch64.zip' : 'darklua-linux-x86_64.zip')
        : platform === 'darwin'
          ? (arch === 'arm64' ? 'darklua-macos-aarch64.zip' : 'darklua-macos-x86_64.zip')
          : platform === 'win32' ? 'darklua-windows-x86_64.zip' : null;
      if (!luauAsset || !darkAsset || (platform === 'linux' && arch !== 'x64')) {
        throw new Error(
          'ForgeFuscator tools are not available for this host (' + platform + '/' + arch +
          '). Set LUAU_COMPILE and DARKLUA to pinned tool paths manually.');
      }
      fs.mkdirSync(TOOLS_DIR, { recursive: true });
      for (const [assetName, binaries] of [[luauAsset, ['luau-compile']], [darkAsset, ['darklua']]]) {
        const asset = manifest.assets[assetName];
        const response = await fetch(asset.url, { signal: AbortSignal.timeout(120000) });
        if (!response.ok) throw new Error('Tool download failed: ' + assetName + ' (' + response.status + ')');
        const data = Buffer.from(await response.arrayBuffer());
        if (crypto.createHash('sha256').update(data).digest('hex') !== asset.sha256) {
          throw new Error('Tool checksum mismatch: ' + assetName);
        }
        for (const binary of binaries) {
          const target = path.join(TOOLS_DIR, binary + EXE);
          fs.writeFileSync(target, unzipEntry(data, binary + EXE));
          if (platform !== 'win32') fs.chmodSync(target, 0o755);
        }
      }
      console.log('ForgeFuscator tools installed (pinned Luau ' + manifest.luau + ', darklua ' + manifest.darklua + ').');
    })().catch((error) => { ensurePromise = null; throw error; });
  }
  return ensurePromise;
}

function obfuscate(source, options = {}) {
  const level = LEVELS.includes(options.level) ? options.level : 'normal';
  const dialect = String(options.dialect || 'luau').toLowerCase();
  if (dialect !== 'luau') {
    throw new Error('ForgeFuscator is Luau-only; dialect "' + dialect + '" is not supported. Use luau.');
  }
  if (!toolsPresent()) {
    throw new Error('ForgeFuscator tools are not installed yet. Try again in a moment.');
  }
  const { obfuscate: forgeObfuscate } = require('./forgefuscator');
  const config = {
    ...LEVEL_CONFIGS[level],
    seed: 'lune-' + crypto.randomBytes(12).toString('hex'),
  };
  const output = forgeObfuscate(source, config);
  // Watermark is a plain comment and the only comment we add; deleting
  // the line leaves the sealed script untouched.
  return WATERMARK + '\n' + String(output).trimStart();
}

module.exports = { obfuscate, ensureTools, toolsPresent, LEVELS, DIALECTS, WATERMARK, LEVEL_CONFIGS };
