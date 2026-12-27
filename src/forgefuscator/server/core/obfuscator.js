const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomBytes, hkdfSync, createHash } = require('node:crypto');
const buildRng = require('./rng');
const { compileVmProgram, buildProfile, serializeProgram, emitVmSource } = require('./custom-vm');
const { spawnSync } = require('node:child_process');
const { compile } = require('./compiler');
const { encrypt, luaStr } = require('./serializer');
const { keySource } = require('./key-parts');
const { createSymbols } = require('./symbols');
const { splitHybrid } = require('./hybrid');
const { runtimeGuards } = require('./runtime-guards');
const { root, tool } = require('./tools');
const { flatten } = require('./control-flow');
const { regionPolicy } = require('./region-policy');
const { applyPerformancePolicy } = require('./performance-policy');
const { generateKeyCircuit, evaluateCircuit, emitCircuitSource } = require('./key-circuit');
const { maskStringConstants } = require('./anti-constant');
const { scatterStringConstants } = require('./string-scatter');
const { compressBytes, emitInflateSource } = require('./compress');
// v3.13.41 (bytecode opcode remap): per-build instruction opcode bijection
// for compiled chunks; see server/core/opcode-remap.js.
const { shuffleOpcodes, invertPermutation, remapBytecodeOpcodes } = require('./opcode-remap');
// v3.3 modules: PV33 Proto-Vault (16 shadow clones, 135+-leaf inline BST, Dual S-Boxes,
// lazy proto decryption, PC-entangled RAM opcodes), Anti-Tamper v4.3 (14 checks + 3 blind
// dual-round honeypots), and 10-identity MBA + Zero-Literal Dynamic Type Vault.
const { RIGHTS_WATERMARK_V33, RIGHTS_WATERMARK_V50, emitDynamicTypeVault, eraseTypeLiterals } = require('./guard-scatter');
const { buildAntiTamperV43, buildAntiTamperV50, buildAntiTamperV52 } = require('./bootstraps');
const { sealBytecodeVault, buildPv33VmRuntime, emitPv33SettingsConfig } = require('./proto-vault');
// v4.0 modules: ForgeCipher-4 (GF(2^8) Hill-4x4 + ForgeFeistel-128 + WhiteBox-SPN + ForgeSponge-256),
// ShardVault (non-Base 120-perm Mixed-Radix + Affine-Z_{2^32} Residue Lanes), ForgeVM 4.0 (PV40).
const { createCipherSuite, maskTextAlgebraic } = require('./custom-cipher');
const { createShardVault } = require('./shard-vault');
const {
  allocateStdlibSlots,
  createMethodNameGen,
  scrubSourceArtifacts,
  packStringPool,
  packArrayPool,
  buildLiveEntangledSoaDispatcher,
  emitLuraphTableEnvelope,
  rewriteStdlibToTable,
} = require('./luraph-emitter');
const { sealBytecodeVaultV4, buildPv40VmRuntime, emitPv40SettingsConfig } = require('./forge-vm4');
const DARKLUA_CONFIG = path.join(root, '.darklua.json');
const fields = ['luau_newsettings', 'luau_validatesettings', 'luau_deserialize', 'luau_load', 'luau_getcoverage', 'vectorCtor', 'vectorSize', 'useNativeNamecall', 'namecallHandler', 'extensions', 'callHooks', 'errorHandling', 'generalizedIteration', 'allowProxyErrors', 'useImportConstants', 'reuseClosures', 'staticEnvironment', 'decodeOp', 'breakHook', 'stepHook', 'interruptHook', 'panicHook', 'mainProto', 'protoList', 'stringList', 'typesVersion', 'opcode', 'opname', 'opmode', 'kmode', 'usesAux', 'maxstacksize', 'numparams', 'nups', 'isvararg', 'linedefined', 'debugname', 'sizecode', 'debugcode', 'sizek', 'sizep', 'lineinfoenabled', 'instructionlineinfo', 'bytecodeid', 'propertyCount', 'members', 'upvalues', 'closure', 'store', 'index', 'value', '_pv', '_isPv', '_dm', '_pm', '_ps', '_pvm', '_ld', '_eb', '_ck', '_nn', '_bm', '_mat', '_ns'];
const MAX_SOURCE_BYTES = 8 * 1024 * 1024;
// v6.0-beta rights watermark: prepended AFTER darklua processing so it ships
// verbatim as plain single-line Luau. The v3.3/v4.0/v5.x constants stay exported
// so legacy artifacts can still be stripped and re-encrypted.
const RIGHTS_WATERMARK = RIGHTS_WATERMARK_V50;
const DEBUG_RUNTIME_ERRORS = process.env.OBFUSCATOR_DEBUG === '1';
const LUAU_KEYWORDS = new Set(['and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'export', 'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while']);
const LUAU_TOKEN = /"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\[(=*)\[[\s\S]*?\]\1\]|[A-Za-z_][A-Za-z0-9_]*/g;
// v3.13.37 (stealth): error messages no longer ship as plaintext. Each
// message is emitted as a per-build LCG-masked byte table rebuilt by a
// tiny inline function at the error site, so the raised text is
// byte-for-byte identical to the old literal while the artifact carries
// none of the message strings. DEBUG_RUNTIME_ERRORS keeps the bare
// original for local debugging runs.
const runtimeError = (code, original) => {
  const message = DEBUG_RUNTIME_ERRORS ? original : `${code}: ${original}`;
  const mSeed = buildRng.randomBytes(4).readUInt32LE(0);
  const mMulA = 1 + 2 * buildRng.randomInt(0, 524287);
  const mAddC = buildRng.randomBytes(4).readUInt32LE(0);
  let mSt = mSeed;
  const mBytes = Array.from(Buffer.from(message, 'utf8'), (b) => { mSt = (Math.imul(mSt, mMulA) + mAddC) >>> 0; return (b ^ mSt) >>> 0; });
  const rn = () => 'e' + buildRng.randomBytes(3).toString('hex');
  const ea = rn(), eo = rn(), ec = rn(), ex = rn();
  return `(function() local ${ea}={${mBytes.join(',')}} local ${eo}='' local ${ec}=${mSeed} for ${ex}=1,${mBytes.length} do ${ec}=(${ec}*${mMulA}+${mAddC})%4294967296 ${eo}=${eo}..string.char(bit32.bxor(${ea}[${ex}],${ec})) end return ${eo} end)()`;
};
let vmRuntimeSource = null;
let aeadTemplate = null;
let aeadConstants = null;
let kdfTemplate = null;
let kdfConstants = null;
function getVmRuntime(usePv33 = false, pv40Meta = null) {
  if (pv40Meta) {
    const raw = fs.readFileSync(path.join(root, 'runtime/vm.lua'), 'utf8');
    const upgraded = buildPv40VmRuntime(raw, pv40Meta, buildRng, '_fc4');
    const source = upgraded.source;
    const marker = 'return{luau_newsettings=Q,luau_validatesettings=R,luau_deserialize=ac,luau_load=ad,luau_getcoverage=aa}';
    if (!source.endsWith(marker)) throw new Error('PV40 VM export marker not found.');
    return source.slice(0, -marker.length) + `local chunkDecrypt=(function() __AEAD_SOURCE__ end)() local chunkKdf=(function() __KDF_SOURCE__ end)() local keyAssemble=function(parts)local out=buffer.create(32)for i=1,#parts do local p=parts[i]for j=1,#p[2] do buffer.writeu8(out,p[1]+j-1,bit32.bxor(string.byte(p[2],j),string.byte(p[3],j)))end end local result=buffer.tostring(out)buffer.fill(out,0,0)return result end ${marker.slice(0, -1)},decrypt=chunkDecrypt,keyAssemble=keyAssemble,kdf=chunkKdf}`;
  }
  if (usePv33) {
    const raw = fs.readFileSync(path.join(root, 'runtime/vm.lua'), 'utf8');
    const upgraded = buildPv33VmRuntime(raw, buildRng);
    const source = upgraded.source;
    const marker = 'return{luau_newsettings=Q,luau_validatesettings=R,luau_deserialize=ac,luau_load=ad,luau_getcoverage=aa}';
    if (!source.endsWith(marker)) throw new Error('PV33 VM export marker not found.');
    return source.slice(0, -marker.length) + `local chunkDecrypt=(function() __AEAD_SOURCE__ end)() local chunkKdf=(function() __KDF_SOURCE__ end)() local keyAssemble=function(parts)local out=buffer.create(32)for i=1,#parts do local p=parts[i]for j=1,#p[2] do buffer.writeu8(out,p[1]+j-1,bit32.bxor(string.byte(p[2],j),string.byte(p[3],j)))end end local result=buffer.tostring(out)buffer.fill(out,0,0)return result end ${marker.slice(0, -1)},decrypt=chunkDecrypt,keyAssemble=keyAssemble,kdf=chunkKdf}`;
  }
  if (vmRuntimeSource === null) {
    const source = fs.readFileSync(path.join(root, 'runtime/vm.lua'), 'utf8').trimEnd().replace(
      'if K(aB)==false then if ag.allowProxyErrors then c(aB)else aB=a(aB)end end',
      'if ag.allowProxyErrors then c(aB,0) end if K(aB)==false then aB=a(aB)end'
    )
      .replace(/'S(?:20|1[0-9]|[1-9])'/g, "''")
      .replace(/'B[1-7](?::'\.\.[a-zA-Z0-9_]+|')/g, "''")
      .replace(/"invalid 'for' (?:limit|step|index) \(number expected\)"/g, "''")
      .replace(/'attempt to iterate over a %s value'/g, "''")
      .replace(/'encountered unhandled CAPTURE'/g, "''")
      .replace('if q10 then q10() end', '');
    const marker = 'return{luau_newsettings=Q,luau_validatesettings=R,luau_deserialize=ac,luau_load=ad,luau_getcoverage=aa}';
    if (!source.endsWith(marker)) throw new Error('VM export marker not found.');
    vmRuntimeSource = source.slice(0, -marker.length) + `local chunkDecrypt=(function() __AEAD_SOURCE__ end)() local chunkKdf=(function() __KDF_SOURCE__ end)() local keyAssemble=function(parts)local out=buffer.create(32)for i=1,#parts do local p=parts[i]for j=1,#p[2] do buffer.writeu8(out,p[1]+j-1,bit32.bxor(string.byte(p[2],j),string.byte(p[3],j)))end end local result=buffer.tostring(out)buffer.fill(out,0,0)return result end ${marker.slice(0, -1)},decrypt=chunkDecrypt,keyAssemble=keyAssemble,kdf=chunkKdf}`;
  }
  return vmRuntimeSource;
}
// v3.13.28: the ChaCha20 "expand 32-byte k" constants and the default AAD
// label never ship as visible fingerprints either. The cached template marks
// both spots; every build draws its own u32 LCG mask chain (the same
// technique as the SHA-256 tables in v3.13.26) and its own random AAD label
// bytes. The cipher math itself is untouched.
function getAeadTemplate() {
  if (aeadTemplate === null) {
    const raw = fs.readFileSync(path.join(root, 'runtime/aead.luau'), 'utf8');
    const xTable = /local x=\{(\d+,\d+,\d+,\d+)\}/.exec(raw);
    if (!xTable || !raw.includes('LUAU-VM:3')) throw new Error('aead constant table not found.');
    aeadConstants = xTable[1].split(',').map(Number);
    aeadTemplate = raw.replace('"LUAU-VM:3"', '__AEAD_AAD__').replace('error("Invalid envelope",0)', 'error(__AEAD_ENVELOPE__,0)').replace('error("Authentication failed",0)', 'error(__AEAD_AUTH__,0)').replace(xTable[0], 'local x=__AEAD_X__')
    // v3.13.40: the remaining arithmetic fingerprints of the AEAD engine —
    // the ChaCha20 quarter-round rotations (16/12/8/7) and the Poly1305
    // 13-bit limb constants (13, 8192, 5, 8191, 8187, clamps 15/252) —
    // never ship as literals. Each is swapped for a slot in a per-build
    // masked table (same technique as __AEAD_X__); the runtime loop
    // unmasks it before any cipher math runs. The math is untouched.
    .replace('local bxor,band,rol=bit32.bxor,bit32.band,bit32.lrotate', 'local bxor,band,rol=bit32.bxor,bit32.band,bit32.lrotate local ac=__AEAD_AC__')
    .replace('rol(bxor(w[d],w[a]),16)', 'rol(bxor(w[d],w[a]),ac[1])')
    .replace('rol(bxor(w[b],w[c]),12)', 'rol(bxor(w[b],w[c]),ac[2])')
    .replace('rol(bxor(w[d],w[a]),8)', 'rol(bxor(w[d],w[a]),ac[3])')
    .replace('rol(bxor(w[b],w[c]),7)', 'rol(bxor(w[b],w[c]),ac[4])')
    .replace('band(rb[i],15)', 'band(rb[i],ac[5])')
    .replace('band(rb[i],252)', 'band(rb[i],ac[6])')
    .split('bit/13').join('bit/ac[7]')
    .split('bit%13').join('bit%ac[7]')
    .split('8192').join('ac[8]')
    .replace('carry*5', 'carry*ac[9]')
    .replace('v*=5', 'v*=ac[9]')
    .replace('h[i]~=8191', 'h[i]~=ac[10]')
    .replace('h[i]-=8191', 'h[i]-=ac[10]')
    .replace('h[1]>=8187', 'h[1]>=ac[11]')
    .replace('h[1]-=8187', 'h[1]-=ac[11]')
    .replace('2^(13-shift)', '2^(ac[7]-shift)');
  }
  return aeadTemplate;
}
function obfuscateAeadSource() {
  getAeadTemplate();
  const seedX = buildRng.randomBytes(4).readUInt32LE(0);
  const mulA = 1 + 2 * buildRng.randomInt(0, 524287);
  const addC = buildRng.randomBytes(4).readUInt32LE(0);
  let state = seedX;
  const masked = aeadConstants.map((v) => { state = (state * mulA + addC) % 4294967296; return (v ^ state) >>> 0; });
  const tableAndLoop = '{' + masked.join(',') + '} local aqz1=' + seedX + ' for aqz2=1,' + aeadConstants.length + ' do aqz1=(aqz1*' + mulA + '+' + addC + ')%4294967296 x[aqz2]=bit32.bxor(x[aqz2],aqz1) end';
  const acValues = [16, 12, 8, 7, 15, 252, 13, 8192, 5, 8191, 8187];
  const acSeed = buildRng.randomBytes(4).readUInt32LE(0);
  const acMulA = 1 + 2 * buildRng.randomInt(0, 524287);
  const acAddC = buildRng.randomBytes(4).readUInt32LE(0);
  let acState = acSeed;
  const acMasked = acValues.map((v) => { acState = (acState * acMulA + acAddC) % 4294967296; return (v ^ acState) >>> 0; });
  const acTableAndLoop = '{' + acMasked.join(',') + '} local aqz3=' + acSeed + ' for aqz4=1,' + acValues.length + ' do aqz3=(aqz3*' + acMulA + '+' + acAddC + ')%4294967296 ac[aqz4]=bit32.bxor(ac[aqz4],aqz3) end';
  const aadBytes = buildRng.randomBytes(8);
  // v3.13.39 (stealth): the AEAD engine's two plaintext error messages
  // ("Invalid envelope", "Authentication failed") no longer ship as
  // literals. Each build emits its own LCG-masked byte table rebuilt by a
  // tiny inline function, so the raised text stays byte-identical while the
  // artifact carries no readable message. The raw runtime template keeps
  // its literals (it never ships); the standalone aead tests still run it.
  const maskAeadText = (text) => {
    const tSeed = buildRng.randomBytes(4).readUInt32LE(0);
    const tMulA = 1 + 2 * buildRng.randomInt(0, 524287);
    const tAddC = buildRng.randomBytes(4).readUInt32LE(0);
    let tSt = tSeed;
    const tBytes = Array.from(Buffer.from(text, 'utf8'), (b) => { tSt = (tSt * tMulA + tAddC) % 4294967296; return (b ^ tSt) >>> 0; });
    const tn = () => 'g' + buildRng.randomBytes(3).toString('hex');
    const ta = tn(), to = tn(), tc = tn(), ti = tn();
    return '(function() local ' + ta + '={' + tBytes.join(',') + '} local ' + to + '=' + String.fromCharCode(39,39) + ' local ' + tc + '=' + tSeed + ' for ' + ti + '=1,' + tBytes.length + ' do ' + tc + '=(' + tc + '*' + tMulA + '+' + tAddC + ')%4294967296 ' + to + '=' + to + '..string.char(bit32.bxor(' + ta + '[' + ti + '],' + tc + ')) end return ' + to + ' end)()';
  };
  return getAeadTemplate()
    .replace('__AEAD_X__', () => tableAndLoop)
    .replace('__AEAD_AAD__', () => 'string.char(' + Array.from(aadBytes).join(',') + ')')
    .replace('__AEAD_ENVELOPE__', () => maskAeadText('Invalid envelope'))
    .replace('__AEAD_AUTH__', () => maskAeadText('Authentication failed'))
    .replace('__AEAD_AC__', () => acTableAndLoop);
}
// v3.13.26: the SHA-256 K/H tables never ship as visible constants. The
// cached template replaces both table literals with markers; each build
// draws its own u32 LCG mask chain (the multiplier stays under 2^21 so every
// step stays exact in Lua doubles) and ships masked literals plus a short
// runtime loop that unmasks the tables before digest runs. The digest math
// itself is untouched - only the constant representation changes, per build.
function getKdfTemplate() {
  if (kdfTemplate === null) {
    const raw = fs.readFileSync(path.join(root, 'runtime/kdf.luau'), 'utf8');
    const kTable = /local k=\{([\d,]+)\}/.exec(raw);
    const hTable = /local h=\{([\d,]+)\}/.exec(raw);
    if (!kTable || !hTable) throw new Error('kdf constant tables not found.');
    kdfConstants = { k: kTable[1].split(',').map(Number), h: hTable[1].split(',').map(Number) };
    if (kdfConstants.k.length !== 64 || kdfConstants.h.length !== 8) throw new Error('kdf constant tables have unexpected sizes.');
    // v3.13.40: the SHA-256 round rotations and the HMAC ipad/opad pad
    // bytes no longer ship as literals either. Each is swapped for a slot
    // in a per-build masked table (same technique as the K/H tables); the
    // runtime loop unmasks it before digest runs. The math is untouched.
    kdfTemplate = raw.replace(kTable[0], 'local k=__KDF_K__ local kr=__KDF_ROT__').replace(hTable[0], 'local h=__KDF_H__')
    .replace('rol(x,25)', 'rol(x,kr[1])')
    .replace('rol(x,14)', 'rol(x,kr[2])')
    .replace('rshift(x,3)', 'rshift(x,kr[3])')
    .replace('rol(y,15)', 'rol(y,kr[4])')
    .replace('rol(y,13)', 'rol(y,kr[5])')
    .replace('rshift(y,10)', 'rshift(y,kr[6])')
    .replace('rol(e,26)', 'rol(e,kr[7])')
    .replace('rol(e,21)', 'rol(e,kr[8])')
    .replace('rol(e,7)', 'rol(e,kr[9])')
    .replace('rol(a,30)', 'rol(a,kr[10])')
    .replace('rol(a,19)', 'rol(a,kr[11])')
    .replace('rol(a,10)', 'rol(a,kr[12])')
    .replace('bxor(v,54)', 'bxor(v,kr[13])')
    .replace('bxor(v,92)', 'bxor(v,kr[14])');
  }
  return kdfTemplate;
}
function obfuscateKdfSource() {
  getKdfTemplate();
  const seedK = buildRng.randomBytes(4).readUInt32LE(0);
  const seedH = buildRng.randomBytes(4).readUInt32LE(0);
  const mulA = 1 + 2 * buildRng.randomInt(0, 524287);
  const addC = buildRng.randomBytes(4).readUInt32LE(0);
  const maskTable = (values, seed, chainVar, loopVar, tableName) => {
    let state = seed;
    const masked = values.map((v) => { state = (state * mulA + addC) % 4294967296; return (v ^ state) >>> 0; });
    return '{' + masked.join(',') + '} local ' + chainVar + '=' + seed + ' for ' + loopVar + '=1,' + values.length + ' do ' + chainVar + '=(' + chainVar + '*' + mulA + '+' + addC + ')%4294967296 ' + tableName + '[' + loopVar + ']=bit32.bxor(' + tableName + '[' + loopVar + '],' + chainVar + ') end';
  };
  const seedR = buildRng.randomBytes(4).readUInt32LE(0);
  return getKdfTemplate()
    .replace('__KDF_K__', () => maskTable(kdfConstants.k, seedK, 'kqz1', 'kqz2', 'k'))
    .replace('__KDF_H__', () => maskTable(kdfConstants.h, seedH, 'kqz3', 'kqz4', 'h'))
    .replace('__KDF_ROT__', () => maskTable([25, 14, 3, 15, 13, 10, 26, 21, 7, 30, 19, 10, 54, 92], seedR, 'kqz5', 'kqz6', 'kr'));
}
function obscureFields(source) {
  const reserved = new Set(LUAU_KEYWORDS);
  for (const token of source.match(LUAU_TOKEN) || []) reserved.add(token);
  const used = new Set();
  const generateName = () => {
    for (;;) {
      let name = String.fromCharCode(97 + (buildRng.randomBytes(1)[0] % 26));
      const length = 3 + (buildRng.randomBytes(1)[0] % 5);
      for (let i = 1; i < length; i++) {
        const b = buildRng.randomBytes(1)[0];
        name += String.fromCharCode(b % 2 === 0 ? 97 + (b % 26) : 48 + (b % 10));
      }
      if (!reserved.has(name) && !used.has(name)) {
        used.add(name);
        return name;
      }
    }
  };
  const names = new Map(fields.map(field => [field, generateName()]));
  return source.replace(LUAU_TOKEN, token => {
    if (names.has(token)) return names.get(token);
    if (token[0] === '"' || token[0] === "'") return token.replace(/[A-Za-z_][A-Za-z0-9_]*/g, word => names.get(word) || word);
    return token;
  });
}
function transform(source) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'luau-obfuscate-'));
  try {
    const input = path.join(dir, 'wrapper.luau');
    const output = path.join(dir, 'result.luau');
    fs.writeFileSync(input, source);
    const result = spawnSync(tool('darklua'), ['process', input, output, '--config', DARKLUA_CONFIG], { encoding: 'utf8', timeout: 60000, maxBuffer: 16 * 1024 * 1024, windowsHide: true });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(result.stderr || result.stdout || 'VM transformation failed.');
    return fs.readFileSync(output, 'utf8').trim();
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
function controlFlowEligible(source, relaxed) {
  const bytes = Buffer.byteLength(source, 'utf8');
  const lines = (source.match(/\n/g) || []).length + 1;
  const functions = (source.match(/\bfunction\b/g) || []).length;
  const loops = (source.match(/\b(?:for|while|repeat)\b/g) || []).length;
  // The partial profile raises the size ceiling and lifts the conservative
  // keyword/type/method exclusions: the flattener and the compile step
  // both fail safely back to the unflattened source.
  const ceiling = relaxed
    ? { bytes: 96 * 1024, lines: 1024, functions: 96, loops: 80 }
    : { bytes: 24 * 1024, lines: 260, functions: 24, loops: 20 };
  if (bytes > ceiling.bytes || lines > ceiling.lines || functions > ceiling.functions || loops > ceiling.loops) return false;
  if (!relaxed) {
    if (/\b(?:game|workspace|Players|ReplicatedStorage|require|task|coroutine|setmetatable|getmetatable|getfenv|setfenv|loadstring|pcall|xpcall)\b/.test(source)) return false;
    if (/\bfunction\s*<[^>]+>/.test(source) || /\btype\s+[A-Za-z_]/.test(source)) return false;
    if (/:\s*[A-Za-z_][A-Za-z0-9_]*(?:\s*[.(])/.test(source)) return false;
  }
  return true;
}
function controlFlowJunk(source) {
  const bytes = Buffer.byteLength(source, 'utf8');
  if (bytes <= 8 * 1024) return 2 + (buildRng.randomBytes(1)[0] % 3);
  if (bytes <= 16 * 1024) return buildRng.randomBytes(1)[0] % 2;
  return 0;
}
// Key derivation uses a per-build randomized circuit (see key-circuit.js):
// a fixed algorithm reimplemented offline could decrypt every past build.
function stateStep(state, index) {
  return (Math.imul((state ^ index) >>> 0, 1664525) + 1013904223) >>> 0;
}
function obfuscate(source, options) {
  if (typeof source !== 'string') throw new TypeError('obfuscate() expects a Luau source string.');
  const sourceBytes = Buffer.byteLength(source, 'utf8');
  if (sourceBytes > MAX_SOURCE_BYTES) throw new Error(`Source is ${sourceBytes} bytes; the maximum supported size is ${MAX_SOURCE_BYTES} bytes.`);
  const config = applyPerformancePolicy(require('./options').normalizeOptions(options), sourceBytes);
  // Roblox-like hosts have no loadstring, no setfenv and no debug library:
  // force the only configurations that can run there. Encryption is untouched.
  if (config.robloxMode) {
    config.hideVM = false;
    config.nativeExec = false;
    config.hybrid = false;
    config.sensitiveProfiles = false;
    config.antiHook = false;
  }
  // Deterministic builds: --seed replays the obfuscation structure only
  // (names, layouts, splits, decoys). Key material, nonces, salts, tags
  // and the per-build key circuit always stay CSPRNG.
  // Bounded regeneration: the final artifact must pass its own syntax
  // validation before it is returned. Unseeded builds draw fresh randomness
  // per attempt, so a rare transform/compile failure regenerates a new build
  // instead of shipping a broken artifact. Seeded builds also retry: the seed
  // is re-applied at the top of every attempt, so the obfuscation structure
  // (names, layouts, splits, decoys) replays deterministically and only the
  // CSPRNG key material is redrawn. This heals the rare seeded-build
  // SyntaxError (masked kdf/aead material) without shipping a broken artifact
  // and without making seeded structure non-reproducible.
  for (let attempt = 0; ; attempt++) {
  if (config.seed) buildRng.setBuildSeed(String(config.seed));
  try {
  // Validate without ever executing supplied code.
  const hasProtectedMarkers = /--!(?:protect|xor-vm)\s+[A-Za-z_][A-Za-z0-9_]*|--!(?:protect-end|xor-end)/.test(source);
  const hybrid = (config.hybrid || (config.sensitiveProfiles && hasProtectedMarkers)) ? splitHybrid(source) : null;
  let compileSource = hybrid ? hybrid.native : source;
  const applyAntiConstant = config.antiConstant && !hybrid && sourceBytes <= 1024 * 1024;
  // Scatter runs before the anti-constant mask so both layers compose; the
  // scattered source must still compile or the original is kept unchanged.
  const applyScatter = config.stringSplit && !hybrid && sourceBytes <= 1024 * 1024;
  if (applyScatter) {
    const scattered = scatterStringConstants(compileSource);
    try { compile(scattered); compileSource = scattered; } catch (err) { /* keep original source */ }
  }
  if (applyAntiConstant) compileSource = maskStringConstants(compileSource);
  let bytecode;
  let controlFlowNote = null;
  // v3.13.41 (bytecode opcode remap): every compiled chunk's instruction
  // opcodes are pushed through a per-build bijection of the full byte
  // range before sealing, and the engine settings carry the inverse as
  // decodeOp, so a dumped chunk no longer parses as standard Luau
  // bytecode — decompilers read garbage opcodes. The engine decodes each
  // instruction word back to the real opcode before dispatch; operands,
  // aux words and the opsum integrity are untouched.
  const opcodePerm = shuffleOpcodes(buildRng);
  const opcodeInv = invertPermutation(opcodePerm);
  const chunkCompile = (src) => remapBytecodeOpcodes(compile(src), opcodePerm);
  // Random VM: sources inside the supported subset are recompiled into a
  // per-build randomized bytecode VM (shuffled opcodes, masked encoding,
  // random register file, randomized dispatch order). Anything outside
  // the subset falls back to the normal pipeline unchanged.
  let vmApplied = false;
  if (config.randomVM && !hybrid && sourceBytes <= 128 * 1024) {
    const vmProgram = compileVmProgram(source);
    // v3.13.32 (E98 closed): the traceResistant + VM-functions fallback
    // (v3.13.29) is removed. The diagnostic matrix in
    // tests/vm-e98-bisect.test.js emits every function-bearing shape with
    // per-build rotations exactly like this path and runs it through the
    // full pipeline; the matrix is green since the v3.13.30 argBind fix
    // (parameters bind to raw register slots). The bisect suite stays as
    // the permanent regression gate for this combination.
    if (vmProgram !== null) {
      const vmProfile = buildProfile(buildRng);
      // v3.13.19: jump targets are 16-bit, so a serialized program larger
      // than the address space falls back to the normal pipeline instead of
      // producing a corrupted control flow.
      // v3.13.30 (per-function streams): the root program draws its own
      // opcode/register rotations; every VM function body draws its own
      // inside emitVmSource, so no two programs in one build share an
      // operand encoding.
      const vmOpRot = buildRng.randomInt(0, 254);
      const vmRegRot = buildRng.randomInt(0, 249);
      const vmBytes = serializeProgram(vmProgram, vmProfile, vmOpRot, vmRegRot);
      if (vmBytes.length <= 65535) {
        compileSource = emitVmSource(vmBytes, vmProfile, vmProgram.varCount, !!config.traceResistant, vmProgram.globals, vmProgram.functions, undefined, vmOpRot, vmRegRot);
        bytecode = chunkCompile(compileSource);
        vmApplied = true;
      } else if (DEBUG_RUNTIME_ERRORS) console.warn('[obfuscator] randomVM skipped: serialized program exceeds the 16-bit jump space');
    } else if (DEBUG_RUNTIME_ERRORS) console.warn('[obfuscator] randomVM skipped: source outside the supported VM subset');
  }
  if (config.controlFlow && !hybrid && !vmApplied && controlFlowEligible(source, config.controlFlowPartial)) {
    let flattened = null;
    try {
      flattened = flatten(compileSource, {
        seed: buildRng.randomBytes(4).readUInt32LE(0),
        junk: config.compact ? 0 : controlFlowJunk(source),
        pretty: false,
      }).code;
    } catch (err) {
      controlFlowNote = `flatten rejected source: ${err && err.message ? err.message : String(err)}`;
    }
    if (flattened !== null) {
      try {
        compileSource = flattened;
        bytecode = chunkCompile(compileSource);
      } catch (err) {
        controlFlowNote = `flattened output did not compile: ${err && err.message ? err.message : String(err)}`;
        compileSource = applyAntiConstant ? maskStringConstants(source) : source;
        bytecode = chunkCompile(compileSource);
      }
    } else {
      compileSource = applyAntiConstant ? maskStringConstants(source) : source;
      bytecode = chunkCompile(compileSource);
    }
    if (controlFlowNote !== null && DEBUG_RUNTIME_ERRORS) console.warn(`[obfuscator] controlFlow fallback: ${controlFlowNote}`);
  } else {
    if (config.controlFlow && !hybrid && !vmApplied && DEBUG_RUNTIME_ERRORS) console.warn('[obfuscator] controlFlow skipped for compatibility-sensitive Luau source');
    if (!vmApplied) bytecode = chunkCompile(compileSource);
  }
  const payloadHash = createHash('sha256').update(bytecode).digest('hex');
  const embeddedDecoder = obfuscateAeadSource();
  const chunks = [];
  const chunkTarget = (config.compact ? 3 + (buildRng.randomBytes(1)[0] % 3) : 5 + (buildRng.randomBytes(1)[0] % 12)) + (config.decoys ? 2 + (buildRng.randomBytes(1)[0] % 4) : 0);
  const timerThreshold = config.antiDumper ? 2 + (buildRng.randomBytes(1)[0] % 4) : 0;
  // v3.13.11 (memory wipe): plausible random bytes left in consumed chunk
  // slots (sinkhole) — a dumper scanning the table sees garbage ciphertext
  // instead of holes that reveal consumption order.
  // v3.13.29: consumed-slot filler now rotates across per-build variants
  // instead of one shared buffer, so a dumper cannot mark consumed slots
  // by spotting identical filler strings (consumption-pattern fingerprint).
  const sinkholeJunk = config.antiDumper ? Array.from({ length: 4 }, () => Buffer.from(buildRng.randomBytes(48 + (buildRng.randomBytes(1)[0] % 113)))) : null;
  const TR = config.traceResistant;
  const usedChunkSlots = new Set();
  const buildID = randomBytes(16).toString('hex');
  const watermark = randomBytes(12).toString('hex');
  const decoderName = `d_${createSymbols().name}`;
  const bootstrapKeyName = `k_${createSymbols().name}`;
  const runtimeNames = {
    take: `q_${createSymbols().name}`,
    timer: `t_${createSymbols().name}`,
    inflate: `z_${createSymbols().name}`,
    kdf: `r_${createSymbols().name}`,
    derived: `p_${createSymbols().name}`,
    chunks: `c_${createSymbols().name}`,
  };
  // Compact builds share one symbol decoder across every sealed envelope.
  // Encode order (seal order) matches runtime decode order exactly, so the
  // shared chain state stays in sync. AEAD keys and tags are unaffected.
  // v3.13.17 (integrityHmac): the sealed integrity chunk is consumed as the
  // last in-order read but sealed after every other chunk, so the shared
  // symbol chain is disabled whenever the option is on.
  const useIntegrityHmac = config.integrityHmac && (!hybrid || hybrid.regions.length > 0);
  const useForgeVm4 = !!config.forgeVm4 && !hybrid && !config.nativeExec;
  const useCustomCipher = !!config.customCipher;
  const useShardVault = !!config.shardVault;
  const needsFcSuite = useForgeVm4 || useCustomCipher || useShardVault;
  const fcSuite = needsFcSuite ? createCipherSuite(buildRng, { rounds: config.cipherRounds || 10 }) : null;
  const fcVarName = needsFcSuite ? ('fc_' + buildRng.randomBytes(3).toString('hex')) : null;
  const svInstance = needsFcSuite ? createShardVault(buildRng, fcSuite, {
    smallThreshold: config.luraphLayout ? 40 : 512,
    shards: config.shardCount || undefined,
    decoys: config.shardDecoys,
  }) : null;
  const sharedSymbols = (!useShardVault && config.compact && !useIntegrityHmac) ? createSymbols() : null;
  const errText = (code, orig) => useCustomCipher
    ? maskTextAlgebraic(DEBUG_RUNTIME_ERRORS ? orig : `${code}: ${orig}`, buildRng)
    : runtimeError(code, orig);
  const internalDecoderReady = !hybrid || hybrid.regions.length > 0;
  // Per-build randomized key circuit: every output derives its payload key
  // through a unique randomly generated op sequence, so reversing one build
  // does not help decrypt any other build.
  const keyCircuit = generateKeyCircuit();
  // v3.13.6 (tripleEncryption): the payload key is split across two
  // independently generated key circuits. Each verifier chunk reverses only
  // its own 32-byte share; the real key exists only as the runtime XOR of
  // both shares. No single extracted key, chunk or circuit decrypts anything.
  const tripleKeySplit = !!config.tripleEncryption;
  const keyCircuitB = tripleKeySplit ? generateKeyCircuit() : null;
  const keyShareA = evaluateCircuit(keyCircuit);
  const payloadKey = tripleKeySplit ? (() => { const keyShareB = evaluateCircuit(keyCircuitB); return Buffer.from(keyShareA.map((b, i) => b ^ keyShareB[i])); })() : keyShareA;
  // v3.13.28: the fixed HKDF salt prefix and the layer labels were
  // fingerprint strings; they are now opaque per-build random bytes. HKDF
  // itself, the derived keys and every primitive are untouched.
  const chunkSalt = randomBytes(32);
  const doubleInfoPrefix = randomBytes(12);
  const tripleInfoPrefix = randomBytes(12);
  const doubleAadLabel = randomBytes(12);
  const tripleAadLabel = randomBytes(12);
  const quadInfoPrefix = randomBytes(12);
  const quadAadLabel = randomBytes(12);
  // v3.13.12.1: the key ratchet was withdrawn — runtime chain state could
  // desynchronize from build-time keys on hideVM/triple/lazy combinations
  // (E53: Integrity check failed). Keys derive from payloadKey exactly as
  // in v3.13.11 until the ratchet is redesigned with read-number-anchored
  // advancement.
  const layout = [1, 2, 3, 4, 5, 6, 7, 8];
  for (let i = layout.length - 1; i > 0; i--) {
    const j = buildRng.randomBytes(1)[0] % (i + 1);
    [layout[i], layout[j]] = [layout[j], layout[i]];
  }
  const slots = {
    settings: layout[0],
    load: layout[1],
    decrypt: layout[2],
    assemble: layout[3],
    decoyA: layout[4],
    decoyB: layout[5],
    decoyC: layout[6],
    reserved: layout[7],
  };
  function seal(bytes, role, forcedSlot) {
    const symbols = useShardVault ? null : (sharedSymbols || createSymbols());
    const symName = useShardVault ? ('sv' + buildRng.randomBytes(2).toString('hex')) : symbols.name;
    const encodeVal = useShardVault
      ? (buf) => svInstance.encode(buf, { stateless: true })
      : (buf) => symbols.encode(buf);
    const ordinal = usedChunkSlots.size;
    const isPayload = role === 'entry-bytecode' || role === 'region' || role === 'entry-source' || role === 'integrity';
    const isDerivedPayload = isPayload && internalDecoderReady;
    // Optional second AEAD layer (doubleEncryption): payload bytes are first
    // sealed with an independently HKDF-derived key, then the whole inner
    // envelope goes through the normal seal pipeline. Both keys stay
    // CSPRNG-derived; ChaCha20-Poly1305 and Poly1305 themselves untouched.
    const innerInfo = (config.doubleEncryption && isDerivedPayload) ? Buffer.concat([doubleInfoPrefix, Buffer.from(':' + role + ':' + ordinal + ':' + bytes.length)]) : null;
    const header = Buffer.from(buildID + ":" + watermark + ":" + role + ":" + ordinal + ":" + bytes.length + ":");
    const aad = Buffer.from(buildID + ":" + role + ":" + ordinal + ":" + bytes.length + ":" + randomBytes(8).toString('hex'));
    const chunkInfo = Buffer.from(buildID + ':' + role + ':' + ordinal + ':' + bytes.length);
    const chunkKey = isDerivedPayload ? Buffer.from(hkdfSync('sha256', payloadKey, chunkSalt, chunkInfo, 32)) : undefined;
    const plainBytes = config.antiTamper ? Buffer.concat([header, bytes]) : bytes;
    // v3.11: compress first, then the optional inner AEAD layer wraps the
    // compressed bytes, then the outer envelope seals the result. The inner
    // layer costs a fixed 28 bytes per chunk instead of turning the
    // compressed payload into incompressible ciphertext. Both keys are
    // independently HKDF-derived; ChaCha20-Poly1305 and Poly1305 are
    // untouched (rule 1).
    let contentBytes = config.compress ? compressBytes(plainBytes) : plainBytes;
    // v3.13.6 (tripleEncryption): the third AEAD layer wraps the compressed
    // bytes first with its own independently HKDF-derived key; the double
    // layer and the outer envelope then seal the result. Three independently
    // derived keys protect every derived chunk; the primitives themselves are
    // untouched (rule 1).
    const tripleInfo = (config.tripleEncryption && isDerivedPayload) ? Buffer.concat([tripleInfoPrefix, Buffer.from(':' + role + ':' + ordinal + ':' + bytes.length)]) : null;
    // v3.13.35 (quadrupleEncryption): the fourth AEAD layer joins the same
    // generalized randomized layer stack, with its own HKDF-derived key and
    // AAD label. ChaCha20-Poly1305 and Poly1305 themselves are untouched
    // (rule 1); only the number of independently keyed wraps grows.
    const quadInfo = (config.quadrupleEncryption && isDerivedPayload) ? Buffer.concat([quadInfoPrefix, Buffer.from(':' + role + ':' + ordinal + ':' + bytes.length)]) : null;
    // v3.13.28: when both inner layers are on, the wrap order is drawn per
    // build instead of the fixed triple-then-double sequence, so the layer
    // order is not a fingerprint; the runtime unwraps in exact reverse.
    // v3.13.35: the wrap order of every enabled inner layer is a per-build
    // Fisher-Yates shuffle (generalizing the v3.13.28 triple/double coin
    // flip), so the textual layer sequence reveals nothing about the layer
    // count or order; the runtime unwraps in the exact reverse.
    const layerSteps = [];
    if (quadInfo !== null) layerSteps.push({ info: quadInfo, label: quadAadLabel, unwrap: 'quad' });
    if (tripleInfo !== null) layerSteps.push({ info: tripleInfo, label: tripleAadLabel, unwrap: 'triple' });
    if (innerInfo !== null) layerSteps.push({ info: innerInfo, label: doubleAadLabel, unwrap: 'double' });
    for (let i = layerSteps.length - 1; i > 0; i--) {
      const j = buildRng.randomBytes(1)[0] % (i + 1);
      [layerSteps[i], layerSteps[j]] = [layerSteps[j], layerSteps[i]];
    }
    for (const layerStep of layerSteps) {
      const layerKey = Buffer.from(hkdfSync('sha256', payloadKey, chunkSalt, layerStep.info, 32));
      const layerEnv = encrypt(contentBytes, layerKey, undefined, layerStep.label);
      contentBytes = Buffer.concat([layerEnv.tag, layerEnv.nonce, layerEnv.ciphertext]);
    }
    const envelope = encrypt(contentBytes, chunkKey, undefined, aad);
    // v4.0 customCipher: wrap AEAD ciphertext in full ForgeCipher-4
    // (GF(2^8) Hill-4x4 PCBC + ForgeFeistel-128 + WhiteBox-SPN + ForgeSponge-256 128-bit MAC)!
    const fcWrap = useCustomCipher ? (() => {
      const fKey = randomBytes(32);
      const fNonce = randomBytes(16);
      const fAad = randomBytes(8);
      const fCt = fcSuite.encryptBlob(envelope.ciphertext, fKey, fNonce, fAad);
      return {
        ctExpr: encodeVal(fCt),
        keyExpr: svInstance.encodeResidueLanes(fKey, true),
        nonceExpr: svInstance.encodeResidueLanes(fNonce, true),
        aadExpr: svInstance.encodeResidueLanes(fAad, true),
      };
    })() : null;
    const keyAssembler = role === 'engine' || role === 'verifier' || !internalDecoderReady ? bootstrapKeyName : `((engine and engine[${slots.assemble}]) or ${bootstrapKeyName})`;
    const pieces = isDerivedPayload ? { declarations: [], assemble: `local reconstructedKey=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(chunkInfo)})` } : keySource(envelope.key, encodeVal, keyAssembler);
    const values = [
      fcWrap ? fcWrap.ctExpr : encodeVal(envelope.ciphertext),
      encodeVal(envelope.nonce),
      encodeVal(envelope.tag),
      encodeVal(envelope.aad),
    ];
    const names = { ciphertext: `c_${symName}`, nonce: `n_${symName}`, tag: `t_${symName}`, aad: `a_${symName}`, plaintext: `p_${symName}` };
    const fcUnwrapLine = fcWrap ? (TR
      ? `s.fok,s.ct=pcall(function() return ${fcVarName}.dec(s.ct,${fcWrap.keyExpr},${fcWrap.nonceExpr},${fcWrap.aadExpr}) end) if not s.fok then error(${errText('E53', 'Integrity check failed')},0) end`
      : `local _fok,_fct=pcall(function() return ${fcVarName}.dec(${names.ciphertext},${fcWrap.keyExpr},${fcWrap.nonceExpr},${fcWrap.aadExpr}) end) if not _fok then error(${errText('E53', 'Integrity check failed')},0) end ${names.ciphertext}=_fct _fct=nil`) : '';
    const decodeExpression = role === 'engine' || role === 'verifier' || !internalDecoderReady ? decoderName : `((engine and engine[${slots.decrypt}]) or ${decoderName})`;
    const keyRef = (TR && isDerivedPayload) ? 's.k' : 'reconstructedKey';
    const decryptCall = TR ? (config.antiTamper ? `${fcUnwrapLine}
s.ok,s.pt=pcall(function() return ${decodeExpression}(s.ct,${keyRef},s.n,s.t,s.a) end)
if not s.ok then error(${errText('E53', 'Integrity check failed')},0) end` : `${fcUnwrapLine}
s.pt=${decodeExpression}(s.ct,${keyRef},s.n,s.t,s.a)`) : (config.antiTamper ? `${fcUnwrapLine}
local ok,${names.plaintext}=pcall(function() return ${decodeExpression}(${names.ciphertext},reconstructedKey,${names.nonce},${names.tag},${names.aad}) end)
if not ok then error(${errText('E53', 'Integrity check failed')},0) end` : `${fcUnwrapLine}
local ${names.plaintext}=${decodeExpression}(${names.ciphertext},reconstructedKey,${names.nonce},${names.tag},${names.aad})`);
        const doubleUnwrap = innerInfo !== null ? (TR ? `s.it=string.sub(s.pt,1,16)
s.inn=string.sub(s.pt,17,28)
s.ic=string.sub(s.pt,29)
s.ik=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(innerInfo)})
s.io,s.ip=pcall(function() return ${decodeExpression}(s.ic,s.ik,s.inn,s.it,${luaStr(doubleAadLabel)}) end)
s.ik=nil
if not s.io then error(${runtimeError('E53', 'Integrity check failed')},0) end
s.pt=s.ip
s.ik=nil s.it=nil s.inn=nil s.ic=nil s.ip=nil
` : `local innerTag=string.sub(${names.plaintext},1,16)
local innerNonce=string.sub(${names.plaintext},17,28)
local innerCt=string.sub(${names.plaintext},29)
local innerKey=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(innerInfo)})
local innerOk,innerPlain=pcall(function() return ${decodeExpression}(innerCt,innerKey,innerNonce,innerTag,${luaStr(doubleAadLabel)}) end)
if not innerOk then error(${runtimeError('E53', 'Integrity check failed')},0) end
${names.plaintext}=innerPlain
innerKey=nil innerTag=nil innerNonce=nil innerCt=nil innerPlain=nil
`) : '';
    const tripleUnwrap = tripleInfo !== null ? (TR ? `
s.tt=string.sub(s.pt,1,16)
s.tn=string.sub(s.pt,17,28)
s.tc=string.sub(s.pt,29)
s.tk=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(tripleInfo)})
s.to,s.tp=pcall(function() return ${decodeExpression}(s.tc,s.tk,s.tn,s.tt,${luaStr(tripleAadLabel)}) end)
if not s.to then error(${runtimeError('E53', 'Integrity check failed')},0) end
s.pt=s.tp
s.tk=nil s.tt=nil s.tn=nil s.tc=nil s.tp=nil
` : `
local tripleTag=string.sub(${names.plaintext},1,16)
local tripleNonce=string.sub(${names.plaintext},17,28)
local tripleCt=string.sub(${names.plaintext},29)
local tripleKey=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(tripleInfo)})
local tripleOk,triplePlain=pcall(function() return ${decodeExpression}(tripleCt,tripleKey,tripleNonce,tripleTag,${luaStr(tripleAadLabel)}) end)
if not tripleOk then error(${runtimeError('E53', 'Integrity check failed')},0) end
${names.plaintext}=triplePlain
tripleKey=nil tripleTag=nil tripleNonce=nil tripleCt=nil triplePlain=nil
`) : '';
    const quadUnwrap = quadInfo !== null ? (TR ? `
s.qt=string.sub(s.pt,1,16)
s.qn=string.sub(s.pt,17,28)
s.qc=string.sub(s.pt,29)
s.qk=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(quadInfo)})
s.qo,s.qp=pcall(function() return ${decodeExpression}(s.qc,s.qk,s.qn,s.qt,${luaStr(quadAadLabel)}) end)
if not s.qo then error(${runtimeError('E53', 'Integrity check failed')},0) end
s.pt=s.qp
s.qk=nil s.qt=nil s.qn=nil s.qc=nil s.qp=nil
` : `
local quadTag=string.sub(${names.plaintext},1,16)
local quadNonce=string.sub(${names.plaintext},17,28)
local quadCt=string.sub(${names.plaintext},29)
local quadKey=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(quadInfo)})
local quadOk,quadPlain=pcall(function() return ${decodeExpression}(quadCt,quadKey,quadNonce,quadTag,${luaStr(quadAadLabel)}) end)
if not quadOk then error(${runtimeError('E53', 'Integrity check failed')},0) end
${names.plaintext}=quadPlain
quadKey=nil quadTag=nil quadNonce=nil quadCt=nil quadPlain=nil
`) : '';
    // v3.13.28/v3.13.35: the unwrap blocks are emitted in the exact reverse
    // of the randomized wrap order, so the textual layer sequence varies
    // per build whatever the enabled layer set is.
    const unwrapBlocks = { double: doubleUnwrap, triple: tripleUnwrap, quad: quadUnwrap };
    const layerUnwrap = layerSteps.slice().reverse().map((step) => unwrapBlocks[step.unwrap]).join('');
const rendered = `function()
${(useShardVault || sharedSymbols) ? '' : symbols.decoder + '\n'}${pieces.declarations.join('\n')}
${TR ? `local s={}
s.ct=${values[0]} s.n=${values[1]} s.t=${values[2]} s.a=${values[3]}${isDerivedPayload ? `
s.k=${runtimeNames.kdf}(${runtimeNames.derived},${luaStr(chunkSalt)},${luaStr(chunkInfo)})` : `
${pieces.assemble}`}` : `local ${names.ciphertext}=${values[0]}
local ${names.nonce}=${values[1]}
local ${names.tag}=${values[2]}
local ${names.aad}=${values[3]}
${pieces.assemble}`}
${config.bogusFlow ? `if string.len(${TR ? 's.a' : names.aad})*0==${1 + (buildRng.randomBytes(1)[0] % 254)} then error(${runtimeError('E53', 'Integrity check failed')},0) end` : ''}
${decryptCall}
${TR ? 's.k=nil' : 'reconstructedKey=nil'}
${config.bogusFlow ? `if string.len(${TR ? 's.pt' : names.plaintext})*0==${1 + (buildRng.randomBytes(1)[0] % 254)} then error(${runtimeError('E53', 'Integrity check failed')},0) end` : ''}
${layerUnwrap}${config.compress ? `${TR ? 's.pt' : names.plaintext}=${runtimeNames.inflate}(${TR ? 's.pt' : names.plaintext})` : ''}
${config.antiTamper ? `if #${TR ? 's.pt' : names.plaintext}~=${header.length + bytes.length} or string.sub(${TR ? 's.pt' : names.plaintext},1,${header.length})~=${luaStr(header)} then error(${runtimeError('E53', 'Integrity check failed')},0) end
${TR ? 's.pt' : names.plaintext}=string.sub(${TR ? 's.pt' : names.plaintext},${header.length + 1})` : ''}
${TR ? `local result=s.pt
s=nil
return result` : `local result=${names.plaintext}
${names.plaintext}=nil
${names.ciphertext}=nil
${names.nonce}=nil
${names.tag}=nil
${names.aad}=nil
return result`}
end`;
    let slot;
    if (forcedSlot) slot = forcedSlot;
    else do slot = 1 + (buildRng.randomBytes(2).readUInt16LE(0) % Math.max(chunkTarget, chunks.length + 1)); while (usedChunkSlots.has(slot));
    usedChunkSlots.add(slot);
    chunks[slot - 1] = rendered;
    return slot;
  }
  // Preserve the engine's protected-call cleanup while propagating original errors.
  const useProtoVault = !useForgeVm4 && !!config.protoVault && !hybrid && !config.nativeExec;
  const pv40Bundle = useForgeVm4 ? (() => {
    const identityPerm = Array.from({ length: 256 }, (_, i) => i);
    const canonicalBc = remapBytecodeOpcodes(bytecode, identityPerm, opcodeInv);
    return sealBytecodeVaultV4(canonicalBc, buildRng, fcSuite);
  })() : null;
  const pvBundle = useProtoVault ? (() => {
    // Undo outer opcodePerm bijection so sealBytecodeVault works on canonical Luau v14 bytecode
    const identityPerm = Array.from({ length: 256 }, (_, i) => i);
    const canonicalBc = remapBytecodeOpcodes(bytecode, identityPerm, opcodeInv);
    return sealBytecodeVault(canonicalBc, buildRng);
  })() : null;
  const hasVault = !!(pv40Bundle || pvBundle);
  const entryBytes = pv40Bundle ? pv40Bundle.vault : (pvBundle ? pvBundle.vault : bytecode);
  const kdfSource = obfuscateKdfSource();
  const engineAeadSource = obfuscateAeadSource();
  const runtime = getVmRuntime(useProtoVault, pv40Bundle ? pv40Bundle.meta : null).replace('__KDF_SOURCE__', () => kdfSource).replace('__AEAD_SOURCE__', () => engineAeadSource);
  const adapter = `local api=(function() ${runtime} end)()
local qInv={${opcodeInv.join(',')}}
return {[${slots.settings}]=function(pvCfg)
local s=api.luau_newsettings()
s.allowProxyErrors=true
s.decodeOp=function(R)local q=bit32.band(R,255)return R-q+qInv[q+1] end
s.vectorSize=3
if pvCfg~=nil then s._pv=pvCfg end
if Vector3 then s.vectorCtor=Vector3.new elseif vector then s.vectorCtor=vector.create end
return s
end,[${slots.load}]=api.luau_load,[${slots.decrypt}]=api.decrypt,[${slots.assemble}]=api.keyAssemble,[${slots.decoyA}]=function()return nil end,[${slots.decoyB}]=function()return nil end,[${slots.decoyC}]=function()return nil end,[${slots.reserved}]=api.kdf}`;
  const needsEngine = internalDecoderReady;
  const engineSource = needsEngine ? transform(config.renameVM ? obscureFields(adapter) : adapter) : ''; 
  // v3.13.17 (integrityHmac): reserve the sealed integrity chunk's slot up
  // front so the envelope order, the state chain and the chunk's own embedded
  // expectations can include its slot number before the chunk itself is
  // sealed (it must be sealed last, after every value it verifies is final).
  const integritySlot = useIntegrityHmac ? (() => { const slot = 1 + (buildRng.randomBytes(2).readUInt16LE(0) % chunkTarget); usedChunkSlots.add(slot); chunks[slot - 1] = 'reserved'; return slot; })() : null;
  const verifierID = needsEngine ? seal(chunkCompile(emitCircuitSource(keyCircuit)), 'verifier') : null;
  // Hidden mode loads authenticated encrypted source; it never embeds the dispatch loop.
  // v3.13.17.2: the engine chunk is consumed inside the first interpret call,
  // between the first and the second verifier share, so it is sealed in that
  // same position — seal order, envelope read order and the shared symbol
  // chain stay in sync on hideVM+triple builds (E44 fix).
  const engineID = (!hybrid || hybrid.regions.length) && config.hideVM ? seal(Buffer.from(engineSource), "engine") : null;
  const verifierIDB = (needsEngine && tripleKeySplit) ? seal(chunkCompile(emitCircuitSource(keyCircuitB)), 'verifier') : null;
  // v3.13.18 (nativeExec, default off): the payload ships as encrypted source
  // text and is loaded through the host's loadstring at runtime, so the code
  // runs at native Luau speed instead of inside the custom bytecode VM.
  // Chunk encryption, decoys, layers and integrity checks are unchanged
  // (rule 1); lazy region splitting stays on the bytecode path only.
  const useNativeExec = config.nativeExec && !hybrid;
  const payloadPolicy = regionPolicy(entryBytes.length, { enabled: config.lazyRegions && !useNativeExec && !hasVault, hybrid: Boolean(hybrid) });
  const lazyPayload = payloadPolicy.enabled;
  const payloadParts = payloadPolicy.count;
  const payloadIDs = [];
  if (useNativeExec) {
    payloadIDs.push(seal(Buffer.from(compileSource, 'utf8'), 'entry-source'));
  } else for (let part = 0; part < payloadParts; part++) {
    const start = Math.floor(entryBytes.length * part / payloadParts);
    const end = Math.floor(entryBytes.length * (part + 1) / payloadParts);
    payloadIDs.push(seal(entryBytes.subarray(start, end), 'entry-bytecode'));
  }
  const payloadID = payloadIDs[0];
  const regionIDs = hybrid ? hybrid.regions.map(region => seal(chunkCompile(region), "region")) : [];
  const sourceID = hybrid ? seal(Buffer.from(hybrid.native), "entry-source") : null;
  const runtimeOrder = [verifierID, engineID, verifierIDB, ...regionIDs, ...(lazyPayload ? payloadIDs : []), ...(useIntegrityHmac ? [integritySlot] : [])].filter(id => id !== null);
  const terminalIDs = hybrid ? [payloadID, sourceID] : (lazyPayload ? [] : [payloadID]);
  const stateSeed = buildRng.randomBytes(4).readUInt32LE(0);
  const stateTrace = [];
  let stateCursor = stateSeed;
  for (const id of runtimeOrder) { stateCursor = stateStep(stateCursor, id); stateTrace.push(stateCursor); }
  const terminalState = stateCursor;
  const terminalCount = terminalIDs.length ? 1 : 0;
  // v3.13.17 (integrityHmac): a derived-key sealed chunk that verifies the
  // visible bootstrap's own constants at runtime - state seed, terminal
  // state, the full envelope read order and the chunk budget. The expected
  // values exist only inside this AEAD envelope: they cannot be forged from
  // the visible artifact, so a patched bootstrap (reordered envelopes,
  // edited state or budget) aborts with E70 before the payload runs.
  // Sealed last with its pre-reserved slot; consumed as the final in-order
  // read, right before the terminal envelope takes. Rule 1 untouched.
  // v3.13.21 (E70 fix): the chunk's main function performs the check itself
  // (local ... = ...), because interpret() returns the loaded chunk function
  // and the bootstrap calls it exactly once with the five arguments — the
  // previous `return function(...)...end` wrapper returned the check closure
  // uninvoked, so a patched bootstrap state silently passed (latent since
  // v3.13.17, masked by the CI green lie).
  const integrityID = useIntegrityHmac ? seal(chunkCompile(`local sd,ts,od,cn,bd=... if sd~=${stateSeed} or ts~=${terminalState} or od~=${luaStr(runtimeOrder.join(','))} or cn~=${runtimeOrder.length} or bd~=${runtimeOrder.length + terminalCount} then error(${runtimeError('E70', 'Integrity manifest mismatch')},0) end`), 'integrity', integritySlot) : null;
  const antiHook = config.antiHook ? runtimeGuards() : '';
  const envProbeGuard = config.antiEnvProbe ? 'local capturedEnvFuncs={string.sub,string.byte,string.len,string.rep,table.concat,buffer.readu8,buffer.tostring,os.clock}\nlocal function verifyEnv() if string.sub~=capturedEnvFuncs[1] or string.byte~=capturedEnvFuncs[2] or string.len~=capturedEnvFuncs[3] or string.rep~=capturedEnvFuncs[4] or table.concat~=capturedEnvFuncs[5] or buffer.readu8~=capturedEnvFuncs[6] or buffer.tostring~=capturedEnvFuncs[7] or os.clock~=capturedEnvFuncs[8] then error(' + runtimeError('E63', 'Environment logger detected') + ',0) end end' : '';
    // v3.13 antiLogger: detect sandbox loggers that wrap environment functions.
  // Hooked calls lose Luau's builtin identity and pay per-call overhead; a
  // relative timing probe (vs an arithmetic baseline, never an absolute
  // number) and captured-reference drift cover the remaining hook styles.
  // On detection the run prints decoy tokens, wipes every chunk and fails
  // silently, so the dumper's log is polluted and nothing survives.
  // v3.13.28: the timing probe averages 3 baseline/probe samples and widens
  // the tolerance margin (x150 + 0.15) so loaded hosts stay quiet.
  const antiLoggerDecoys = config.antiLogger ? [Buffer.from(buildRng.randomBytes(10)).toString('hex'), Buffer.from(buildRng.randomBytes(10)).toString('hex')] : null;
  // v3.13.37 (stealth): the decoy print literals no longer ship as
  // plaintext. Each decoy line is rebuilt at runtime from a per-build
  // LCG-masked byte table (the same technique as the dumperGuard masks),
  // so the artifact carries no [session] token fingerprint.
  const maskRunText = (text) => {
    const mSeed = buildRng.randomBytes(4).readUInt32LE(0);
    const mMulA = 1 + 2 * buildRng.randomInt(0, 524287);
    const mAddC = buildRng.randomBytes(4).readUInt32LE(0);
    let mSt = mSeed;
    const mBytes = Array.from(Buffer.from(text, 'utf8'), (b) => { mSt = (mSt * mMulA + mAddC) % 4294967296; return (b ^ mSt) >>> 0; });
    const mk = () => 'l' + buildRng.randomBytes(3).toString('hex');
    const mArr = mk(), mOut = mk(), mChain = mk(), mIdx = mk();
    return { varName: mOut, code: 'local ' + mArr + '={' + mBytes.join(',') + '} local ' + mOut + '=' + String.fromCharCode(39,39) + ' local ' + mChain + '=' + mSeed + ' for ' + mIdx + '=1,' + mBytes.length + ' do ' + mChain + '=(' + mChain + '*' + mMulA + '+' + mAddC + ')%4294967296 ' + mOut + '=' + mOut + '..string.char(bit32.bxor(' + mArr + '[' + mIdx + '],' + mChain + ')) end' };
  };
  const antiLoggerDecoyMsgs = config.antiLogger ? [maskRunText('[session] token:' + antiLoggerDecoys[0]), maskRunText('[session] token:' + antiLoggerDecoys[1])] : null;
  // v3.13.29: the probe's textual constants (probe char, loop length,
  // sentinel byte) are drawn per build so artifacts carry no fixed
  // fingerprint of the guard, and a second relative timing probe runs on
  // the host's high-resolution clock (tick when present): a dumper that
  // fakes only os.clock is still caught by the second ratio. os.time and
  // tick join the captured-reference drift checks like every other probe.
  const probeChar = config.antiLogger ? 65 + (buildRng.randomBytes(1)[0] % 26) : 0;
  const probeLoop = config.antiLogger ? 15000 + (buildRng.randomBytes(2).readUInt16LE(0) % 10001) : 0;
  const loggerSentinel = config.antiLogger ? 200 + (buildRng.randomBytes(1)[0] % 55) : 0;
  const antiLoggerGuard = config.antiLogger ? `local loggerProbes={string.char,string.rep,string.sub,tostring,os.clock,os.time,tick}
local loggerHit=false
local function verifyLogger()
if loggerHit then return end
if string.char~=loggerProbes[1] or string.rep~=loggerProbes[2] or string.sub~=loggerProbes[3] or tostring~=loggerProbes[4] or os.clock~=loggerProbes[5] or os.time~=loggerProbes[6] or tick~=loggerProbes[7] then loggerHit=true end
local lba=0 local lpr=0 for lz=1,3 do local la=os.clock() local lw=0 for li=1,${probeLoop} do lw=lw+1 end lba=lba+(os.clock()-la)
local lc=os.clock() local lp=0 for li=1,${probeLoop} do lp=lp+#string.char(${probeChar}) end lpr=lpr+(os.clock()-lc) end
if lpr>lba*150+0.15 then loggerHit=true end
if type(loggerProbes[7])=="function" then local ltba=0 local ltpr=0 for lz=1,3 do local la=loggerProbes[7]() local lw=0 for li=1,${probeLoop} do lw=lw+1 end ltba=ltba+(loggerProbes[7]()-la)
local lc=loggerProbes[7]() local lp=0 for li=1,${probeLoop} do lp=lp+#string.char(${probeChar}) end ltpr=ltpr+(loggerProbes[7]()-lc) end
if ltpr>ltba*150+0.15 then loggerHit=true end end
local lid1=tostring(loggerProbes[1]) local lid2=tostring(loggerProbes[2])
if string.find(lid1,"builtin",1,true)==nil and string.find(lid1,"0x",1,true)==nil then loggerHit=true end
if string.find(lid2,"builtin",1,true)==nil and string.find(lid2,"0x",1,true)==nil then loggerHit=true end
if loggerHit then
for li=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[li]=nil end
${antiLoggerDecoyMsgs[0].code}
print(${antiLoggerDecoyMsgs[0].varName})
${antiLoggerDecoyMsgs[1].code}
print(${antiLoggerDecoyMsgs[1].varName})
error(string.rep(string.char(${loggerSentinel}),64),0)
end
end` : '';

  // v3.13.29 (dumperGuard): known throwaway dumper accounts (confirmed by
  // the user through hook-name testing: Kaelthorne_7, Player4829) never
  // ship as plaintext. Every build masks each account with its own LCG
  // chain and the runtime compares the masked host username the same way,
  // so the blacklist is invisible to static analysis.
  // v3.13.29.2: a match prints the detection banner and then sabotages the
  // dumper environment - an unbounded random-buffer loop burns CPU while a
  // growing junk table eats memory, so the sandbox freezes, hits the
  // script timeout kill or dies out of memory. The payload never executes
  // for a dumper host, and normal players are untouched (the loop only
  // starts on a masked blacklist match, which cannot false-positive).
  // v3.13.34 (stealth): the guard itself still carried plaintext
  // fingerprints - the banner literal, the Players/LocalPlayer/Name
  // property path and the fixed dg-prefixed identifiers. All three are
  // now per-build: every guard string ships as an LCG-masked byte table
  // rebuilt at runtime (the same technique as the account masks), and the
  // identifiers are random names drawn against the globals the bootstrap
  // uses, so a static analysis cannot even see that a name check exists.
  const dumperGuard = config.dumperGuard ? (() => {
    const takenNames = new Set(['game','print','pcall','error','type','string','bit32','buffer','os','tick','table','math','setmetatable','getfenv','setfenv','loadstring','workspace','task','coroutine','tostring','tonumber','select','next','pairs','ipairs','_G','rawget','rawequal','assert']);
    const guardName = () => {
      for (;;) {
        let nm = String.fromCharCode(97 + (buildRng.randomBytes(1)[0] % 26));
        const nmLen = 4 + (buildRng.randomBytes(1)[0] % 3);
        for (let i = 1; i < nmLen; i++) {
          const nb = buildRng.randomBytes(1)[0];
          nm += String.fromCharCode(nb % 2 === 0 ? 97 + (nb % 26) : 48 + (nb % 10));
        }
        if (!LUAU_KEYWORDS.has(nm) && !takenNames.has(nm)) { takenNames.add(nm); return nm; }
      }
    };
    // Per-build masked string: ships only the masked byte table plus the
    // LCG parameters; the runtime rebuilds the exact text before use.
    const maskGuardText = (text) => {
      const mSeed = buildRng.randomBytes(4).readUInt32LE(0);
      const mMulA = 1 + 2 * buildRng.randomInt(0, 524287);
      const mAddC = buildRng.randomBytes(4).readUInt32LE(0);
      let mSt = mSeed;
      const mBytes = Array.from(Buffer.from(text, 'utf8'), (b) => { mSt = (mSt * mMulA + mAddC) % 4294967296; return (b ^ mSt) >>> 0; });
      const mArr = guardName(), mOut = guardName(), mChain = guardName(), mIdx = guardName();
      return { varName: mOut, code: 'local ' + mArr + '={' + mBytes.join(',') + '} local ' + mOut + '="" local ' + mChain + '=' + mSeed + ' for ' + mIdx + '=1,' + mBytes.length + ' do ' + mChain + '=(' + mChain + '*' + mMulA + '+' + mAddC + ')%4294967296 ' + mOut + '=' + mOut + '..string.char(bit32.bxor(' + mArr + '[' + mIdx + '],' + mChain + ')) end' };
    };
    const bannerText = '-- ForgeFuscator ( Your Dumper Detect [ v1.0 ] )';
    const propPlayers = maskGuardText('Players');
    const propLocalPlayer = maskGuardText('LocalPlayer');
    const propName = maskGuardText('Name');
    const okVar = guardName(), hostVar = guardName(), bytesVar = guardName();
    const blocks = ['Kaelthorne_7', 'Player4829'].map((account) => {
      const seed = buildRng.randomBytes(4).readUInt32LE(0);
      const mulA = 1 + 2 * buildRng.randomInt(0, 524287);
      const addC = buildRng.randomBytes(4).readUInt32LE(0);
      let st = seed;
      const masked = Array.from(Buffer.from(account, 'utf8'), (b) => { st = (st * mulA + addC) % 4294967296; return (b ^ st) >>> 0; });
      // v3.13.29.2: sabotage constants are drawn per build so the crash
      // loop has no fixed fingerprint either (same technique as the mask).
      const crashSeed = buildRng.randomBytes(4).readUInt32LE(0);
      const crashMulA = 1 + 2 * buildRng.randomInt(0, 524287);
      const crashAddC = buildRng.randomBytes(4).readUInt32LE(0);
      const crashJunk = 24 + buildRng.randomInt(0, 40);
      const sVar = guardName(), qVar = guardName(), mVar = guardName(), iVar = guardName(), wVar = guardName(), hVar = guardName(), kVar = guardName();
      const crashStep = wVar + '=(' + wVar + '*' + crashMulA + '+' + crashAddC + ')%4294967296';
      const bannerMask = maskGuardText(bannerText);
      return 'if #' + bytesVar + '==' + masked.length + ' then local ' + sVar + '=' + seed + ' local ' + qVar + '=true local ' + mVar + '={' + masked.join(',') + '} for ' + iVar + '=1,#' + bytesVar + ' do ' + sVar + '=(' + sVar + '*' + mulA + '+' + addC + ')%4294967296 if bit32.bxor(' + bytesVar + '[' + iVar + '],' + sVar + ')~=' + mVar + '[' + iVar + '] then ' + qVar + '=false break end end if ' + qVar + ' then ' + bannerMask.code + ' print(' + bannerMask.varName + ') local ' + wVar + '=' + crashSeed + ' local ' + hVar + '={} while true do ' + crashStep + ' ' + hVar + '[#' + hVar + '+1]=string.char(' + wVar + '%256,' + wVar + '%97+1) for ' + kVar + '=1,' + crashJunk + ' do ' + crashStep + ' ' + hVar + '[#' + hVar + '+1]=bit32.bxor(' + wVar + ',' + kVar + ') end end end end';
    }).join(' ');
    return propPlayers.code + ' ' + propLocalPlayer.code + ' ' + propName.code + ' local ' + okVar + ',' + hostVar + '=pcall(function() return game[' + propPlayers.varName + '][' + propLocalPlayer.varName + '][' + propName.varName + '] end) if ' + okVar + ' and type(' + hostVar + ')==\"string\" then local ' + bytesVar + '={string.byte(' + hostVar + ',1,#' + hostVar + ')} ' + blocks + ' end';
  })() : '';
  // v3.13.11 (memory wipe): full teardown right before the entry closure
  // runs — engine, settings, derived key, AEAD decoder, KDF, bootstrap key
  // and inflate helper are released along with every remaining chunk slot, so
  // nothing decryptable survives in memory while the payload executes.
  const memoryWipe = config.antiDumper ? `engine=nil settings=nil ${runtimeNames.kdf}=nil ${runtimeNames.derived}=nil ${bootstrapKeyName}=nil ${decoderName}=nil${config.compress ? ' ' + runtimeNames.inflate + '=nil' : ''} for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end` : '';
  const checkpoint = [config.antiHook ? 'verifyRuntime()' : '', config.antiEnvProbe ? 'verifyEnv()' : '', config.antiLogger ? 'verifyLogger()' : ''].filter(Boolean).join(' ');
  const leaseGate = config.runtimeLease ? `local leaseGate=environment[${luaStr(Buffer.from('__luau_obfuscator_lease'))}]
if type(leaseGate)~="function" then error(${runtimeError('E61', 'Runtime lease adapter unavailable')},0) end
if leaseGate(${luaStr(Buffer.from(buildID))},${luaStr(Buffer.from(payloadHash))})~=true then error(${runtimeError('E62', 'Runtime lease rejected')},0) end` : '';
  const makeFiller = () => {
    if (!config.decoys) return 'function() return "" end';
    const junk = buildRng.randomBytes(40 + (buildRng.randomBytes(1)[0] % 41));
    const wrongLen = junk.length + 1 + (buildRng.randomBytes(1)[0] % 17);
    return `function() local b=${luaStr(junk)} if #b~=${wrongLen} then error(${runtimeError('E53', 'Integrity check failed')},0) end return b end`;
  };
  while (chunks.length < chunkTarget) chunks.push(makeFiller());
  for (let i = 0; i < chunks.length; i++) if (!chunks[i]) chunks[i] = makeFiller();
  const chunkTable = chunks.join(',');
  // v3.13.18: native entry load — used only when useNativeExec; otherwise the
  // payload keeps running through the custom bytecode VM engine.
  const nativeEntryLoad = useNativeExec ? `local nativeLoader=environment[${luaStr(Buffer.from('loadstring'))}]
if type(nativeLoader)~="function" then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E75', 'Native execution requires source loadstring; disable nativeExec on restricted hosts')},0) end
local entry,message=nativeLoader(${runtimeNames.take}(${payloadID}))
if type(entry)~="function" then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(message or ${runtimeError('E76', 'Native load failed')},0) end
setfenv(entry,environment)` : null;
  // Field names on the returned engine must match names inside encrypted source.
  // When hideVM is false, engineSource is already darklua-transformed above; substitute it
  // via a token sentinel after transform(wrapper) to avoid double-parsing deep BST ASTs.
  const engineInlineToken = '__ff_eng_inline_slot__';
  const useEngineSentinel = !config.hideVM && needsEngine && hasVault;
  const engineFactory = config.hideVM ? `local loader=environment[${luaStr(Buffer.from('loadstring'))}]
	if type(loader)~="function" then error(${errText('E17', 'Hidden VM requires source loadstring; use hideVM=false on restricted hosts')},0) end
	local factory,message=loader(${runtimeNames.take}(${engineID ?? 0}))
${checkpoint}
if type(factory)~="function" then error(message or ${errText('E21', 'VM load failed')},0) end
setfenv(factory,environment)
engine=factory()` : (useEngineSentinel ? `engine=${engineInlineToken}` : `engine=(function() ${engineSource} end)()`);
  const useAtV50 = !!config.antiTamperV50;
  const antiTamperV43Obj = useAtV50 ? buildAntiTamperV52(buildRng, {
    enableHoneypots: !!config.honeypots && !config.robloxMode,
    requireLoadstring: false,
    strictCInfo: false,
    maxClockDriftSec: 8.0,
    watermarkTag: 'FF-V40-PV40',
  }) : (config.antiTamperV43 ? buildAntiTamperV43(buildRng, {
    enableHoneypots: !!config.honeypots && !config.robloxMode,
    requireLoadstring: false,
    strictCInfo: false,
    maxClockDriftSec: 6.0,
    watermarkTag: 'FF-V33-PV33',
  }) : null);
  const atInlineToken = '__ff_at_inline_slot__';
  const fcInlineToken = '__ff_fc4_inline_slot__';
  const svInlineToken = '__ff_sv_inline_slot__';
  const antiTamperV43Min = antiTamperV43Obj
    ? transform(`return (function() ${antiTamperV43Obj.code} return ${antiTamperV43Obj.accVar} end)()`).replace(/^return\s*/, '')
    : '';
  const fcMin = needsFcSuite
    ? transform(`return ${fcSuite.emitLuauRuntime()}`).replace(/^return\s*/, '')
    : '';
  const svMin = needsFcSuite
    ? transform(`return (function(_s0) ${svInstance.emitLuauDecoder('_s0')} return ${svInstance.laneName},${svInstance.shardName} end)`).replace(/^return\s*/, '')
    : '';
  const pvSettingsInit = pv40Bundle ? emitPv40SettingsConfig(pv40Bundle.meta, fcSuite, svInstance, buildRng, {
    accVar: antiTamperV43Obj ? antiTamperV43Obj.accVar : null,
    expectedAcc: antiTamperV43Obj ? antiTamperV43Obj.expectedAcc : 0,
    targetVar: '_pvVaultCfg',
    fcVar: fcVarName,
  }) : (pvBundle ? emitPv33SettingsConfig(pvBundle.meta, buildRng, {
    accVar: antiTamperV43Obj ? antiTamperV43Obj.accVar : null,
    expectedAcc: antiTamperV43Obj ? antiTamperV43Obj.expectedAcc : 0,
    targetVar: '_pvVaultCfg',
  }) : '');
  const antiTamperV43Code = antiTamperV43Obj
    ? `local ${antiTamperV43Obj.accVar}=${atInlineToken}`
    : '';
  const fcInitCode = needsFcSuite
    ? `local ${fcVarName}=${fcInlineToken}\nlocal ${svInstance.laneName},${svInstance.shardName}=(${svInlineToken})(${fcVarName}.s0)`
    : '';
  let body = `${dumperGuard}
${antiTamperV43Code}
${fcInitCode}
${antiHook}
${envProbeGuard}
local host=${config.robloxMode ? 'type(getfenv)=="function" and getfenv() or _G' : 'getfenv()'}
local environment=setmetatable({},{__index=host,__newindex=host})
local ${runtimeNames.timer}=os.clock()
${leaseGate}
${sharedSymbols ? sharedSymbols.decoder + '\n' : ''}  local ${decoderName}=(function() ${embeddedDecoder} end)()
${config.compress ? `local ${runtimeNames.inflate}=(function() ${emitInflateSource()} end)()` : ''}
  local ${runtimeNames.kdf}=(function() ${kdfSource} end)()
local ${bootstrapKeyName}=function(parts)local out=buffer.create(32)for i=1,#parts do local p=parts[i]for j=1,#p[2] do buffer.writeu8(out,p[1]+j-1,bit32.bxor(string.byte(p[2],j),string.byte(p[3],j)))end end local result=buffer.tostring(out)buffer.fill(out,0,0)return result end
local ${runtimeNames.derived}
${config.traceResistant ? 'local box={cr=0}' : 'local chunkReads=0'}
local chunkBudget=${runtimeOrder.length + terminalCount}
local expectedOrder={${runtimeOrder.join(',')}}
local expectedState={${stateTrace.join(',')}}
${config.traceResistant ? `box.st=${stateSeed}` : `local state=${stateSeed}`}
local terminalA=${terminalIDs[0]}
local terminalB=${terminalIDs[1] ?? 'nil'}
local ${runtimeNames.chunks}={${chunkTable}}
${antiLoggerGuard}
local function ${runtimeNames.take}(index)
${checkpoint}
${config.traceResistant ? 'box.nr=box.cr+1' : 'local nextRead=chunkReads+1'}
${config.antiDumper ? `if os.clock()-${runtimeNames.timer}>${timerThreshold} then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E46', 'Runtime exceeded expected time budget')},0) end` : ''}
if ${config.traceResistant ? 'box.nr' : 'nextRead'}<=#expectedOrder then
if index~=expectedOrder[${config.traceResistant ? 'box.nr' : 'nextRead'}] then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E44', 'Invalid envelope order')},0) end
${config.runtimeStateChain ? `${config.traceResistant ? 'box.st' : 'state'}=((bit32.bxor(${config.traceResistant ? 'box.st' : 'state'},index)*1664525)+1013904223)%4294967296
if ${config.traceResistant ? 'box.st' : 'state'}~=expectedState[${config.traceResistant ? 'box.nr' : 'nextRead'}] then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E45', 'Invalid envelope state')},0) end` : ''}
elseif ${config.traceResistant ? 'box.nr' : 'nextRead'}>chunkBudget or (index~=terminalA and index~=terminalB) then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E44', 'Invalid envelope order')},0)${config.runtimeStateChain ? `
elseif ${config.traceResistant ? 'box.st' : 'state'}~=${terminalState} then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E45', 'Invalid envelope state')},0)` : ''} end
${config.traceResistant ? `box.cr=box.nr
box.rd=${runtimeNames.chunks}[index]` : `chunkReads=nextRead
local read=${runtimeNames.chunks}[index]`}
if type(${config.traceResistant ? 'box.rd' : 'read'})~="function" then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E42', 'Invalid envelope state')},0) end
${config.antiDumper ? `${runtimeNames.chunks}[index]=function() local djj={${sinkholeJunk.map((j) => luaStr(j)).join(',')}} return djj[1+(index%4)] end` : `${runtimeNames.chunks}[index]=nil`}
${config.traceResistant ? `box.ok,box.bt=pcall(box.rd) if not box.ok then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(box.bt,0) end` : `local readOk,bytes=pcall(read) if not readOk then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(bytes,0) end`}
${checkpoint}
if type(${config.traceResistant ? 'box.bt' : 'bytes'})~="string" then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E42', 'Invalid envelope state')},0) end
${config.bogusFlow ? `if string.len(${config.traceResistant ? 'box.bt' : 'bytes'})*0==${1 + (buildRng.randomBytes(1)[0] % 254)} then for i=1,#${runtimeNames.chunks} do ${runtimeNames.chunks}[i]=nil end error(${runtimeError('E53', 'Integrity check failed')},0) end` : ''}
${config.traceResistant && config.antiDumper ? 'box.ot=box.bt box.rd=nil box.bt=nil return box.ot' : `return ${config.traceResistant ? 'box.bt' : 'bytes'}`}
end
local engine,settings
local function interpret(bytes,env,pvCfg)
if not engine then
${engineFactory}
settings=engine[${slots.settings}]()
end
${checkpoint}
local activeSettings=pvCfg and engine[${slots.settings}](pvCfg) or settings
return engine[${slots.load}](bytes,env,activeSettings)
end
${needsEngine ? `local verifier=interpret(${runtimeNames.take}(${verifierID}),environment)
${tripleKeySplit ? `local verifierB=interpret(${runtimeNames.take}(${verifierIDB}),environment)
local shareA=verifier() local shareB=verifierB() verifier=nil verifierB=nil
local shareOut=table.create(32) for i=1,32 do shareOut[i]=string.char(bit32.bxor(string.byte(shareA,i),string.byte(shareB,i))) end
${runtimeNames.derived}=table.concat(shareOut)` : `${runtimeNames.derived}=verifier()
verifier=nil`}` : ''}
`;
  if (hybrid) {
    body += `local nativeLoader=environment[${luaStr(Buffer.from('__xor_loadbytecode'))}]
local nativeEnvironment=setmetatable({},{__index=environment,__newindex=environment})
local sensitive={}
nativeEnvironment.__xor_bridge=function(index,...)
local fn=sensitive[index]
if type(fn)~="function" then error(${runtimeError('E47', 'Invalid sensitive region')},0) end
return fn(...)
end
${regionIDs.map((id, i) => `sensitive[${i + 1}]=interpret(${runtimeNames.take}(${id}),nativeEnvironment)`).join('\n')}
${integrityID ? `local integrityCheck=interpret(${runtimeNames.take}(${integrityID}),environment)
integrityCheck(${stateSeed},${terminalState},table.concat(expectedOrder,\",\"),#expectedOrder,chunkBudget)
integrityCheck=nil
` : ''}local entry,message
${checkpoint}
if type(nativeLoader)=="function" then
${runtimeNames.chunks}[${sourceID}]=nil
entry,message=nativeLoader(${runtimeNames.take}(${payloadID}),nativeEnvironment)
else
${runtimeNames.chunks}[${payloadID}]=nil
local sourceLoader=environment[${luaStr(Buffer.from('loadstring'))}]
if type(sourceLoader)~="function" then error(${runtimeError('E31', 'Hybrid requires a native host adapter or source loadstring')},0) end
entry,message=sourceLoader(${runtimeNames.take}(${sourceID}))
if type(entry)=="function" then setfenv(entry,nativeEnvironment) end
end
if type(entry)~="function" then error(message or ${runtimeError('E58', 'Native code load failed')},0) end
${memoryWipe}
${checkpoint}
${config.coroutineIsolate ? "local runner=coroutine.wrap(entry)\nreturn runner(...)" : "return entry(...)"}`;
  } else body += `${pvSettingsInit ? pvSettingsInit + '\n' : ''}${integrityID ? (lazyPayload ? `local entryPayload=table.concat({${payloadIDs.map(id => `${runtimeNames.take}(${id})`).join(',')}})
local integrityCheck=interpret(${runtimeNames.take}(${integrityID}),environment)
integrityCheck(${stateSeed},${terminalState},table.concat(expectedOrder,\",\"),#expectedOrder,chunkBudget)
integrityCheck=nil
local entry=interpret(entryPayload,environment${hasVault ? ',_pvVaultCfg' : ''})${hasVault ? ' _pvVaultCfg=nil' : ''}` : `local integrityCheck=interpret(${runtimeNames.take}(${integrityID}),environment)
integrityCheck(${stateSeed},${terminalState},table.concat(expectedOrder,\",\"),#expectedOrder,chunkBudget)
integrityCheck=nil
${nativeEntryLoad ?? `local entry=interpret(${runtimeNames.take}(${payloadID}),environment${hasVault ? ',_pvVaultCfg' : ''})${hasVault ? ' _pvVaultCfg=nil' : ''}`}`) : `${nativeEntryLoad ?? `local entry=interpret(${lazyPayload ? `table.concat({${payloadIDs.map(id => `${runtimeNames.take}(${id})`).join(',')}})` : `${runtimeNames.take}(${payloadID})`},environment${hasVault ? ',_pvVaultCfg' : ''})${hasVault ? ' _pvVaultCfg=nil' : ''}`}`}
${antiTamperV43Obj ? `${antiTamperV43Obj.accVar}=0` : ''}
${needsFcSuite ? `${fcVarName}=nil` : ''}
${memoryWipe}
${config.coroutineIsolate ? "local runner=coroutine.wrap(entry)\nreturn runner(...)" : "return entry(...)"}`;
  // Keep generated symbol calls independent from ordinary bootstrap strings.
  // Re-encoding strings after envelope expressions are emitted would add nested
  // chain calls whose runtime order differs from the encoding order.
  const wrapper = body;
  let transformed = transform(wrapper);
  if (useEngineSentinel) {
    transformed = transformed.replace(engineInlineToken, () => `(function()${engineSource} end)()`);
  }
  if (antiTamperV43Obj) {
    transformed = transformed.replace(atInlineToken, () => antiTamperV43Min);
  }
  if (needsFcSuite) {
    transformed = transformed.replace(fcInlineToken, () => fcMin);
    transformed = transformed.replace(svInlineToken, () => svMin);
  }
  if (config.zeroTypeLiterals && (hasVault || config.antiTamperV43 || config.antiTamperV50)) {
    const tv = emitDynamicTypeVault(buildRng, () => '_z' + buildRng.randomBytes(3).toString('hex'));
    const erased = eraseTypeLiterals(transformed, tv.names);
    if (erased.replaced > 0) {
      const tvMin = transform(`return (function() ${tv.code} return ${Object.values(tv.names).join(',')} end)()`).replace(/^return\s*/, '');
      transformed = `local ${Object.values(tv.names).join(',')}=${tvMin} ${erased.code}`;
    }
  }
  const wm = RIGHTS_WATERMARK;
  let code;
  if (config.luraphLayout) {
    const lStd = allocateStdlibSlots(buildRng);
    const lSlot = lStd.slot;
    const lNext = createMethodNameGen(buildRng);
    const lSoa = buildLiveEntangledSoaDispatcher(buildRng, lSlot);
    const lSuite = createCipherSuite(buildRng, { rounds: 6 });
    const lSv = createShardVault(buildRng, lSuite, { smallThreshold: 40 });
    const lTbl = '_lt' + buildRng.randomBytes(2).toString('hex');
    const lGs = '_ls' + buildRng.randomBytes(2).toString('hex');
    const lGa = '_la' + buildRng.randomBytes(2).toString('hex');
    const lcgInfo = {
      '1013904223': { val: 1013904223, key: lNext(), mask: buildRng.randomBytes(4).readUInt32LE(0) >>> 0 },
      '1664525': { val: 1664525, key: lNext(), mask: buildRng.randomBytes(4).readUInt32LE(0) >>> 0 },
      '214013': { val: 214013, key: lNext(), mask: buildRng.randomBytes(4).readUInt32LE(0) >>> 0 },
      '2531011': { val: 2531011, key: lNext(), mask: buildRng.randomBytes(4).readUInt32LE(0) >>> 0 },
    };
    const lcgRep = {};
    for (const [k, v] of Object.entries(lcgInfo)) lcgRep[k] = `${lTbl}.${v.key}`;
    const scr = scrubSourceArtifacts(transformed, {
      strGetter: lGs,
      arrGetter: lGa,
      minArrayLen: 12,
      constReplacements: lcgRep,
    });
    const lKey = buildRng.randomBytes(32);
    const lMaskedKey = Buffer.from(lKey);
    for (let i = 0; i < 32; i += 4) {
      const sh = (i * 5 + 7) & 31;
      const sh2 = (i * 7 + 19) & 31;
      const rot = (sh === 0 ? lSoa.expectedSalt : (((lSoa.expectedSalt << sh) | (lSoa.expectedSalt >>> (32 - sh))) >>> 0));
      const rot2 = (sh2 === 0 ? lSoa.expectedSaltB : (((lSoa.expectedSaltB << sh2) | (lSoa.expectedSaltB >>> (32 - sh2))) >>> 0));
      lMaskedKey.writeUInt32LE((lMaskedKey.readUInt32LE(i) ^ rot ^ rot2) >>> 0, i);
    }
    const lnKey = lNext(), shKey = lNext(), bodyKey = lNext(), spKey = lNext(), apKey = lNext();
    const spNonce = buildRng.randomBytes(16), apNonce = buildRng.randomBytes(16);
    const spAad = buildRng.randomBytes(8), apAad = buildRng.randomBytes(8);
    const spSealed = lSuite.encryptBlob(packStringPool(scr.extractedStrings), lKey, spNonce, spAad);
    const apSealed = lSuite.encryptBlob(packArrayPool(scr.extractedArrays), lKey, apNonce, apAad);
    const eSp = lSv.encodeMixedRadixShards(spSealed, { shards: 2, decoys: 1, stateless: true }).replace(lSv.shardName, `j.${shKey}`);
    const eAp = lSv.encodeMixedRadixShards(apSealed, { shards: 2, decoys: 1, stateless: true }).replace(lSv.shardName, `j.${shKey}`);
    const eSpN = lSv.encodeResidueLanes(spNonce, true).replace(lSv.laneName, `j.${lnKey}`);
    const eApN = lSv.encodeResidueLanes(apNonce, true).replace(lSv.laneName, `j.${lnKey}`);
    const eSpA = lSv.encodeResidueLanes(spAad, true).replace(lSv.laneName, `j.${lnKey}`);
    const eApA = lSv.encodeResidueLanes(apAad, true).replace(lSv.laneName, `j.${lnKey}`);
    const eMk = lSv.encodeResidueLanes(lMaskedKey, true).replace(lSv.laneName, `j.${lnKey}`);
    const lFcMin = rewriteStdlibToTable(
      eraseTypeLiterals(
        transform(`return (function() local _r=${lSuite.emitLuauRuntime()} return _r end)`).replace(/^return\s*/, ''),
        {
          function: `_LJ[${lSlot.ty}](_LJ[${lSlot.ty}])`,
          table: `_LJ[${lSlot.ty}](_LJ)`,
          number: `_LJ[${lSlot.ty}](0)`,
          boolean: `_LJ[${lSlot.ty}](true)`,
          string: `_LJ[${lSlot.ty}]("")`,
          thread: `_LJ[${lSlot.ty}](coroutine.create(function()end))`,
          buffer: `_LJ[${lSlot.ty}](_LJ[${lSlot.bc}](0))`,
          dead: `coroutine.status(coroutine.create(function()end))`,
          nil: `_LJ[${lSlot.ty}](nil)`,
        }
      ).code,
      lSlot,
      '_LJ'
    );
    const lSvMin = rewriteStdlibToTable(
      transform(`return (function(_s0) ${lSv.emitLuauDecoder('_s0')} return ${lSv.laneName},${lSv.shardName} end)`).replace(/^return\s*/, ''),
      lSlot,
      '_LJ'
    );
    const lcgInit = Object.values(lcgInfo).map((v) => `j.${v.key}=j[${lSlot.bx}](${(v.val ^ v.mask) >>> 0},${v.mask});`).join('');
    const lEnv = emitLuraphTableEnvelope(buildRng, {
      watermark: wm,
      std: lStd,
      nextName: lNext,
      soa: lSoa,
      decoyMethodCount: 34,
      mixSaltAtStep: 0,
      extraFields: [
        { key: spKey, val: `function(j)return ${eSp},${eSpN},${eSpA} end` },
        { key: apKey, val: `function(j)return ${eAp},${eApN},${eApA} end` },
        { key: bodyKey, val: `function(${lTbl},${lGs},${lGa},...) ${scr.code} end` },
      ],
      realSteps: [
        (_s, _n, soaObj, dSlot, aux) => soaObj.invokeSnippet(dSlot, 'o._sl', 'o._s2') + `j.${aux.uv}=j[${lSlot.bc}](8);`,
        () => `local _LJ=j;${lcgInit}o._fc=(${lFcMin})();`,
        () => `local _LJ=j;local _ln,_sh=(${lSvMin})(o._fc.s0);j.${lnKey}=_ln;j.${shKey}=_sh;`,
        () =>
          `local _mkb=j[${lSlot.bf}](${eMk});` +
          `for _i=0,28,4 do j[${lSlot.w32}](_mkb,_i,j[${lSlot.bx}](j[${lSlot.bx}](j[${lSlot.r32}](_mkb,_i),j[${lSlot.lr}](o._sl,(_i*5+7)%32)),j[${lSlot.lr}](o._s2,(_i*7+19)%32)));end;` +
          `o._mk=j[${lSlot.bts}](_mkb);j[${lSlot.bfl}](_mkb,0,0,32);`,
        () =>
          `local _c,_n,_a=j:${spKey}();j.${spKey}=nil;local _r=o._fc.dec(_c,o._mk,_n,_a);` +
          `local _b=j[${lSlot.bf}](_r);local _cnt=j[${lSlot.r32}](_b,0);local _sp=j[${lSlot.tc}](_cnt);local _p=4;` +
          `for _i=1,_cnt do local _l=j[${lSlot.r32}](_b,_p);_p+=4;_sp[_i]=j[${lSlot.brs}](_b,_p,_l);_p+=_l;end;` +
          `j[${lSlot.bfl}](_b,0,0,j[${lSlot.bl}](_b));o._gs=function(_id)return _sp[_id]end;`,
        () =>
          `local _c,_n,_a=j:${apKey}();j.${apKey}=nil;local _r=o._fc.dec(_c,o._mk,_n,_a);` +
          `local _b=j[${lSlot.bf}](_r);local _cnt=j[${lSlot.r32}](_b,0);local _ap=j[${lSlot.tc}](_cnt);local _p=4;` +
          `for _i=1,_cnt do local _ib=j[${lSlot.r8}](_b,_p);local _l=j[${lSlot.r16}](_b,_p+1);_p+=3;` +
          `local _ar=j[${lSlot.tc}](_l);if _ib==1 then for _k=1,_l do _ar[_k]=j[${lSlot.r8}](_b,_p);_p+=1;end ` +
          `else for _k=1,_l do _ar[_k]=j[${lSlot.r32}](_b,_p);_p+=4;end end _ap[_i]=_ar;end;` +
          `j[${lSlot.bfl}](_b,0,0,j[${lSlot.bl}](_b));` +
          `o._ga=function(_id)local _src=_ap[_id];local _cp=j[${lSlot.tc}](#_src);j[${lSlot.tm}](_src,1,#_src,1,_cp);return _cp;end;`,
        () =>
          `local _run=j.${bodyKey};j.${bodyKey}=nil;local _gs,_ga=o._gs,o._ga;o._mk=nil;o._fc=nil;o._sl=0;o._s2=0;` +
          `o._fn=function(...)return _run(j,_gs,_ga,...)end;`,
      ],
    });
    code = lEnv.code;
  } else {
    code = wm + transformed;
  }
  if (/[\r\n]/.test(code)) throw new Error('Single-line output validation failed.');
  compile(code);
  return code;
  } catch (err) {
    const message = err && err.message ? String(err.message) : '';
    const retryable = attempt < 3 && /SyntaxError|compilation failed|transformation failed|Single-line output/i.test(message);
    if (!retryable) throw err;
    if (DEBUG_RUNTIME_ERRORS) console.warn('[obfuscator] build failed final validation, regenerating (attempt ' + (attempt + 1) + ')');
  } finally { buildRng.clearBuildSeed(); }
  }
}
module.exports = { obfuscate, controlFlowEligible, RIGHTS_WATERMARK, obfuscateKdfSource, obfuscateAeadSource };
