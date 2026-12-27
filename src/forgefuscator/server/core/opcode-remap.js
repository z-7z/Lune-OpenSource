const fs = require('node:fs');
const path = require('node:path');
const { root } = require('./tools');

// v3.13.41 (bytecode opcode remap): compiled chunks ship with their
// instruction opcodes pushed through a per-build bijection of the whole
// byte range, and the engine settings carry the inverse map as decodeOp.
// A chunk dumped out of memory therefore no longer parses as standard
// Luau bytecode — decompilers read garbage opcodes. The engine decodes
// every instruction word back to the real opcode before dispatch, so the
// executed semantics, operands, aux words and the opsum integrity are
// untouched. Same idea as the randomVM opcode shuffle (v3.13.30), applied
// to the embedded Luau-VM engine's serialized chunks.

// The engine's instruction-mode table (opcode -> { mode, kmode, usesAux })
// lives in runtime/vm.lua as `local N={...}`. It is parsed here so the
// remapper and the engine can never drift apart.
let opmodeCache = null;
function loadOpmodes() {
  if (opmodeCache !== null) return opmodeCache;
  const src = fs.readFileSync(path.join(root, 'runtime/vm.lua'), 'utf8');
  const start = src.indexOf('local N={{');
  if (start < 0) throw new Error('opcode remap: opmode table not found in runtime/vm.lua');
  const end = src.indexOf('}local', start + 8);
  if (end < 0) throw new Error('opcode remap: opmode table not terminated in runtime/vm.lua');
  const table = src.slice(start + 'local N='.length, end + 1);
  const modes = [];
  const re = /\{(\d+),(\d+),(true|false)\}/g;
  let m;
  while ((m = re.exec(table)) !== null) modes.push({ mode: Number(m[1]), usesAux: m[3] === 'true' });
  // The engine defines the full Luau opcode set (~90 entries); the exact
  // count drifts with Luau versions, so only a sanity floor is checked here.
  // A missing entry would throw at remap time anyway (unknown opcode).
  if (modes.length < 80) throw new Error('opcode remap: opmode table too small: ' + modes.length);
  opmodeCache = modes;
  return opmodeCache;
}

// Fisher-Yates over the full 0..255 byte range with the build rng: a
// per-build bijection, replayable under --seed, CSPRNG when unseeded.
function shuffleOpcodes(buildRng) {
  const perm = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 255; i > 0; i--) {
    const j = buildRng.randomInt(0, i);
    const t = perm[i]; perm[i] = perm[j]; perm[j] = t;
  }
  return perm;
}

function invertPermutation(perm) {
  const inv = new Array(256);
  for (let i = 0; i < 256; i++) inv[perm[i]] = i;
  return inv;
}

// Rewrites every instruction word's low byte (the opcode) through perm.
// perm maps canonical opcodes -> new opcodes; srcMap (optional) maps the
// opcodes found in the buffer -> canonical, so the same walk handles both
// fresh compiles (srcMap omitted, buffer holds canonical opcodes) and
// already-remapped buffers (srcMap = inverse permutation, e.g. restoring).
// The walk mirrors the engine's deserializer (runtime/vm.lua luau_deserialize,
// bytecode version 14) SECTION BY SECTION — constants, proto refs, debug and
// line info included — and asserts it lands exactly where the deserializer
// lands at the end of every proto (tailStart + tailLen) and at the end of
// the buffer, so a format drift fails the build instead of corrupting chunks.
function remapBytecodeOpcodes(bytes, perm, srcMap) {
  const buf = Buffer.from(bytes);
  const modes = loadOpmodes();
  if (buf[0] !== 14) throw new Error('opcode remap: expected bytecode version 14, got ' + buf[0]);
  let pos = 1;
  const u8 = () => { if (pos >= buf.length) throw new Error('opcode remap: walk overran the buffer at byte ' + pos); return buf[pos++]; };
  const varint = () => { let v = 0; for (let s = 0; s < 5; s++) { const b = u8(); v += (b & 0x7f) * Math.pow(2, 7 * s); if ((b & 0x80) === 0) break; } return v; };
  const varint64 = () => { for (let n = 0; n < 10; n++) { const b = u8(); if (b < 0x80) return; } throw new Error('opcode remap: 64-bit varint too long at byte ' + pos); };
  const u32 = () => { if (pos + 4 > buf.length) throw new Error('opcode remap: walk overran the buffer at byte ' + pos); const v = buf.readUInt32LE(pos); pos += 4; return v; };
  const skip = (n) => { if (pos + n > buf.length) throw new Error('opcode remap: walk overran the buffer at byte ' + pos); pos += n; };
  const typesVersion = u8();
  const stringCount = varint();
  for (let i = 0; i < stringCount; i++) { const len = varint(); pos += len; } // length varint + string bytes, like the deserializer's readstring
  if (typesVersion === 3) { let b = u8(); while (b !== 0) { varint(); b = u8(); } }
  const protoCount = varint();
  for (let p = 0; p < protoCount; p++) {
    const tailLen = varint(); // proto total length (version >= 12)
    const tailStart = pos;
    u8(); u8(); u8(); u8(); // maxstacksize, numparams, nups, isvararg
    const bytecodeid = u8(); // version >= 4
    const blobLen = varint(); // proto-private blob the deserializer skips
    pos += blobLen;
    const sizecode = varint(); // total u32 words: instructions + aux slots (an aux word consumes an iteration slot, like the deserializer)
    let auxNext = false;
    for (let i = 0; i < sizecode; i++) {
      if (auxNext) { auxNext = false; skip(4); continue; } // aux word follows its instruction, never remapped
      const wordPos = pos;
      const word = u32();
      const op = word & 0xff;
      const canonical = srcMap ? srcMap[op] : op;
      const mode = modes[canonical];
      if (!mode) throw new Error('opcode remap: unknown opcode ' + op + ' at byte ' + wordPos);
      buf.writeUInt32LE(((word & 0xffffff00) | (perm[canonical] & 0xff)) >>> 0, wordPos);
      if (mode.usesAux) auxNext = true;
    }
    // constants, exactly like the deserializer's constant loop
    const sizek = varint();
    for (let c = 0; c < sizek; c++) {
      const tag = u8();
      if (tag === 0) { /* nil */ }
      else if (tag === 1) u8();
      else if (tag === 2) skip(8); // f64
      else if (tag === 3) varint(); // string ref
      else if (tag === 4) u32();
      else if (tag === 5) { const n = varint(); for (let i = 0; i < n; i++) varint(); }
      else if (tag === 6) varint();
      else if (tag === 7) skip(16); // vector: 4 x f32
      else if (tag === 8) { const n = varint(); for (let i = 0; i < n; i++) { varint(); u32(); } }
      else if (tag === 9) { u8(); varint64(); }
      else if (tag === 10) { varint(); const pc = varint(); const mc = varint(); for (let i = 0; i < pc + mc; i++) varint(); }
      else if (tag === 11) skip(32); // vector: 4 x f64
      else throw new Error('opcode remap: unknown constant tag ' + tag + ' in proto ' + p + ' at byte ' + (pos - 1));
    }
    const sizep = varint();
    for (let i = 0; i < sizep; i++) varint(); // proto refs
    varint(); // linedefined
    varint(); // debugname
    if (u8() !== 0) { // line info
      const gap = u8();
      const lines = ((sizecode - 1) >>> gap) + 1;
      for (let i = 0; i < sizecode; i++) varint();
      for (let i = 0; i < lines; i++) u32();
    }
    if (u8() !== 0) { // debug locals/upvals
      const n = varint();
      for (let i = 0; i < n; i++) { varint(); varint(); varint(); u8(); }
      const m = varint();
      for (let i = 0; i < m; i++) varint();
    }
    const upvalCount = varint(); // version >= 11
    for (let i = 0; i < upvalCount; i++) { u8(); varint(); }
    if ((bytecodeid & 0x8) !== 0) varint64(); // version >= 12 compressed flag
    if (pos !== tailStart + tailLen) throw new Error('opcode remap: proto ' + p + ' walk desynced: landed at ' + pos + ', expected ' + (tailStart + tailLen));
  }
  varint(); // main proto index
  if (pos !== buf.length) throw new Error('opcode remap: walk finished at ' + pos + ' but buffer has ' + buf.length + ' bytes');
  return buf;
}

module.exports = { shuffleOpcodes, invertPermutation, remapBytecodeOpcodes };
