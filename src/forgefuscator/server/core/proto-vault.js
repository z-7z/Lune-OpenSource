'use strict';

// ForgeFuscator v3.3 — PV33 Proto-Vault Engine
//   * Version: 33 (masked PV33 magic + masked header + keyed 32-bit headerMac)
//   * Dual 256-byte bijective S-Boxes (sbox1 + sbox2) ARX-Substitution-Rotation CBC
//   * Cross-proto key chaining + per-proto u16 nonce (CPA-distinct) + per-proto 32-bit bodyMac
//   * Lazy on-demand proto decryption (functions stay encrypted in RAM until first call!)
//   * 16 Shadow Opcode Clones (ops 90..105, dMap=106, N=106; FASTCALL/387 excluded)
//   * PC-entangled + Proto-salted RAM opcode masking (guarded by _isPv)
//   * Full constant encryption (tags 1, 2, 4, 7, 8, 11 + Dual S-Box string table)
//   * Balanced Inline 135-leaf Binary Search Tree (BST) VM dispatcher (0 B in loadstring)
//   * Deterministic seeded builds via optional `sealRng` parameter

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { root } = require('./tools');
const { lrot32, opaqueMbaU32 } = require('./guard-scatter');

const PV_VERSION = 33;
const PV_MAGIC = 0x33335650; // "PV33" LE
const CANONICAL_OP_COUNT = 90;

// 16 hot canonical Luau opcodes safely cloned to indices 90..105 (387 excluded).
const CLONE_SOURCE_OPS = Object.freeze([
  2,  // LOADNIL (443)
  3,  // LOADB (107)
  4,  // LOADN (280)
  5,  // LOADK (453)
  6,  // MOVE (117)
  7,  // GETGLOBAL (290)
  8,  // SETGLOBAL (463)
  9,  // GETUPVAL (127)
  10, // SETUPVAL (300)
  12, // GETIMPORT (137)
  13, // GETTABLE (310)
  15, // GETTABLEKS (147)
  16, // SETTABLEKS (320)
  20, // NAMECALL (503)
  21, // CALL (167) — NOT 387!
  22, // RETURN (340)
]);

const TOTAL_OPS = CANONICAL_OP_COUNT + CLONE_SOURCE_OPS.length; // 106
const BST_DECOY_COUNT = 36; // yields >= 135 total leaves in balanced BST!

// Exact double-safe LCG constants (< 2^20 so max product < 4.5e15 << 2^53)
const CBC_MUL = 786433;
const CBC_ADD = 1013904223;
const MAC_MUL = 265443;
const MAC_ADD = 1013904223;

function opToVmCode(ao) {
  return (ao * 173 + 97) % 509;
}

function defaultRng() {
  return {
    randomBytes: (n) => crypto.randomBytes(n),
    randomInt: (a, b) => (b === undefined ? crypto.randomInt(a) : crypto.randomInt(a, b + 1)),
  };
}

let cachedOpmodes = null;
function loadCanonicalOpmodes() {
  if (cachedOpmodes) return cachedOpmodes;
  const vm = fs.readFileSync(path.join(root, 'runtime/vm.lua'), 'utf8');
  const m = vm.match(/local N=(\{\{.*?\}\})local O/);
  if (!m) throw new Error('PV33: failed to locate opmode table N in runtime/vm.lua');
  const modes = [];
  const re = /\{(\d+),(\d+),(true|false)\}/g;
  let mm;
  while ((mm = re.exec(m[1])) !== null) {
    modes.push({ mode: Number(mm[1]), kmode: Number(mm[2]), usesAux: mm[3] === 'true' });
  }
  if (modes.length !== CANONICAL_OP_COUNT) {
    throw new Error(`PV33: expected ${CANONICAL_OP_COUNT} opmodes, found ${modes.length}`);
  }
  cachedOpmodes = modes;
  return modes;
}

function buildSboxPair(rng) {
  const sbox = new Uint8Array(256);
  const inv = new Uint8Array(256);
  for (let i = 0; i < 256; i++) sbox[i] = i;
  for (let i = 255; i > 0; i--) {
    const j = rng.randomInt(0, i);
    const t = sbox[i]; sbox[i] = sbox[j]; sbox[j] = t;
  }
  for (let i = 0; i < 256; i++) inv[sbox[i]] = i;
  return { sbox, inv };
}

function computeMac32(buf, seed) {
  let h = seed >>> 0;
  for (let i = 0; i < buf.length; i++) {
    h = (((h ^ buf[i]) >>> 0) * MAC_MUL + MAC_ADD) % 4294967296;
    h = lrot32(h, 5);
  }
  return h >>> 0;
}

function dualSboxCbcEncrypt(plain, key32, nonce16, sbox1, sbox2) {
  const out = Buffer.allocUnsafe(plain.length);
  let st = ((key32 >>> 0) ^ (((nonce16 & 0xffff) * 40503) >>> 0)) >>> 0;
  let prev = ((st ^ (st >>> 16)) & 0xff) >>> 0;
  for (let i = 0; i < plain.length; i++) {
    st = (st * CBC_MUL + CBC_ADD) % 4294967296;
    const k = (st >>> 16) & 0xff;
    const sb = (i & 1) === 0 ? sbox1 : sbox2;
    const x = (plain[i] ^ k ^ prev) & 0xff;
    const c = sb[x];
    out[i] = c;
    prev = (c + k + ((i + 1) & 0xff)) & 0xff;
  }
  return out;
}

function deriveNextChainKey(prevKey, protoIdx, nonce16, bodyMac, chainSalt) {
  let k = ((prevKey ^ chainSalt) >>> 0);
  k = (k * MAC_MUL + ((protoIdx + 1) * 7919) + (nonce16 & 0xffff)) % 4294967296;
  k = lrot32(k, 11);
  return ((k ^ bodyMac) >>> 0);
}

/**
 * Seals raw Luau bytecode v14 into a PV33 Proto-Vault binary container.
 *
 * @param {Buffer} rawBytecode Un-remapped Luau bytecode v14 from `compile()`
 * @param {object} [sealRng] Optional deterministic RNG (for --seed builds)
 * @returns {{ vault: Buffer, meta: object }}
 */
function sealBytecodeVault(rawBytecode, sealRng) {
  const rng = sealRng || defaultRng();
  const buf = Buffer.from(rawBytecode);
  if (buf[0] !== 14) throw new Error(`PV33: expected bytecode v14, got ${buf[0]}`);
  const modes = loadCanonicalOpmodes();

  let pos = 1;
  const u8 = () => buf[pos++];
  const varint = () => {
    let v = 0;
    for (let s = 0; s < 5; s++) {
      const b = u8();
      v += (b & 0x7f) * (2 ** (7 * s));
      if ((b & 0x80) === 0) break;
    }
    return v;
  };
  const varint64 = () => {
    for (let n = 0; n < 10; n++) {
      if (u8() < 0x80) return;
    }
    throw new Error('PV33: 64-bit varint overflow');
  };

  const typesVersion = u8();
  const stringCount = varint();
  const strings = [];
  for (let i = 0; i < stringCount; i++) {
    const len = varint();
    strings.push(Buffer.from(buf.subarray(pos, pos + len)));
    pos += len;
  }

  let typeMapBytes = Buffer.alloc(0);
  if (typesVersion === 3) {
    const tmStart = pos;
    let b = u8();
    while (b !== 0) { varint(); b = u8(); }
    typeMapBytes = Buffer.from(buf.subarray(tmStart, pos));
  }

  // Per-build vault secrets & masks
  const u32 = () => rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const { sbox: sbox1, inv: inv1 } = buildSboxPair(rng);
  const { sbox: sbox2, inv: inv2 } = buildSboxPair(rng);
  const sboxMask1 = rng.randomBytes(1)[0] || 0x5a;
  const sboxMask2 = rng.randomBytes(1)[0] || 0xa5;
  const hdrMask = u32();
  const hdrMacSeed = u32();
  const strKey = u32();
  const strLenMask = u32();
  const protoBaseKey = u32();
  const chainSalt = u32();
  const bodyMacSeed = u32();
  const constKeySeed = u32();
  const dispatchMask = (u32() & 0xffff) | 1; // 16-bit non-zero RAM opcode mask
  const opPosMul = (1 + 2 * (rng.randomBytes(2).readUInt16LE(0) & 0x1ff)) >>> 0; // odd < 1024
  const opPidMul = (1 + 2 * (rng.randomBytes(2).readUInt16LE(0) & 0x1ff)) >>> 0;

  // Build wire-opcode bijection: wireByte[0..255] -> extended op 0..105 (or 255 invalid)
  const wirePerm = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 255; i > 0; i--) {
    const j = rng.randomInt(0, i);
    [wirePerm[i], wirePerm[j]] = [wirePerm[j], wirePerm[i]];
  }
  const opToWire = new Uint8Array(TOTAL_OPS);
  for (let op = 0; op < TOTAL_OPS; op++) opToWire[op] = wirePerm[op];

  // Map canonical op -> clone extended op (90..105)
  const cloneMap = new Map();
  CLONE_SOURCE_OPS.forEach((srcOp, idx) => cloneMap.set(srcOp, CANONICAL_OP_COUNT + idx));

  const protoCount = varint();
  const protoRawSlices = [];
  let clonedOpcodeCount = 0;
  let totalInstructions = 0;

  for (let p = 0; p < protoCount; p++) {
    const tailLen = varint();
    const slice = Buffer.from(buf.subarray(pos, pos + tailLen));
    const constKey = ((constKeySeed ^ (((p + 1) * 265443) >>> 0)) >>> 0);

    // Walk inside proto slice to: (a) clone ~50% of hot ops to 90..105,
    // (b) map all opcodes through opToWire bijection, (c) encrypt constants tags 1/2/4/7/8/11!
    let sp = 0;
    const su8 = () => slice[sp++];
    const svar = () => {
      let v = 0;
      for (let s = 0; s < 5; s++) {
        const b = su8();
        v += (b & 0x7f) * (2 ** (7 * s));
        if ((b & 0x80) === 0) break;
      }
      return v;
    };
    const svar64 = () => {
      for (let n = 0; n < 10; n++) if (su8() < 0x80) return;
      throw new Error('PV33: proto varint64 overflow');
    };

    sp += 4; // maxstacksize, numparams, nups, isvararg
    const bytecodeid = su8();
    const blobLen = svar();
    sp += blobLen;
    const sizecode = svar();
    let auxNext = false;
    for (let i = 0; i < sizecode; i++) {
      if (auxNext) { auxNext = false; sp += 4; continue; }
      const word = slice.readUInt32LE(sp);
      const canon = word & 0xff;
      const mode = modes[canon];
      if (!mode) throw new Error(`PV33: unknown opcode ${canon} in proto ${p}`);
      totalInstructions++;
      let chosen = canon;
      if (cloneMap.has(canon) && (rng.randomBytes(1)[0] & 1) === 1) {
        chosen = cloneMap.get(canon);
        clonedOpcodeCount++;
      }
      const wire = opToWire[chosen];
      slice.writeUInt32LE(((word & 0xffffff00) | wire) >>> 0, sp);
      sp += 4;
      if (mode.usesAux) auxNext = true;
    }

    // Encrypt constants in-place! (1-based constant index c+1 mirrors Luau loop `for aC=1,aA`)
    const sizek = svar();
    for (let c = 0; c < sizek; c++) {
      const c1 = c + 1;
      const tag = su8();
      if (tag === 0) {
        // nil
      } else if (tag === 1) {
        // boolean (v3.2/v3.3)
        const mask = ((constKey ^ (c1 * 37)) & 0xff);
        slice[sp] = (slice[sp] ^ mask) & 0xff;
        sp += 1;
      } else if (tag === 2) {
        // f64 (8 bytes)
        for (let j = 0; j < 8; j++) {
          const kb = ((constKey >>> ((j & 3) * 8)) ^ ((c1 * 53 + j * 19) & 0xff)) & 0xff;
          slice[sp + j] = (slice[sp + j] ^ kb) & 0xff;
        }
        sp += 8;
      } else if (tag === 3) {
        svar(); // string index
      } else if (tag === 4) {
        // import u32
        const v = slice.readUInt32LE(sp);
        const m = (constKey ^ ((c1 * 17881) >>> 0)) >>> 0;
        slice.writeUInt32LE((v ^ m) >>> 0, sp);
        sp += 4;
      } else if (tag === 5) {
        const n = svar();
        for (let j = 0; j < n; j++) svar();
      } else if (tag === 6) {
        svar();
      } else if (tag === 7) {
        // vector 4 x f32 (16 bytes)
        for (let j = 0; j < 16; j++) {
          const kb = ((constKey >>> ((j & 3) * 8)) ^ ((c1 * 41 + j * 13) & 0xff)) & 0xff;
          slice[sp + j] = (slice[sp + j] ^ kb) & 0xff;
        }
        sp += 16;
      } else if (tag === 8) {
        // inline table (varint key, u32 val) (v3.2/v3.3)
        const n = svar();
        for (let j = 0; j < n; j++) {
          svar();
          const v = slice.readUInt32LE(sp);
          const m = (constKey ^ ((c1 * 7919 + (j + 1) * 101) >>> 0)) >>> 0;
          slice.writeUInt32LE((v ^ m) >>> 0, sp);
          sp += 4;
        }
      } else if (tag === 9) {
        sp += 1;
        svar64();
      } else if (tag === 10) {
        svar();
        const pc = svar();
        const mc = svar();
        for (let j = 0; j < pc + mc; j++) svar();
      } else if (tag === 11) {
        // vector 4 x f64 (32 bytes)
        for (let j = 0; j < 32; j++) {
          const kb = ((constKey >>> ((j & 3) * 8)) ^ ((c1 * 67 + j * 23) & 0xff)) & 0xff;
          slice[sp + j] = (slice[sp + j] ^ kb) & 0xff;
        }
        sp += 32;
      } else {
        throw new Error(`PV33: unknown constant tag ${tag} in proto ${p}`);
      }
    }

    // Verify walk alignment through end of proto
    const sizep = svar();
    for (let i = 0; i < sizep; i++) svar();
    svar(); // linedefined
    svar(); // debugname
    if (su8() !== 0) {
      const gap = su8();
      const lines = ((sizecode - 1) >>> gap) + 1;
      for (let i = 0; i < sizecode; i++) svar();
      sp += lines * 4;
    }
    if (su8() !== 0) {
      const n = svar();
      for (let i = 0; i < n; i++) { svar(); svar(); svar(); su8(); }
      const m = svar();
      for (let i = 0; i < m; i++) svar();
    }
    const upvalCount = svar();
    for (let i = 0; i < upvalCount; i++) { su8(); svar(); }
    if ((bytecodeid & 0x8) !== 0) svar64();
    if (sp !== tailLen) {
      throw new Error(`PV33: proto ${p} desynced (${sp} != ${tailLen})`);
    }

    protoRawSlices.push(slice);
    pos += tailLen;
  }

  const mainIdx = varint();
  if (pos !== buf.length) {
    throw new Error(`PV33: trailing bytecode bytes (${pos} != ${buf.length})`);
  }

  // Build masked 22-byte header + 4-byte keyed headerMac
  const hdr = Buffer.alloc(26);
  hdr.writeUInt32LE((PV_MAGIC ^ hdrMask) >>> 0, 0);
  hdr[4] = (PV_VERSION ^ (hdrMask & 0xff)) & 0xff;
  hdr[5] = (typesVersion ^ ((hdrMask >>> 8) & 0xff)) & 0xff;
  hdr.writeUInt32LE((stringCount ^ hdrMask) >>> 0, 6);
  hdr.writeUInt32LE((protoCount ^ lrot32(hdrMask, 7)) >>> 0, 10);
  hdr.writeUInt32LE((mainIdx ^ lrot32(hdrMask, 13)) >>> 0, 14);
  hdr.writeUInt32LE((typeMapBytes.length ^ lrot32(hdrMask, 19)) >>> 0, 18);
  const headerMac = computeMac32(hdr.subarray(0, 22), hdrMacSeed);
  hdr.writeUInt32LE(headerMac, 22);

  const parts = [hdr];

  if (typeMapBytes.length > 0) {
    parts.push(dualSboxCbcEncrypt(typeMapBytes, strKey ^ headerMac, 0x3311, sbox1, sbox2));
  }

  // Encrypt string table with Dual S-Box CBC + per-string u16 nonce
  for (let i = 0; i < stringCount; i++) {
    const sb = strings[i];
    const nonce = rng.randomBytes(2).readUInt16LE(0);
    const meta = Buffer.alloc(6);
    meta.writeUInt32LE((sb.length ^ ((strLenMask + i * 131) >>> 0)) >>> 0, 0);
    meta.writeUInt16LE(nonce, 4);
    const sk = ((strKey ^ ((i + 1) * 265443)) >>> 0);
    const enc = dualSboxCbcEncrypt(sb, sk, nonce, sbox1, sbox2);
    parts.push(meta, enc);
  }

  // Encrypt each proto body with Cross-Proto Key Chaining + per-proto u16 nonce + 32-bit bodyMac
  let chainKey = ((protoBaseKey ^ headerMac) >>> 0);
  for (let p = 0; p < protoCount; p++) {
    const raw = protoRawSlices[p];
    const nonce = rng.randomBytes(2).readUInt16LE(0);
    const enc = dualSboxCbcEncrypt(raw, chainKey, nonce, sbox1, sbox2);
    const bodyMac = computeMac32(enc, ((bodyMacSeed ^ chainKey) >>> 0));
    const pHdr = Buffer.alloc(10);
    pHdr.writeUInt32LE(enc.length >>> 0, 0);
    pHdr.writeUInt16LE(nonce, 4);
    pHdr.writeUInt32LE(bodyMac, 6);
    parts.push(pHdr, enc);
    chainKey = deriveNextChainKey(chainKey, p, nonce, bodyMac, chainSalt);
  }

  // Build masked inverse S-Boxes & wire->extended dMap (256 bytes, unused slots hold 255)
  const dMapWire = new Uint8Array(256);
  dMapWire.fill(255);
  for (let op = 0; op < TOTAL_OPS; op++) dMapWire[opToWire[op]] = op;
  // Also expose exact 106-entry opToWire for tests/diagnostics
  const dMap106 = Array.from(opToWire);

  const encInv1 = Array.from(inv1, (b) => b ^ sboxMask1);
  const encInv2 = Array.from(inv2, (b) => b ^ sboxMask2);

  return {
    vault: Buffer.concat(parts),
    meta: {
      version: PV_VERSION,
      magic: 'PV33',
      stringCount,
      protoCount,
      chainedProtos: Math.max(0, protoCount - 1),
      mainIdx,
      totalInstructions,
      clonedOpcodeCount,
      cloneSourceOps: CLONE_SOURCE_OPS,
      dMapLength: dMap106.length, // 106
      dMap: dMap106,
      dMapWire: Array.from(dMapWire),
      encInv1,
      encInv2,
      sboxMask1,
      sboxMask2,
      hdrMask,
      hdrMacSeed,
      headerMac,
      strKey,
      strLenMask,
      protoBaseKey,
      chainSalt,
      bodyMacSeed,
      constKeySeed,
      dispatchMask,
      opPosMul,
      opPidMul,
    },
  };
}

/**
 * Splits the flat `if aJ==... elseif aJ==... else ... end` chain inside runtime/vm.lua
 * into individual case objects, injects 16 polymorphic shadow opcode clones (90..105)
 * + 36 decoy trap leaves, and emits a balanced inline Binary Search Tree (BST)!
 *
 * Returns `{ source, leafCount, cloneCount, decoyCount }`.
 */
function upgradeVmDispatchToBalancedBst(vmSource, rng) {
  const startMarker = 'if aJ==97 then ';
  const endMarker = "else c('B6:'..aJ)end";
  const sIdx = vmSource.indexOf(startMarker);
  const eIdx = vmSource.indexOf(endMarker, sIdx);
  if (sIdx < 0 || eIdx < 0) {
    throw new Error('PV33: failed to locate VM dispatch chain in runtime/vm.lua');
  }
  const chain = vmSource.slice(sIdx, eIdx);

  // In runtime/vm.lua, EVERY top-level dispatch branch starts with `^if aJ==` or `elseif aJ==`
  // (minified output may omit spaces before `elseif` after `]`, `)`, or digits), and NO handler
  // body ever contains `elseif aJ==`.
  const branchRe = /(?:^if|(?<![A-Za-z0-9_])elseif) (aJ==\d+(?: or aJ==\d+)*) then/g;
  const matches = [...chain.matchAll(branchRe)];
  if (matches.length < 75) {
    throw new Error(`PV33: unexpected dispatch branch count: ${matches.length}`);
  }

  const leaves = [];
  const usedCodes = new Set();
  const bodyByCode = new Map();

  for (let m = 0; m < matches.length; m++) {
    const cur = matches[m];
    const bodyStart = cur.index + cur[0].length;
    const bodyEnd = m + 1 < matches.length ? matches[m + 1].index : chain.length;
    const body = chain.slice(bodyStart, bodyEnd).trim();
    const codes = [...cur[1].matchAll(/aJ==(\d+)/g)].map((x) => Number(x[1]));
    for (const code of codes) {
      usedCodes.add(code);
      bodyByCode.set(code, body);
      leaves.push({ code, body, kind: 'canon' });
    }
  }

  // Inject 16 polymorphic Shadow Opcode Clones (indices 90..105)
  const polyNoop = (idx) => {
    const r1 = 1 + (rng.randomBytes(1)[0] % 127);
    const r2 = 1 + (rng.randomBytes(1)[0] % 127);
    const variant = (idx + rng.randomBytes(1)[0]) % 4;
    if (variant === 0) return `local _px=${r1} _px=E(_px,${r1}) `;
    if (variant === 1) return `local _px=D(${r1},${r2}) `;
    if (variant === 2) return `if ${r1}==${r1 + 1 + (r2 & 7)} then c(0,0) end `;
    return `local _px=(${r1}+${r2})%251 `;
  };

  let cloneCount = 0;
  CLONE_SOURCE_OPS.forEach((srcOp, idx) => {
    const srcCode = opToVmCode(srcOp);
    const cloneOp = CANONICAL_OP_COUNT + idx;
    const cloneCode = opToVmCode(cloneOp);
    const origBody = bodyByCode.get(srcCode);
    if (origBody === undefined) {
      throw new Error(`PV33: missing canonical handler for op ${srcOp} (code ${srcCode})`);
    }
    if (usedCodes.has(cloneCode)) {
      throw new Error(`PV33: shadow clone code collision ${cloneCode}`);
    }
    usedCodes.add(cloneCode);
    leaves.push({ code: cloneCode, body: polyNoop(idx) + origBody, kind: 'clone' });
    cloneCount++;
  });

  // Inject 36 decoy trap leaves using unused codes in 0..508
  const freeCodes = [];
  for (let c = 0; c < 509; c++) {
    if (!usedCodes.has(c)) freeCodes.push(c);
  }
  for (let k = freeCodes.length - 1; k > 0; k--) {
    const j = rng.randomInt(0, k);
    [freeCodes[k], freeCodes[j]] = [freeCodes[j], freeCodes[k]];
  }
  const decoyCount = Math.min(BST_DECOY_COUNT, freeCodes.length);
  for (let d = 0; d < decoyCount; d++) {
    const dc = freeCodes[d];
    usedCodes.add(dc);
    const trap = 10 + (rng.randomBytes(2).readUInt16LE(0) % 900);
    leaves.push({
      code: dc,
      body: `local _dt=E(${trap},aB) aw[0]=_dt c('',0)`,
      kind: 'decoy',
    });
  }

  leaves.sort((a, b) => a.code - b.code);

  function emitBst(lo, hi) {
    if (hi - lo <= 3) {
      let s = '';
      for (let k = lo; k <= hi; k++) {
        const lf = leaves[k];
        s += (k === lo ? 'if ' : 'elseif ') + `aJ==${lf.code} then ${lf.body} `;
      }
      return s + "else c('',0) end";
    }
    const mid = (lo + hi) >> 1;
    const pivot = leaves[mid].code;
    return `if aJ<=${pivot} then ${emitBst(lo, mid)} else ${emitBst(mid + 1, hi)} end`;
  }

  const bstCode = emitBst(0, leaves.length - 1);
  const patched = vmSource.slice(0, sIdx) + bstCode + vmSource.slice(eIdx + endMarker.length);
  return {
    source: patched,
    leafCount: leaves.length,
    canonCount: leaves.length - cloneCount - decoyCount,
    cloneCount,
    decoyCount,
  };
}

/**
 * Patches runtime/vm.lua to support:
 *   1. Extended 106-entry opmode table N (90 canonical + 16 shadow clones)
 *   2. Zero static VM fingerprint strings ('S1'..'S20', 'B1'..'B7', F|..., for/iterate errors)
 *   3. PV33 native deserializer with Dual S-Box CBC, Cross-Proto Key Chaining,
 *      masked header + 32-bit headerMac, per-proto 32-bit bodyMac,
 *      constant decryption (tags 1, 2, 4, 7, 8, 11), and Lazy On-Demand Proto Decryption!
 *   4. PC-entangled + Proto-salted RAM opcode masking (guarded by _isPv = ag._pv ~= nil)
 *      across main loop, NAMECALL fast-path, BREAK hook, and luau_getcoverage!
 *   5. Balanced Inline 135+-leaf BST dispatch!
 *   6. Upvalue capture & immediate zeroing of _pv[1..6, 8]!
 */
function buildPv33VmRuntime(rawVmSource, rng) {
  const modes = loadCanonicalOpmodes();
  let src = rawVmSource.trimEnd();

  // 1) Extend N from 90 to 106 entries (append clone mode tuples) & normalize `509local`
  src = src.replace('%509local ', '%509 local ');
  const cloneTuples = CLONE_SOURCE_OPS.map((op) => {
    const m = modes[op];
    return `{${m.mode},${m.kmode},${m.usesAux}}`;
  }).join(',');
  src = src.replace('}local O=-1', `,${cloneTuples}}local O=-1`);

  // 2) Propagate allowProxyErrors cleanly (preserve pcall user error messages)
  src = src.replace(
    'if K(aB)==false then if ag.allowProxyErrors then c(aB)else aB=a(aB)end end',
    'if ag.allowProxyErrors then c(aB,0) end if K(aB)==false then aB=a(aB)end'
  );

  // 3) Upgrade flat elseif dispatch to balanced 135+-leaf inline BST!
  const bst = upgradeVmDispatchToBalancedBst(src, rng);
  src = bst.source;

  // 4) Strip ALL static VM fingerprint strings (use global /g regexes!)
  src = src
    .replace(/'S(?:20|1[0-9]|[1-9])'/g, "''")
    .replace(/'B[1-7](?::'\.\.[a-zA-Z0-9_]+|')/g, "''")
    .replace(/"invalid 'for' (?:limit|step|index) \(number expected\)"/g, "''")
    .replace(/'attempt to iterate over a %s value'/g, "''")
    .replace(/h\(''%s?[^)]*\)/g, "''")
    .replace(/'encountered unhandled CAPTURE'/g, "''")
    .replace(
      "if as.lineinfoenabled then return c(h('F|%s|%s|%s|%s|%s',as.debugname,as.instructionlineinfo[az.pc],az.pc,az.name,aB),0)else return c(h('F|%s|%s|%s|%s',as.debugname,az.pc,az.name,aB),0)end",
      'return c(aB,0)'
    )
    .replace(/'stack overflow'/g, "''");

  // 5) Inject PV33 deserializer + lazy on-demand proto materializer + PC-entangled unmasking
  // Expose bit32.bxor & bit32.lrotate & buffer helpers at top of VM
  src = src.replace(
    'local I=bit32.extract ',
    'local I=bit32.extract local _bx=bit32.bxor local _lr=bit32.lrotate local _bc=buffer.create local _bw8=buffer.writeu8 local _bf=buffer.fill local _brf=buffer.readf64 local _brf3=buffer.readf32 local _br32=buffer.readu32 '
  );

  // Remove yielding `if q10 then q10() end` from watchdog q6 so VM is 100% non-yieldable safe!
  src = src.replace('if q10 then q10() end', '');

  // Support PC-entangled opcode unmasking in luau_getcoverage
  src = src.replace(
    'if(ab.opcode~=327)then continue end',
    'local _covOp=if Z._pvm then _bx(ab.opcode,Z._pvm[1],(aa*Z._pvm[2]+Z._pvm[3])%65536) else ab.opcode if(_covOp~=327)then continue end'
  );

  // Add PV33 fast-path at start of luau_deserialize `ac(ad,U)`
  const pvDeserializeSnippet = `
if U and U._pv and a(ad)=='string' and x(w(ad))>=26 then
  local _pv=U._pv
  local _i1,_i2,_dmw,_hm,_hms,_sk,_slm,_pbk,_cs,_bms,_cks,_dm,_pm,_ps=_pv[1],_pv[2],_pv[3],_pv[4],_pv[5],_pv[6],_pv[7],_pv[8],_pv[9],_pv[10],_pv[11],_pv[12],_pv[13],_pv[14]
  local _vb=w(ad)
  local _vlen=x(_vb)
  local function _mac(bb,off,ln,sd)
    local hh=sd
    for ii=0,ln-1 do
      hh=(_bx(hh,y(bb,off+ii))*${MAC_MUL}+${MAC_ADD})%4294967296
      hh=_lr(hh,5)
    end
    return hh
  end
  local function _cbc(bb,off,ln,ky,nn)
    local ob=_bc(ln)
    local st=_bx(ky,(nn*40503)%4294967296)
    local pr=_bx(st,G(st,16))%256
    for ii=0,ln-1 do
      st=(st*${CBC_MUL}+${CBC_ADD})%4294967296
      local kk=G(st,16)%256
      local iv=if(ii%2==0)then _i1 else _i2
      local cc=y(bb,off+ii)
      _bw8(ob,ii,_bx(iv[cc+1],kk,pr))
      pr=(cc+kk+((ii+1)%256))%256
    end
    return ob
  end
  local _mg=_bx(z(_vb,0),_hm)
  local _vr=_bx(y(_vb,4),_hm%256)
  if _mg~=${PV_MAGIC} or _vr~=${PV_VERSION} then c('',0) end
  local _tv=_bx(y(_vb,5),G(_hm,8)%256)
  local _sc=_bx(z(_vb,6),_hm)
  local _pc=_bx(z(_vb,10),_lr(_hm,7))
  local _mi=_bx(z(_vb,14),_lr(_hm,13))
  local _tml=_bx(z(_vb,18),_lr(_hm,19))
  local _hmac=z(_vb,22)
  if _mac(_vb,0,22,_hms)~=_hmac then c('',0) end
  local _vp=26+_tml
  if _vp>_vlen then c('',0) end
  local _sl=o(_sc)
  for ii=1,_sc do
    if _vp+6>_vlen then c('',0) end
    local _ln=_bx(z(_vb,_vp),(_slm+(ii-1)*131)%4294967296)
    local _nn=y(_vb,_vp+4)+y(_vb,_vp+5)*256
    _vp+=6
    if _vp+_ln>_vlen then c('',0) end
    local _db=_cbc(_vb,_vp,_ln,_bx(_sk,(ii*265443)%4294967296),_nn)
    _sl[ii]=A(_db,0,_ln)
    _bf(_db,0,0,_ln)
    _vp+=_ln
  end
  local _pl=o(_pc)
  local _ck=_bx(_pbk,_hmac)
  local _tb8=_bc(32)
  local function _matProto(pr)
    if pr._ld then return pr end
    local _enc=pr._eb local _elen=x(_enc)
    if _mac(_enc,0,_elen,_bx(_bms,pr._ck))~=pr._bm then c('',0) end
    local _pb=_cbc(_enc,0,_elen,pr._ck,pr._nn)
    pr._eb=nil pr._ck=0 pr._bm=0 pr._nn=0
    local _pp=0 local _pid=pr.bytecodeid
    local function _r8() local v=y(_pb,_pp) _pp+=1 return v end
    local function _r32() local v=z(_pb,_pp) _pp+=4 return v end
    local function _rvi() local v=0 for ss=0,4 do local bb=_r8() v=D(v,H(E(bb,0x7f),ss*7)) if not F(bb,0x80) then break end end return v end
    local function _rvi64() local tt={} for ss=1,10 do local bb=_r8() tt[ss]=E(bb,0x7f) if bb<0x80 then break end end local hi,lo=0,0 for ss=#tt,1,-1 do local ak=lo*128+tt[ss] lo=ak%0x100000000 hi=hi*128+i(ak/0x100000000) end return hi,lo end
    local _ms=_r8() local _np=_r8() local _nu=_r8() local _iv=_r8()~=0
    local _bcid=_r8() local _bln=_rvi() _pp+=_bln
    local _szc=_rvi() local _cd=o(_szc) local _dc=o(_szc)
    local _psalt=((_pid+1)*_ps)%65536
    local _axn=false
    for ii=1,_szc do
      if _axn then _axn=false continue end
      local _wd=_r32()
      local _wo=_dmw[E(_wd,0xff)+1]
      if _wo==nil or _wo>=${TOTAL_OPS} then c('',0) end
      local _md=N[_wo+1]
      local _ar,_as,_at=_md[1],_md[2],_md[3]
      local _rc=(_wo*173+97)%509
      local _mc=_bx(_rc,_dm,(ii*_pm+_psalt)%65536)
      local _au={opcode=_mc,opname=0,opmode=_ar,kmode=_as,usesAux=_at}
      _cd[ii]=_au _dc[ii]=_mc
      if _ar==1 then _au.A=E(G(_wd,8),0xff)
      elseif _ar==2 then _au.A=E(G(_wd,8),0xff) _au.B=E(G(_wd,16),0xff)
      elseif _ar==3 then _au.A=E(G(_wd,8),0xff) _au.B=E(G(_wd,16),0xff) _au.C=E(G(_wd,24),0xff)
      elseif _ar==4 then _au.A=E(G(_wd,8),0xff) local vv=E(G(_wd,16),0xffff) _au.D=if vv<0x8000 then vv else vv-0x10000
      elseif _ar==5 then local vv=E(G(_wd,8),0xffffff) _au.E=if vv<0x800000 then vv else vv-0x1000000 end
      if _at then local vv=_r32() _au.aux=vv _cd[ii+1]={value=vv,opname=0} _dc[ii+1]=0 _axn=true end
    end
    local _ckey=_bx(_cks,((_pid+1)*265443)%4294967296)
    local _szk=_rvi() local _kt=o(_szk)
    for cc=1,_szk do
      local _tg=_r8() local _kv
      if _tg==0 then _kv=nil
      elseif _tg==1 then _kv=_bx(_r8(),_bx(_ckey,cc*37)%256)~=0
      elseif _tg==2 then
        for jj=0,7 do _bw8(_tb8,jj,_bx(_r8(),_bx(G(_ckey,(jj%4)*8)%256,(cc*53+jj*19)%256))) end
        _kv=_brf(_tb8,0)
      elseif _tg==3 then _kv=_sl[_rvi()]
      elseif _tg==4 then _kv=_bx(_r32(),_bx(_ckey,(cc*17881)%4294967296))
      elseif _tg==5 then local nn=_rvi() _kv=o(nn) for jj=1,nn do _kv[jj]=_rvi() end
      elseif _tg==6 then _kv=_rvi()
      elseif _tg==7 then
        for jj=0,15 do _bw8(_tb8,jj,_bx(_r8(),_bx(G(_ckey,(jj%4)*8)%256,(cc*41+jj*13)%256))) end
        local f1,f2,f3,f4=_brf3(_tb8,0),_brf3(_tb8,4),_brf3(_tb8,8),_brf3(_tb8,12)
        _kv=if U.vectorSize==4 then U.vectorCtor(f1,f2,f3,f4) else U.vectorCtor(f1,f2,f3)
      elseif _tg==8 then
        local nn=_rvi() _kv=o(nn*2+1) _kv[1]=-1
        for jj=1,nn do local kk=_rvi() local vv=_bx(_r32(),_bx(_ckey,(cc*7919+jj*101)%4294967296)) _kv[jj*2]=kk _kv[jj*2+1]=if vv<0x80000000 then vv else vv-0x100000000 end
      elseif _tg==9 then local neg=_r8()~=0 local hi,lo=_rvi64() _kv=k((neg and '-' or '')..h('%08x%08x',hi,lo),16)
      elseif _tg==10 then local nm=_kt[_rvi()+1] local pcnt=_rvi() local mcnt=_rvi() local mm=o(pcnt+mcnt) for jj=1,pcnt+mcnt do mm[jj]=_kt[_rvi()+1] end _kv={name=nm,propertyCount=pcnt,members=mm}
      elseif _tg==11 then
        for jj=0,31 do _bw8(_tb8,jj,_bx(_r8(),_bx(G(_ckey,(jj%4)*8)%256,(cc*67+jj*23)%256))) end
        local d1,d2,d3,d4=_brf(_tb8,0),_brf(_tb8,8),_brf(_tb8,16),_brf(_tb8,24)
        _kv=if U.vectorSize==4 then U.vectorCtor(d1,d2,d3,d4) else U.vectorCtor(d1,d2,d3)
      else c('',0) end
      _kt[cc]=_kv
    end
    for ii=1,_szc do
      local _an=_cd[ii] local _km=_an.kmode
      if _km==1 then _an.K=_kt[_an.aux+1]
      elseif _km==2 then _an.K=_kt[_an.C+1]
      elseif _km==3 then _an.K=_kt[_an.D+1]
      elseif _km==4 then
        local _aq=_an.aux local _ar=G(_aq,30) local _as=E(G(_aq,20),0x3ff)
        _an.K0=_kt[_as+1] _an.KC=_ar
        if _ar==2 then _an.K1=_kt[E(G(_aq,10),0x3ff)+1]
        elseif _ar==3 then _an.K1=_kt[E(G(_aq,10),0x3ff)+1] _an.K2=_kt[E(_aq,0x3ff)+1] end
        if U.useImportConstants then _an.K=ab(U.staticEnvironment,_ar,_an.K0,_an.K1,_an.K2) end
      elseif _km==5 then _an.K=I(_an.aux,0,1)==1 _an.KN=I(_an.aux,31,1)==1
      elseif _km==6 then _an.K=_kt[I(_an.aux,0,24)+1] _an.KN=I(_an.aux,31,1)==1
      elseif _km==7 then _an.K=_kt[_an.B+1]
      elseif _km==8 then _an.K=E(_an.aux,0xf)
      elseif _km==9 then _an.K=_kt[E(_an.aux,0xffff)+1] end
    end
    local _szp=_rvi() local _prs=o(_szp) for ii=1,_szp do _prs[ii]=_rvi()+1 end
    local _ldef=_rvi() _rvi()
    _bf(_pb,0,0,_elen)
    local _opsum=0 for ii=1,_szc do _opsum=(_opsum*97+(_dc[ii] or 0))%4294967296 end
    pr.maxstacksize=_ms pr.numparams=_np pr.nups=_nu pr.isvararg=_iv
    pr.linedefined=_ldef pr.debugname='' pr.sizecode=_szc pr.code=_cd pr.debugcode=_dc
    pr.sizek=_szk pr.k=_kt pr.sizep=_szp pr.protos=_prs pr.lineinfoenabled=false
    pr.instructionlineinfo=nil pr.opsum=_opsum pr._pvm={_dm,_pm,_psalt} pr._ld=true
    return pr
  end
  for pp=0,_pc-1 do
    if _vp+10>_vlen then c('',0) end
    local _bl=z(_vb,_vp)
    local _nn=y(_vb,_vp+4)+y(_vb,_vp+5)*256
    local _bm=z(_vb,_vp+6)
    _vp+=10
    if _vp+_bl>_vlen then c('',0) end
    local _eb=w(A(_vb,_vp,_bl))
    _vp+=_bl
    _pl[pp+1]={_ld=false,_eb=_eb,_ck=_ck,_nn=_nn,_bm=_bm,bytecodeid=pp,_mat=_matProto}
    local _nk=_bx(_ck,_cs)
    _nk=(_nk*${MAC_MUL}+((pp+1)*7919)+_nn)%4294967296
    _ck=_bx(_lr(_nk,11),_bm)
  end
  if _vp~=_vlen then c('',0) end
  local _mp=_pl[_mi+1]
  if not _mp then c('',0) end
  _matProto(_mp)
  for zi=1,14 do if zi~=12 then _pv[zi]=0 end end
  return{stringList=_sl,protoList=_pl,mainProto=_mp,typesVersion=_tv,_isPv=true,_dm=_dm,_pm=_pm,_ps=_ps}
end `;

  src = src.replace(
    'if U==nil then U=Q()else R(U)end local V=if a(ad)==',
    `if U==nil then U=Q()else R(U)end ${pvDeserializeSnippet} local V=if a(ad)==`
  );

  // Inside luau_load `ad(ae,af,ag)`: materialize lazy proto when creating closure or calling aq!
  src = src.replace(
    'local function aq(ar,as,at)if q1[as]==nil then',
    'local _pvOn=ae._isPv==true local _pvDm=ae._dm or 0 local _pvPm=ae._pm or 0 local _pvPs=ae._ps or 0 local function aq(ar,as,at)if as._ld==false and as._mat then as._mat(as) end if q1[as]==nil then'
  );
  // Also materialize `aK` right before reading `aK.nups` in NEWCLOSURE / DUPCLOSURE!
  src = src.replace(
    'local aK=ah[ax[aI.D+1] ]local aL=aK.nups',
    'local aK=ah[ax[aI.D+1] ]if aK._ld==false and aK._mat then aK._mat(aK) end local aL=aK.nups'
  );
  src = src.replace(
    'local aL=ah[aI.K+1]local aM=aL.nups',
    'local aL=ah[aI.K+1]if aL._ld==false and aL._mat then aL._mat(aL) end local aM=aL.nups'
  );

  // PC-entangled opcode unmasking in main dispatch loop + BREAK + NAMECALL (both canon and cloned!)
  src = src.replace(
    'local aI,aJ while ao do if not aH then aI=ay[aB]aJ=aI.opcode end',
    'local _psalt=if _pvOn then ((as.bytecodeid+1)*_pvPs)%65536 else 0 local aI,aJ while ao do if not aH then aI=ay[aB]aJ=if _pvOn then _bx(aI.opcode,_pvDm,(aB*_pvPm+_psalt)%65536) else aI.opcode end'
  );
  src = src.replace(
    'aB-=1 aJ=aF[aB]aH=true',
    'aB-=1 aJ=if _pvOn then _bx(aF[aB],_pvDm,(aB*_pvPm+_psalt)%65536) else aF[aB] aH=true'
  );
  src = src.replace(
    /local V=ay\[aB\]local W=V\.opcode/g,
    'local V=ay[aB]local W=if _pvOn then _bx(V.opcode,_pvDm,(aB*_pvPm+_psalt)%65536) else V.opcode'
  );

  // Wipe remaining settings._pv table reference right after luau_load finishes deserializing
  src = src.replace(
    'if a(ae)~=\'table\'then ae=ac(ae,ag)end',
    'if a(ae)~=\'table\'then ae=ac(ae,ag)end if ag._pv then ag._pv=nil end'
  );

  return {
    source: src,
    leafCount: bst.leafCount,
    canonCount: bst.canonCount,
    cloneCount: bst.cloneCount,
    decoyCount: bst.decoyCount,
  };
}

/**
 * Emits Luau code that constructs the `_pv` parameter array with MBA-encoded
 * secrets, self-wiping masked inverse S-Boxes, and optional key entanglement
 * against an Anti-Tamper v4.3 accumulator `accVar` (`expectedAcc`).
 */
function emitPv33SettingsConfig(meta, rng, options = {}) {
  const { accVar = null, expectedAcc = 0, targetVar = '_pvCfg' } = options;
  const ops = { bxor: 'bit32.bxor', band: 'bit32.band', bor: 'bit32.bor', lrot: 'bit32.lrotate' };
  const entangle = (val) => {
    if (!accVar) return opaqueMbaU32(val, rng, ops);
    const masked = (val ^ (expectedAcc >>> 0)) >>> 0;
    return `bit32.bxor(${opaqueMbaU32(masked, rng, ops)},${accVar})`;
  };
  return (
    `local ${targetVar}=(function() ` +
    `local _m1,_m2=${opaqueMbaU32(meta.sboxMask1, rng, ops)},${opaqueMbaU32(meta.sboxMask2, rng, ops)} ` +
    `local _r1={${meta.encInv1.join(',')}} local _r2={${meta.encInv2.join(',')}} ` +
    `local _i1=table.create(256) local _i2=table.create(256) ` +
    `for _k=1,256 do _i1[_k]=bit32.bxor(_r1[_k],_m1) _i2[_k]=bit32.bxor(_r2[_k],_m2) _r1[_k]=0 _r2[_k]=0 end ` +
    `return {_i1,_i2,{${meta.dMapWire.join(',')}},` +
    `${entangle(meta.hdrMask)},` +
    `${opaqueMbaU32(meta.hdrMacSeed, rng, ops)},` +
    `${entangle(meta.strKey)},` +
    `${opaqueMbaU32(meta.strLenMask, rng, ops)},` +
    `${entangle(meta.protoBaseKey)},` +
    `${opaqueMbaU32(meta.chainSalt, rng, ops)},` +
    `${opaqueMbaU32(meta.bodyMacSeed, rng, ops)},` +
    `${entangle(meta.constKeySeed)},` +
    `${entangle(meta.dispatchMask)},` +
    `${opaqueMbaU32(meta.opPosMul, rng, ops)},` +
    `${opaqueMbaU32(meta.opPidMul, rng, ops)}} end)()`
  );
}

module.exports = {
  PV_VERSION,
  PV_MAGIC,
  CANONICAL_OP_COUNT,
  CLONE_SOURCE_OPS,
  TOTAL_OPS,
  BST_DECOY_COUNT,
  opToVmCode,
  computeMac32,
  dualSboxCbcEncrypt,
  sealBytecodeVault,
  upgradeVmDispatchToBalancedBst,
  buildPv33VmRuntime,
  emitPv33SettingsConfig,
};
