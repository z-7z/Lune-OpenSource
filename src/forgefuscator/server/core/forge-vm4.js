'use strict';

// ForgeFuscator v4.0 — ForgeVM 4.0 (PV40) Next-Generation Virtual Machine & Proto-Vault
//
// Major architectural upgrades over PV33 / standard Fiu:
//   1. Custom Polymorphic Per-Build Crypto (ForgeCipher-4):
//      - Every proto body & string table entry is sealed with GF(2^8) Hill 4x4 PCBC +
//        ForgeFeistel-128 Tweakable PCBC + Key-Embedded WhiteBox-SPN + ForgeSponge-256 128-bit MAC.
//      - Zero plain XOR constant loops: constants (tags 1,2,4,7,8,11) use GF(2^8) Algebraic
//        S-Box + modular addition + per-proto/per-constant affine mixing.
//   2. Custom Virtual Instruction Word ISA (per-build):
//      - Each 32-bit instruction word has its 4 bytes shuffled by a random permutation in S_4 (24 layouts),
//        bit-rotated by random `wordRot` (1..31), multiplied mod 2^32 by `wordFwdMul`
//        (decoded in Luau via exact IEEE-754 double `wordInvMul < 2^20`), and PC/PID-coupled!
//   3. Per-Proto Affine Operand Scrambling:
//      - Register/operand bytes (A, and B/C for modes 2,3) are affine-scrambled per proto:
//        enc = (raw * regMul + regAdd) mod 256, inverted on-demand on first call.
//   4. 6 Real Superinstructions (Macro-Opcodes 118..123) breaking 1:1 Luau ISA decompilers:
//      - 118 SUPER_LOADN_RET    (LOADN + RETURN 1)
//      - 119 SUPER_LOADK_RET    (LOADK + RETURN 1)
//      - 120 SUPER_MOVE_RET     (MOVE  + RETURN 1)
//      - 121 SUPER_LOADNIL_PAIR (LOADNIL + LOADNIL)
//      - 122 SUPER_MOVE_PAIR    (MOVE rA,rB + MOVE rA+1,rC)
//      - 123 SUPER_LOADB_LOADB  (LOADB + LOADB, C==0)
//   5. 2 Injected Integrity-Pulse Micro-Opcodes (124..125):
//      - 124 VM_PULSE_ARX, 125 VM_SBOX_TICK injected inside safe instruction windows
//        with exact jump-offset (D, E, LOADB.C) relocation; drive live `_vpulse` state!
//   6. 28 Polymorphic Shadow Opcode Clones (90..117) with live `_vpulse`-mixing prefixes.
//   7. Per-Build Randomized Prime Dispatch Hash:
//      - Eliminates the static `(ao*173+97)%509` fingerprint completely!
//      - Uses `(ao * hashMul + hashAdd) % hashMod` with random prime `hashMod` in [701..997].
//   8. Balanced ~173-Leaf Inline Binary Search Tree (BST) Dispatcher (0 B real VM in loadstring):
//      - 89 canonical + 28 shadow clones + 6 superinstructions + 2 pulse micro-ops + 48 decoy traps.
//   9. Lazy On-Demand Encrypted String Vault (`_getStr(idx)` with bounded 48-slot LRU cache):
//      - No bulk plaintext `stringList` dumped into RAM at startup; decrypted per access
//        through closed WhiteBox-SPN + Algebraic S-Box vault & zeroed immediately!
//  10. Lazy On-Demand Proto Materialization + ForgeSponge-256 Cross-Proto Key Chaining +
//      immediate buffer/key wiping (`buffer.fill(..., 0)`).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { root } = require('./tools');
const { opaqueMbaU32 } = require('./guard-scatter');
const {
  lrot32,
  modInv32,
  modInv256,
  mulMod32Big,
  randomSafeOddMul,
  createCipherSuite,
} = require('./custom-cipher');

const PV40_VERSION = 40;
const PV40_MAGIC = 0x30345650; // "PV40" LE
const CANONICAL_OP_COUNT = 90;

// 43 primes in [701..997] for per-build randomized opcode handler hash (kills 173/97/509!)
const HASH_PRIMES = Object.freeze([
  701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809,
  811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907,
  911, 919, 929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
  // Extended range: BST depth is bounded by hashMod, so a wider prime lets the
  // decoy tree grow past the 192 leaves the old ceiling allowed.
  1009, 1013, 1019, 1021, 1031, 1033, 1039, 1049, 1051, 1061, 1063, 1069,
  1087, 1091, 1093, 1097, 1103, 1109, 1117, 1123, 1129, 1151, 1153, 1163,
  1171, 1181, 1187, 1193, 1201, 1213, 1217, 1223, 1229, 1231, 1237, 1249,
  1259, 1277, 1279, 1283, 1289, 1291, 1297,
]);

// 28 hot canonical Luau opcodes safely cloned to indices 90..117 (op 87 / 387 excluded!)
const CLONE_SOURCE_OPS_V4 = Object.freeze([
  2,  // LOADNIL
  3,  // LOADB
  4,  // LOADN
  5,  // LOADK
  6,  // MOVE
  7,  // GETGLOBAL
  8,  // SETGLOBAL
  9,  // GETUPVAL
  10, // SETUPVAL
  12, // GETIMPORT
  13, // GETTABLE
  14, // SETTABLE
  15, // GETTABLEKS
  16, // SETTABLEKS
  20, // NAMECALL
  21, // CALL
  22, // RETURN
  33, // ADD
  34, // SUB
  35, // MUL
  36, // DIV
  39, // ADDK
  40, // SUBK
  41, // MULK
  49, // CONCAT
  50, // NOT
  53, // NEWTABLE
  54, // DUPTABLE
]);

// Superinstructions (118..123) and Integrity-Pulse Micro-Opcodes (124..125)
const OP_SUPER_LOADN_RET = 118;    // mode=4, kmode=0, usesAux=false
const OP_SUPER_LOADK_RET = 119;    // mode=4, kmode=3, usesAux=false
const OP_SUPER_MOVE_RET = 120;     // mode=2, kmode=0, usesAux=false
const OP_SUPER_LOADNIL_PAIR = 121; // mode=2, kmode=0, usesAux=false
const OP_SUPER_MOVE_PAIR = 122;    // mode=3, kmode=0, usesAux=false
const OP_SUPER_LOADB_LOADB = 123;  // mode=3, kmode=0, usesAux=false
const OP_VM_PULSE_ARX = 124;       // mode=4, kmode=0, usesAux=false
const OP_VM_SBOX_TICK = 125;       // mode=3, kmode=0, usesAux=false

const EXTRA_OPMODES = Object.freeze([
  { op: OP_SUPER_LOADN_RET, mode: 4, kmode: 0, usesAux: false },
  { op: OP_SUPER_LOADK_RET, mode: 4, kmode: 3, usesAux: false },
  { op: OP_SUPER_MOVE_RET, mode: 2, kmode: 0, usesAux: false },
  { op: OP_SUPER_LOADNIL_PAIR, mode: 2, kmode: 0, usesAux: false },
  { op: OP_SUPER_MOVE_PAIR, mode: 3, kmode: 0, usesAux: false },
  { op: OP_SUPER_LOADB_LOADB, mode: 3, kmode: 0, usesAux: false },
  { op: OP_VM_PULSE_ARX, mode: 4, kmode: 0, usesAux: false },
  { op: OP_VM_SBOX_TICK, mode: 3, kmode: 0, usesAux: false },
]);

const TOTAL_OPS_V4 = CANONICAL_OP_COUNT + CLONE_SOURCE_OPS_V4.length + EXTRA_OPMODES.length; // 126
const BST_DECOY_COUNT_V4 = 384; // 89 + 28 + 6 + 2 + 384 = 509 leaves

// Raised from 192. The tree is a binary search over dispatch codes, so its
// depth is log2(leaves): 317 leaves is ~8 comparisons, 509 is ~9. More decoys
// means more trap leaves an attacker must distinguish from real ones, and any
// code that lands on a trap self-destructs rather than revealing the layout.

// All Luau bytecode v14 opcodes that perform relative PC jumps via signed D (16-bit)
const REL_D_JUMP_OPS = new Set([
  23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
  56, 57, 58, 59, 61, 76, 77, 78, 79, 80, 88,
]);
// Relative PC jump via signed E (24-bit)
const REL_E_JUMP_OPS = new Set([67]);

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
  if (!m) throw new Error('PV40: failed to locate opmode table N');
  const modes = [];
  const re = /\{(\d+),(\d+),(true|false)\}/g;
  let mm;
  while ((mm = re.exec(m[1])) !== null) {
    modes.push({ mode: Number(mm[1]), kmode: Number(mm[2]), usesAux: mm[3] === 'true' });
  }
  if (modes.length !== CANONICAL_OP_COUNT) throw new Error(`PV40: expected 90 opmodes, got ${modes.length}`);
  cachedOpmodes = modes;
  return modes;
}

function writeVarint(arr, v) {
  let x = v >>> 0;
  do {
    let b = x & 0x7f;
    x >>>= 7;
    if (x !== 0) b |= 0x80;
    arr.push(b);
  } while (x !== 0);
}

function createDispatchHash(rng) {
  const hashMod = HASH_PRIMES[rng.randomInt(0, HASH_PRIMES.length - 1)];
  const hashMul = 37 + rng.randomInt(0, hashMod - 74); // always coprime to prime hashMod
  const hashAdd = 11 + rng.randomInt(0, hashMod - 22);
  const map = (ao) => (ao * hashMul + hashAdd) % hashMod;
  return { hashMod, hashMul, hashAdd, map };
}

function packWord(op, a, b, c) {
  return ((op & 0xff) | ((a & 0xff) << 8) | ((b & 0xff) << 16) | ((c & 0xff) << 24)) >>> 0;
}

function packWordAD(op, a, dSigned) {
  const du = dSigned & 0xffff;
  return ((op & 0xff) | ((a & 0xff) << 8) | (du << 16)) >>> 0;
}

function packWordE(op, eSigned) {
  const eu = eSigned & 0xffffff;
  return ((op & 0xff) | (eu << 8)) >>> 0;
}

function sign16(u) { return u < 0x8000 ? u : u - 0x10000; }
function sign24(u) { return u < 0x800000 ? u : u - 0x1000000; }

/**
 * Rewrites a proto's instruction array to:
 *   1) Fuse safe instruction pairs into 6 custom ForgeVM Superinstructions (118..123)
 *   2) Inject live Integrity-Pulse Micro-Opcodes (124..125) at safe boundaries
 *   3) Relocate ALL relative jump offsets (D, E, LOADB.C) with exact 100% fidelity!
 * Falls back safely to the unmodified instruction stream if any jump offset overflows.
 */
function rewriteProtoInstructions(words, modes, rng, opts = {}) {
  const enableSuper = opts.enableSuperinstructions !== false;
  const enablePulse = opts.enablePulseMicroOps !== false;
  const n = words.length;
  if (n < 2) {
    return { words: words.slice(), superCount: 0, pulseCount: 0 };
  }

  // Parse instruction units with original word indices
  const units = []; // { oldIdx, word, aux: number|null, op, mode }
  const isAuxIdx = new Uint8Array(n);
  for (let i = 0; i < n; ) {
    const w = words[i];
    const op = w & 0xff;
    const md = modes[op];
    if (!md) return { words: words.slice(), superCount: 0, pulseCount: 0 };
    if (md.usesAux && i + 1 < n) {
      units.push({ oldIdx: i, word: w, aux: words[i + 1], op, mode: md });
      isAuxIdx[i + 1] = 1;
      i += 2;
    } else {
      units.push({ oldIdx: i, word: w, aux: null, op, mode: md });
      i += 1;
    }
  }

  // Compute all jump targets (0-based old word indices) + protected adjacency slots
  const jumpTargets = new Set();
  const noBreakBefore = new Set(); // cannot fuse INTO or inject BEFORE this unit index
  for (let u = 0; u < units.length; u++) {
    const it = units[u];
    const w = it.word;
    const op = it.op;
    const baseNext = it.oldIdx + 1;
    if (op === 3) {
      const c = (w >>> 24) & 0xff;
      if (c > 0) jumpTargets.add(baseNext + c);
    } else if (REL_D_JUMP_OPS.has(op)) {
      const d = sign16((w >>> 16) & 0xffff);
      jumpTargets.add(baseNext + d);
    } else if (REL_E_JUMP_OPS.has(op)) {
      const e = sign24((w >>> 8) & 0xffffff);
      jumpTargets.add(baseNext + e);
    }
    // Keep CAPTURE (70) glued immediately after NEWCLOSURE (19) / DUPCLOSURE (64)
    if (op === 19 || op === 64 || op === 70) {
      if (u + 1 < units.length && units[u + 1].op === 70) {
        noBreakBefore.add(u + 1);
      }
    }
    // Keep CALL (21/87) glued immediately after NAMECALL (20/85)
    if (op === 20 || op === 85) {
      if (u + 1 < units.length) noBreakBefore.add(u + 1);
    }
    // Keep FASTCALL* (60, 68, 73, 74, 75) glued to its following instructions conservatively
    if (op === 60 || op === 68 || op === 73 || op === 74 || op === 75) {
      if (u + 1 < units.length) noBreakBefore.add(u + 1);
    }
    // Never fuse or inject inside a FORGPREP -> FORGLOOP target slot or BREAK (1)
    if (op === 1 || op === 76 || op === 58) {
      noBreakBefore.add(u);
      if (u + 1 < units.length) noBreakBefore.add(u + 1);
    }
  }

  // Pass 1: Fuse safe pairs into Superinstructions + inject Pulse Micro-Opcodes
  const outUnits = []; // { origOldIdx: number|null, word, aux, op, isPulse, isSuper }
  const oldToNew = new Int32Array(n + 1).fill(-1);
  let newPos = 0;
  let superCount = 0;
  let pulseCount = 0;
  const maxPulses = Math.min(24, Math.max(1, Math.floor(units.length / 8)));

  for (let u = 0; u < units.length; u++) {
    const cur = units[u];

    // Optionally inject a live Integrity-Pulse Micro-Opcode BEFORE this unit if safe
    // (NOTE: if cur.oldIdx is a jump target, map oldToNew[cur.oldIdx] AFTER the pulse or
    //  BEFORE? Mapping BEFORE means jumps also execute the pulse safely! Wait: ONLY if not
    //  targeted by FORGPREP `ay[aB+aI.D]` which inspects the loop header `FORGLOOP` directly!
    //  So never inject immediately before a jump target — 100% safe!)
    if (
      enablePulse &&
      pulseCount < maxPulses &&
      u > 0 &&
      !jumpTargets.has(cur.oldIdx) &&
      !noBreakBefore.has(u) &&
      cur.op !== 70 &&
      (rng.randomBytes(1)[0] % 7) === 0
    ) {
      const useSbox = (rng.randomBytes(1)[0] & 1) === 1;
      const pWord = useSbox
        ? packWord(OP_VM_SBOX_TICK, rng.randomBytes(1)[0], rng.randomBytes(1)[0], rng.randomBytes(1)[0])
        : packWordAD(OP_VM_PULSE_ARX, 1 + (rng.randomBytes(1)[0] % 29), rng.randomBytes(2).readInt16LE(0));
      outUnits.push({ origOldIdx: null, word: pWord, aux: null, op: useSbox ? OP_VM_SBOX_TICK : OP_VM_PULSE_ARX, isPulse: true });
      newPos += 1;
      pulseCount++;
    }

    oldToNew[cur.oldIdx] = newPos;
    if (cur.aux !== null) oldToNew[cur.oldIdx + 1] = newPos + 1;

    // Try Superinstruction fusion with `next = units[u + 1]`
    if (
      enableSuper &&
      u + 1 < units.length &&
      !jumpTargets.has(units[u + 1].oldIdx) &&
      !noBreakBefore.has(u + 1) &&
      cur.aux === null &&
      units[u + 1].aux === null
    ) {
      const nxt = units[u + 1];
      const a1 = (cur.word >>> 8) & 0xff;
      const b1 = (cur.word >>> 16) & 0xff;
      const c1 = (cur.word >>> 24) & 0xff;
      const d1 = sign16((cur.word >>> 16) & 0xffff);
      const a2 = (nxt.word >>> 8) & 0xff;
      const b2 = (nxt.word >>> 16) & 0xff;
      const c2 = (nxt.word >>> 24) & 0xff;

      let fused = null;
      if (cur.op === 4 && nxt.op === 22 && b2 === 2 && a1 === a2) {
        // LOADN rA, D + RETURN rA, 2
        fused = { op: OP_SUPER_LOADN_RET, word: packWordAD(OP_SUPER_LOADN_RET, a1, d1) };
      } else if (cur.op === 5 && nxt.op === 22 && b2 === 2 && a1 === a2) {
        // LOADK rA, D + RETURN rA, 2
        fused = { op: OP_SUPER_LOADK_RET, word: packWordAD(OP_SUPER_LOADK_RET, a1, d1) };
      } else if (cur.op === 6 && nxt.op === 22 && b2 === 2 && a1 === a2) {
        // MOVE rA, rB + RETURN rA, 2
        fused = { op: OP_SUPER_MOVE_RET, word: packWord(OP_SUPER_MOVE_RET, a1, b1, 0) };
      } else if (cur.op === 2 && nxt.op === 2) {
        // LOADNIL rA1 + LOADNIL rA2
        fused = { op: OP_SUPER_LOADNIL_PAIR, word: packWord(OP_SUPER_LOADNIL_PAIR, a1, a2, 0) };
      } else if (cur.op === 6 && nxt.op === 6 && a2 === ((a1 + 1) & 0xff) && a1 < 255) {
        // MOVE rA, rB1 + MOVE rA+1, rB2
        fused = { op: OP_SUPER_MOVE_PAIR, word: packWord(OP_SUPER_MOVE_PAIR, a1, b1, b2) };
      } else if (cur.op === 3 && c1 === 0 && nxt.op === 3 && c2 === 0 && (b1 === 0 || b1 === 1) && (b2 === 0 || b2 === 1)) {
        // LOADB rA1, b1, 0 + LOADB rA2, b2, 0
        fused = { op: OP_SUPER_LOADB_LOADB, word: packWord(OP_SUPER_LOADB_LOADB, a1, a2, b1 + b2 * 2) };
      }

      if (fused) {
        outUnits.push({ origOldIdx: cur.oldIdx, word: fused.word, aux: null, op: fused.op, isSuper: true });
        oldToNew[nxt.oldIdx] = newPos; // never jumped to (verified above)
        newPos += 1;
        superCount++;
        u++; // skip consumed next unit
        continue;
      }
    }

    outUnits.push({ origOldIdx: cur.oldIdx, word: cur.word, aux: cur.aux, op: cur.op });
    newPos += cur.aux !== null ? 2 : 1;
  }
  oldToNew[n] = newPos;

  // Pass 2: Relocate ALL relative jump offsets (D, E, LOADB.C) using oldToNew
  const newWords = [];
  for (let i = 0; i < outUnits.length; i++) {
    const it = outUnits[i];
    const curNewIdx = newWords.length;
    let w = it.word;
    const op = it.op;
    if (it.origOldIdx !== null) {
      if (op === 3) {
        const c = (w >>> 24) & 0xff;
        if (c > 0) {
          const oldTgt = it.origOldIdx + 1 + c;
          const newTgt = oldTgt >= 0 && oldTgt <= n ? oldToNew[oldTgt] : -1;
          const newC = newTgt - (curNewIdx + 1);
          if (newTgt < 0 || newC < 0 || newC > 255) {
            return { words: words.slice(), superCount: 0, pulseCount: 0 };
          }
          w = ((w & 0x00ffffff) | (newC << 24)) >>> 0;
        }
      } else if (REL_D_JUMP_OPS.has(op)) {
        const d = sign16((w >>> 16) & 0xffff);
        const oldTgt = it.origOldIdx + 1 + d;
        const newTgt = oldTgt >= 0 && oldTgt <= n ? oldToNew[oldTgt] : -1;
        const newD = newTgt - (curNewIdx + 1);
        if (newTgt < 0 || newD < -32768 || newD > 32767) {
          return { words: words.slice(), superCount: 0, pulseCount: 0 };
        }
        w = packWordAD(op, (w >>> 8) & 0xff, newD);
      } else if (REL_E_JUMP_OPS.has(op)) {
        const e = sign24((w >>> 8) & 0xffffff);
        const oldTgt = it.origOldIdx + 1 + e;
        const newTgt = oldTgt >= 0 && oldTgt <= n ? oldToNew[oldTgt] : -1;
        const newE = newTgt - (curNewIdx + 1);
        if (newTgt < 0 || newE < -8388608 || newE > 8388607) {
          return { words: words.slice(), superCount: 0, pulseCount: 0 };
        }
        w = packWordE(op, newE);
      }
    }
    newWords.push(w >>> 0);
    if (it.aux !== null) newWords.push(it.aux >>> 0);
  }

  return { words: newWords, superCount, pulseCount };
}

/**
 * Seals raw canonical Luau bytecode v14 into a PV40 (ForgeVM 4.0) binary vault
 * encrypted with the provided per-build `ForgeCipher-4` suite!
 */
function sealBytecodeVaultV4(rawBytecode, sealRng, existingSuite, opts = {}) {
  const rng = sealRng || defaultRng();
  const suite = existingSuite || createCipherSuite(rng, { rounds: opts.rounds || 10 });
  const buf = Buffer.from(rawBytecode);
  if (buf[0] !== 14) throw new Error(`PV40: expected bytecode v14, got ${buf[0]}`);
  const canonModes = loadCanonicalOpmodes();
  const fullModes = canonModes.slice();
  for (const srcOp of CLONE_SOURCE_OPS_V4) fullModes.push(canonModes[srcOp]);
  for (const ex of EXTRA_OPMODES) fullModes.push({ mode: ex.mode, kmode: ex.kmode, usesAux: ex.usesAux });

  const s0 = suite.sboxes[0].sbox;
  const s1 = suite.sboxes[1].sbox;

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
  const varint64Bytes = () => {
    const out = [];
    for (let n = 0; n < 10; n++) {
      const b = u8();
      out.push(b);
      if (b < 0x80) return out;
    }
    throw new Error('PV40: 64-bit varint overflow');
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

  // Per-build PV40 secrets, custom word bit-layout & randomized prime dispatch hash
  const u32 = () => rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const dispatchHash = createDispatchHash(rng);

  // Random byte-lane permutation of 32-bit instruction word (out of 4! = 24 permutations!)
  // bytePerm[packedLane] = logicalLane (0=wireOp, 1=A, 2=B, 3=C)
  const bytePerm = [0, 1, 2, 3];
  for (let i = 3; i > 0; i--) {
    const j = rng.randomInt(0, i);
    [bytePerm[i], bytePerm[j]] = [bytePerm[j], bytePerm[i]];
  }
  const wordRot = 1 + rng.randomInt(0, 29);
  const wordInvMul = randomSafeOddMul(rng); // < 2^20 for exact Luau doubles!
  const wordFwdMul = modInv32(wordInvMul);
  const wordPcMul = randomSafeOddMul(rng);
  const wordPidMul = randomSafeOddMul(rng);

  const hdrKey = rng.randomBytes(32);
  const hdrNonce = rng.randomBytes(16);
  const hdrMask = u32();
  const strBaseSeed = u32();
  const strLenMask = u32();
  const protoMasterKey = rng.randomBytes(32);
  const chainSalt = u32();
  const constKeySeed = u32();
  const dispatchMask = (u32() & 0xffff) | 1;
  const opPosMul = (1 + 2 * (rng.randomBytes(2).readUInt16LE(0) & 0x1ff)) >>> 0;
  const opPidMul = (1 + 2 * (rng.randomBytes(2).readUInt16LE(0) & 0x1ff)) >>> 0;
  const pulseMul = randomSafeOddMul(rng);

  // Wire-opcode bijection: opToWire[0..125] -> distinct bytes in 0..255
  const wirePerm = Array.from({ length: 256 }, (_, i) => i);
  for (let i = 255; i > 0; i--) {
    const j = rng.randomInt(0, i);
    [wirePerm[i], wirePerm[j]] = [wirePerm[j], wirePerm[i]];
  }
  const opToWire = new Uint8Array(TOTAL_OPS_V4);
  for (let op = 0; op < TOTAL_OPS_V4; op++) opToWire[op] = wirePerm[op];

  const cloneMap = new Map();
  CLONE_SOURCE_OPS_V4.forEach((srcOp, idx) => cloneMap.set(srcOp, CANONICAL_OP_COUNT + idx));

  const protoCount = varint();
  const protoPlainSlices = [];
  let totalInstructions = 0;
  let clonedOpcodeCount = 0;
  let superinstructionCount = 0;
  let pulseMicroOpCount = 0;

  for (let p = 0; p < protoCount; p++) {
    const tailLen = varint();
    const slice = Buffer.from(buf.subarray(pos, pos + tailLen));
    pos += tailLen;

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
      throw new Error('PV40: proto varint64 overflow');
    };

    const maxstacksize = su8();
    const numparams = su8();
    const nups = su8();
    const isvararg = su8();
    const bytecodeid = su8();
    const blobLen = svar();
    sp += blobLen; // discard typeinfo blob (unused by Fiu runtime)

    const origSizecode = svar();
    const origWords = new Array(origSizecode);
    for (let i = 0; i < origSizecode; i++) {
      origWords[i] = slice.readUInt32LE(sp);
      sp += 4;
    }

    // Rewrite instructions: fuse Superinstructions (118..123) + inject Pulse Micro-Ops (124..125)
    const rw = rewriteProtoInstructions(origWords, canonModes, rng, opts);
    superinstructionCount += rw.superCount;
    pulseMicroOpCount += rw.pulseCount;
    const newWords = rw.words;
    const newSizecode = newWords.length;

    // Per-proto Affine Operand Scrambling (A, and B/C for modes 2,3)
    const regInvMul = (1 + 2 * rng.randomInt(1, 125)) & 0xff;
    const regFwdMul = modInv256(regInvMul);
    const regAdd = 1 + rng.randomInt(0, 253);

    // Encode each instruction word through:
    //   1) ~50% random Shadow Opcode Clone substitution (90..117)
    //   2) Per-proto Affine operand scrambling
    //   3) Wire-opcode bijection
    //   4) Per-build byte-lane permutation S_4
    //   5) Bit-rotation wordRot
    //   6) Odd modular multiply mod 2^32 (wordFwdMul) + PC/PID additive key!
    const encodedCode = Buffer.allocUnsafe(newSizecode * 4);
    let auxNext = false;
    for (let i = 0; i < newSizecode; i++) {
      if (auxNext) {
        auxNext = false;
        // Also scramble AUX words using PC/PID modular mask (not plaintext!)
        const auxMask = (((i + 1) * wordPcMul + (p + 1) * wordPidMul) >>> 0);
        encodedCode.writeUInt32LE((newWords[i] + auxMask) >>> 0, i * 4);
        continue;
      }
      const w = newWords[i];
      const baseOp = w & 0xff;
      const md = fullModes[baseOp];
      if (!md) throw new Error(`PV40: unknown op ${baseOp} in proto ${p}`);
      totalInstructions++;

      let chosen = baseOp;
      if (cloneMap.has(baseOp) && (rng.randomBytes(1)[0] & 1) === 1) {
        chosen = cloneMap.get(baseOp);
        clonedOpcodeCount++;
      }
      const wireOp = opToWire[chosen];
      let b1 = (w >>> 8) & 0xff;
      let b2 = (w >>> 16) & 0xff;
      let b3 = (w >>> 24) & 0xff;

      // Affine-scramble operand bytes according to opmode (reversible on load!)
      if (md.mode >= 1 && md.mode <= 4) b1 = (b1 * regFwdMul + regAdd) & 0xff;
      if (md.mode === 2 || md.mode === 3) b2 = (b2 * regFwdMul + regAdd) & 0xff;
      if (md.mode === 3) b3 = (b3 * regFwdMul + regAdd) & 0xff;

      const logical = [wireOp, b1, b2, b3];
      const permuted = (
        logical[bytePerm[0]] |
        (logical[bytePerm[1]] << 8) |
        (logical[bytePerm[2]] << 16) |
        (logical[bytePerm[3]] << 24)
      ) >>> 0;
      const rotated = lrot32(permuted, wordRot);
      const pcKey = (((i + 1) * wordPcMul + (p + 1) * wordPidMul) >>> 0);
      const finalWord = (mulMod32Big(rotated, wordFwdMul) + pcKey) >>> 0;
      encodedCode.writeUInt32LE(finalWord, i * 4);
      if (md.usesAux) auxNext = true;
    }

    // Encrypt constants with GF(2^8) Algebraic S-Box + Modular Addition (NOT simple XOR!)
    const constStart = sp;
    const constKey = ((constKeySeed + ((p + 1) * 265443)) >>> 0);
    const sizek = svar();
    for (let c = 0; c < sizek; c++) {
      const c1 = c + 1;
      const tag = su8();
      if (tag === 0) {
        // nil
      } else if (tag === 1) {
        const k = s0[(constKey + c1 * 37) & 0xff];
        slice[sp] = (slice[sp] + k) & 0xff;
        sp += 1;
      } else if (tag === 2) {
        for (let j = 0; j < 8; j++) {
          const k = s0[((constKey >>> ((j & 3) * 8)) + c1 * 53 + j * 19) & 0xff];
          slice[sp + j] = (slice[sp + j] + k) & 0xff;
        }
        sp += 8;
      } else if (tag === 3) {
        svar();
      } else if (tag === 4) {
        const v = slice.readUInt32LE(sp);
        const k = (constKey + s0[(c1 * 41) & 0xff] * 65537 + c1 * 17881) >>> 0;
        slice.writeUInt32LE((v + k) >>> 0, sp);
        sp += 4;
      } else if (tag === 5) {
        const nn = svar();
        for (let j = 0; j < nn; j++) svar();
      } else if (tag === 6) {
        svar();
      } else if (tag === 7) {
        for (let j = 0; j < 16; j++) {
          const k = s1[((constKey >>> ((j & 3) * 8)) + c1 * 41 + j * 13) & 0xff];
          slice[sp + j] = (slice[sp + j] + k) & 0xff;
        }
        sp += 16;
      } else if (tag === 8) {
        const nn = svar();
        for (let j = 0; j < nn; j++) {
          svar();
          const v = slice.readUInt32LE(sp);
          const k = (constKey + s1[(c1 * 29 + j * 7) & 0xff] * 257 + c1 * 7919 + (j + 1) * 101) >>> 0;
          slice.writeUInt32LE((v + k) >>> 0, sp);
          sp += 4;
        }
      } else if (tag === 9) {
        sp += 1;
        svar64();
      } else if (tag === 10) {
        svar();
        const pc = svar(), mc = svar();
        for (let j = 0; j < pc + mc; j++) svar();
      } else if (tag === 11) {
        for (let j = 0; j < 32; j++) {
          const k = s1[((constKey >>> ((j & 3) * 8)) + c1 * 67 + j * 23) & 0xff];
          slice[sp + j] = (slice[sp + j] + k) & 0xff;
        }
        sp += 32;
      } else {
        throw new Error(`PV40: unknown constant tag ${tag}`);
      }
    }
    const constAndTailStart = constStart;
    const constEnd = sp;

    const childStart = sp;
    const sizep = svar();
    for (let i = 0; i < sizep; i++) svar();
    const linedefined = svar();
    svar(); // strip debugname
    const childEnd = sp;
    // Skip remaining debug sections cleanly while validating exact alignment
    if (su8() !== 0) {
      const gap = su8();
      const lines = ((origSizecode - 1) >>> gap) + 1;
      for (let i = 0; i < origSizecode; i++) svar();
      sp += lines * 4;
    }
    if (su8() !== 0) {
      const nn = svar();
      for (let i = 0; i < nn; i++) { svar(); svar(); svar(); su8(); }
      const mm = svar();
      for (let i = 0; i < mm; i++) svar();
    }
    const upvalCount = svar();
    for (let i = 0; i < upvalCount; i++) { su8(); svar(); }
    if ((bytecodeid & 0x8) !== 0) svar64();
    if (sp !== tailLen) throw new Error(`PV40: proto ${p} desynced (${sp} != ${tailLen})`);

    // Assemble compact PV40 proto record (includes per-proto regInvMul & regAdd, zero debug info!)
    const hdrBytes = [maxstacksize, numparams, nups, isvararg, regInvMul, regAdd];
    writeVarint(hdrBytes, newSizecode);
    const tailBytes = [];
    writeVarint(tailBytes, linedefined);
    const childBuf = slice.subarray(childStart, childEnd);
    // Re-encode sizep + child indices without linedefined/debugname duplication
    const pRec = Buffer.concat([
      Buffer.from(hdrBytes),
      encodedCode,
      slice.subarray(constAndTailStart, constEnd),
      childBuf,
    ]);
    protoPlainSlices.push(pRec);
  }

  const mainIdx = varint();
  if (pos !== buf.length) throw new Error(`PV40: trailing bytecode bytes (${pos} != ${buf.length})`);

  // Seal masked 24-byte header + 16-byte ForgeSponge-256 128-bit MAC!
  const hdrPlain = Buffer.alloc(24);
  hdrPlain.writeUInt32LE((PV40_MAGIC ^ hdrMask) >>> 0, 0);
  hdrPlain[4] = (PV40_VERSION + (hdrMask & 0xff)) & 0xff;
  hdrPlain[5] = (typesVersion + ((hdrMask >>> 8) & 0xff)) & 0xff;
  hdrPlain.writeUInt16LE(0, 6);
  hdrPlain.writeUInt32LE((stringCount + hdrMask) >>> 0, 8);
  hdrPlain.writeUInt32LE((protoCount + lrot32(hdrMask, 7)) >>> 0, 12);
  hdrPlain.writeUInt32LE((mainIdx + lrot32(hdrMask, 13)) >>> 0, 16);
  hdrPlain.writeUInt32LE((typeMapBytes.length + lrot32(hdrMask, 19)) >>> 0, 20);
  const hdrMac = suite.spongeMac128(hdrKey, hdrNonce, Buffer.alloc(0), hdrPlain);
  const hdrMacU32 = hdrMac.readUInt32LE(0) >>> 0;

  const parts = [hdrPlain, hdrMac];

  // Build LAZY ON-DEMAND encrypted string vault blob (index table + WhiteBox-SPN payloads)
  const strChunks = [];
  const strIndex = Buffer.alloc(stringCount * 6); // u32 offset (masked), u16 length (masked) or u32+u32
  // Use u32 len + u8 seed8 per string for safe arbitrary-length strings!
  const strMetaBuf = Buffer.alloc(stringCount * 5);
  let strOff = 0;
  for (let i = 0; i < stringCount; i++) {
    const sb = strings[i];
    const seed8 = (strBaseSeed + i * 73 + s0[i & 0xff]) & 0xff;
    const enc = suite.wbSealBytes(sb, seed8);
    strMetaBuf.writeUInt32LE((enc.length + strLenMask + i * 131) >>> 0, i * 5);
    strMetaBuf[i * 5 + 4] = (seed8 + ((strBaseSeed >>> 8) & 0xff) + i * 17) & 0xff;
    strChunks.push(enc);
    strOff += enc.length;
  }
  const strBlob = Buffer.concat(strChunks);
  const strBlobLenBuf = Buffer.alloc(4);
  strBlobLenBuf.writeUInt32LE((strBlob.length ^ hdrMacU32) >>> 0, 0);
  parts.push(strBlobLenBuf, strMetaBuf, strBlob);

  // Seal each proto with FULL ForgeCipher-4 (Hill 4x4 + ForgeFeistel-128 + WhiteBox-SPN + Sponge-256 MAC)
  // chained across protos via ForgeSponge-256 hash!
  let chainState = ((chainSalt ^ hdrMacU32) >>> 0);
  for (let p = 0; p < protoCount; p++) {
    const pNonce = rng.randomBytes(16);
    const pKey = Buffer.from(protoMasterKey);
    // Mix rolling Sponge chainState + proto index into per-proto 256-bit key
    for (let w = 0; w < 8; w++) {
      const orig = pKey.readUInt32LE(w * 4);
      const mixed = (orig + lrot32(chainState, (w * 5 + p) & 31) + ((p + 1) * (w + 3) * 7919)) >>> 0;
      pKey.writeUInt32LE(mixed, w * 4);
    }
    const aad = Buffer.alloc(8);
    aad.writeUInt32LE(p >>> 0, 0);
    aad.writeUInt32LE(chainState >>> 0, 4);
    const sealed = suite.encryptBlob(protoPlainSlices[p], pKey, pNonce, aad);
    const pHdr = Buffer.alloc(20); // u32 sealedLen + 16B nonce
    pHdr.writeUInt32LE(sealed.length >>> 0, 0);
    pNonce.copy(pHdr, 4);
    parts.push(pHdr, sealed);
    // Advance chainState using ForgeSponge-256 over the 16-byte MAC tag!
    chainState = suite.spongeHashU32(sealed.subarray(0, 16), (chainState + chainSalt + p) >>> 0);
  }

  // Inverse wire->extended dMap (256 entries, masked additively with sbox0!)
  const dMapMask = 1 + rng.randomInt(0, 250);
  const dMapWire = new Uint8Array(256);
  dMapWire.fill(255);
  for (let op = 0; op < TOTAL_OPS_V4; op++) dMapWire[opToWire[op]] = op;
  const encDMap = Array.from(dMapWire, (v, i) => (v + dMapMask + i * 3) & 0xff);

  // Inverse bytePerm: logicalToPacked[logicalLane] = packedLane
  const logicalToPacked = [0, 0, 0, 0];
  for (let pk = 0; pk < 4; pk++) logicalToPacked[bytePerm[pk]] = pk;

  return {
    vault: Buffer.concat(parts),
    suite,
    meta: {
      version: PV40_VERSION,
      magic: 'PV40',
      gfPoly: '0x' + suite.poly.toString(16),
      feistelRounds: suite.rounds,
      stringCount,
      protoCount,
      chainedProtos: Math.max(0, protoCount - 1),
      mainIdx,
      totalInstructions,
      clonedOpcodeCount,
      superinstructionCount,
      pulseMicroOpCount,
      totalVirtualOps: TOTAL_OPS_V4,
      cloneSourceOps: CLONE_SOURCE_OPS_V4,
      dispatchHash,
      bytePerm,
      logicalToPacked,
      wordRot,
      wordInvMul,
      wordPcMul,
      wordPidMul,
      hdrKey,
      hdrNonce,
      hdrMask,
      strBaseSeed,
      strLenMask,
      protoMasterKey,
      chainSalt,
      constKeySeed,
      dispatchMask,
      opPosMul,
      opPidMul,
      pulseMul,
      encDMap,
      dMapMask,
    },
  };
}

/**
 * Replaces the flat dispatch chain AND eliminates the fixed `(ao*173+97)%509` hash
 * inside runtime/vm.lua, injecting:
 *   - 89 remapped canonical handlers
 *   - 28 polymorphic shadow opcode clones (90..117)
 *   - 6 real Superinstructions (118..123)
 *   - 2 Integrity-Pulse Micro-Opcodes (124..125)
 *   - 48 decoy trap leaves
 * = ~173-leaf balanced inline Binary Search Tree (BST)!
 */
function upgradeVmDispatchV4(vmSource, dispatchHash, pulseMul, rng) {
  const startMarker = 'if aJ==97 then ';
  const endMarker = "else c('B6:'..aJ)end";
  const sIdx = vmSource.indexOf(startMarker);
  const eIdx = vmSource.indexOf(endMarker, sIdx);
  if (sIdx < 0 || eIdx < 0) throw new Error('PV40: failed to locate dispatch chain');
  const chain = vmSource.slice(sIdx, eIdx);

  // Reverse table: old code (op*173+97)%509 -> canonical op (0..89)
  const oldCodeToOp = new Map();
  for (let op = 0; op < CANONICAL_OP_COUNT; op++) {
    oldCodeToOp.set((op * 173 + 97) % 509, op);
  }
  const newCode87 = dispatchHash.map(87);
  const newCode69 = dispatchHash.map(69);

  const branchRe = /(?:^if|(?<![A-Za-z0-9_])elseif) (aJ==\d+(?: or aJ==\d+)*) then/g;
  const matches = [...chain.matchAll(branchRe)];
  if (matches.length < 75) throw new Error(`PV40: unexpected dispatch branch count: ${matches.length}`);

  const leaves = [];
  const usedCodes = new Set();
  const bodyByCanonOp = new Map();

  for (let m = 0; m < matches.length; m++) {
    const cur = matches[m];
    const bodyStart = cur.index + cur[0].length;
    const bodyEnd = m + 1 < matches.length ? matches[m + 1].index : chain.length;
    // Remap hardcoded `387` (op 87) inside CALL/NAMECALL handler bodies to newCode87!
    const body = chain
      .slice(bodyStart, bodyEnd)
      .trim()
      .replace(/\bW==387\b/g, `W==${newCode87}`)
      .replace(/\baJ==387\b/g, `aJ==${newCode87}`);
    const oldCodes = [...cur[1].matchAll(/aJ==(\d+)/g)].map((x) => Number(x[1]));
    for (const oc of oldCodes) {
      const op = oldCodeToOp.get(oc);
      if (op === undefined) throw new Error(`PV40: unmapped old handler code ${oc}`);
      const nc = dispatchHash.map(op);
      if (usedCodes.has(nc)) throw new Error(`PV40: handler collision ${nc} for op ${op}`);
      usedCodes.add(nc);
      bodyByCanonOp.set(op, body);
      leaves.push({ code: nc, body, kind: 'canon' });
    }
  }

  // 28 polymorphic Shadow Opcode Clones (90..117) with live `_vpulse`-mixing prefixes
  const polyPrefix = (idx) => {
    const r1 = 3 + (rng.randomBytes(1)[0] % 240);
    const r2 = 5 + (rng.randomBytes(1)[0] % 240);
    const variant = (idx + rng.randomBytes(1)[0]) % 4;
    if (variant === 0) return `_vpulse=_lr(_bx(_vpulse,${r1}),${1 + (r2 % 15)}) `;
    if (variant === 1) return `_vpulse=(_vpulse+${r1}*aB+${r2})%4294967296 `;
    if (variant === 2) return `local _px=(${r1}+${r2})%251 if _px==252 then c('',0) end `;
    return `_vpulse=_bx(_vpulse,(${r1}+aB)%65536) `;
  };

  let cloneCount = 0;
  CLONE_SOURCE_OPS_V4.forEach((srcOp, idx) => {
    const cloneOp = CANONICAL_OP_COUNT + idx;
    const nc = dispatchHash.map(cloneOp);
    const origBody = bodyByCanonOp.get(srcOp);
    if (origBody === undefined) throw new Error(`PV40: missing handler for op ${srcOp}`);
    if (usedCodes.has(nc)) throw new Error(`PV40: clone collision ${nc}`);
    usedCodes.add(nc);
    leaves.push({ code: nc, body: polyPrefix(idx) + origBody, kind: 'clone' });
    cloneCount++;
  });

  // 6 Superinstructions (118..123)
  const superBodies = [
    [OP_SUPER_LOADN_RET, 'if am then am(aw,av,as,ar,at)end return aI.D'],
    [OP_SUPER_LOADK_RET, 'if am then am(aw,av,as,ar,at)end return aI.K'],
    [OP_SUPER_MOVE_RET, 'if am then am(aw,av,as,ar,at)end return aw[aI.B]'],
    [OP_SUPER_LOADNIL_PAIR, 'aw[aI.A]=nil aw[aI.B]=nil'],
    [OP_SUPER_MOVE_PAIR, 'aw[aI.A]=aw[aI.B]aw[aI.A+1]=aw[aI.C]'],
    [OP_SUPER_LOADB_LOADB, 'local _sc=aI.C aw[aI.A]=(_sc%2==1)aw[aI.B]=(_sc>=2)'],
  ];
  for (const [op, body] of superBodies) {
    const nc = dispatchHash.map(op);
    if (usedCodes.has(nc)) throw new Error(`PV40: superinstruction collision ${nc}`);
    usedCodes.add(nc);
    leaves.push({ code: nc, body, kind: 'super' });
  }

  // 2 Live Integrity-Pulse Micro-Opcodes (124..125)
  const pulseBodies = [
    [OP_VM_PULSE_ARX, '_vpulse=_lr(_bx(_vpulse,aI.D%65536),(aI.A%29)+1)'],
    [OP_VM_SBOX_TICK, `_vpulse=(_vpulse*${pulseMul}+aI.A*257+aI.B*17+aI.C)%4294967296`],
  ];
  for (const [op, body] of pulseBodies) {
    const nc = dispatchHash.map(op);
    if (usedCodes.has(nc)) throw new Error(`PV40: pulse collision ${nc}`);
    usedCodes.add(nc);
    leaves.push({ code: nc, body, kind: 'pulse' });
  }

  // 48 Decoy Trap Leaves using unused codes in 0..(hashMod-1)
  const freeCodes = [];
  for (let c = 0; c < dispatchHash.hashMod; c++) {
    if (!usedCodes.has(c)) freeCodes.push(c);
  }
  for (let k = freeCodes.length - 1; k > 0; k--) {
    const j = rng.randomInt(0, k);
    [freeCodes[k], freeCodes[j]] = [freeCodes[j], freeCodes[k]];
  }
  const decoyCount = Math.min(BST_DECOY_COUNT_V4, freeCodes.length);
  for (let d = 0; d < decoyCount; d++) {
    const dc = freeCodes[d];
    usedCodes.add(dc);
    const trap = 17 + (rng.randomBytes(2).readUInt16LE(0) % 4000);
    leaves.push({
      code: dc,
      body: `_vpulse=_bx(_vpulse,${trap}+aB) aw[0]=_vpulse c('',0)`,
      kind: 'decoy',
    });
  }

  leaves.sort((a, b) => a.code - b.code);

  // Use hi - lo <= 3 flat tails so darklua-wasm AST recursion stays shallow & crash-free!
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
  let patched = vmSource.slice(0, sIdx) + bstCode + vmSource.slice(eIdx + endMarker.length);

  // Replace the legacy (ao*173+97)%509 & hardcoded 327 (COVERAGE) completely!
  patched = patched
    .replace('(ao*173+97)%509local ', `(ao*${dispatchHash.hashMul}+${dispatchHash.hashAdd})%${dispatchHash.hashMod} local `)
    .replace('(ao*173+97)%509', `(ao*${dispatchHash.hashMul}+${dispatchHash.hashAdd})%${dispatchHash.hashMod}`)
    .replace('if(ab.opcode~=327)then continue end', `local _covOp=if Z._pvm then _bx(ab.opcode,Z._pvm[1],(aa*Z._pvm[2]+Z._pvm[3])%65536) else ab.opcode if(_covOp~=${newCode69})then continue end`);

  return {
    source: patched,
    leafCount: leaves.length,
    canonCount: leaves.length - cloneCount - superBodies.length - pulseBodies.length - decoyCount,
    cloneCount,
    superCount: superBodies.length,
    pulseCount: pulseBodies.length,
    decoyCount,
  };
}

/**
 * Builds the full ForgeVM 4.0 (PV40) runtime Luau source using `dispatchHash` and `fcVar`
 * (the embedded ForgeCipher-4 runtime instance!).
 */
function buildPv40VmRuntime(rawVmSource, meta, rng, fcVar = '_fc4') {
  const canonModes = loadCanonicalOpmodes();
  let src = rawVmSource.trimEnd();

  // 1) Extend opmode table N from 90 to 126 entries (90 canon + 28 clones + 6 super + 2 pulse)
  const extraTuples = [
    ...CLONE_SOURCE_OPS_V4.map((op) => canonModes[op]),
    ...EXTRA_OPMODES,
  ].map((m) => `{${m.mode},${m.kmode},${m.usesAux}}`).join(',');
  src = src.replace('}local O=-1', `,${extraTuples}}local O=-1`);

  // 2) Propagate allowProxyErrors cleanly
  src = src.replace(
    'if K(aB)==false then if ag.allowProxyErrors then c(aB)else aB=a(aB)end end',
    'if ag.allowProxyErrors then c(aB,0) end if K(aB)==false then aB=a(aB)end'
  );

  // 3) Replace flat dispatch + eliminate 173/97/509 -> ~173-leaf randomized-hash BST!
  const bst = upgradeVmDispatchV4(src, meta.dispatchHash, meta.pulseMul, rng);
  src = bst.source;

  // 4) Strip ALL static VM fingerprint strings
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

  // 5) Helpers + remove yieldable `if q10 then q10() end`
  src = src.replace(
    'local I=bit32.extract ',
    'local I=bit32.extract local _bx=bit32.bxor local _lr=bit32.lrotate local _rr=bit32.rrotate local _bc=buffer.create local _bw8=buffer.writeu8 local _bw32=buffer.writeu32 local _bf=buffer.fill local _brf=buffer.readf64 local _brf3=buffer.readf32 local _M32=4294967296 '
  );
  src = src.replace('if q10 then q10() end', '');

  // Precompute lane shifts for inverse bytePerm (logicalLane 0..3 -> packed bit shift)
  const sh0 = meta.logicalToPacked[0] * 8;
  const sh1 = meta.logicalToPacked[1] * 8;
  const sh2 = meta.logicalToPacked[2] * 8;
  const sh3 = meta.logicalToPacked[3] * 8;
  const { hashMul, hashAdd, hashMod } = meta.dispatchHash;

  // 6) PV40 Deserializer: ForgeCipher-4 + Lazy On-Demand String Vault (48-slot LRU) +
  //    Lazy On-Demand Proto Materializer + Custom Permuted-Word Virtual ISA + Affine Operands!
  const pv40Snippet = `
if U and U._pv and a(ad)=='string' and x(w(ad))>=44 then
  local _pv=U._pv
  local _fc=_pv[1]
  local _dmw,_hkey,_hnon,_hm,_sbs,_slm,_pmk,_cs,_cks,_dm,_pm,_ps=_pv[2],_pv[3],_pv[4],_pv[5],_pv[6],_pv[7],_pv[8],_pv[9],_pv[10],_pv[11],_pv[12],_pv[13]
  local _s0,_s1=_fc.s0,_fc.s1
  local _vb=w(ad) local _vlen=x(_vb)
  local _hp=A(_vb,0,24) local _ht=A(_vb,24,16)
  -- Authenticate header using ForgeCipher-4 Sponge-256 128-bit MAC!
  local _hb=_bc(40)
  buffer.copy(_hb,0,_vb,0,40)
  -- Verify via dedicated ForgeSponge-256 tag check exported on _pv[14]
  if not _pv[14](_hkey,_hnon,_hp,_ht) then c('',0) end
  local _mg=_bx(z(_vb,0),_hm)
  local _vr=(y(_vb,4)-_hm)%256
  if _mg~=${PV40_MAGIC} or _vr~=${PV40_VERSION} then c('',0) end
  local _tv=(y(_vb,5)-G(_hm,8))%256
  local _sc=(z(_vb,8)-_hm)%_M32
  local _pc=(z(_vb,12)-_lr(_hm,7))%_M32
  local _mi=(z(_vb,16)-_lr(_hm,13))%_M32
  local _hm32=z(_vb,24)
  local _sblen=_bx(z(_vb,40),_hm32)
  local _vp=44
  local _metaSz=_sc*5
  if _vp+_metaSz+_sblen>_vlen then c('',0) end
  -- Lazy On-Demand Encrypted String Vault (NO bulk plaintext string table in RAM!)
  local _sOff=o(_sc) local _sLen=o(_sc) local _sSd=o(_sc)
  local _accOff=0 local _sbHi=G(_sbs,8)%256
  for ii=1,_sc do
    local mo=_vp+(ii-1)*5
    local ln=(z(_vb,mo)-_slm-(ii-1)*131)%_M32
    local sd=(y(_vb,mo+4)-_sbHi-(ii-1)*17)%256
    _sOff[ii]=_accOff _sLen[ii]=ln _sSd[ii]=sd _accOff+=ln
  end
  if _accOff~=_sblen then c('',0) end
  local _strEnc=_bc(_sblen)
  if _sblen>0 then buffer.copy(_strEnc,0,_vb,_vp+_metaSz,_sblen) end
  _vp+=_metaSz+_sblen
  -- Bounded 48-slot LRU cache so decrypted strings do not all persist in memory at once
  local _lruV,_lruK,_lruPtr={},{},0
  local function _getStr(idx)
    if idx<1 or idx>_sc then return '' end
    local hit=_lruV[idx]
    if hit~=nil then return hit end
    local ln=_sLen[idx]
    if ln==0 then return '' end
    local raw=A(_strEnc,_sOff[idx],ln)
    local dec=_fc.wb(raw,_sSd[idx])
    _lruPtr=(_lruPtr%48)+1
    local ev=_lruK[_lruPtr]
    if ev~=nil then _lruV[ev]=nil end
    _lruK[_lruPtr]=idx _lruV[idx]=dec
    return dec
  end
  local _pl=o(_pc)
  local _csState=_bx(_cs,_hm32)
  local _pmkb=w(_pmk)
  local _tb32=_bc(32)
  local function _matProto(pr)
    if pr._ld then return pr end
    local _pid=pr.bytecodeid
    local _pkb=_bc(32)
    for ww=0,7 do
      local ov=z(_pmkb,ww*4)
      _bw32(_pkb,ww*4,(ov+_lr(pr._ck,(ww*5+_pid)%32)+(_pid+1)*(ww+3)*7919)%_M32)
    end
    local _aadb=_bc(8) _bw32(_aadb,0,_pid) _bw32(_aadb,4,pr._ck)
    local _pStr=_fc.dec(pr._eb,buffer.tostring(_pkb),pr._nn,buffer.tostring(_aadb))
    _bf(_pkb,0,0,32) _bf(_aadb,0,0,8)
    pr._eb=nil pr._nn=nil pr._ck=0
    local _pb=w(_pStr) local _plen=x(_pb) local _pp=0
    local function _r8() local v=y(_pb,_pp) _pp+=1 return v end
    local function _r32() local v=z(_pb,_pp) _pp+=4 return v end
    local function _rvi() local v=0 for ss=0,4 do local bb=_r8() v=D(v,H(E(bb,0x7f),ss*7)) if not F(bb,0x80) then break end end return v end
    local function _rvi64() local tt={} for ss=1,10 do local bb=_r8() tt[ss]=E(bb,0x7f) if bb<0x80 then break end end local hi,lo=0,0 for ss=#tt,1,-1 do local ak=lo*128+tt[ss] lo=ak%0x100000000 hi=hi*128+i(ak/0x100000000) end return hi,lo end
    local _ms=_r8() local _np=_r8() local _nu=_r8() local _iv=_r8()~=0
    local _rim=_r8() local _radd=_r8()
    local _szc=_rvi() local _cd=o(_szc) local _dc=o(_szc)
    local _psalt=((_pid+1)*_ps)%65536
    local _axn=false
    for ii=1,_szc do
      local _pcK=(ii*${meta.wordPcMul}+(_pid+1)*${meta.wordPidMul})%_M32
      if _axn then _axn=false continue end
      -- Decode custom permuted/rotated/modular-multiplied Virtual ISA word!
      local _encW=_r32()
      local _unm=(((_encW-_pcK)%_M32)*${meta.wordInvMul})%_M32
      local _unr=_rr(_unm,${meta.wordRot})
      local _b0=E(G(_unr,${sh0}),255)
      local _b1=E(G(_unr,${sh1}),255)
      local _b2=E(G(_unr,${sh2}),255)
      local _b3=E(G(_unr,${sh3}),255)
      local _wo=_dmw[_b0+1]
      if _wo==nil or _wo>=${TOTAL_OPS_V4} then c('',0) end
      local _md=N[_wo+1]
      local _ar,_as,_at=_md[1],_md[2],_md[3]
      local _rc=(_wo*${hashMul}+${hashAdd})%${hashMod}
      local _mc=_bx(_rc,_dm,(ii*_pm+_psalt)%65536)
      local _au={opcode=_mc,opname=0,opmode=_ar,kmode=_as,usesAux=_at}
      _cd[ii]=_au _dc[ii]=_mc
      -- Invert per-proto Affine operand scrambling
      if _ar==1 then _au.A=((_b1-_radd)*_rim)%256
      elseif _ar==2 then _au.A=((_b1-_radd)*_rim)%256 _au.B=((_b2-_radd)*_rim)%256
      elseif _ar==3 then _au.A=((_b1-_radd)*_rim)%256 _au.B=((_b2-_radd)*_rim)%256 _au.C=((_b3-_radd)*_rim)%256
      elseif _ar==4 then _au.A=((_b1-_radd)*_rim)%256 local vv=_b2+_b3*256 _au.D=if vv<0x8000 then vv else vv-0x10000
      elseif _ar==5 then local vv=_b1+_b2*256+_b3*65536 _au.E=if vv<0x800000 then vv else vv-0x1000000 end
      if _at then
        local _auxK=((ii+1)*${meta.wordPcMul}+(_pid+1)*${meta.wordPidMul})%_M32
        local vv=(_r32()-_auxK)%_M32
        _au.aux=vv _cd[ii+1]={value=vv,opname=0} _dc[ii+1]=0 _axn=true
      end
    end
    local _ckey=(_cks+(_pid+1)*265443)%_M32
    local _szk=_rvi() local _kt=o(_szk)
    for cc=1,_szk do
      local _tg=_r8() local _kv
      if _tg==0 then _kv=nil
      elseif _tg==1 then _kv=((_r8()-_s0[(_ckey+cc*37)%256+1])%256)~=0
      elseif _tg==2 then
        for jj=0,7 do _bw8(_tb32,jj,(_r8()-_s0[(G(_ckey,(jj%4)*8)+cc*53+jj*19)%256+1])%256) end
        _kv=_brf(_tb32,0)
      elseif _tg==3 then _kv=_getStr(_rvi())
      elseif _tg==4 then _kv=(_r32()-(_ckey+_s0[(cc*41)%256+1]*65537+cc*17881))%_M32
      elseif _tg==5 then local nn=_rvi() _kv=o(nn) for jj=1,nn do _kv[jj]=_rvi() end
      elseif _tg==6 then _kv=_rvi()
      elseif _tg==7 then
        for jj=0,15 do _bw8(_tb32,jj,(_r8()-_s1[(G(_ckey,(jj%4)*8)+cc*41+jj*13)%256+1])%256) end
        local f1,f2,f3,f4=_brf3(_tb32,0),_brf3(_tb32,4),_brf3(_tb32,8),_brf3(_tb32,12)
        _kv=if U.vectorSize==4 then U.vectorCtor(f1,f2,f3,f4) else U.vectorCtor(f1,f2,f3)
      elseif _tg==8 then
        local nn=_rvi() _kv=o(nn*2+1) _kv[1]=-1
        for jj=1,nn do local kk=_rvi() local vv=(_r32()-(_ckey+_s1[(cc*29+(jj-1)*7)%256+1]*257+cc*7919+jj*101))%_M32 _kv[jj*2]=kk _kv[jj*2+1]=if vv<0x80000000 then vv else vv-0x100000000 end
      elseif _tg==9 then local neg=_r8()~=0 local hi,lo=_rvi64() _kv=k((neg and '-' or '')..h('%08x%08x',hi,lo),16)
      elseif _tg==10 then local nm=_kt[_rvi()+1] local pcnt=_rvi() local mcnt=_rvi() local mm=o(pcnt+mcnt) for jj=1,pcnt+mcnt do mm[jj]=_kt[_rvi()+1] end _kv={name=nm,propertyCount=pcnt,members=mm}
      elseif _tg==11 then
        for jj=0,31 do _bw8(_tb32,jj,(_r8()-_s1[(G(_ckey,(jj%4)*8)+cc*67+jj*23)%256+1])%256) end
        local d1,d2,d3,d4=_brf(_tb32,0),_brf(_tb32,8),_brf(_tb32,16),_brf(_tb32,24)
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
    local _ldef=_rvi()
    _bf(_pb,0,0,_plen)
    local _opsum=0 for ii=1,_szc do _opsum=(_opsum*97+(_dc[ii] or 0))%_M32 end
    pr.maxstacksize=_ms pr.numparams=_np pr.nups=_nu pr.isvararg=_iv
    pr.linedefined=_ldef pr.debugname='' pr.sizecode=_szc pr.code=_cd pr.debugcode=_dc
    pr.sizek=_szk pr.k=_kt pr.sizep=_szp pr.protos=_prs pr.lineinfoenabled=false
    pr.instructionlineinfo=nil pr.opsum=_opsum pr._pvm={_dm,_pm,_psalt} pr._ld=true
    return pr
  end
  for pp=0,_pc-1 do
    if _vp+20>_vlen then c('',0) end
    local _bl=z(_vb,_vp)
    local _nn=A(_vb,_vp+4,16)
    _vp+=20
    if _vp+_bl>_vlen then c('',0) end
    local _eb=A(_vb,_vp,_bl)
    local _tag16=A(_vb,_vp,16)
    _vp+=_bl
    _pl[pp+1]={_ld=false,_eb=_eb,_nn=_nn,_ck=_csState,bytecodeid=pp,_mat=_matProto}
    _csState=_fc.hu32(_tag16,(_csState+_cs+pp)%_M32)
  end
  if _vp~=_vlen then c('',0) end
  local _mp=_pl[_mi+1]
  if not _mp then c('',0) end
  _matProto(_mp)
  for zi=1,14 do _pv[zi]=0 end
  return{stringList={},protoList=_pl,mainProto=_mp,typesVersion=_tv,_isPv=true,_dm=_dm,_pm=_pm,_ps=_ps}
end `;

  src = src.replace(
    'if U==nil then U=Q()else R(U)end local V=if a(ad)==',
    `if U==nil then U=Q()else R(U)end ${pv40Snippet} local V=if a(ad)==`
  );

  // Inside luau_load `ad(ae,af,ag)`: initialize live `_vpulse` + lazy proto materialization
  src = src.replace(
    'local function aq(ar,as,at)if q1[as]==nil then',
    'local _pvOn=ae._isPv==true local _pvDm=ae._dm or 0 local _pvPm=ae._pm or 0 local _pvPs=ae._ps or 0 local _vpulse=0x51a7c39d local function aq(ar,as,at)if as._ld==false and as._mat then as._mat(as) end if q1[as]==nil then'
  );
  src = src.replace(
    'local aK=ah[ax[aI.D+1] ]local aL=aK.nups',
    'local aK=ah[ax[aI.D+1] ]if aK._ld==false and aK._mat then aK._mat(aK) end local aL=aK.nups'
  );
  src = src.replace(
    'local aL=ah[aI.K+1]local aM=aL.nups',
    'local aL=ah[aI.K+1]if aL._ld==false and aL._mat then aL._mat(aL) end local aM=aL.nups'
  );

  // PC-entangled opcode unmasking in main dispatch loop + BREAK + NAMECALL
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

  // Wipe settings._pv immediately after deserialization
  src = src.replace(
    "if a(ae)~='table'then ae=ac(ae,ag)end",
    "if a(ae)~='table'then ae=ac(ae,ag)end if ag._pv then ag._pv=nil end"
  );

  return {
    ...bst,
    source: src,
  };
}

/**
 * Emits Luau code building `_pv` settings array with:
 *   - Shared `fcVar` (ForgeCipher-4 runtime)
 *   - Additively-masked wire dMap (self-zeroing!)
 *   - Residue-lane encoded 256-bit `hdrKey`, `protoMasterKey`, and 128-bit `hdrNonce`
 *   - MBA-encoded & AT-entangled u32 vault keys
 *   - Constant-time ForgeSponge-256 header MAC verifier closure
 */
function emitPv40SettingsConfig(meta, suite, shardVault, rng, options = {}) {
  const { accVar = null, expectedAcc = 0, targetVar = '_pv4Cfg', fcVar = '_fc4' } = options;
  const ops = { bxor: 'bit32.bxor', band: 'bit32.band', bor: 'bit32.bor', lrot: 'bit32.lrotate' };
  const entangle = (val) => {
    if (!accVar) return opaqueMbaU32(val, rng, ops);
    const masked = (val ^ (expectedAcc >>> 0)) >>> 0;
    return `bit32.bxor(${opaqueMbaU32(masked, rng, ops)},${accVar})`;
  };
  // Entangle hdrKey & protoMasterKey bytes with expectedAcc if accVar is present!
  const maskKeyWithAcc = (buf) => {
    if (!accVar) return shardVault.encodeResidueLanes(buf, true);
    const out = Buffer.from(buf);
    for (let i = 0; i < out.length; i += 4) {
      const w = out.readUInt32LE(i);
      out.writeUInt32LE((w ^ lrot32(expectedAcc >>> 0, (i * 3) & 31)) >>> 0, i);
    }
    const encExpr = shardVault.encodeResidueLanes(out, true);
    return `(function() local _rb=buffer.fromstring(${encExpr}) for _i=0,${out.length - 4},4 do buffer.writeu32(_rb,_i,bit32.bxor(buffer.readu32(_rb,_i),bit32.lrotate(${accVar},(_i*3)%32))) end local _s=buffer.tostring(_rb) buffer.fill(_rb,0,0,${out.length}) return _s end)()`;
  };

  // Emit inline header Sponge-256 MAC verifier matching suite.spongeMac128
  const siv = suite.spongeIv.join(',');
  const sm = suite.spongeMuls.join(',');
  const sr = suite.spongeRots.join(',');
  const macVerifyFn = `(function(hk,hn,hp,ht)
    local _bx,_lr,_rs,_r32,_r8=bit32.bxor,bit32.lrotate,bit32.rshift,buffer.readu32,buffer.readu8
    local _s0,_s1=${fcVar}.s0,${fcVar}.s1
    local _sm,_sr={${sm}},{${sr}}
    local function _sp(st,nr) for r=0,nr-1 do for l=1,4 do local a,b=st[l],st[l+4] a=((a+b)%4294967296*_sm[l])%4294967296 local lo=_s0[a%256+1] local hi=_s1[_rs(b,24)+1] b=_lr(_bx(b,a,hi*256+lo),_sr[l]) a=(a+_lr(b,(r*5+(l-1)*3+1)%32))%4294967296 st[l]=a st[l+4]=b end local t0=st[1] st[1]=st[2] st[2]=st[3] st[3]=st[4] st[4]=t0 local t4=st[8] st[8]=st[7] st[7]=st[6] st[6]=st[5] st[5]=t4 end end
    local kb,nb,pb,tb=buffer.fromstring(hk),buffer.fromstring(hn),buffer.fromstring(hp),buffer.fromstring(ht)
    local st={${siv}}
    for i=0,7 do st[i+1]=_bx(st[i+1],_r32(kb,i*4)) end
    st[1]=(st[1]+0x4d414334)%4294967296 _sp(st,6)
    for i=0,3 do st[i+1]=_bx(st[i+1],_r32(nb,i*4)) end
    _sp(st,6)
    for i=0,16,8 do st[1]=_bx(st[1],_r32(pb,i)) st[2]=(st[2]+_r32(pb,i+4))%4294967296 _sp(st,4) end
    st[3]=_bx(st[3],24) _sp(st,6)
    local t0,t1=st[1],st[2] _sp(st,4)
    local df=bit32.bor(_bx(t0,_r32(tb,0)),_bx(t1,_r32(tb,4)),_bx(st[3],_r32(tb,8)),_bx(st[4],_r32(tb,12)))
    buffer.fill(kb,0,0,32)
    return df==0
  end)`;

  return (
    `local ${targetVar}=(function() ` +
    `local _dm0=${opaqueMbaU32(meta.dMapMask, rng, ops)} ` +
    `local _rd={${meta.encDMap.join(',')}} local _dw=table.create(256) ` +
    `for _k=1,256 do _dw[_k]=(_rd[_k]-_dm0-(_k-1)*3)%256 _rd[_k]=0 end ` +
    `return {${fcVar},_dw,` +
    `${maskKeyWithAcc(meta.hdrKey)},` +
    `${shardVault.encodeResidueLanes(meta.hdrNonce, true)},` +
    `${entangle(meta.hdrMask)},` +
    `${entangle(meta.strBaseSeed)},` +
    `${opaqueMbaU32(meta.strLenMask, rng, ops)},` +
    `${maskKeyWithAcc(meta.protoMasterKey)},` +
    `${entangle(meta.chainSalt)},` +
    `${entangle(meta.constKeySeed)},` +
    `${entangle(meta.dispatchMask)},` +
    `${opaqueMbaU32(meta.opPosMul, rng, ops)},` +
    `${opaqueMbaU32(meta.opPidMul, rng, ops)},` +
    `${macVerifyFn}} end)()`
  );
}

module.exports = {
  PV40_VERSION,
  PV40_MAGIC,
  HASH_PRIMES,
  CLONE_SOURCE_OPS_V4,
  EXTRA_OPMODES,
  TOTAL_OPS_V4,
  BST_DECOY_COUNT_V4,
  OP_SUPER_LOADN_RET,
  OP_SUPER_LOADK_RET,
  OP_SUPER_MOVE_RET,
  OP_SUPER_LOADNIL_PAIR,
  OP_SUPER_MOVE_PAIR,
  OP_SUPER_LOADB_LOADB,
  OP_VM_PULSE_ARX,
  OP_VM_SBOX_TICK,
  rewriteProtoInstructions,
  sealBytecodeVaultV4,
  upgradeVmDispatchV4,
  buildPv40VmRuntime,
  emitPv40SettingsConfig,
};
