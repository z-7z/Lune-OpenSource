'use strict';

// ForgeFuscator v6.0-beta — Structural Emitter & Scrubber
//
// Upgrades over v5.0:
//   1. TRIPLE-BST Split-Array (SoA) live micro-VM (`modeA -> modeB -> modeC`) with
//      3-way array-role permutation (`E[U]` -> `n[U]` -> `e[U]`), TWO in-place
//      self-modifying opcode-unmasking instructions, and per-build randomized
//      register/opcode variable names (ZERO static `local jI=` / `return r[E[U]]` signatures!).
//   2. Per-build randomized auxiliary table slot names (ZERO static `j.pv`/`j.Hv`/`j.uv`!).
//   3. Rolling Keyed CFF State Machine (`o._st`): every real step computes `nextSid`
//      dynamically via `bxor(band(o._st, 255), maskedNext)` AFTER rolling `o._st`
//      with per-step odd modular math AND mixing the live Triple-BST SoA salt —
//      defeating static CFG reconstruction & forcing decoy-state jumps on tamper!
//   4. Zero large raw numeric arrays (`>= 12`), zero `\NNN`/`\xHH` escapes (`0` backslashes),
//      zero classic LCG constants (`1013904223`, `1664525`, `214013`, `2531011`, `43395`),
//      zero linear `local a,b,c=bit32.bxor,...` preamble.

const crypto = require('node:crypto');
const { RIGHTS_WATERMARK_V50 } = require('./guard-scatter');

function defaultRng() {
  return {
    randomBytes: (n) => crypto.randomBytes(n),
    randomInt: (a, b) => (b === undefined ? crypto.randomInt(a) : crypto.randomInt(a, b + 1)),
  };
}

function shuffleInPlace(arr, rng) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = rng.randomInt(0, i);
    const t = arr[i]; arr[i] = arr[j]; arr[j] = t;
  }
  return arr;
}

const LUA_KEYWORDS = new Set([
  'and', 'break', 'do', 'else', 'elseif', 'end', 'false', 'for', 'function',
  'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then',
  'true', 'until', 'while',
]);

// Generate short 2-char method identifiers unique per build
function createMethodNameGen(rng) {
  const leads = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_';
  const tails = 'v3V2I7k9w5q4z8x6y1m0'.split('');
  shuffleInPlace(tails, rng);
  const s1 = tails[0], s2 = tails[1], s3 = tails[2];
  const pool = [];
  for (let i = 0; i < leads.length; i++) {
    const a = leads[i];
    for (const suf of [s1, s2, s3]) {
      const m = a + suf;
      if (!LUA_KEYWORDS.has(m)) pool.push(m);
    }
  }
  for (let i = 0; i < leads.length; i++) {
    const a = leads[i];
    if (a !== 'j') pool.push(a);
  }
  shuffleInPlace(pool, rng);
  let idx = 0;
  const used = new Set(['j', 'o', '_fn', '_st', 'pv', 'Hv', 'uv']);
  return () => {
    while (idx < pool.length) {
      const cand = pool[idx++];
      if (!used.has(cand)) { used.add(cand); return cand; }
    }
    for (;;) {
      const cand = leads[rng.randomInt(0, leads.length - 1)] +
        leads[rng.randomInt(0, leads.length - 1)] +
        String(rng.randomInt(0, 9));
      if (!used.has(cand) && !LUA_KEYWORDS.has(cand)) { used.add(cand); return cand; }
    }
  };
}

// Allocate unique non-sequential integer slots in [1..220] for stdlib refs & dispatchers
function allocateStdlibSlots(rng) {
  const entries = [
    ['w8', 'buffer.writeu8'],
    ['r8', 'buffer.readu8'],
    ['w16', 'buffer.writeu16'],
    ['r16', 'buffer.readu16'],
    ['w32', 'buffer.writeu32'],
    ['r32', 'buffer.readu32'],
    ['ri32', 'buffer.readi32'],
    ['wi32', 'buffer.writei32'],
    ['wi8', 'buffer.writei8'],
    ['wi16', 'buffer.writei16'],
    ['bc', 'buffer.create'],
    ['bf', 'buffer.fromstring'],
    ['bts', 'buffer.tostring'],
    ['bl', 'buffer.len'],
    ['bcp', 'buffer.copy'],
    ['bfl', 'buffer.fill'],
    ['brs', 'buffer.readstring'],
    ['bws', 'buffer.writestring'],
    ['bx', 'bit32.bxor'],
    ['ba', 'bit32.band'],
    ['bo', 'bit32.bor'],
    ['ls', 'bit32.lshift'],
    ['rs', 'bit32.rshift'],
    ['lr', 'bit32.lrotate'],
    ['rr', 'bit32.rrotate'],
    ['ex', 'bit32.extract'],
    ['tc', 'table.create'],
    ['tcc', 'table.concat'],
    ['tp', 'table.pack'],
    ['tu', 'table.unpack'],
    ['tm', 'table.move'],
    ['tcl', 'table.clear'],
    ['sb', 'string.byte'],
    ['sc', 'string.char'],
    ['ss', 'string.sub'],
    ['sf', 'string.format'],
    ['su', 'string.unpack'],
    ['sg', 'string.gsub'],
    ['pc', 'pcall'],
    ['rg', 'rawget'],
    ['ty', 'type'],
    ['to', 'typeof'],
    ['as', 'assert'],
    ['er', 'error'],
    ['sl', 'select'],
    ['nx', 'next'],
    ['tn', 'tonumber'],
    ['fl', 'math.floor'],
  ];
  const nums = [];
  for (let i = 1; i <= 210; i++) nums.push(i);
  shuffleInPlace(nums, rng);
  const slot = {};
  const tableItems = [];
  for (let i = 0; i < entries.length; i++) {
    const [alias, expr] = entries[i];
    const k = nums[i];
    slot[alias] = k;
    tableItems.push({ key: `[${k}]`, val: expr, kind: 'std' });
  }
  const extraNums = nums.slice(entries.length);
  return { slot, tableItems, extraNums };
}

// Decode a Lua quoted string literal (between quotes) accurately to raw byte Buffer
function decodeLuaQuotedBytes(src, start, end) {
  const bytes = [];
  let i = start + 1;
  const lim = end - 1;
  while (i < lim) {
    const ch = src.charCodeAt(i);
    if (ch === 92 /* '\\' */ && i + 1 < lim) {
      i++;
      const n = src[i];
      if (n >= '0' && n <= '9') {
        let num = n;
        if (i + 1 < lim && src[i + 1] >= '0' && src[i + 1] <= '9') {
          num += src[++i];
          if (i + 1 < lim && src[i + 1] >= '0' && src[i + 1] <= '9') num += src[++i];
        }
        bytes.push(parseInt(num, 10) & 0xff);
        i++;
      } else if (n === 'x' && i + 2 < lim) {
        bytes.push(parseInt(src.slice(i + 1, i + 3), 16) & 0xff);
        i += 3;
      } else if (n === 'z') {
        i++;
        while (i < lim && /\s/.test(src[i])) i++;
      } else {
        const map = { a: 7, b: 8, f: 12, n: 10, r: 13, t: 9, v: 11, '\\': 92, '"': 34, "'": 39, '\n': 10 };
        bytes.push(map[n] !== undefined ? map[n] : src.charCodeAt(i) & 0xff);
        i++;
      }
    } else {
      bytes.push(ch & 0xff);
      i++;
    }
  }
  return Buffer.from(bytes);
}

// Lexer-accurate scrubber:
//   1. Extracts EVERY quoted string containing decimal/hex/unicode escapes or non-printable bytes
//   2. Extracts EVERY pure unsigned integer literal array `{n1,n2,...,nk}` with k >= minArrayLen
//   3. Replaces classic LCG constants outside strings with opaque expressions
function scrubSourceArtifacts(src, opts = {}) {
  const strGetter = opts.strGetter;
  const arrGetter = opts.arrGetter;
  const minArrayLen = opts.minArrayLen ?? 12;
  const constReplacements = opts.constReplacements || {};
  const skipStrIf = opts.skipStrIf || null;

  const extractedStrings = [];
  const strDedup = new Map();
  const extractedArrays = [];
  const pieces = [];
  let cursor = 0;
  let lcgReplaced = 0;
  let i = 0;
  const n = src.length;

  const isIdentChar = (c) => (
    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_'
  );

  while (i < n) {
    const c = src[i];

    // Comments
    if (c === '-' && src[i + 1] === '-') {
      if (src[i + 2] === '[') {
        let k = i + 3;
        while (k < n && src[k] === '=') k++;
        if (src[k] === '[') {
          const close = ']' + '='.repeat(k - i - 3) + ']';
          const end = src.indexOf(close, k + 1);
          i = end >= 0 ? end + close.length : n;
          continue;
        }
      }
      const nl = src.indexOf('\n', i + 2);
      i = nl >= 0 ? nl + 1 : n;
      continue;
    }

    // Long-bracket strings
    if (c === '[' && (src[i + 1] === '[' || src[i + 1] === '=')) {
      let k = i + 1;
      while (k < n && src[k] === '=') k++;
      if (src[k] === '[') {
        const close = ']' + '='.repeat(k - i - 1) + ']';
        const end = src.indexOf(close, k + 1);
        i = end >= 0 ? end + close.length : n;
        continue;
      }
    }

    // Quoted strings containing any escape backslash or non-printable byte
    if (c === '"' || c === "'") {
      const start = i;
      let j = i + 1;
      let hasBinaryEsc = false;
      while (j < n && src[j] !== c) {
        const cc = src.charCodeAt(j);
        if (cc === 92 /* '\\' */) {
          const nxt = src[j + 1] || '';
          if ((nxt >= '0' && nxt <= '9') || nxt === 'x' || nxt === 'u' || opts.scrubAllBackslashes) {
            hasBinaryEsc = true;
          }
          j += 2;
          continue;
        }
        if (cc < 32 || cc >= 127) hasBinaryEsc = true;
        j++;
      }
      const end = j < n ? j + 1 : n;
      if (strGetter && hasBinaryEsc && !(skipStrIf && skipStrIf(start, end))) {
        const prevCh = start > 0 ? src[start - 1] : '';
        const rawBuf = decodeLuaQuotedBytes(src, start, end);
        const key = rawBuf.toString('latin1');
        let id = strDedup.get(key);
        if (id === undefined) {
          id = extractedStrings.length + 1;
          extractedStrings.push(rawBuf);
          strDedup.set(key, id);
        }
        const isCallSugar = /[A-Za-z0-9_)\]}]/.test(prevCh);
        pieces.push(src.slice(cursor, start));
        pieces.push(isCallSugar ? `(${strGetter}(${id}))` : `${strGetter}(${id})`);
        cursor = end;
      }
      i = end;
      continue;
    }

    // Pure unsigned integer array literal `{d1,d2,...,dk}` with k >= minArrayLen
    if (arrGetter && c === '{') {
      const start = i;
      let j = i + 1;
      const nums = [];
      let ok = true;
      let expectNum = true;
      while (j < n) {
        const ch = src[j];
        if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') { j++; continue; }
        if (ch === '}') {
          if (expectNum && nums.length === 0) ok = false;
          j++;
          break;
        }
        if (expectNum) {
          if (ch >= '0' && ch <= '9') {
            let k = j;
            if (ch === '0' && (src[k + 1] === 'x' || src[k + 1] === 'X')) {
              k += 2;
              while (k < n && /[0-9a-fA-F]/.test(src[k])) k++;
            } else {
              while (k < n && src[k] >= '0' && src[k] <= '9') k++;
            }
            if (src[k] === '.' || src[k] === 'e' || src[k] === 'E' || isIdentChar(src[k] || '')) {
              ok = false; break;
            }
            const val = Number(src.slice(j, k));
            if (!Number.isInteger(val) || val < 0 || val > 0xffffffff) { ok = false; break; }
            nums.push(val);
            j = k;
            expectNum = false;
          } else { ok = false; break; }
        } else {
          if (ch === ',' || ch === ';') { j++; expectNum = true; }
          else { ok = false; break; }
        }
      }
      if (ok && nums.length >= minArrayLen) {
        const prevCh = start > 0 ? src[start - 1] : '';
        const isCallSugar = /[A-Za-z0-9_)\]}]/.test(prevCh);
        const id = extractedArrays.length + 1;
        extractedArrays.push(nums);
        pieces.push(src.slice(cursor, start));
        pieces.push(isCallSugar ? `(${arrGetter}(${id}))` : `${arrGetter}(${id})`);
        cursor = j;
        i = j;
        continue;
      }
      i++;
      continue;
    }

    // Classic LCG constants outside strings/identifiers
    if (c >= '0' && c <= '9' && (i === 0 || (!isIdentChar(src[i - 1]) && src[i - 1] !== '.'))) {
      let k = i;
      while (k < n && src[k] >= '0' && src[k] <= '9') k++;
      if (src[k] !== '.' && !isIdentChar(src[k] || '')) {
        const tok = src.slice(i, k);
        if (Object.prototype.hasOwnProperty.call(constReplacements, tok)) {
          pieces.push(src.slice(cursor, i));
          pieces.push(constReplacements[tok]);
          cursor = k;
          lcgReplaced++;
          i = k;
          continue;
        }
      }
      i = k;
      continue;
    }

    i++;
  }

  pieces.push(src.slice(cursor));
  return {
    code: pieces.join(''),
    extractedStrings,
    extractedArrays,
    lcgReplaced,
  };
}

function packStringPool(bufs) {
  let total = 4;
  for (const b of bufs) total += 4 + b.length;
  const out = Buffer.alloc(total);
  out.writeUInt32LE(bufs.length >>> 0, 0);
  let off = 4;
  for (const b of bufs) {
    out.writeUInt32LE(b.length >>> 0, off);
    off += 4;
    b.copy(out, off);
    off += b.length;
  }
  return out;
}

function packArrayPool(arrays) {
  let total = 4;
  for (const a of arrays) {
    const isByte = a.every((v) => v <= 255);
    total += 3 + (isByte ? a.length : a.length * 4);
  }
  const out = Buffer.alloc(total);
  out.writeUInt32LE(arrays.length >>> 0, 0);
  let off = 4;
  for (const a of arrays) {
    const isByte = a.every((v) => v <= 255);
    out.writeUInt8(isByte ? 1 : 0, off);
    out.writeUInt16LE(a.length & 0xffff, off + 1);
    off += 3;
    if (isByte) {
      for (const v of a) out[off++] = v & 0xff;
    } else {
      for (const v of a) { out.writeUInt32LE(v >>> 0, off); off += 4; }
    }
  }
  return out;
}

function buildBalancedBst(varName, items, lo = 0, hi = items.length - 1) {
  if (lo > hi) return '';
  if (lo === hi) return items[lo].body;
  if (hi - lo === 1) {
    return `if ${varName}<=${items[lo].key} then ${items[lo].body} else ${items[hi].body} end`;
  }
  const mid = (lo + hi) >> 1;
  return `if ${varName}<=${items[mid].key} then ${buildBalancedBst(varName, items, lo, mid)} else ${buildBalancedBst(varName, items, mid + 1, hi)} end`;
}

// v5.2 LIVE ENTANGLED QUAD-BST Split-Array (SoA) Micro-VM!
// Four dispatch loops (`modeA -> modeB -> modeC -> modeD`) with 4-way array-role permutation:
//   - Dispatcher A reads opcodes from `E[pc]` (34-leaf BST) + self-mod #1 (unmasks op in `E`)
//   - Dispatcher B reads opcodes from `n[pc]` (28-leaf BST) + self-mod #2 (unmasks op in `e`)
//   - Dispatcher C reads opcodes from `e[pc]` (24-leaf BST) + self-mod #3 (unmasks op in `o`)
//   - Dispatcher D reads opcodes from `o[pc]` (22-leaf BST) + returns 64-bit `(saltA, saltB)`
// Randomized opcode & return variable names per build -> ZERO static signature!
function buildLiveEntangledSoaDispatcher(rng, slot) {
  const modeA = 195 + rng.randomInt(0, 55);
  const modeB = 130 + rng.randomInt(0, 55);
  const modeC = 65 + rng.randomInt(0, 55);
  const modeD = 5 + rng.randomInt(0, 50);

  const opNamePool = ['jI', 'kL', 'mQ', 'vZ', 'xW', 'bN', 'pH', 'qR', 'tM', 'wP', 'zK', 'cV', 'fD', 'gY', 'hS', 'nJ'];
  shuffleInPlace(opNamePool, rng);
  const opA = opNamePool[0], opB = opNamePool[1], opC = opNamePool[2], opD = opNamePool[3];
  const retVarA = opNamePool[4], retVarB = opNamePool[5];

  const opsA = [];
  for (let i = 0; i <= 78; i++) opsA.push(i);
  shuffleInPlace(opsA, rng);
  const aLdK = opsA[0], aAddK = opsA[1], aXorR = opsA[2], aMul32 = opsA[3],
    aRotL = opsA[4], aSubK = opsA[5], aMov = opsA[6], aAndK = opsA[7],
    aHop = opsA[8], aSelfDec = opsA[9], aNop = opsA[10], aXorK = opsA[11];

  const opsB = [];
  for (let i = 0; i <= 84; i++) opsB.push(i);
  shuffleInPlace(opsB, rng);
  const bAddR = opsB[0], bXorK = opsB[1], bRotR = opsB[2], bSubR = opsB[3],
    bMulK = opsB[4], bHop = opsB[5], bSelfDecC = opsB[6], bMov = opsB[7],
    bNop = opsB[8], bShrK = opsB[9];

  const opsC = [];
  for (let i = 0; i <= 78; i++) opsC.push(i);
  shuffleInPlace(opsC, rng);
  const cRotL = opsC[0], cXorR = opsC[1], cMulK = opsC[2], cAddK = opsC[3],
    cHop = opsC[4], cSubR = opsC[5], cNop = opsC[6], cXorK = opsC[7], cSelfDecD = opsC[8];

  const opsD = [];
  for (let i = 0; i <= 74; i++) opsD.push(i);
  shuffleInPlace(opsD, rng);
  const dXorR = opsD[0], dRotR = opsD[1], dMulK = opsD[2], dAddK = opsD[3],
    dRet2 = opsD[4], dSubR = opsD[5], dXorK = opsD[6], dNop = opsD[7];

  const k0 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const k1 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const k2 = (rng.randomInt(0x1001, 0x7fff) | 1);
  const k3 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const k4 = rng.randomInt(3, 27);
  const k5 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const k6 = rng.randomInt(5, 25);
  const k7 = (rng.randomInt(0x1001, 0x7fff) | 1);
  const k8 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const k9 = rng.randomInt(4, 26);
  const k10 = (rng.randomInt(0x1001, 0x7fff) | 1);
  const k11 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const k12 = rng.randomInt(3, 27);
  const k13 = (rng.randomInt(0x1001, 0x7fff) | 1);
  const k14 = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const selfMaskA = rng.randomInt(1, 63);
  const selfMaskC = rng.randomInt(1, 63);
  const selfMaskD = rng.randomInt(1, 63);
  const rotL = (x, r) => (((x << (r & 31)) | (x >>> (32 - (r & 31)))) >>> 0);
  const rotR = (x, r) => (((x >>> (r & 31)) | (x << (32 - (r & 31)))) >>> 0);
  const seedIn = rng.randomBytes(4).readUInt32LE(0) >>> 0;

  // Exact simulation of the 26-instruction 4-dispatcher program (64-bit dual output)
  const reg = [seedIn, 0, 0, 0, 0];
  // Dispatcher A (PC 1..9)
  reg[1] = k0;                                                       // 1: aLdK r1 = k0
  reg[2] = (reg[0] + k1) >>> 0;                                      // 2: aAddK r2 = r0 + k1
  reg[1] = (reg[1] ^ reg[2]) >>> 0;                                  // 3: aXorR r1 = r1 ^ r2
  reg[3] = ((reg[1] * k2) % 4294967296) >>> 0;                       // 4: aMul32 r3 = r1 * k2
  reg[3] = rotL(reg[3], k4);                                         // 5: aRotL r3 = lrot(r3, k4)
  // 6: aSelfDec unmasks E[7] in-place & overwrites E[6] = aNop
  reg[2] = (reg[3] ^ k3) >>> 0;                                      // 7: aXorK r2 = r3 ^ k3
  reg[0] = (reg[2] - k5) >>> 0;                                      // 8: aSubK r0 = r2 - k5
  // 9: aHop -> Dispatcher B at PC=10
  // Dispatcher B (PC 10..15)
  reg[1] = (reg[0] + reg[1]) >>> 0;                                  // 10: bAddR r1 = r0 + r1
  reg[1] = rotR(reg[1], k6);                                         // 11: bRotR r1 = rrot(r1, k6)
  // 12: bSelfDecC unmasks e[18] in-place (in Dispatcher C!) & overwrites n[12] = bNop
  reg[2] = ((reg[1] * k7) % 4294967296) >>> 0;                       // 13: bMulK r2 = r1 * k7
  reg[0] = (reg[2] ^ k8) >>> 0;                                      // 14: bXorK r0 = r2 ^ k8
  // 15: bHop -> Dispatcher C at PC=16
  // Dispatcher C (PC 16..21, opcodes in `e[U]`, dst in `o[U]`, src1 in `E[U]`, src2/imm in `n[U]`)
  reg[0] = rotL(reg[0], k9);                                         // 16: cRotL r0 = lrot(r0, k9)
  reg[0] = (reg[0] ^ reg[3]) >>> 0;                                  // 17: cXorR r0 = r0 ^ r3
  reg[0] = ((reg[0] * k10) % 4294967296) >>> 0;                      // 18: cMulK r0 = r0 * k10 (self-masked!)
  reg[4] = (reg[0] + k11) >>> 0;                                     // 19: cAddK r4 = r0 + k11 (rolling keyReg!)
  // 20: cSelfDecD unmasks o[24] in-place (in Dispatcher D!) & overwrites e[20] = cNop
  // 21: cHop -> Dispatcher D at PC=22
  // Dispatcher D (PC 22..26, opcodes in `o[U]`, dst in `e[U]`, src1 in `E[U]`, src2/imm in `n[U]`)
  reg[4] = (reg[4] ^ reg[2]) >>> 0;                                  // 22: dXorR r4 = r4 ^ r2
  reg[4] = rotR(reg[4], k12);                                        // 23: dRotR r4 = rrot(r4, k12)
  reg[4] = ((reg[4] * k13) % 4294967296) >>> 0;                      // 24: dMulK r4 = r4 * k13 (self-masked!)
  reg[0] = (reg[0] + k14) >>> 0;                                     // 25: dAddK r0 = r0 + k14
  const expectedSalt = reg[0] >>> 0;                                 // 26: dRet2 -> (r0, r4)
  const expectedSaltB = reg[4] >>> 0;

  const E = [
    aLdK, aAddK, aXorR, aMul32, aRotL, aSelfDec, aXorK ^ selfMaskA, aSubK, aHop,
    1, 1, 18, 2, 0, 15,
    0, 0, 0, 0, 24, modeD,
    4, 4, 4, 0, 0,
  ];
  const n = [
    1, 2, 1, 3, 3, 7, 2, 0, 9,
    bAddR, bRotR, bSelfDecC, bMulK, bXorK, bHop,
    k9, 3, k10, 0, selfMaskD, 21,
    2, k12, k13, 0, 4,
  ];
  const e = [
    0, 0, 1, 1, 3, selfMaskA, 3, 2, modeB,
    0, 1, selfMaskC, 1, 2, modeC,
    cRotL, cXorR, cMulK ^ selfMaskC, cAddK, cSelfDecD, cHop,
    4, 4, 4, 0, 0,
  ];
  const o = [
    0, 0, 2, k2, k4, 0, 0, 0, 9,
    1, k6, 0, k7, 0, 15,
    0, 0, 0, 4, 0, 0,
    dXorR, dRotR, dMulK ^ selfMaskD, dAddK, dRet2,
  ];
  const T = [
    k0, k1, 0, 0, 0, 0, k3, k5, 0,
    0, 0, 0, 0, k8, 0,
    0, 0, 0, k11, 0, 0,
    0, 0, 0, k14, 0,
  ];

  const fakeBodiesA = [
    'r[e[U]]=m;', 'r[n[U]]=q(r[o[U]],r[e[U]]);', 'r[e[U]]=P[n[U]];', 'r[n[U]]=r[e[U]]+o[U];',
    'U=if r[o[U]]<=n[U]then U else e[U];', 'U=if n[U]<r[e[U]]then U else o[U];',
    'd=P[n[U]];r[e[U]]=d[4][d[6]];', 'r[e[U]]=i(r[o[U]],r[n[U]]);', 'r[o[U]]=r[e[U]]//n[U];',
    'r[n[U]]=r[e[U]][r[o[U]]];', 'r[o[U]]=r[n[U]]%e[U];', 'r[o[U]]=r[e[U]]*n[U];',
    'r[n[U]]=t(r[o[U]],T[U]);', 'U=if r[e[U]]~=o[U]then n[U]else U;',
    'd=n[U];r[d],r[d+1]=r[o[U]],r[e[U]];', 'r[n[U]][r[e[U]]]=r[o[U]];',
    'r[e[U]]=r[n[U]][o[U]];', 'r[n[U]]=r[o[U]]%r[e[U]];', 'r[o[U]]=-r[e[U]];',
    'r[e[U]]=r[o[U]]+Z[U];', 'r[n[U]]=r[o[U]]==e[U];', 'r[o[U]]=r[n[U]]-T[U];',
    'd=P[o[U]];d[4][d[6]]=r[n[U]];', 'r[n[U]]=j[o[U]];',
    'local _a=e[U];for _k=1,o[U] do _a=q(t(_a,c(_a,13)),536870911);_a=t(_a,k(_a,13));end;E[U]=' + aNop + ';',
  ];
  const leavesA = [
    { key: aLdK, body: 'r[n[U]]=T[U];' },
    { key: aAddK, body: 'r[n[U]]=(r[e[U]]+T[U])%4294967296;' },
    { key: aXorR, body: 'r[n[U]]=t(r[e[U]],r[o[U]]);' },
    { key: aMul32, body: 'r[n[U]]=(r[e[U]]*o[U])%4294967296;' },
    { key: aRotL, body: 'r[n[U]]=a(r[e[U]],o[U]);' },
    { key: aSubK, body: 'r[n[U]]=(r[e[U]]-T[U])%4294967296;' },
    { key: aMov, body: 'r[n[U]]=r[e[U]];' },
    { key: aAndK, body: 'r[n[U]]=q(r[e[U]],T[U]);' },
    { key: aXorK, body: 'r[n[U]]=t(r[e[U]],T[U]);' },
    { key: aSelfDec, body: `E[n[U]]=t(E[n[U]],e[U]);E[U]=${aNop};` },
    { key: aNop, body: 'd=n[U];' },
    { key: aHop, body: 'N=e[U];U=o[U]+1;break;' },
  ];
  for (let i = 12; i < 34; i++) leavesA.push({ key: opsA[i], body: fakeBodiesA[(i - 12) % fakeBodiesA.length] });
  leavesA.sort((x, y) => x.key - y.key);

  const fakeBodiesB = [
    'r[E[U]]=not r[e[U]];', 'r[o[U]]=r[e[U]]-O[U];', 'r[e[U]]=r[E[U]]*o[U];',
    'r[o[U]]=r[e[U]]%E[U];', 'U=if r[o[U]]<E[U]then U else e[U];', 'r[o[U]]=q(r[E[U]],r[e[U]]);',
    'r[e[U]]=r[E[U]]~=o[U];', 'r[o[U]]=r[E[U]]+r[e[U]];', 'r[E[U]]=o[U]+r[e[U]];',
    'U=if r[E[U]]~=o[U]then e[U]else U;', 'r[e[U]]=r[o[U]]==E[U];', 'r[o[U]]=r[e[U]][E[U]];',
    'r[e[U]]=r[E[U]]+w[U];', 'd=E[U];r[d],r[d+1]=r[e[U]],r[o[U]];', 'r[o[U]]=r[E[U]]//e[U];',
    'r[E[U]]=j[e[U]];', 'r[e[U]]={};', 'm=r[e[U]];',
  ];
  const leavesB = [
    { key: bAddR, body: 'r[E[U]]=(r[e[U]]+r[o[U]])%4294967296;' },
    { key: bXorK, body: 'r[E[U]]=t(r[e[U]],T[U]);' },
    { key: bRotR, body: 'r[E[U]]=y(r[e[U]],o[U]);' },
    { key: bSubR, body: 'r[E[U]]=(r[e[U]]-r[o[U]])%4294967296;' },
    { key: bMulK, body: 'r[E[U]]=(r[e[U]]*o[U])%4294967296;' },
    { key: bSelfDecC, body: `e[E[U]]=t(e[E[U]],e[U]);n[U]=${bNop};` },
    { key: bMov, body: 'r[E[U]]=r[e[U]];' },
    { key: bShrK, body: 'r[E[U]]=k(r[e[U]],o[U]);' },
    { key: bNop, body: 'd=E[U];' },
    { key: bHop, body: 'N=e[U];U=o[U]+1;break;' },
  ];
  for (let i = 10; i < 28; i++) leavesB.push({ key: opsB[i], body: fakeBodiesB[(i - 10) % fakeBodiesB.length] });
  leavesB.sort((x, y) => x.key - y.key);

  const fakeBodiesC = [
    'r[o[U]]=r[E[U]]-n[U];', 'r[o[U]]=i(r[E[U]],r[n[U]]);', 'K=t(m,r[E[U]]);',
    'r[o[U]]=q(r[E[U]],T[U]);', 'U=if r[E[U]]==n[U]then U else o[U];', 'r[E[U]]=r[o[U]]+T[U];',
    'r[o[U]]=y(r[E[U]],n[U]);', 'r[o[U]]=c(r[E[U]],n[U]);', 'm=(m+r[o[U]])%4294967296;',
    'r[o[U]]=r[E[U]][n[U]];', 'r[o[U]]=not r[E[U]];', 'd=P[n[U]];r[o[U]]=d[4][d[6]];',
    'r[o[U]]=k(r[E[U]],n[U]);', 'r[o[U]]=r[E[U]]%n[U];', 'r[o[U]]=r[E[U]]//n[U];',
  ];
  const leavesC = [
    { key: cRotL, body: 'r[o[U]]=a(r[E[U]],n[U]);' },
    { key: cXorR, body: 'r[o[U]]=t(r[E[U]],r[n[U]]);' },
    { key: cMulK, body: 'r[o[U]]=(r[E[U]]*n[U])%4294967296;' },
    { key: cAddK, body: 'r[o[U]]=(r[E[U]]+T[U])%4294967296;' },
    { key: cSubR, body: 'r[o[U]]=(r[E[U]]-r[n[U]])%4294967296;' },
    { key: cXorK, body: 'r[o[U]]=t(r[E[U]],T[U]);' },
    { key: cSelfDecD, body: `o[E[U]]=t(o[E[U]],n[U]);e[U]=${cNop};` },
    { key: cNop, body: 'd=o[U];' },
    { key: cHop, body: 'N=E[U];U=n[U]+1;break;' },
  ];
  for (let i = 9; i < 24; i++) leavesC.push({ key: opsC[i], body: fakeBodiesC[(i - 9) % fakeBodiesC.length] });
  leavesC.sort((x, y) => x.key - y.key);

  const fakeBodiesD = [
    'r[e[U]]=r[E[U]]+n[U];', 'r[e[U]]=q(r[E[U]],r[n[U]]);', 'r[e[U]]=i(r[E[U]],T[U]);',
    'U=if r[E[U]]<=n[U]then U else e[U];', 'r[e[U]]=a(r[E[U]],n[U]);', 'K=(K+r[E[U]])%4294967296;',
    'r[e[U]]=c(r[E[U]],n[U]);', 'r[e[U]]=k(r[E[U]],n[U]);', 'r[e[U]]=r[E[U]][n[U]];',
    'm=t(K,r[E[U]]);', 'd=e[U];r[d]=j[n[U]];', 'r[e[U]]=not r[E[U]];',
    'r[e[U]]=r[E[U]]-w[U];', 'r[e[U]]=r[E[U]]%n[U];',
  ];
  const retMarker = `local ${retVarA},${retVarB}=r[E[U]],r[n[U]];return ${retVarA},${retVarB};`;
  const leavesD = [
    { key: dXorR, body: 'r[e[U]]=t(r[E[U]],r[n[U]]);' },
    { key: dRotR, body: 'r[e[U]]=y(r[E[U]],n[U]);' },
    { key: dMulK, body: 'r[e[U]]=(r[E[U]]*n[U])%4294967296;' },
    { key: dAddK, body: 'r[e[U]]=(r[E[U]]+T[U])%4294967296;' },
    { key: dSubR, body: 'r[e[U]]=(r[E[U]]-r[n[U]])%4294967296;' },
    { key: dXorK, body: 'r[e[U]]=t(r[E[U]],T[U]);' },
    { key: dNop, body: 'd=e[U];' },
    { key: dRet2, body: retMarker },
  ];
  for (let i = 8; i < 22; i++) leavesD.push({ key: opsD[i], body: fakeBodiesD[(i - 8) % fakeBodiesD.length] });
  leavesD.sort((x, y) => x.key - y.key);

  const bstA = buildBalancedBst(opA, leavesA);
  const bstB = buildBalancedBst(opB, leavesB);
  const bstC = buildBalancedBst(opC, leavesC);
  const bstD = buildBalancedBst(opD, leavesD);

  const fnCode =
    `function(j,o,w,E,Z,h,h,Y,U,e,f,O,T,T,n,s,s,s)` +
    `local s,X,d,L,M,G,z,W,v,F,C,D,I,g,_,r,m,K=` +
    `j[${slot.tc}],j[${slot.ba}],j[${slot.bx}],j[${slot.bo}],j[${slot.tm}],j[${slot.tp}],` +
    `j[${slot.tu}],j[${slot.sl}],j[${slot.rs}],j[${slot.r8}],j[${slot.w32}],j[${slot.r32}],` +
    `j[${slot.w8}],j[${slot.ls}],j[${slot.lr}],j[${slot.rr}],j[${slot.ex}],j[${slot.nx}];` +
    `return function(P,p,S,R,R,R)` +
    `local R,q,t,i,Q,V,b,J,k,l,u,A,x,c,a,y,H,B=s,X,d,L,M,G,z,W,v,F,C,D,I,g,_,r,m,K;` +
    `return function(...)` +
    `local s,X,d,L,M,G,z,W,v,F,C,D,I,g,_;` +
    `local r=R(U);r[0]=...;local U,m,K,N;` +
    `if Y==${modeA} then U,m,K,N=h,p,S,Y;` +
    `while true do local ${opA}=E[U];${bstA};U=U+1;end;` +
    `else m,K,U,N=p,S,h,Y;end;` +
    `if N==${modeB} then while true do local ${opB}=n[U];${bstB};U=U+1;end;end;` +
    `if N==${modeC} then while true do local ${opC}=e[U];${bstC};U=U+1;end;end;` +
    `if N==${modeD} then while true do local ${opD}=o[U];${bstD};U=U+1;end;end;` +
    `return 0,0;end;end;end`;

  // Split 26-element arrays into safe <=8 constructor + indexed appends (ZERO >= 12 numeric array literals!)
  const emitSplit = (v, arr) => {
    const p1 = arr.slice(0, 8).join(',');
    const p2 = arr.slice(8).map((x, idx) => `${v}[${idx + 9}]=${x}`).join(';');
    return `local ${v}={${p1}};${p2};`;
  };
  const invokeSnippet = (dispSlot, targetVar, targetVarB) =>
    `do ${emitSplit('_E', E)}${emitSplit('_n', n)}${emitSplit('_e', e)}${emitSplit('_o', o)}${emitSplit('_T', T)}` +
    `${targetVarB ? `${targetVar},${targetVarB}` : targetVar}=j[${dispSlot}](j,_o,_T,_E,_T,0,1,${modeA},8,_e,j,_T,0,_T,_n,0,0,0)(j,${seedIn % 65536},0,0,0,0)(${seedIn});end;`;

  return { fnCode, invokeSnippet, expectedSalt, expectedSaltB, modeA, modeB, modeC, modeD, retMarker };
}

// Per-build randomized auxiliary slot names (no static `j.pv`/`j.Hv`/`j.uv`!)
function buildDecoyStateMethod(rng, slot, baseState, totalStates, auxNames) {
  const s = slot;
  const { uv, pv, hv } = auxNames;
  const pickNext = () => rng.randomInt(0, totalStates - 1);
  const k1 = rng.randomInt(10, 240);
  const k2 = rng.randomInt(100000, 999999999);
  const k3 = (rng.randomInt(10000, 999999) | 1);
  const k4 = rng.randomInt(1000000, 250000000);
  const variants = [
    () => `function(j,o,w,E,Z,h,Y,U)` +
      `if E<=${baseState} then local f=j[${s.r8}](Z,o+1);return if f>=128 then ${pickNext()} else ${pickNext()},w,o,f,Y,U;` +
      `elseif E<=${baseState + 1} then local f=j[${s.r8}](Z,o+3);local O,T,n,X=(h-128)*128,w-128,(U-128)*2097152,16384*(f%128);return ${pickNext()},O+X+(n+T)+(f-f%128)*2097152,o+4,w,Y,U;` +
      `else return ${pickNext()},w+128*(h-128),o+2,h,Y,U;end;end`,
    () => `function(j,o,w,E,Z,h,Y,U)` +
      `if E<=${baseState} then local e,f,O=Z[4],Z[1],Z[2];local T,n=e+f,f<=0;e,f=T>=O,T<=O;O=if n then e else f;Z[4]=T;return if O then ${pickNext()} else ${pickNext()},Z,o,w,T,U;` +
      `elseif E<=${baseState + 1} then local e=j[${s.r8}](w,o+2);return if e<128 then ${pickNext()} else ${pickNext()},Z,o,e,h,U;` +
      `else local e,f=1+h,(U+${k1})%256;j[${s.w32}](j.${uv},0,(j[${s.bx}](${k2},j[${s.r32}](w,e),j.${pv}[f])));return ${pickNext()},Z,j[${s.r32}](j.${uv},o),w,h,f;end;end`,
    () => `function(j,o,w,E,Z,h,Y,U)` +
      `if E<=${baseState} then local O,T=16384*(h-128),w-128;return ${pickNext()},Z,o+3,O+U*128+T,Y,U;` +
      `elseif E<=${baseState + 1} then local O=j[${s.r32}](Z,o);local T,n=o+4,1;return ${pickNext()},{O+0,Y,n,nil,1-n},T,w,h,U;` +
      `else local O=(${k3}*h+${k4})%268435456;return ${pickNext()},Z,o,w,O,(${k1}+U)%256;end;end`,
    () => `function(j,o,w,E,Z,h,Y,U)` +
      `if E<=${baseState} then local e,f=j[${s.tc}](Y),1;return ${pickNext()},{w,Y+0,f,nil,1-f},Y,o,e,U;` +
      `else local e=j[${s.r8}](Z,o);return if ${k1}<e then ${pickNext()} else ${pickNext()},Z,o+1,e,h,U;end;end`,
    () => `function(j,o,w,E,Z,h,Y,U)` +
      `if E<=${baseState} then local e=j[${s.r8}](Z,o+1);local f=if e<128 then ${pickNext()} else ${pickNext()};return f,Z,o+1,e,h,U;` +
      `elseif E<=${baseState + 1} then j[${s.w8}](j.${uv},0,(j[${s.bx}](${k1},j[${s.r8}](Z,o+1),((h+${k1})%256*189+61)%256)));return ${pickNext()},Z,j[${s.r8}](j.${uv},0),w,h,U;` +
      `else local e=j.${hv}[w%256];return ${pickNext()},Z,e or 0,w%256,h,U;end;end`,
    () => `function(j,o,w,E,Z,h,Y,U)` +
      `if E<=${baseState} then local e=j[${s.rr}](j[${s.bx}](w,${k2}),${(k1 % 29) + 1});return ${pickNext()},Z,e,o,h,U;` +
      `else local e=j[${s.lr}]((h+${k4})%4294967296,${(k3 % 27) + 1});return ${pickNext()},Z,o,e,w,U;end;end`,
  ];
  return variants[rng.randomInt(0, variants.length - 1)]();
}

// Wrap real steps into a `return setmetatable({...},{}):<entry>()(...)`
// with ROLLING KEYED CFF state transitions (`o._st`) so static CFG analysis fails!
function emitLuraphTableEnvelope(rngArg, opts) {
  const rng = rngArg || defaultRng();
  const realSteps = opts.realSteps || [];
  const extraFields = opts.extraFields || [];
  const decoyMethodCount = opts.decoyMethodCount ?? 46;
  const watermark = opts.watermark ?? RIGHTS_WATERMARK_V50;
  const std = opts.std || allocateStdlibSlots(rng);
  const { slot, tableItems, extraNums } = std;
  const nextName = opts.nextName || createMethodNameGen(rng);

  // Per-build randomized auxiliary slot names (replaces static pv/Hv/uv!)
  const auxNames = { uv: nextName(), pv: nextName(), hv: nextName() };

  // Reserve first numeric slot for the LIVE entangled TRIPLE-BST SoA micro-VM!
  const firstDispSlot = extraNums[0];
  const soa = opts.soa || buildLiveEntangledSoaDispatcher(rng, slot);

  // Assign random non-sequential state IDs in [0..254] (fits in 8-bit band for rolling transition!)
  const stepCount = realSteps.length;
  const maxStates = Math.min(252, stepCount + decoyMethodCount * 3 + 6);
  const allIds = [];
  for (let i = 0; i < maxStates; i++) allIds.push(i);
  shuffleInPlace(allIds, rng);

  const realIds = allIds.slice(0, stepCount);
  const entryState = realIds[0];
  const realIdSet = new Set(realIds);

  // Rolling state key `o._st`: mutated at EVERY real step using odd modular multiply (<2^19 exact in IEEE-754!)
  // Optionally mixes `soa.expectedSalt` at `opts.mixSaltAtStep` so tampering SoA VM hijacks CFF into decoy states!
  const rollInit = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  const rollMul = (rng.randomInt(0x1001, 0x7fff) * 2 + 1) >>> 0; // < 2^16, product < 2^48 (exact in Luau double!)
  const mixSaltAtStep = opts.mixSaltAtStep ?? -1;
  let rollSim = rollInit;

  const tableEntries = [];
  const bstLeaves = [];

  for (let idx = 0; idx < stepCount; idx++) {
    const sid = realIds[idx];
    const nextSid = idx + 1 < stepCount ? realIds[idx + 1] : 0;
    const mName = nextName();
    const stepTag = rng.randomBytes(4).readUInt32LE(0) >>> 0;
    const body = realSteps[idx](sid, nextSid, soa, firstDispSlot, auxNames);

    rollSim = ((rollSim * rollMul + stepTag) % 4294967296) >>> 0;
    let rollCode = `o._st=(o._st*${rollMul}+${stepTag})%4294967296;`;
    if (idx === mixSaltAtStep) {
      rollSim = (rollSim ^ (soa.expectedSalt >>> 0)) >>> 0;
      rollCode += `o._st=j[${slot.bx}](o._st,o._sl);`;
    }
    const maskedNext = ((nextSid ^ (rollSim & 0xff)) & 0xff) >>> 0;

    const fnSrc = idx + 1 < stepCount
      ? `function(j,o,w,E,Z,h,Y,U,U)${body}${rollCode}return 1,j[${slot.bx}](j[${slot.ba}](o._st,255),${maskedNext}),o,w,Z,h,Y;end`
      : `function(j,o,w,E,Z,h,Y,U,U)${body}return 2,0,o,w,Z,h,Y;end`;
    tableEntries.push({ key: mName, val: fnSrc });
    bstLeaves.push({
      key: sid,
      body: `e,G,z,W,v,F,C=j:${mName}(z,W,G,v,F,C,D,D);if e==2 then return z._fn(...)end;`,
    });
  }

  // Group decoy IDs into contiguous non-overlapping clusters
  const decoyIds = allIds.slice(stepCount).sort((a, b) => a - b);
  let di = 0, dMade = 0;
  while (di < decoyIds.length && dMade < decoyMethodCount) {
    const lo = decoyIds[di];
    let hi = lo, cnt = 1;
    while (di + cnt < decoyIds.length && cnt < 4 && decoyIds[di + cnt] === hi + 1 && !realIdSet.has(hi + 1)) {
      hi++; cnt++;
    }
    const mName = nextName();
    tableEntries.push({
      key: mName,
      val: buildDecoyStateMethod(rng, slot, lo, maxStates, auxNames),
    });
    bstLeaves.push({
      key: hi,
      body: `G,z,W,v,F,C=j:${mName}(z,W,G,v,F,C,D);`,
    });
    di += cnt;
    dMade++;
  }

  bstLeaves.sort((a, b) => a.key - b.key);
  const mainBst = buildBalancedBst('G', bstLeaves);

  const entryName = nextName();
  const helperInitName = nextName();
  const helperA = nextName();
  const helperB = nextName();
  const initMask = rng.randomBytes(1)[0];
  tableEntries.push({
    key: helperInitName,
    val: `function(j)return true,j[${slot.bx}](${entryState ^ initMask},${initMask}),{_st=${rollInit}},nil,nil,nil,nil,nil;end`,
  });
  tableEntries.push({
    key: entryName,
    val: `function(j)return function(...)local h,G,z,W,v,F,C,D=j:${helperInitName}();local e;while h do ${mainBst};end;end;end`,
  });
  tableEntries.push({ key: auxNames.pv, val: '{}' });
  tableEntries.push({ key: auxNames.hv, val: '{}' });
  tableEntries.push({ key: helperA, val: 'function(j,...)return(...)();end' });
  tableEntries.push({ key: helperB, val: 'function(j,j,o)return j(nil,o,nil,nil);end' });

  // 3 nested affine closure helpers
  for (let a = 0; a < 3; a++) {
    const aSlot = extraNums[1 + a];
    const c1 = (rng.randomInt(10000, 999999) | 1), c2 = rng.randomInt(1000000, 260000000);
    const c3 = (rng.randomInt(10000, 999999) | 1), c4 = rng.randomInt(1000000, 260000000);
    tableEntries.push({
      key: `[${aSlot}]`,
      val: a % 2 === 0
        ? `function(j,j,j,j,j)return function(j,j,j)local o,w=j[1],j[2];return function()local j=1;while true do if j<=0 then return;elseif j<=1 then o[4][o[6]]=(${c1}*o[4][o[6]]+${c2})%268435456;j=2;else w[4][w[6]]=(${c3}*w[4][w[6]]+${c4})%268435456;j=0;end;end;end;end;end`
        : `function(j,j,j,j,j,j)return function(j,j,j,j,o)local o,w=j[1],j[2];return function()local j=0;while true do if j<=0 then o[4][o[6]]=true;w[4][w[6]],j=(${c3}*w[4][w[6]]+${c2})%268435456,1;else return;end;end;end;end;end`,
    });
  }

  for (const it of tableItems) tableEntries.push({ key: it.key, val: it.val });
  for (const ef of extraFields) tableEntries.push({ key: ef.key, val: ef.val });

  shuffleInPlace(tableEntries, rng);
  const allRendered = [
    `[${firstDispSlot}]=${soa.fnCode}`,
    ...tableEntries.map((e) => `${e.key}=${e.val}`),
  ];

  const code = `${watermark}return setmetatable({${allRendered.join(',')}},{}):${entryName}()(...);`;
  return {
    code,
    entryName,
    firstDispSlot,
    expectedSalt: soa.expectedSalt,
    retMarker: soa.retMarker,
    auxNames,
    totalTableEntries: allRendered.length,
    decoyMethodCount: dMade,
    realStepCount: stepCount,
    slot,
  };
}

function rewriteStdlibToTable(src, slot, tblName = '_LJ') {
  const map = {
    'buffer.writeu8': `${tblName}[${slot.w8}]`,
    'buffer.readu8': `${tblName}[${slot.r8}]`,
    'buffer.writeu16': `${tblName}[${slot.w16}]`,
    'buffer.readu16': `${tblName}[${slot.r16}]`,
    'buffer.writeu32': `${tblName}[${slot.w32}]`,
    'buffer.readu32': `${tblName}[${slot.r32}]`,
    'buffer.create': `${tblName}[${slot.bc}]`,
    'buffer.fromstring': `${tblName}[${slot.bf}]`,
    'buffer.tostring': `${tblName}[${slot.bts}]`,
    'buffer.len': `${tblName}[${slot.bl}]`,
    'buffer.copy': `${tblName}[${slot.bcp}]`,
    'buffer.fill': `${tblName}[${slot.bfl}]`,
    'buffer.readstring': `${tblName}[${slot.brs}]`,
    'bit32.bxor': `${tblName}[${slot.bx}]`,
    'bit32.band': `${tblName}[${slot.ba}]`,
    'bit32.bor': `${tblName}[${slot.bo}]`,
    'bit32.lshift': `${tblName}[${slot.ls}]`,
    'bit32.rshift': `${tblName}[${slot.rs}]`,
    'bit32.lrotate': `${tblName}[${slot.lr}]`,
    'bit32.rrotate': `${tblName}[${slot.rr}]`,
    'bit32.extract': `${tblName}[${slot.ex}]`,
    'table.create': `${tblName}[${slot.tc}]`,
    'table.concat': `${tblName}[${slot.tcc}]`,
    'table.pack': `${tblName}[${slot.tp}]`,
    'table.unpack': `${tblName}[${slot.tu}]`,
    'table.move': `${tblName}[${slot.tm}]`,
    'string.byte': `${tblName}[${slot.sb}]`,
    'string.char': `${tblName}[${slot.sc}]`,
    'string.sub': `${tblName}[${slot.ss}]`,
    'string.format': `${tblName}[${slot.sf}]`,
    'string.unpack': `${tblName}[${slot.su}]`,
    'math.floor': `${tblName}[${slot.fl}]`,
  };
  const out = [];
  let i = 0, cur = 0;
  const n = src.length;
  const isId = (c) => (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_';
  while (i < n) {
    const c = src[i];
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c) j += src[j] === '\\' ? 2 : 1;
      i = j + 1;
      continue;
    }
    if (c === '[' && (src[i + 1] === '[' || src[i + 1] === '=')) {
      let k = i + 1;
      while (k < n && src[k] === '=') k++;
      if (src[k] === '[') {
        const cl = ']' + '='.repeat(k - i - 1) + ']';
        const e = src.indexOf(cl, k + 1);
        i = e >= 0 ? e + cl.length : n;
        continue;
      }
    }
    if ((c === 'b' || c === 't' || c === 's' || c === 'm') && (i === 0 || (!isId(src[i - 1]) && src[i - 1] !== '.' && src[i - 1] !== ':'))) {
      let k = i;
      while (k < n && isId(src[k])) k++;
      if (src[k] === '.') {
        let m = k + 1;
        while (m < n && isId(src[m])) m++;
        const tok = src.slice(i, m);
        if (map[tok] && src[m] !== '.') {
          out.push(src.slice(cur, i), map[tok]);
          cur = m;
          i = m;
          continue;
        }
      }
      i = k;
      continue;
    }
    i++;
  }
  out.push(src.slice(cur));
  return out.join('');
}

module.exports = {
  allocateStdlibSlots,
  createMethodNameGen,
  decodeLuaQuotedBytes,
  scrubSourceArtifacts,
  packStringPool,
  packArrayPool,
  buildBalancedBst,
  buildLiveEntangledSoaDispatcher,
  buildDecoyStateMethod,
  emitLuraphTableEnvelope,
  rewriteStdlibToTable,
};
