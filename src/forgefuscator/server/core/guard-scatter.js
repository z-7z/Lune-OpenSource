'use strict';

// ForgeFuscator v3.3 — Polymorphic Guard Scatter, 10-Identity MBA Encoder,
// Dynamic Zero-Literal Type Vault & Safe Luau String-Literal Eraser.

const crypto = require('node:crypto');

const BUILD_VERSION = 'v6.0-beta';
const BUILD_VERSION_V50 = 'v5.0';
const BUILD_VERSION_V40 = 'v4.0';
const BUILD_VERSION_V33 = 'v3.3';

// v6.0-beta rights watermark.
//
// History: v3.3 - v5.2 opened every artifact with
//   ([[Protected by ForgeFuscator [v5.2] ]]):gsub('.+',(function()return end));
// — a `gsub` whose callback never runs, an empty long-bracket receiver and a
// stray semicolon. v6.0-beta briefly used a long-bracket comment instead.
//
// The current form carries the same attribution with **no comments at all**:
//
//   do local F={n=[[ForgeFuscator]],v=[[6.0.0]]}end;
//
// Design notes that must not be undone:
//
//  * `do ... end` scoping is load-bearing. A bare `local F=` would declare a
//    file-scope local `F`, and the generated payload does use ordinary
//    short names (`local F={string.byte,...}` shows up in real builds), so a
//    top-level local could shadow or collide with it. The do-block keeps the
//    name invisible to everything after it, at a cost of 13 bytes.
//  * The trailing `;` is load-bearing too. Artifacts are one line and the
//    banner is concatenated directly onto the payload, so `end` would otherwise
//    fuse with the next token (`endlocal a=1` fails to parse). The semicolon
//    separates the block from whatever follows.
//  * No `--` anywhere: artifacts are a single line, so any line comment would
//    swallow the entire program that follows.
//  * No newline, no `[[`/`]]` nesting hazard (the only long brackets are the
//    two balanced literals).
//  * The payload is inert: it allocates one table and discards it.
//
// RIGHTS_WATERMARK_V33 is frozen: historical v3.3 artifacts must remain
// byte-identical, and the legacy strippers still have to recognize that form.
const FORGE_WATERMARK_TAG = 'ForgeFuscator';
// Display version without the leading `v` — the tag already reads "ForgeFuscator".
function watermarkVersion(version) {
  return String(version || BUILD_VERSION).replace(/^v/, '');
}
function forgeWatermark(version, name) {
  const v = watermarkVersion(version);
  const n = name || FORGE_WATERMARK_TAG;
  return `do local F={n=[[${n}]],v=[[${v}]]}end;`;
}
const RIGHTS_WATERMARK_V33 = `([[Protected by ForgeFuscator [${BUILD_VERSION_V33}] ]]):gsub('.+',(function()return end));`;
const RIGHTS_WATERMARK_V50 = forgeWatermark(BUILD_VERSION);
const RIGHTS_WATERMARK_V51 = RIGHTS_WATERMARK_V50;
const RIGHTS_WATERMARK_V40 = RIGHTS_WATERMARK_V50;
const RIGHTS_WATERMARK = RIGHTS_WATERMARK_V50;
const DUMPER_BANNER_V33 = `-- ForgeFuscator ( Your Dumper Detect [ ${BUILD_VERSION_V33} ] )`;
const DUMPER_BANNER_V40 = `-- ForgeFuscator ( Your Dumper Detect [ ${BUILD_VERSION} ] )`;
const DUMPER_BANNER_V50 = DUMPER_BANNER_V40;

const LUAU_KEYWORDS = new Set([
  'and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'export',
  'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or',
  'repeat', 'return', 'then', 'true', 'until', 'while',
]);

function makeFallbackRng(rng) {
  if (rng && typeof rng.randomBytes === 'function' && typeof rng.randomInt === 'function') {
    return rng;
  }
  return {
    randomBytes: (n) => crypto.randomBytes(n),
    randomInt: (a, b) => (b === undefined ? crypto.randomInt(a) : crypto.randomInt(a, b + 1)),
  };
}

function u32(rng) {
  return rng.randomBytes(4).readUInt32LE(0) >>> 0;
}

function lrot32(x, r) {
  const s = r & 31;
  return s === 0 ? (x >>> 0) : (((x << s) | (x >>> (32 - s))) >>> 0);
}

function rrot32(x, r) {
  const s = r & 31;
  return s === 0 ? (x >>> 0) : (((x >>> s) | (x << (32 - s))) >>> 0);
}

/**
 * Generates a unique, valid, non-keyword Luau identifier.
 */
function createIdFactory(rng, reserved = []) {
  const r = makeFallbackRng(rng);
  const used = new Set([...LUAU_KEYWORDS, ...reserved]);
  return function nextId(minLen = 3, maxLen = 6) {
    for (;;) {
      const b0 = r.randomBytes(1)[0];
      const len = minLen + (r.randomBytes(1)[0] % Math.max(1, maxLen - minLen + 1));
      let out = String.fromCharCode((b0 & 1 ? 97 : 65) + (b0 % 26));
      const rest = r.randomBytes(len - 1);
      for (let i = 0; i < rest.length; i++) {
        const v = rest[i] % 62;
        if (v < 26) out += String.fromCharCode(97 + v);
        else if (v < 52) out += String.fromCharCode(65 + (v - 26));
        else out += String.fromCharCode(48 + (v - 52));
      }
      if (!used.has(out)) {
        used.add(out);
        return out;
      }
    }
  };
}

/**
 * 10-identity Mixed Boolean-Arithmetic (MBA) u32 constant obfuscator (v3.3).
 * All intermediate computations stay strictly below 2^34 (exact in Luau IEEE-754 double).
 *
 * @param {number} value Unsigned 32-bit integer (0..0xFFFFFFFF)
 * @param {object} [rng] Build RNG (supports deterministic --seed builds)
 * @param {object} [ops] Function aliases in scope
 * @param {number} [forceId] Force a specific identity 0..9 (for testing)
 * @returns {string} Luau expression evaluating to `value >>> 0`
 */
function opaqueMbaU32(value, rng, ops = {}, forceId = null) {
  const r = makeFallbackRng(rng);
  const v = value >>> 0;
  const bx = ops.bxor || 'bit32.bxor';
  const ba = ops.band || 'bit32.band';
  const bo = ops.bor || 'bit32.bor';
  const lr = ops.lrot || 'bit32.lrotate';
  const id = (forceId !== null && forceId !== undefined) ? (forceId % 10) : (r.randomBytes(1)[0] % 10);

  switch (id) {
    case 0: {
      const a = u32(r);
      const b = (v ^ a) >>> 0;
      return `${bx}(${a},${b})`;
    }
    case 1: {
      const a = u32(r);
      const b = u32(r);
      const c = (v ^ a ^ b) >>> 0;
      return `${bx}(${a},${b},${c})`;
    }
    case 2: {
      const k = 1 + (r.randomBytes(2).readUInt16LE(0) % 65534);
      const t = (v + k) >>> 0;
      const a = u32(r);
      const b = (t ^ a) >>> 0;
      return `((${bx}(${a},${b})-${k})%4294967296)`;
    }
    case 3: {
      const k = 1 + (r.randomBytes(2).readUInt16LE(0) % 65534);
      const t = (v - k) >>> 0;
      const a = u32(r);
      const b = (t ^ a) >>> 0;
      return `((${bx}(${a},${b})+${k})%4294967296)`;
    }
    case 4: {
      // (a & b) + (a | b) == a + b
      const a = u32(r);
      const b = u32(r);
      const sum = (a + b) >>> 0;
      const m = (sum ^ v) >>> 0;
      return `${bx}(((${ba}(${a},${b})+${bo}(${a},${b}))%4294967296),${m})`;
    }
    case 5: {
      // (a ^ b) + 2*(a & b) == a + b
      const a = u32(r);
      const b = u32(r);
      const sum = (a + b) >>> 0;
      const k = (sum - v) >>> 0;
      return `(((${bx}(${a},${b})+2*${ba}(${a},${b}))-${k})%4294967296)`;
    }
    case 6: {
      // (a | b) - (a & b) == a ^ b
      const a = u32(r);
      const b = u32(r);
      const c = (a ^ b ^ v) >>> 0;
      return `${bx}((${bo}(${a},${b})-${ba}(${a},${b})),${c})`;
    }
    case 7: {
      // (~a) ^ (~b) == a ^ b
      const a = u32(r);
      const b = (v ^ a) >>> 0;
      return `${bx}(${(0xffffffff - a) >>> 0},${(0xffffffff - b) >>> 0})`;
    }
    case 8: {
      // (lrotate(a ^ b, rot) + k) % 2^32
      const rot = 1 + (r.randomBytes(1)[0] % 31);
      const k = 1 + (r.randomBytes(2).readUInt16LE(0) % 65534);
      const t = (v - k) >>> 0;
      const pre = rrot32(t, rot);
      const a = u32(r);
      const b = (pre ^ a) >>> 0;
      return `((${lr}(${bx}(${a},${b}),${rot})+${k})%4294967296)`;
    }
    case 9:
    default: {
      // (((a | m) - (a & m)) ^ b + k) % 2^32  (degree-2 De Morgan dual MBA)
      const k = 1 + (r.randomBytes(2).readUInt16LE(0) % 65534);
      const t = (v - k) >>> 0;
      const a = u32(r);
      const m = u32(r);
      const b = (a ^ m ^ t) >>> 0;
      return `((${bx}((${bo}(${a},${m})-${ba}(${a},${m})),${b})+${k})%4294967296)`;
    }
  }
}

/**
 * Encodes a short string as a per-build ARX-LCG + MBA masked byte array expression.
 * Zero plaintext bytes survive in the artifact.
 */
function maskTextMba(text, rng, idFn, ops = {}) {
  const r = makeFallbackRng(rng);
  const bx = ops.bxor || 'bit32.bxor';
  const ch = ops.char || 'string.char';
  const cc = ops.concat || 'table.concat';
  const tc = ops.tcreate || 'table.create';
  const seed = u32(r);
  const mulA = (1 + 2 * (r.randomBytes(3).readUIntLE(0, 3) & 0x7ffff)) >>> 0; // < 2^20: exact in double!
  const addC = u32(r);
  const raw = Buffer.from(text, 'utf8');
  let st = seed;
  const enc = new Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    st = (st * mulA + addC) % 4294967296;
    enc[i] = (raw[i] ^ (st & 0xff)) & 0xff;
  }
  const aV = idFn(), oV = idFn(), sV = idFn(), iV = idFn();
  const seedExpr = opaqueMbaU32(seed, r, ops);
  const mulExpr = opaqueMbaU32(mulA, r, ops);
  const addExpr = opaqueMbaU32(addC, r, ops);
  const code = `local ${aV}={${enc.join(',')}} local ${oV}=${tc}(${raw.length}) local ${sV}=${seedExpr} for ${iV}=1,${raw.length} do ${sV}=(${sV}*${mulExpr}+${addExpr})%4294967296 ${oV}[${iV}]=${ch}(${bx}(${aV}[${iV}],${sV}%256)) end local ${aV}_s=${cc}(${oV})`;
  return { varName: `${aV}_s`, code };
}

/**
 * Emits a dynamic zero-literal runtime Type-Tag Vault (v3.3).
 * Derives 'function', 'table', 'number', 'boolean', 'string', 'thread',
 * 'buffer', 'dead', and 'nil' at runtime from Luau builtins with ZERO
 * string literals left in the output artifact.
 */
function emitDynamicTypeVault(rng, idFn, refs = {}) {
  const r = makeFallbackRng(rng);
  const tp = refs.type || 'type';
  const cc = refs.cocreate || 'coroutine.create';
  const cr = refs.coresume || 'coroutine.resume';
  const cs = refs.costatus || 'coroutine.status';
  const bc = refs.bufcreate || 'buffer.create';
  const noop = idFn();
  const co = idFn();
  const names = {
    'function': idFn(),
    'table': idFn(),
    'number': idFn(),
    'boolean': idFn(),
    'string': idFn(),
    'thread': idFn(),
    'buffer': idFn(),
    'dead': idFn(),
    'nil': idFn(),
  };
  const numLit = 1 + (r.randomBytes(1)[0] % 97);
  const code =
    `local ${noop}=function()end ` +
    `local ${co}=${cc}(${noop}) ` +
    `local ${names['function']}=${tp}(${noop}) ` +
    `local ${names['table']}=${tp}({}) ` +
    `local ${names['number']}=${tp}(${numLit}) ` +
    `local ${names['boolean']}=${tp}(true) ` +
    `local ${names['string']}=${tp}(${names['number']}) ` +
    `local ${names['thread']}=${tp}(${co}) ` +
    `local ${names['buffer']}=${tp}(${bc}(0)) ` +
    `local ${names['nil']}=${tp}(nil) ` +
    `${cr}(${co}) ` +
    `local ${names['dead']}=${cs}(${co}) ` +
    `${co}=nil ${noop}=nil`;
  return { names, code };
}

/**
 * Lexer-accurate Luau string-literal eraser for runtime type tags.
 * Skips comments, long-bracket strings ([=[...]=]), interpolated strings (`...`),
 * and any literal >= 24 chars (encrypted ciphertext blobs are never touched).
 * Replaces exact matches for keys in `vaultNames` with their dynamic local name,
 * wrapping single-arg sugar calls `f'table'` into `f(v)` safely.
 */
function eraseTypeLiterals(source, vaultNames) {
  const out = [];
  const n = source.length;
  let i = 0;
  let prevNonWs = '';
  let replaced = 0;

  while (i < n) {
    const ch = source[i];

    // Comments: --[[...]] or --...\n
    if (ch === '-' && i + 1 < n && source[i + 1] === '-') {
      let j = i + 2;
      if (j < n && source[j] === '[') {
        let eq = 0;
        let k = j + 1;
        while (k < n && source[k] === '=') { eq++; k++; }
        if (k < n && source[k] === '[') {
          const close = ']' + '='.repeat(eq) + ']';
          const end = source.indexOf(close, k + 1);
          const stop = end < 0 ? n : end + close.length;
          out.push(source.slice(i, stop));
          i = stop;
          continue;
        }
      }
      const nl = source.indexOf('\n', j);
      const stop = nl < 0 ? n : nl + 1;
      out.push(source.slice(i, stop));
      i = stop;
      continue;
    }

    // Long-bracket strings: [[...]] / [=[...]=]
    if (ch === '[') {
      let eq = 0;
      let k = i + 1;
      while (k < n && source[k] === '=') { eq++; k++; }
      if (k < n && source[k] === '[') {
        const close = ']' + '='.repeat(eq) + ']';
        const end = source.indexOf(close, k + 1);
        const stop = end < 0 ? n : end + close.length;
        out.push(source.slice(i, stop));
        prevNonWs = ']';
        i = stop;
        continue;
      }
    }

    // Short quoted strings: '...' or "..."
    if (ch === "'" || ch === '"') {
      let j = i + 1;
      let hasEscape = false;
      while (j < n) {
        const c = source[j];
        if (c === '\\') { hasEscape = true; j += 2; continue; }
        if (c === ch) { j++; break; }
        j++;
      }
      const raw = source.slice(i, j);
      const inner = raw.slice(1, -1);
      if (!hasEscape && inner.length > 0 && inner.length < 24 && Object.hasOwn(vaultNames, inner)) {
        const varName = vaultNames[inner];
        // Handle Luau call sugar like `fn'table'` or `t[1]'table'`
        const isCallSugar = /[A-Za-z0-9_\])]/.test(prevNonWs);
        const nextCh = j < n ? source[j] : '';
        if (isCallSugar) {
          out.push(`(${varName})`);
        } else {
          // Ensure we never fuse two adjacent identifier chars
          const needTrailSpace = /[A-Za-z0-9_]/.test(nextCh);
          out.push(needTrailSpace ? `${varName} ` : varName);
        }
        prevNonWs = isCallSugar ? ')' : varName[varName.length - 1];
        replaced++;
      } else {
        out.push(raw);
        prevNonWs = ch;
      }
      i = j;
      continue;
    }

    // Backtick interpolated strings (leave untouched)
    if (ch === '`') {
      let j = i + 1;
      let braceDepth = 0;
      while (j < n) {
        const c = source[j];
        if (c === '\\') { j += 2; continue; }
        if (c === '{') { braceDepth++; j++; continue; }
        if (c === '}' && braceDepth > 0) { braceDepth--; j++; continue; }
        if (c === '`' && braceDepth === 0) { j++; break; }
        j++;
      }
      out.push(source.slice(i, j));
      prevNonWs = '`';
      i = j;
      continue;
    }

    out.push(ch);
    if (ch !== ' ' && ch !== '\t' && ch !== '\r' && ch !== '\n') prevNonWs = ch;
    i++;
  }

  return { code: out.join(''), replaced };
}

/**
 * Generates an array of MBA-protected constants for runtime tables.
 */
function scatterU32Array(values, rng, ops = {}) {
  return values.map((v) => opaqueMbaU32(v >>> 0, rng, ops));
}

// ---------------------------------------------------------------------------
// Watermark stripping
// ---------------------------------------------------------------------------
// Three banner generations exist in the wild, plus the v4.x dumper comment:
//
//   v6 (current, comment-free)
//     do local F={n=[[ForgeFuscator]],v=[[6.0-beta]]}end
//   v6.0-beta interim, long-bracket comment form
//     --[==[ ForgeFuscator v6.0-beta | ... ]==]
//   legacy v3.3 / v4.0 / v5.x
//     ([[Protected by ForgeFuscator [v5.2] ]]):gsub('.+',(function()return end));
//   v4.x dumper banner
//     -- ForgeFuscator ( Your Dumper Detect [ v4.0 ] )
//
// `stripForgeWatermark(src)` peels whichever it finds and reports which form
// matched, so re-encrypt / entangle keep working on every previous release.
const LEGACY_WATERMARK_RE = /^\(\[\[Protected by ForgeFuscator \[v[^\]]+\]\s*\]\]\):gsub\([^;]+;\s*/;
const V60_BLOCK_WATERMARK_RE = /^do local F=\{\s*n=\[\[ForgeFuscator\]\]\s*,\s*v=\[\[[^\]]*\]\]\s*\}end;?\s*/;
const V60_COMMENT_WATERMARK_RE = /^--\[==\[\s*ForgeFuscator\s+v[^\]]*\]==\]/;
const LEADING_COMMENT_RE = /^--[^\n]*\n/;

function stripForgeWatermark(src) {
  if (typeof src !== 'string') return { code: src, form: null };
  let m = src.match(V60_BLOCK_WATERMARK_RE);
  if (m) return { code: src.slice(m[0].length), form: 'v6' };
  m = src.match(V60_COMMENT_WATERMARK_RE);
  if (m) return { code: src.slice(m[0].length), form: 'v6-comment' };
  m = src.match(LEGACY_WATERMARK_RE);
  if (m) return { code: src.slice(m[0].length), form: 'legacy' };
  m = src.match(LEADING_COMMENT_RE);
  if (m) return { code: src.slice(m[0].length), form: 'comment' };
  return { code: src, form: null };
}

function hasForgeWatermark(src) {
  if (typeof src !== 'string') return false;
  return V60_BLOCK_WATERMARK_RE.test(src)
    || V60_COMMENT_WATERMARK_RE.test(src)
    || LEGACY_WATERMARK_RE.test(src);
}

/**
 * Generates an array of MBA-protected constants for runtime tables.
 */
function scatterU32Array(values, rng, ops = {}) {
  return values.map((v) => opaqueMbaU32(v >>> 0, rng, ops));
}

module.exports = {
  BUILD_VERSION,
  FORGE_WATERMARK_TAG,
  BUILD_VERSION_V50,
  BUILD_VERSION_V40,
  BUILD_VERSION_V33,
  RIGHTS_WATERMARK_V33,
  RIGHTS_WATERMARK_V40,
  RIGHTS_WATERMARK_V50,
  RIGHTS_WATERMARK_V51,
  RIGHTS_WATERMARK,
  forgeWatermark,
  stripForgeWatermark,
  hasForgeWatermark,
  LEGACY_WATERMARK_RE,
  V60_BLOCK_WATERMARK_RE,
  V60_COMMENT_WATERMARK_RE,
  watermarkVersion,
  DUMPER_BANNER_V33,
  DUMPER_BANNER_V40,
  DUMPER_BANNER_V50,
  MBA_IDENTITY_COUNT: 10,
  lrot32,
  rrot32,
  createIdFactory,
  opaqueMbaU32,
  maskTextMba,
  emitDynamicTypeVault,
  eraseTypeLiterals,
  scatterU32Array,
};
