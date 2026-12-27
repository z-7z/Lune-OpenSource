'use strict';

// ForgeFuscator v3.3 — Cryptographic Entangler for existing PV32 (v3.2) artifacts.
//
// Upgrades an already-sealed v3.2 (PV32) script to [v3.3] WITHOUT decrypting or
// losing a single byte of the inner payload AND WITHOUT requiring `loadstring`
// (100% Roblox Studio no-loadstring compatible AND Delta executor proxy-safe!):
//   1. Strips ALL 65+ remaining plaintext runtime type literals ('function',
//      'table', 'number', 'boolean', 'string', 'thread', 'buffer', 'dead') via
//      lexer-accurate replacement with a dynamic zero-literal runtime Type Vault.
//   2. Prepends Anti-Tamper v4.3 (14 zero-yield, Delta-proxy-safe checks) +
//      10-identity MBA Key Circuit + Dual 16-entry Mini-S-Box finalizer +
//      optional 3-stage Blind Dual-Round Challenge-Response Honeypots (with
//      safe no-loadstring fallback only when loadstring == nil; hooked/stubbed
//      loadstring poisons the key!).
//   3. CRYPTOGRAPHICALLY ENTANGLES the inner PV32 loader invocation key `K`
//      and accumulator arg `aj` with the Anti-Tamper v4.3 accumulator `_v33Acc`:
//        `ak(bit32.bxor(K ^ expectedAcc, _v33Acc), bit32.bxor(aj, bit32.bxor(_v33Acc, expectedAcc)), ...)`
//      Removing or patching the outer v3.3 guard breaks PV32 decryption silently!
//   4. Wraps the guard in a single-line darklua-minified scope, upgrades the
//      rights banner to [v3.3], and validates with `luau-compile --binary`.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { root, tool } = require('./tools');
const { compile } = require('./compiler');
const {
  RIGHTS_WATERMARK_V33,
  stripForgeWatermark,
  opaqueMbaU32,
  eraseTypeLiterals,
} = require('./guard-scatter');
const { buildAntiTamperV43 } = require('./bootstraps');

const DARKLUA_CONFIG = path.join(root, '.darklua.json');

function defaultRng() {
  return {
    randomBytes: (n) => crypto.randomBytes(n),
    randomInt: (a, b) => (b === undefined ? crypto.randomInt(a) : crypto.randomInt(a, b + 1)),
  };
}

/**
 * Evaluates a simple v3.2 MBA tail key expression involving `a(...)` (= bit32.bxor),
 * `+`, `-`, `% 4294967296`, parentheses, and unsigned integer literals.
 */
function evalV32KeyExpr(expr) {
  const trimmed = expr.trim();
  // Safe recursive check: only digits, commas, parens, whitespace, +, -, %, and `a`
  if (!/^[0-9,+\-%()a\s]+$/.test(trimmed)) return null;
  const bxor = (...args) => {
    let r = 0;
    for (const x of args) r = (r ^ (x >>> 0)) >>> 0;
    return r >>> 0;
  };
  // Convert Lua `% 4294967296` (non-negative modulus) safely using helper
  const jsExpr = trimmed
    .replace(/\ba\s*\(/g, 'bxor(')
    .replace(/%4294967296/g, '>>> 0');
  try {
    const fn = new Function('bxor', `"use strict"; return ((${jsExpr}) >>> 0);`);
    const v = fn(bxor);
    if (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 0xffffffff) {
      return v >>> 0;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * Parses the v3.2 tail invocation:
 *   `local ak=J J=nil return ak(<keyExpr>,<aj>,<ab>,<aa>,...)`
 */
function locateV32TailCall(body) {
  const windowStart = Math.max(0, body.length - 512);
  const tailSlice = body.slice(windowStart);
  const re = /local ([A-Za-z_]\w*)=([A-Za-z_]\w*) \2=nil return \1\((.+),([A-Za-z_]\w*),([A-Za-z_]\w*),([A-Za-z_]\w*),\.\.\.\)\s*$/;
  const m = tailSlice.match(re);
  if (!m) return null;
  // Ensure `m[3]` has balanced parentheses (it's the first argument `<keyExpr>`)
  let depth = 0;
  for (const ch of m[3]) {
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    if (depth < 0) return null;
  }
  if (depth !== 0) return null;
  return {
    fullMatch: m[0],
    index: windowStart + m.index,
    akVar: m[1],
    jVar: m[2],
    keyExpr: m[3],
    ajVar: m[4],
    abVar: m[5],
    aaVar: m[6],
  };
}

function minifyGuard(code) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ff-v33-'));
  try {
    const inp = path.join(dir, 'in.luau');
    const out = path.join(dir, 'out.luau');
    fs.writeFileSync(inp, code, 'utf8');
    const res = spawnSync(tool('darklua'), ['process', inp, out, '--config', DARKLUA_CONFIG], {
      encoding: 'utf8',
      timeout: 60000,
      maxBuffer: 16 * 1024 * 1024,
      windowsHide: true,
    });
    if (res.error) throw res.error;
    if (res.status !== 0) throw new Error(res.stderr || res.stdout || 'darklua failed');
    return fs.readFileSync(out, 'utf8').trim();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Upgrades an existing ForgeFuscator v3.2 (PV32) Luau file to [v3.3]
 * with Anti-Tamper v4.3, 10-identity MBA entanglement, optional 3-stage
 * blind honeypots, and zero plaintext runtime type literals.
 *
 * @param {string} v32Source Existing v3.2 artifact source
 * @param {object} [options]
 * @returns {{ code: string, stats: object }}
 */
function entangleV32ToV33(v32Source, options = {}) {
  const rng = options.rng || defaultRng();
  const enableHoneypots = options.enableHoneypots !== false;
  const requireLoadstring = !!options.requireLoadstring;
  const maxClockDriftSec = options.maxClockDriftSec ?? 6.0;

  // Strip the leading banner. Accepts the current v6 form, the legacy
  // v3.3/v4.0/v5.x `([[...]]):gsub(...)` form, and a bare `--` comment line, so
  // artifacts from any previous release can still be entangled.
  const bannerRe = /^\(\[\[Protected by ForgeFuscator \[v3\.\d+\] \]\]\):gsub\([^;]+\);/;
  const bannerStrip = stripForgeWatermark(v32Source);
  if (!bannerStrip.form && !bannerRe.test(v32Source)) {
    throw new Error('entangleV32ToV33: input does not begin with a ForgeFuscator banner (v3.x or v6)');
  }
  let inner = bannerStrip.form ? bannerStrip.code : v32Source.replace(bannerRe, '');

  // Collect reserved top-level variable names used by the inner v3.2 code so we never shadow them
  const reserved = new Set();
  for (const m of inner.slice(0, 4096).matchAll(/\b[A-Za-z_][A-Za-z0-9_]{0,3}\b/g)) {
    reserved.add(m[0]);
  }
  // Reserve short 1-2 char names (`a..z`, `A..Z`, `aa..az`) used by darklua-minified v3.2
  for (let i = 0; i < 26; i++) {
    const lo = String.fromCharCode(97 + i);
    const hi = String.fromCharCode(65 + i);
    reserved.add(lo);
    reserved.add(hi);
    for (let j = 0; j < 26; j++) reserved.add(lo + String.fromCharCode(97 + j));
  }

  // Locate v3.2 tail loader invocation for cryptographic entanglement
  const tail = locateV32TailCall(inner);
  if (!tail) {
    throw new Error('entangleV32ToV33: could not locate v3.2 tail loader call for entanglement');
  }
  const exactKey = evalV32KeyExpr(tail.keyExpr);
  if (exactKey === null) {
    throw new Error(`entangleV32ToV33: unsupported v3.2 tail key expression: ${tail.keyExpr}`);
  }

  // Build Anti-Tamper v4.3 (14 checks) + 3-stage blind honeypots + dynamic zero-literal type vault
  // Use a unique prefix-safe IIFE returning `(acc, tFn, tTb, tNm, tBl, tSt, tTh, tBf, tDd)`
  // so darklua can fully rename every internal guard identifier with ZERO collisions against v3.2!
  const at = buildAntiTamperV43(rng, {
    enableHoneypots,
    requireLoadstring,
    maxClockDriftSec,
    watermarkTag: 'FF-V33-PV32E',
  });

  const guardIifeRaw =
    `return (function() ${at.code} ` +
    `return ${at.accVar},` +
    `${at.typeVault.names['function']},` +
    `${at.typeVault.names['table']},` +
    `${at.typeVault.names['number']},` +
    `${at.typeVault.names['boolean']},` +
    `${at.typeVault.names['string']},` +
    `${at.typeVault.names['thread']},` +
    `${at.typeVault.names['buffer']},` +
    `${at.typeVault.names['dead']},` +
    `${at.typeVault.names['nil']} end)()`;

  const guardMin = minifyGuard(guardIifeRaw).replace(/^return\s*/, '');

  // Generate collision-free outer binding names (6-char mixed names absent from inner)
  const mkSafe = () => {
    for (;;) {
      const s = '_v' + rng.randomBytes(3).toString('hex');
      if (!inner.includes(s) && !reserved.has(s)) {
        reserved.add(s);
        return s;
      }
    }
  };
  const vAcc = mkSafe();
  const outerVault = {
    'function': mkSafe(),
    'table': mkSafe(),
    'number': mkSafe(),
    'boolean': mkSafe(),
    'string': mkSafe(),
    'thread': mkSafe(),
    'buffer': mkSafe(),
    'dead': mkSafe(),
    'nil': mkSafe(),
  };

  // Erase ALL plaintext type literals from the inner v3.2 VM/bootstrap!
  const erased = eraseTypeLiterals(inner, outerVault);
  inner = erased.code;

  // Also scrub the single `'.+'` in the rights watermark? Wait: keep standard banner header
  // format `([[Protected by ForgeFuscator [v3.3] ]]):gsub(...)` and verify zero type literals!
  // Now cryptographically entangle BOTH `keyExpr` (exact u32 ^ expectedAcc ^ vAcc)
  // AND `aj` (`bit32.bxor(aj, bit32.bxor(vAcc, mba(expectedAcc)))`)!
  // Re-locate tail on the erased `inner`
  const tail2 = locateV32TailCall(inner);
  if (!tail2) {
    throw new Error('entangleV32ToV33: lost tail call after literal erasure');
  }
  const ops = { bxor: 'a', band: 'e', bor: 'f', lrot: 'b' }; // inner v3.2 binds a=bxor,b=lrotate,e=band,f=bor!
  const maskedKey = (exactKey ^ at.expectedAcc) >>> 0;
  const entKeyExpr = `a(${opaqueMbaU32(maskedKey, rng, ops)},${vAcc})`;
  const entAjExpr = `a(${tail2.ajVar},a(${vAcc},${opaqueMbaU32(at.expectedAcc, rng, ops)}))`;
  const vKeyTmp = mkSafe();
  const newTail =
    `local ${tail2.akVar}=${tail2.jVar} ${tail2.jVar}=nil ` +
    `local ${vKeyTmp}=${entKeyExpr} ` +
    `local ${vKeyTmp}j=${entAjExpr} ` +
    `${vAcc}=0 ` +
    `return ${tail2.akVar}(${vKeyTmp},${vKeyTmp}j,${tail2.abVar},${tail2.aaVar},...)`;

  inner = inner.slice(0, tail2.index) + newTail;

  // Bind all 10 returned values from the minified Anti-Tamper v4.3 IIFE
  const bindingList = [
    vAcc,
    outerVault['function'],
    outerVault['table'],
    outerVault['number'],
    outerVault['boolean'],
    outerVault['string'],
    outerVault['thread'],
    outerVault['buffer'],
    outerVault['dead'],
    outerVault['nil'],
  ].join(',');

  // Note: avoid adding more top-level locals inside the inner chunk by wrapping in an outer closure
  // only if needed — v3.2 has ~38 top-level locals (well under Luau's 200-local limit!).
  const code = `${RIGHTS_WATERMARK_V33}local ${bindingList}=${guardMin} ${inner}`;

  if (/[\r\n]/.test(code)) {
    throw new Error('entangleV32ToV33: output contains newline');
  }

  // Validate compiled Luau binary bytecode cleanly!
  compile(code);

  // Verify zero remaining plaintext type literals outside >=48-char string blobs
  const stripped = code
    .replace(/\[(=*)\[[\s\S]*?\]\1\]/g, (m) => (m.length >= 48 ? '[]' : m))
    .replace(/"(?:\\.|[^"\\]){48,}"/g, '""')
    .replace(/'(?:\\.|[^'\\]){48,}'/g, "''");
  const remainingTypeLits = [];
  for (const tag of Object.keys(outerVault)) {
    if (stripped.includes(`'${tag}'`) || stripped.includes(`"${tag}"`)) {
      remainingTypeLits.push(tag);
    }
  }

  return {
    code,
    stats: {
      inputBytes: Buffer.byteLength(v32Source, 'utf8'),
      outputBytes: Buffer.byteLength(code, 'utf8'),
      deltaBytes: Buffer.byteLength(code, 'utf8') - Buffer.byteLength(v32Source, 'utf8'),
      typeLiteralsErased: erased.replaced,
      remainingTypeLiterals: remainingTypeLits,
      antiTamperChecks: at.checkCount,
      honeypots: at.honeypotCount,
      entangledKeyMasked: true,
      singleLine: !/[\r\n]/.test(code),
    },
  };
}

module.exports = {
  entangleV32ToV33,
  evalV32KeyExpr,
  locateV32TailCall,
};
