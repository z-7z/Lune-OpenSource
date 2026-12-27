'use strict';

function makeRng(seed) {
  let s = (seed >>> 0) || 1;
  return function () {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

const KW = new Set([
  'and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'false', 'for',
  'function', 'goto', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat',
  'return', 'then', 'true', 'until', 'while',
]);

const STMT_START = new Set([
  'local', 'return', 'if', 'while', 'for', 'repeat', 'break', 'goto', 'continue',
]);

const EXPR_AFTER = new Set([
  'and', 'or', 'not', 'until', 'while', 'in', 'local', 'return',
  ',', '=', '(', '[', '{',
  '+', '-', '*', '/', '%', '^', '#', '.', '&', '|', '~', ':', '<', '>',
]);

const OP_CHARS = '+-*/%^#.&|~:<>';

const NUM_START = /[0-9]/;
const NUM_CHARS = /[0-9a-zA-Z_.]/;
const ID_CHARS = /[A-Za-z0-9_]/;
const SENT = '\u0000';

function scanLongBracketEnd(src, i, n) {
  const m = /^\[(=*)\[/.exec(src.slice(i));
  const close = ']' + m[1] + ']';
  const e = src.indexOf(close, i + m[0].length);
  return e < 0 ? n : e + close.length;
}

function scanInterpEnd(src, i, n) {
  let j = i + 1;
  while (j < n) {
    const c = src[j];
    if (c === '\\') { j += 2; continue; }
    if (c === '`') return j + 1;
    if (c !== '{') { j++; continue; }
    j++;
    let depth = 1;
    while (j < n && depth > 0) {
      const d = src[j];
      if (d === '"' || d === "'") {
        const q = d;
        j++;
        while (j < n && src[j] !== q) { if (src[j] === '\\') j++; j++; }
        j++;
        continue;
      }
      if (d === '`') { j = scanInterpEnd(src, j, n); continue; }
      if (d === '[' && /^\[(=*)\[/.test(src.slice(j))) {
        j = scanLongBracketEnd(src, j, n);
        continue;
      }
      if (d === '{' || d === '(' || d === '[') depth++;
      else if (d === '}' || d === ')' || d === ']') depth--;
      j++;
    }
  }
  return n;
}

function splitStatements(src) {
  const stmts = [];
  const lits = [];
  let cur = '';
  let block = 0;
  let paren = 0;
  let expectingDo = false;
  let lastWord = '';
  let tBreak = false;
  let tGoto = false;
  let tContinue = false;
  const n = src.length;
  let i = 0;

  const push = () => {
    let t = cur.replace(/\s+/g, ' ').trim();
    if (t) {
      t = t.replace(/([\w\]}]) \(/g, '$1(');
      t = t.replace(/ ([,;:)\]}\?<>])/g, '$1');
      t = t.replace(/([A-Za-z_\)\]]) \./g, '$1.');
      t = t.replace(/\u0000(\d+)\u0000/g, (_m, k) => lits[Number(k)]);
      stmts.push(t);
    }
    cur = '';
  };

  while (i < n) {
    const c = src[i];

    if (c === '-' && src[i + 1] === '-') {
      const lm = /^--\[(=*)\[/.exec(src.slice(i));
      if (lm) {
        const close = ']' + lm[1] + ']';
        const e = src.indexOf(close, i + lm[0].length);
        i = e < 0 ? n : e + close.length;
      } else {
        const e = src.indexOf('\n', i);
        i = e < 0 ? n : e;
      }
      continue;
    }

    if (c === '`') {
      const e = scanInterpEnd(src, i, n);
      lits.push(src.slice(i, e));
      cur += SENT + (lits.length - 1) + SENT;
      i = e;
      lastWord = SENT;
      continue;
    }

    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && src[j] !== c) { if (src[j] === '\\') j++; j++; }
      lits.push(src.slice(i, j + 1));
      cur += SENT + (lits.length - 1) + SENT;
      i = j + 1;
      lastWord = SENT;
      continue;
    }

    if (c === '[') {
      const lb = /^\[(=*)\[/.exec(src.slice(i));
      if (lb) {
        const e = scanLongBracketEnd(src, i, n);
        lits.push(src.slice(i, e));
        cur += SENT + (lits.length - 1) + SENT;
        i = e;
        lastWord = SENT;
        continue;
      }
      paren++; cur += c; i++; lastWord = '['; continue;
    }

    if (c === '@') {
      let j = i + 1;
      while (j < n && ID_CHARS.test(src[j])) j++;
      const a = src.slice(i, j);
      cur += a + ' ';
      lastWord = a;
      i = j;
      continue;
    }

    if (NUM_START.test(c)) {
      let j = i;
      while (j < n && NUM_CHARS.test(src[j])) j++;
      cur += src.slice(i, j);
      i = j;
      lastWord = SENT;
      continue;
    }

    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < n && ID_CHARS.test(src[j])) j++;
      const w = src.slice(i, j);
      if (KW.has(w)) {
        const ep = EXPR_AFTER.has(lastWord) || lastWord.charCodeAt(0) === 64;
        if (w === 'if') {
          const ifExpr = paren > 0 || ep || (lastWord === 'then' && block === 0);
          if (!ifExpr) {
            if (cur.trim() !== '' && block === 0 && paren === 0) push();
            block++;
          }
        } else {
          if (STMT_START.has(w) && cur.trim() !== '' && block === 0 && paren === 0 && !ep) push();
          if (w === 'for' || w === 'while') { block++; expectingDo = true; }
          else if (w === 'do') { if (expectingDo) expectingDo = false; else block++; }
          else if (w === 'function' || w === 'repeat') block++;
          else if (w === 'end' || w === 'until') block--;
          else if (w === 'break' && block === 0 && paren === 0) tBreak = true;
          else if (w === 'continue' && block === 0 && paren === 0) tContinue = true;
          else if (w === 'goto' && block === 0) tGoto = true;
        }
      }
      cur += w + ' ';
      lastWord = w;
      i = j;
      continue;
    }

    if (c === '(' || c === '{') { paren++; cur += c; i++; lastWord = '('; continue; }
    if (c === ')' || c === '}' || c === ']') { paren--; cur += c; i++; lastWord = c; continue; }
    if (c === '.' && src[i + 1] === '.' && src[i + 2] === '.') { cur += '...'; i += 3; lastWord = SENT; continue; }
    if (c === ',' || c === '=') { cur += c; i++; lastWord = c; continue; }
    if (OP_CHARS.indexOf(c) >= 0) { cur += c; i++; lastWord = c; continue; }
    if ((c === ';' || c === '\n' || c === '\r') && block === 0 && paren === 0) { push(); i++; lastWord = ''; continue; }
    cur += c; i++;
  }
  push();
  if (block !== 0) throw new Error('controlflow: unbalanced block structure in body');
  if (paren !== 0) throw new Error('controlflow: unbalanced parentheses in body');
  return { stmts, tBreak, tGoto, tContinue };
}

function scanTypeEnd(s, i, n) {
  let depth = 0;
  let j = i;
  while (j < n) {
    const c = s[j];
    if (c === '"' || c === "'") {
      j++;
      while (j < n && s[j] !== c) { if (s[j] === '\\') j++; j++; }
      j++;
      continue;
    }
    if (c === '-' && s[j + 1] === '>') { j += 2; continue; }
    if (c === '(' || c === '{' || c === '[' || c === '<') { depth++; j++; continue; }
    if (c === ')' || c === '}' || c === ']' || c === '>') { if (depth > 0) depth--; j++; continue; }
    if (depth === 0 && (c === ',' || c === '=')) return j;
    j++;
  }
  return n;
}

const ATTR_RE = /^((?:@[\w.]+ )*)(local )([\s\S]*)$/;

function hoistLocal(stmt) {
  const am = ATTR_RE.exec(stmt);
  if (!am) return { names: [], decls: [], code: stmt };
  const attr = am[1];
  const rest = am[3];

  const fm = /^function\s+([A-Za-z_]\w*)\s*([\s\S]*)$/.exec(rest);
  if (fm) {
    if (!/^[(<]/.test(fm[2])) {
      throw new Error('controlflow: unsupported local function form: ' + stmt.slice(0, 60));
    }
    return { names: [fm[1]], decls: [fm[1]], code: attr + fm[1] + ' = function ' + fm[2] };
  }

  const names = [];
  const decls = [];
  let assignAt = -1;
  let i = 0;
  const n = rest.length;
  for (;;) {
    while (i < n && rest[i] === ' ') i++;
    if (i >= n) break;
    if (rest[i] === '=') { assignAt = i; break; }
    const idm = /^([A-Za-z_]\w*)/.exec(rest.slice(i));
    if (!idm) throw new Error('controlflow: unparsable local statement: ' + stmt.slice(0, 60));
    names.push(idm[1]);
    let decl = idm[1];
    i += idm[0].length;
    while (i < n && rest[i] === ' ') i++;
    if (rest[i] === ':') {
      i++;
      while (i < n && rest[i] === ' ') i++;
      const tEnd = scanTypeEnd(rest, i, n);
      decl += ': ' + rest.slice(i, tEnd).trim();
      i = tEnd;
      while (i < n && rest[i] === ' ') i++;
    }
    decls.push(decl);
    if (rest[i] === ',') { i++; continue; }
    if (rest[i] === '=') { assignAt = i; break; }
    if (i >= n) break;
    throw new Error('controlflow: unparsable local statement: ' + stmt.slice(0, 60));
  }
  if (assignAt < 0) return { names, decls, code: null };
  return { names, decls, code: attr + names.join(', ') + ' ' + rest.slice(assignAt) };
}

const SV_NAMES = ['_z', '_q', '_v', '_k', '_s', '_w', '_r', '_j'];

function flatten(bodySrc, opts) {
  if (opts === undefined) opts = {};
  const rng = makeRng(opts.seed !== undefined ? opts.seed : 1);
  const junkCount = opts.junk !== undefined ? opts.junk : 4;
  const pretty = opts.pretty !== false;
  const ind = pretty ? '\n  ' : ' ';
  const ind2 = pretty ? '\n    ' : ' ';
  const sep = pretty ? '\n    ' : '; ';

  const r = splitStatements(bodySrc);
  if (r.tBreak) throw new Error('controlflow: top-level break conflicts with the dispatcher loop');
  if (r.tContinue) throw new Error('controlflow: top-level continue conflicts with the dispatcher loop');
  if (r.tGoto) throw new Error('controlflow: top-level goto is not supported');

  const hoisted = [];
  const seen = new Set();
  const real = [];
  for (const s of r.stmts) {
    if (/^(?:@[\w.]+ )*local(?: |$)/.test(s)) {
      const h = hoistLocal(s);
      for (let ix = 0; ix < h.names.length; ix++) {
        if (seen.has(h.names[ix])) {
          throw new Error('controlflow: duplicate top-level local: ' + h.names[ix]);
        }
        seen.add(h.names[ix]);
        hoisted.push(h.decls[ix]);
      }
      if (h.code !== null) real.push(h.code);
    } else {
      real.push(s);
    }
  }
  const k = real.length;
  if (k === 0) throw new Error('controlflow: empty body');

  const used = new Set();
  const newState = () => {
    let v;
    do { v = 1 + Math.floor(rng() * 0xffffff); } while (used.has(v));
    used.add(v);
    return v;
  };
  const states = real.map(newState);
  const EXIT = newState();
  const junk = [];
  for (let j = 0; j < junkCount; j++) junk.push({ s: newState(), to: newState() });

  let SV = opts.stateVar;
  if (SV === undefined) {
    const pool = SV_NAMES.filter((nm) => !seen.has(nm));
    SV = pool.length ? pool[Math.floor(rng() * pool.length)] : '_sv' + newState().toString(16);
  } else if (seen.has(SV)) {
    throw new Error('controlflow: state variable "' + SV + '" collides with a top-level local');
  }

  const hx = (v) => '0x' + v.toString(16).padStart(6, '0');

  const cases = [];
  for (let idx = 0; idx < k; idx++) {
    const stmt = real[idx];
    const head = SV + ' == ' + hx(states[idx]) + ' then' + ind2;
    if (/^return(?: |$)/.test(stmt)) {
      cases.push(head + stmt);
    } else {
      const next = idx + 1 < k ? states[idx + 1] : EXIT;
      cases.push(head + stmt + sep + SV + ' = ' + hx(next));
    }
  }
  for (const j of junk) {
    cases.push(SV + ' == ' + hx(j.s) + ' then' + ind2 +
      'local _ = ' + hx(1 + Math.floor(rng() * 0xffffff)) + sep + SV + ' = ' + hx(j.to));
  }
  for (let p = cases.length - 1; p > 0; p--) {
    const q = Math.floor(rng() * (p + 1));
    const t = cases[p];
    cases[p] = cases[q];
    cases[q] = t;
  }

  const parts = [];
  if (hoisted.length) parts.push('local ' + hoisted.join(', '));
  parts.push('local ' + SV + ' = ' + hx(states[0]));
  parts.push('while true do' + ind + 'if ' + cases.join(' elseif ') +
    ' else' + ind2 + 'break' + ind + 'end' + ind + 'end');

  const code = parts.join(pretty ? '\n' : ' ');
  return {
    code,
    stats: {
      statements: k,
      hoisted: hoisted.length,
      states: k + 1 + junk.length,
      junk: junk.length,
      sizeIn: bodySrc.length,
      sizeOut: code.length,
    },
  };
}

module.exports = { flatten, splitStatements };
