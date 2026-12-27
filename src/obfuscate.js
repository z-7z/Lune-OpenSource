'use strict';

/**
 * Lune-Bot obfuscator core.
 *
 * A small, honest, token-based Lua/Luau obfuscator:
 *   minimum  - strip comments, rename locals
 *   normal   - + string encryption, number expressions
 *   maximum  - + longer names, per-string keys, light dead code
 *
 * This is obfuscation, not strong protection: anyone determined can
 * reverse it. It never executes the input.
 */

const KEYWORDS = new Set([
  'and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'export',
  'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or',
  'repeat', 'return', 'then', 'true', 'type', 'typeof', 'until', 'while',
]);

const LEVELS = ['minimum', 'normal', 'maximum'];
const DIALECTS = ['lua', 'luajit', 'luau'];

// ---------------------------------------------------------------- tokenizer

function tokenize(source) {
  const tokens = [];
  let i = 0;
  const n = source.length;

  const longBracketAt = (pos) => {
    // Returns {level, contentStart} if source[pos] opens a long bracket.
    if (source[pos] !== '[') return null;
    let j = pos + 1;
    while (source[j] === '=') j++;
    if (source[j] !== '[') return null;
    return { level: j - pos - 1, contentStart: j + 1 };
  };

  while (i < n) {
    const c = source[i];

    if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '\f' || c === '\v') {
      i++;
      continue;
    }

    // Comments
    if (c === '-' && source[i + 1] === '-') {
      const lb = longBracketAt(i + 2);
      if (lb) {
        const close = ']' + '='.repeat(lb.level) + ']';
        const end = source.indexOf(close, lb.contentStart);
        i = end === -1 ? n : end + close.length;
      } else {
        const end = source.indexOf('\n', i);
        i = end === -1 ? n : end;
      }
      continue;
    }

    // Strings
    if (c === '"' || c === "'") {
      let j = i + 1;
      let value = '';
      while (j < n && source[j] !== c) {
        if (source[j] === '\\') {
          const esc = source[j + 1];
          const simple = { n: '\n', t: '\t', r: '\r', a: '\a', b: '\b', f: '\f', v: '\v', '\\': '\\', '"': '"', "'": "'" };
          if (esc === 'x') {
            value += String.fromCharCode(parseInt(source.substr(j + 2, 2), 16) || 0);
            j += 4;
          } else if (esc === 'u' && source[j + 2] === '{') {
            const close = source.indexOf('}', j + 3);
            const cp = parseInt(source.slice(j + 3, close), 16) || 0;
            value += String.fromCodePoint(cp);
            j = close + 1;
          } else if (esc >= '0' && esc <= '9') {
            let digits = '';
            let k = j + 1;
            while (k < n && digits.length < 3 && source[k] >= '0' && source[k] <= '9') digits += source[k++];
            value += String.fromCharCode(parseInt(digits, 10) & 0xff);
            j = k;
          } else if (esc === '\n') {
            value += '\n';
            j += 2;
          } else if (esc === 'z') {
            j += 2;
            while (j < n && /\s/.test(source[j])) j++;
          } else {
            value += simple[esc] !== undefined ? simple[esc] : esc;
            j += 2;
          }
        } else {
          value += source[j];
          j++;
        }
      }
      tokens.push({ type: 'string', value, raw: source.slice(i, j + 1) });
      i = j + 1;
      continue;
    }

    const lb = longBracketAt(i);
    if (lb) {
      const close = ']' + '='.repeat(lb.level) + ']';
      const end = source.indexOf(close, lb.contentStart);
      let value = end === -1 ? source.slice(lb.contentStart) : source.slice(lb.contentStart, end);
      if (value.startsWith('\n')) value = value.slice(1); // Lua skips first newline
      tokens.push({ type: 'string', value, raw: source.slice(i, end === -1 ? n : end + close.length) });
      i = end === -1 ? n : end + close.length;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(source[i + 1] || ''))) {
      let j = i;
      if (source[j] === '0' && (source[j + 1] === 'x' || source[j + 1] === 'X')) {
        j += 2;
        while (j < n && /[0-9a-fA-F_]/.test(source[j])) j++;
      } else if (source[j] === '0' && (source[j + 1] === 'b' || source[j + 1] === 'B')) {
        j += 2;
        while (j < n && /[01_]/.test(source[j])) j++;
      } else {
        while (j < n && /[0-9_]/.test(source[j])) j++;
        if (source[j] === '.' && source[j + 1] !== '.') {
          j++;
          while (j < n && /[0-9_]/.test(source[j])) j++;
        }
        if (source[j] === 'e' || source[j] === 'E') {
          j++;
          if (source[j] === '+' || source[j] === '-') j++;
          while (j < n && /[0-9]/.test(source[j])) j++;
        }
      }
      tokens.push({ type: 'number', value: source.slice(i, j) });
      i = j;
      continue;
    }

    // Names / keywords
    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z0-9_]/.test(source[j])) j++;
      const word = source.slice(i, j);
      tokens.push({ type: KEYWORDS.has(word) ? 'keyword' : 'name', value: word });
      i = j;
      continue;
    }

    // Operators / punctuation (longest first)
    const three = source.substr(i, 3);
    const two = source.substr(i, 2);
    if (three === '...' || three === '..=') {
      tokens.push({ type: 'op', value: three });
      i += 3;
    } else if (['==', '~=', '<=', '>=', '..', '::', '->', '+=', '-=', '*=', '/=', '%=', '^='].includes(two)) {
      tokens.push({ type: 'op', value: two });
      i += 2;
    } else {
      tokens.push({ type: 'op', value: c });
      i++;
    }
  }
  return tokens;
}

// ------------------------------------------------------------------- helpers

function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeNameGen(rng, taken, length) {
  const letters = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const chars = letters + '0123456789_';
  return function next() {
    for (;;) {
      let name = '_';
      for (let k = 0; k < length; k++) {
        name += (k === 0 ? letters : chars)[Math.floor(rng() * (k === 0 ? letters.length : chars.length))];
      }
      if (!taken.has(name) && !KEYWORDS.has(name)) {
        taken.add(name);
        return name;
      }
    }
  };
}

function parseNumber(raw) {
  const clean = raw.replace(/_/g, '');
  if (/^0[xX]/.test(clean)) return parseInt(clean, 16);
  if (/^0[bB]/.test(clean)) return parseInt(clean.slice(2), 2);
  return Number(clean);
}

// ------------------------------------------------------------- main transform

function obfuscate(source, options = {}) {
  const level = LEVELS.includes(options.level) ? options.level : 'normal';
  const dialect = DIALECTS.includes(options.dialect) ? options.dialect : 'luau';
  const rng = options.seed !== undefined
    ? mulberry32(options.seed)
    : mulberry32((Math.random() * 0xffffffff) >>> 0);
  const tokens = tokenize(String(source));

  const taken = new Set(tokens.filter((t) => t.type === 'name').map((t) => t.value));
  const nameLength = level === 'maximum' ? 10 : level === 'normal' ? 7 : 5;
  const nextName = makeNameGen(rng, taken, nameLength);
  const decoderName = nextName(); // constant-pool table name
  const poolEntries = [];
  const poolIndex = new Map();

  // Scope stack: each frame is {vars: Map<original, renamed>, kind}
  const scopes = [{ vars: new Map(), kind: 'root' }];
  const lookup = (name) => {
    for (let s = scopes.length - 1; s >= 0; s--) {
      if (scopes[s].vars.has(name)) return scopes[s].vars.get(name);
    }
    return null;
  };
  const declare = (name) => {
    const renamed = nextName();
    scopes[scopes.length - 1].vars.set(name, renamed);
    return renamed;
  };

  const out = [];
  let braceDepth = 0;
  let parenDepth = 0;
  let bracketDepth = 0;
  // Locals whose initializer is still being emitted: `local x = x` must
  // read the outer x, so registration waits for the next statement.
  let pending = [];
  const declarePending = (name, activateOnDo = false) => {
    const renamed = nextName();
    pending.push({
      name, renamed, scope: scopes[scopes.length - 1], activateOnDo,
      braceDepth, parenDepth, bracketDepth, scopeLen: scopes.length,
    });
    return renamed;
  };
  const activatePending = (force = false) => {
    const rest = [];
    for (const item of pending) {
      if (force || !item.activateOnDo) item.scope.vars.set(item.name, item.renamed);
      else rest.push(item);
    }
    pending = rest;
  };
  const canEndExpr = (t) => t && (t.type === 'name' || t.type === 'number' || t.type === 'string'
    || t.value === ')' || t.value === ']' || t.value === '}' || t.value === 'end'
    || t.value === 'true' || t.value === 'false' || t.value === 'nil' || t.value === '...');
  const atBase = (item) => braceDepth === item.braceDepth && parenDepth === item.parenDepth
    && bracketDepth === item.bracketDepth && scopes.length === item.scopeLen;
  const isStatementStart = (tok, prev, next) => {
    if (tok.value === ';') return true;
    if (tok.type === 'keyword'
        && ['local', 'function', 'if', 'for', 'while', 'repeat', 'return', 'break', 'do', 'end', 'else', 'elseif', 'until'].includes(tok.value)
        && canEndExpr(prev)) return true;
    if (tok.type === 'name' && canEndExpr(prev) && next
        && (['=', '(', ':', '.', ',', '[', '+=', '-=', '*=', '/=', '%=', '^=', '..=', '{'].includes(next.value)
            || next.type === 'string')) return true;
    return false;
  };
  let pendingFunctionParams = false; // next '(' opens a parameter list
  let expectBlockDo = 0; // while/for waiting for their `do`
  let repeatUntil = null;

  const prevOut = () => out[out.length - 1];
  const emit = (text) => out.push(text);

  for (let idx = 0; idx < tokens.length; idx++) {
    const tok = tokens[idx];
    const prev = tokens[idx - 1];
    const next = tokens[idx + 1];

    if (pending.length && pending.some((item) => !item.activateOnDo && atBase(item))
        && isStatementStart(tok, prev, next)) {
      activatePending();
    }
    if (repeatUntil && braceDepth === repeatUntil.braceDepth
        && parenDepth === repeatUntil.parenDepth && bracketDepth === repeatUntil.bracketDepth
        && scopes.length === repeatUntil.scopeLen && isStatementStart(tok, prev, next)
        && tok.value !== 'until') {
      if (scopes.length > 1) scopes.pop();
      repeatUntil = null;
    }

    if (tok.type === 'keyword') {
      switch (tok.value) {
        case 'function': {
          // local function name(...) / function a.b:c(...)
          const prevIsLocal = prev && prev.type === 'keyword' && prev.value === 'local';
          scopes.push({ vars: new Map(), kind: 'function' });
          emit('function');
          pendingFunctionParams = true;
          if (next && next.type === 'name') {
            // function name: declare if local, otherwise leave (global/field path)
            idx++;
            if (prevIsLocal) {
              // declare in the enclosing scope so recursion sees it
              const fnScope = scopes.pop();
              const renamed = declare(next.value);
              scopes.push(fnScope);
              emit(renamed);
            } else {
              // function obj:method() / function obj.field() — the base
              // name is a normal reference and may be a renamed local.
              emit(lookup(next.value) || next.value);
            }
            // consume .field / :method path untouched
            while (tokens[idx + 1] && (tokens[idx + 1].value === '.' || tokens[idx + 1].value === ':')
                   && tokens[idx + 2] && tokens[idx + 2].type === 'name') {
              if (tokens[idx + 1].value === ':') {
                // implicit `self` parameter shadows any outer local
                scopes[scopes.length - 1].vars.set('self', 'self');
              }
              emit(tokens[idx + 1].value + tokens[idx + 2].value);
              idx += 2;
            }
          }
          continue;
        }
        case 'local': {
          emit('local');
          // local function ... handled by the function case next round
          if (next && next.type === 'keyword' && next.value === 'function') continue;
          // local a, b [: type] [= ...]
          let j = idx + 1;
          while (tokens[j] && tokens[j].type === 'name') {
            emit(declarePending(tokens[j].value));
            j++;
            if (tokens[j] && tokens[j].value === ',') { emit(','); j++; continue; }
            break;
          }
          idx = j - 1;
          continue;
        }
        case 'for': {
          scopes.push({ vars: new Map(), kind: 'for' });
          expectBlockDo++;
          emit('for');
          let j = idx + 1;
          while (tokens[j] && tokens[j].type === 'name') {
            emit(declarePending(tokens[j].value, true));
            j++;
            if (tokens[j] && tokens[j].value === ',') { emit(','); j++; continue; }
            break;
          }
          idx = j - 1;
          continue;
        }
        case 'while':
          scopes.push({ vars: new Map(), kind: 'while' });
          expectBlockDo++;
          emit('while');
          continue;
        case 'if':
          scopes.push({ vars: new Map(), kind: 'if' });
          emit('if');
          continue;
        case 'elseif':
        case 'else':
          activatePending();
          if (scopes[scopes.length - 1].kind === 'if') scopes[scopes.length - 1].vars.clear();
          emit(tok.value);
          continue;
        case 'do':
          activatePending(true);
          if (expectBlockDo > 0) {
            expectBlockDo--;
          } else {
            scopes.push({ vars: new Map(), kind: 'do' });
          }
          emit('do');
          continue;
        case 'repeat':
          scopes.push({ vars: new Map(), kind: 'repeat' });
          emit('repeat');
          continue;
        case 'until':
          // repeat locals stay visible in the until condition; pop after it.
          // Approximation: pop now only if no condition names resolve inside.
          repeatUntil = { braceDepth, parenDepth, bracketDepth, scopeLen: scopes.length };
          emit('until');
          continue;
        case 'end': {
          if (scopes.length > 1) scopes.pop();
          emit('end');
          continue;
        }
        default:
          emit(tok.value);
          continue;
      }
    }

    if (tok.type === 'op' && tok.value === '(' && pendingFunctionParams) {
      pendingFunctionParams = false;
      emit('(');
      let j = idx + 1;
      let depth = 1;
      let expectParam = true;
      while (tokens[j] && depth > 0) {
        const t = tokens[j];
        if (t.value === '(') depth++;
        if (t.value === ')') { depth--; if (depth === 0) break; }
        if (depth === 1 && expectParam && t.type === 'name') {
          emit(declare(t.value));
          expectParam = false;
          j++;
          continue;
        }
        if (depth === 1 && t.value === ',') expectParam = true;
        // type annotations and defaults pass through with renaming below
        if (t.type === 'name' && !(tokens[j - 1] && (tokens[j - 1].value === '.' || tokens[j - 1].value === ':'))) {
          emit(lookup(t.value) || t.value);
        } else if (t.type === 'string' && level !== 'minimum') {
          emit(encodeString(t.value));
        } else {
          emit(t.type === 'string' ? quote(t.value) : t.value);
        }
        j++;
      }
      emit(')');
      idx = j;
      continue;
    }

    if (tok.type === 'name') {
      const isField = prev && (prev.value === '.' || prev.value === ':');
      const isTableKey = braceDepth > 0 && next && next.value === '='
        && prev && (prev.value === '{' || prev.value === ',' || prev.value === ';');
      if (isField || isTableKey) {
        emit(tok.value);
      } else {
        emit(lookup(tok.value) || tok.value);
      }
      continue;
    }

    if (tok.type === 'string') {
      if (level === 'minimum') {
        emit(quote(tok.value));
      } else {
        const call = encodeString(tok.value);
        // f"str" sugar needs parentheses around the decoder call
        const sugar = prev && (prev.type === 'name' || prev.value === ')' || prev.value === ']' || prev.value === '}');
        emit(sugar ? '(' + call + ')' : call);
      }
      continue;
    }

    if (tok.type === 'number') {
      emit(level === 'minimum' ? tok.value : encodeNumber(tok.value));
      continue;
    }

    if (tok.value === '{') braceDepth++;
    if (tok.value === '}') braceDepth = Math.max(0, braceDepth - 1);
    if (tok.value === '(') parenDepth++;
    if (tok.value === ')') parenDepth = Math.max(0, parenDepth - 1);
    if (tok.value === '[') bracketDepth++;
    if (tok.value === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    emit(tok.value);
  }

  function quote(value) {
    return '"' + value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')
      .replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t') + '"';
  }

  function encodeString(value) {
    // Strings live in a small encoded constant pool (a deliberately
    // simple container — no bytecode, no virtualization).
    if (poolIndex.has(value)) return `${decoderName}[${poolIndex.get(value)}]`;
    const bytes = Buffer.from(value, 'utf8');
    const key = level === 'maximum' ? 1 + Math.floor(rng() * 254) : 0x5a;
    const encoded = [...bytes].map((b, i) => b ^ ((key + i) & 0xff));
    const sum = encoded.reduce((acc, b) => (acc + b) % 1000003, 0);
    poolEntries.push({ encoded, key, sum });
    const index = poolEntries.length;
    poolIndex.set(value, index);
    return `${decoderName}[${index}]`;
  }

  function encodeNumber(raw) {
    const value = parseNumber(raw);
    if (!Number.isFinite(value)) return raw;
    if (Number.isInteger(value) && Math.abs(value) < 1e15) {
      const k = 1 + Math.floor(rng() * 999);
      return level === 'maximum'
        ? `((${value + k}-${k})+(${k}-${k}))`
        : `(${value + k}-${k})`;
    }
    return `(${value}*2/2)`;
  }

  const body = joinTokens(out);

  // Watermark: a plain comment only. Deleting it does not affect the script.
  // All other comments are stripped by the tokenizer, so this is the only one.
  let header = '-- Lune Project Open Source https://github.com/z-7z/Lune-OpenSource\n';
  if (level !== 'minimum' && poolEntries.length) {
    // Simplified integrity check (maximum only): one checksum per pool
    // entry. This is intentionally weak — it only catches casual edits.
    const bx = dialect === 'luajit'
      ? 'local bx=bit.bxor'
      : dialect === 'luau'
        ? 'local bx=bit32.bxor'
        : 'local bx=function(a,b)local r,p=0,1 while a>0 or b>0 do local x,y=a%2,b%2 if x~=y then r=r+p end a=(a-x)/2 b=(b-y)/2 p=p*2 end return r end';
    const entries = poolEntries.map((entry, i) => {
      const sumArg = level === 'maximum' ? `,${entry.sum}` : '';
      return `p[${i + 1}]=d({${entry.encoded.join(',')}},${entry.key}${sumArg})`;
    }).join(' ');
    header += `local ${decoderName}=(function()${bx} local d=function(t,k,s)if s then local c=0 for i=1,#t do c=(c+t[i])%1000003 end if c~=s then error("Lune: integrity check failed")end end local o={}for i=1,#t do o[i]=string.char(bx(t[i],(k+i-1)%256))end return table.concat(o)end local p={} ${entries} return p end)()\n`;
  }
  if (level === 'maximum') {
    const dead = nextName();
    const dead2 = nextName();
    header += `local ${dead}=(function()local ${dead2}=0 for _i=1,3 do ${dead2}=${dead2}+_i end return ${dead2} end)()\n`
      + `if (1==2) then print(${dead}) end\n`;
  }

  return header + body + '\n';
}

function joinTokens(parts) {
  let result = '';
  for (const part of parts) {
    if (!result) { result = part; continue; }
    const last = result[result.length - 1];
    const first = part[0];
    const needSpace =
      (/[A-Za-z0-9_]/.test(last) && /[A-Za-z0-9_]/.test(first)) ||
      (last === '-' && first === '-') ||
      (last === '.' && /[0-9]/.test(first)) ||
      (last === '(' && first === '(' && false);
    result += (needSpace ? ' ' : '') + part;
  }
  return result;
}

module.exports = { obfuscate, tokenize, LEVELS, DIALECTS };
