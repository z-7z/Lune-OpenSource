'use strict';

/**
 * Luau -> Lua source lowering for the Lune Logger sandbox.
 *
 * The logger runs inside a plain Lua WASM VM, so Luau-only syntax
 * (compound assignment, type annotations, string interpolation,
 * `continue`) used to die with a syntax error before anything was
 * recorded. This pass lowers the common cases to plain Lua. It is
 * token-aware: strings and comments are never rewritten.
 *
 * Honest limits: exotic type syntax and if-expressions are not
 * lowered; those scripts still fail with a clear syntax error.
 */

// Split source into code / string / comment segments.
function segment(source) {
  const parts = [];
  let i = 0;
  let codeStart = 0;
  const n = source.length;
  const pushCode = (end) => {
    if (end > codeStart) parts.push({ type: 'code', text: source.slice(codeStart, end) });
  };
  while (i < n) {
    const c = source[i];
    const c2 = source[i + 1] || '';
    if (c === '-' && c2 === '-') {
      // comment (line or long)
      let end;
      const long = source.slice(i).match(/^--\[(=*)\[/);
      if (long) {
        const close = ']' + long[1] + ']';
        const idx = source.indexOf(close, i + long[0].length);
        end = idx === -1 ? n : idx + close.length;
      } else {
        const idx = source.indexOf('\n', i);
        end = idx === -1 ? n : idx;
      }
      pushCode(i);
      parts.push({ type: 'comment', text: source.slice(i, end) });
      i = end; codeStart = i;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && source[j] !== c) {
        if (source[j] === '\\') j++;
        j++;
      }
      j = Math.min(j + 1, n);
      pushCode(i);
      parts.push({ type: 'string', text: source.slice(i, j) });
      i = j; codeStart = i;
    } else if (c === '`') {
      // Luau string interpolation
      let j = i + 1;
      let depth = 0;
      while (j < n) {
        if (source[j] === '\\') { j += 2; continue; }
        if (source[j] === '{') depth++;
        else if (source[j] === '}') depth--;
        else if (source[j] === '`' && depth === 0) break;
        j++;
      }
      j = Math.min(j + 1, n);
      pushCode(i);
      parts.push({ type: 'interp', text: source.slice(i, j) });
      i = j; codeStart = i;
    } else if (c === '[' && (c2 === '[' || c2 === '=')) {
      const long = source.slice(i).match(/^\[(=*)\[/);
      if (long) {
        const close = ']' + long[1] + ']';
        const idx = source.indexOf(close, i + long[0].length);
        const end = idx === -1 ? n : idx + close.length;
        pushCode(i);
        parts.push({ type: 'string', text: source.slice(i, end) });
        i = end; codeStart = i;
        continue;
      }
      i++;
    } else {
      i++;
    }
  }
  pushCode(n);
  return parts;
}

function lowerInterp(text) {
  // `hello {name} {1+2}` -> ("hello " .. tostring(name) .. " " .. tostring(1+2))
  const inner = text.slice(1, -1);
  const chunks = [];
  let buf = '';
  let i = 0;
  const flush = () => {
    if (buf) chunks.push(JSON.stringify(buf.replace(/\\`/g, '`').replace(/\\\{/g, '{')));
    buf = '';
  };
  while (i < inner.length) {
    if (inner[i] === '{' && inner[i - 1] !== '\\') {
      flush();
      let depth = 1;
      let j = i + 1;
      while (j < inner.length && depth > 0) {
        if (inner[j] === '{') depth++;
        else if (inner[j] === '}') depth--;
        j++;
      }
      chunks.push('tostring(' + inner.slice(i + 1, j - 1) + ')');
      i = j;
    } else {
      buf += inner[i];
      i++;
    }
  }
  flush();
  return '(' + (chunks.length ? chunks.join(' .. ') : '""') + ')';
}

function lowerCode(code) {
  let out = code;
  // export type / type alias declarations, anywhere a statement can
  // start (line start, after ; or after a previous statement's end).
  // Table types with one nesting level are dropped whole.
  out = out.replace(/(^|[;\n]|\bend[ \t]+|\)[ \t]+|[ \t]{2,})(?:export[ \t]+)?type[ \t]+[A-Za-z_]\w*[ \t]*(?:<[^>\n]*>)?[ \t]*=[ \t]*(?:\{(?:[^{}]|\{[^{}]*\})*\}|[^\n;]+?)(?=[ \t]+(?:local|function|return|if|for|while|do|print|game|task)\b|;|\n|$)/gm,
    (m, pre) => pre);
  // generics on function definitions: function f<T>( -> function f(
  out = out.replace(/\bfunction([ \t]+[A-Za-z_][\w.:]*)[ \t]*<[^>\n]*>[ \t]*\(/g, 'function$1(');
  // return type: function f(...): Type (body may follow on same line)
  out = out.replace(/(\))[ \t]*:[ \t]*[A-Za-z_][\w.]*(?:<[^>\n]*>)?(?:\[\])?\??(?=[ \t]*(?:\n|$|[ \t]+[A-Za-z_]))/g, '$1');
  // type casts: expr :: Type -> expr
  out = out.replace(/::[ \t]*[A-Za-z_][\w.]*(?:<[^>\n]*>)?(?:\[\])?\??/g, '');
  // annotations: name: Type followed by , ) = or end of line.
  // Method calls obj:Method( are safe: '(' is not in the lookahead set.
  out = out.replace(/\b([A-Za-z_]\w*)[ \t]*:[ \t]*[A-Za-z_][\w.]*(?:<[^>\n]*>)?(?:\[\])?\??(?=[ \t]*[,)=]|[ \t]*\n|[ \t]*$)/gm, '$1');
  // compound assignment, statement level (also after then/do/;/else)
  out = out.replace(/(^|[;\n]|[ \t](?:then|do|else|end)[ \t]+)([ \t]*)([A-Za-z_][\w]*(?:[ \t]*\.[ \t]*[A-Za-z_]\w*|[ \t]*\[[^\]\n]*\])*)[ \t]*(\+|-|\*|\/|%|\^|\.\.|\/\/)=(?!=)[ \t]*([^\n;]+?)(?=[ \t]+end\b|[ \t]+until\b|[ \t]+else\b|;|\n|$)/g,
    (m, pre, indent, lhs, op, rhs) => {
      const cleanLhs = lhs.replace(/[ \t]+/g, '');
      return `${pre}${indent}${cleanLhs} = ${cleanLhs} ${op} (${rhs.trim()})`;
    });
  return out;
}

// `continue` -> goto with a label inserted at the end of the
// innermost enclosing loop block. Approximate block tracking over
// code segments only; strings/comments are placeholders here.
function lowerContinue(parts) {
  const joined = parts.map((p) => (p.type === 'code' ? p.text : '\u0001'.repeat(p.text.length))).join('');
  if (!/\bcontinue\b/.test(joined)) return parts;
  const tokens = [...joined.matchAll(/\b(function|if|for|while|do|repeat|until|end|continue|break)\b/g)];
  const stack = [];
  const edits = [];
  let pendingDo = 0;
  for (const tok of tokens) {
    const word = tok[1];
    const at = tok.index;
    if (word === 'for' || word === 'while') { stack.push({ kind: 'loop', form: word, doAt: -1, hasContinue: false, hasBreak: false, continues: [] }); pendingDo++; }
    else if (word === 'do') {
      if (pendingDo > 0) {
        pendingDo--;
        for (let s = stack.length - 1; s >= 0; s--) {
          if (stack[s].kind === 'loop' && stack[s].doAt === -1) { stack[s].doAt = at + 2; break; }
        }
      } else stack.push({ kind: 'block' });
    } else if (word === 'function' || word === 'if') stack.push({ kind: 'block' });
    else if (word === 'repeat') stack.push({ kind: 'loop', form: 'repeat', doAt: -1, hasContinue: false, hasBreak: false, continues: [] });
    else if (word === 'until' || word === 'end') {
      const top = stack.pop();
      if (top && top.kind === 'loop' && top.hasContinue) {
        if (top.form === 'repeat' || top.hasBreak || top.doAt === -1) {
          // goto label fallback (repeat loops, or body also uses break)
          edits.push({ index: at, insert: '::__lune_continue:: ' });
          for (const c of top.continues) edits.push({ index: c, insert: 'goto __lune_continue', replace: 'continue'.length });
        } else {
          // Wrap body in repeat..until true; continue becomes break.
          // (Kolenv's recorder chokes on goto/label lines.)
          edits.push({ index: top.doAt, insert: ' repeat ' });
          edits.push({ index: at, insert: ' until true ' });
          for (const c of top.continues) edits.push({ index: c, insert: 'break', replace: 'continue'.length });
        }
      }
    } else if (word === 'continue' || word === 'break') {
      for (let s = stack.length - 1; s >= 0; s--) {
        if (stack[s].kind === 'loop') {
          if (word === 'continue') { stack[s].hasContinue = true; stack[s].continues.push(at); }
          else stack[s].hasBreak = true;
          break;
        }
      }
    }
  }
  if (!edits.length) return parts;
  let offset = 0;
  const spans = parts.map((p) => { const s = { part: p, start: offset, end: offset + p.text.length }; offset = s.end; return s; });
  edits.sort((a, b) => b.index - a.index);
  for (const edit of edits) {
    const span = spans.find((s) => edit.index >= s.start && edit.index < s.end) || spans[spans.length - 1];
    if (!span || span.part.type !== 'code') continue;
    const local = edit.index - span.start;
    const text = span.part.text;
    span.part.text = text.slice(0, local) + edit.insert + text.slice(local + (edit.replace || 0));
  }
  return parts;
}

function preprocessLuau(source) {
  let parts = segment(String(source));
  for (const part of parts) {
    if (part.type === 'code') part.text = lowerCode(part.text);
    else if (part.type === 'interp') { part.type = 'code'; part.text = lowerInterp(part.text); }
  }
  parts = lowerContinue(parts);
  return parts.map((p) => p.text).join('');
}

module.exports = { preprocessLuau };
