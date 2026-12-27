const { randomInt } = require('./rng'); // deterministic under --seed, CSPRNG otherwise

// Scatter layer: split plain string literals into two concatenated
// fragments so no target string appears as a single contiguous constant
// in the compiled bytecode. Runs before the anti-constant mask so both
// layers compose; obfuscate() verifies the result still compiles and
// keeps the original source otherwise.

function scatterStringConstants(source, options = {}) {
  const minLength = options.minLength !== undefined ? options.minLength : 8;
  let out = '';
  let word = '';
  let i = 0;
  const n = source.length;
  let inTypeLine = false;
  let skipNextString = false;
  // Ending a word only records 'type' lines; it never clears a pending
  // annotation skip so `x: "..."` stays untouched across spaces.
  const endWord = () => {
    if (word === 'type') inTypeLine = true;
    word = '';
  };
  const scatterLiteral = (literal) => {
    const quote = literal[0];
    const content = literal.slice(1, -1);
    if (content.length < minLength || content.includes('\\') || /[\r\n]/.test(content)) return literal;
    const cut = 2 + randomInt(1, Math.max(1, content.length - 4));
    return `(${quote}${content.slice(0, cut)}${quote})..(${quote}${content.slice(cut)}${quote})`;
  };
  while (i < n) {
    const c = source[i];
    if (c === '-' && source[i + 1] === '-') {
      const lm = /^--\[(=*)\[/.exec(source.slice(i));
      let e;
      if (lm) {
        const close = ']' + lm[1] + ']';
        e = source.indexOf(close, i + lm[0].length);
        e = e < 0 ? n : e + close.length;
      } else {
        e = source.indexOf('\n', i);
        e = e < 0 ? n : e;
      }
      out += source.slice(i, e);
      i = e;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n && source[j] !== c) { if (source[j] === '\\') j++; j++; }
      const literal = source.slice(i, Math.min(j + 1, n));
      const skip = inTypeLine || skipNextString;
      endWord();
      skipNextString = false;
      out += skip ? literal : scatterLiteral(literal);
      i = Math.min(j + 1, n);
      continue;
    }
    if (c === '`') {
      let j = i + 1;
      let depth = 0;
      while (j < n) {
        const d = source[j];
        if (d === '\\') { j += 2; continue; }
        if (d === '`' && depth === 0) { j++; break; }
        if (d === '{') depth++;
        else if (d === '}') depth = Math.max(0, depth - 1);
        j++;
      }
      endWord();
      skipNextString = false;
      out += source.slice(i, j);
      i = j;
      continue;
    }
    if (c === '[' && /^\[(=*)\[/.test(source.slice(i))) {
      const m = /^\[(=*)\[/.exec(source.slice(i));
      const close = ']' + m[1] + ']';
      let e = source.indexOf(close, i + m[0].length);
      e = e < 0 ? n : e + close.length;
      endWord();
      skipNextString = false;
      out += source.slice(i, e);
      i = e;
      continue;
    }
    if (/[A-Za-z0-9_]/.test(c)) { word += c; out += c; i++; continue; }
    if (/\s/.test(c)) { endWord(); out += c; if (c === '\n') inTypeLine = false; i++; continue; }
    endWord();
    skipNextString = false;
    if (c === ':') skipNextString = true;
    out += c;
    i++;
  }
  return out;
}

module.exports = { scatterStringConstants };
