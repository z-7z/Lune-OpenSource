'use strict';

const { randomBytes, createCipheriv } = require('node:crypto');

function isSafeAscii(byte) {
  return byte >= 32 && byte < 127 && byte !== 34 && byte !== 39 && byte !== 92 && byte !== 96;
}

function luaStr(bytes) {
  // v3.3 binary-safe emitter: pure printable safe ASCII stays a compact literal;
  // any buffer containing non-ASCII, control bytes, quotes, backslash or backtick
  // is emitted via string.char(...) so AST rewriters (including darklua-wasm) can
  // NEVER mangle raw bytes or decimal escape sequences.
  const buffer = Buffer.from(bytes);
  if (buffer.length === 0) return '""';
  let plainOk = true;
  for (let i = 0; i < buffer.length; i++) {
    if (!isSafeAscii(buffer[i])) { plainOk = false; break; }
  }
  if (plainOk) return '"' + buffer.toString('ascii') + '"';
  if (buffer.length <= 160) {
    return 'string.char(' + Array.from(buffer).join(',') + ')';
  }
  const parts = [];
  for (let i = 0; i < buffer.length; i += 160) {
    parts.push('string.char(' + Array.from(buffer.subarray(i, i + 160)).join(',') + ')');
  }
  return 'table.concat({' + parts.join(',') + '})';
}

function encrypt(bytes, key = randomBytes(32), nonce = randomBytes(12), aad = Buffer.from('LUAU-VM:3')) {
  if (!Buffer.isBuffer(bytes) || !Buffer.isBuffer(key) || !Buffer.isBuffer(nonce) || !Buffer.isBuffer(aad)) {
    throw new TypeError('Expected Buffer encryption inputs.');
  }
  if (key.length !== 32 || nonce.length !== 12 || aad.length === 0) throw new Error('Invalid encryption parameters.');
  const cipher = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(bytes), cipher.final()]);
  return { ciphertext, key, nonce, tag: cipher.getAuthTag(), aad };
}

function serializeAll(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0) throw new Error('Expected Luau bytecode.');
  const result = encrypt(bytes);
  return Object.fromEntries(Object.entries(result).map(([name, value]) => [name, luaStr(value)]));
}

module.exports = { luaStr, encrypt, serializeAll };
