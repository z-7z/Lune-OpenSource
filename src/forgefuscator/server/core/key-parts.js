const { randomBytes, randomInt } = require('node:crypto');

function splitKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new Error('Expected a 32-byte key.');
  const fragments = [];
  let offset = 0;
  for (let i = 0; i < 8; i++) {
    const length = 4;
    const mask = randomBytes(length);
    const bytes = Buffer.from(key.subarray(offset, offset + length));
    for (let j = 0; j < length; j++) bytes[j] ^= mask[j];
    fragments.push({ offset, bytes, mask });
    offset += length;
  }
  for (let i = fragments.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [fragments[i], fragments[j]] = [fragments[j], fragments[i]];
  }
  return fragments;
}

function keySource(key, encode, assembler) {
  const fragments = splitKey(key);
  const names = fragments.map(() => ['_k' + randomBytes(8).toString('hex'), '_m' + randomBytes(8).toString('hex')]);
  // Mask shares are not stored in the same declaration as their ciphertext share.
  const declarations = fragments.map((part, i) => `local ${names[i][0]}={${part.offset},${encode(part.bytes)}}`)
    .concat(fragments.map((part, i) => `local ${names[i][1]}=${encode(part.mask)}`));
  const legacyAssemble = `local keyBuffer=buffer.create(32)
${names.map(([part, mask]) => `for j=1,#${part}[2] do buffer.writeu8(keyBuffer,${part}[1]+j-1,bit32.bxor(string.byte(${part}[2],j),string.byte(${mask},j))) end`).join('\n')}
local reconstructedKey=buffer.tostring(keyBuffer)
buffer.fill(keyBuffer,0,0)
${names.map(([part, mask]) => `table.clear(${part});${part}=nil;${mask}=nil`).join('\n')}`;
  if (!assembler) return { declarations, assemble: legacyAssemble };
  const fragmentTable = `local keyParts={${names.map(([part, mask]) => `{${part}[1],${part}[2],${mask}}`).join(',')}}`;
  const assemble = `${fragmentTable}
local reconstructedKey=${assembler}(keyParts)
keyParts=nil
${names.map(([part, mask]) => `table.clear(${part});${part}=nil;${mask}=nil`).join(';')}`;
  return { declarations, assemble };
}
module.exports = { splitKey, keySource };
