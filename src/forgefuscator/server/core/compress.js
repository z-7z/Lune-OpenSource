// LZSS compression for sealed payload regions.
// Compression runs on plaintext BEFORE ChaCha20-Poly1305 encryption, so the
// cipher, keys, nonces and Poly1305 tags are completely unchanged. The runtime
// stub decompresses each sealed region after its AEAD tag check succeeds.
const MIN_MATCH = 4;
const MAX_MATCH = 258;
const MAX_DISTANCE = 65536;
const HASH_BITS = 15;
const HASH_SIZE = 1 << HASH_BITS;
const MAX_CHAIN = 48;
function compressBytes(input) {
  if (!Buffer.isBuffer(input)) throw new TypeError('Expected a Buffer to compress.');
  const n = input.length;
  const out = [];
  const head = new Int32Array(HASH_SIZE).fill(-1);
  const prev = new Int32Array(n > 0 ? n : 1).fill(-1);
  const hashAt = (i) => ((input[i] * 2654435761) ^ (input[i + 1] * 40503) ^ (input[i + 2] * 65599)) & (HASH_SIZE - 1);
  let ctrlIndex = -1, ctrlBits = 0, ctrlValue = 0;
  const beginGroup = () => { ctrlIndex = out.length; out.push(0); ctrlValue = 0; ctrlBits = 0; };
  const endGroup = () => { out[ctrlIndex] = ctrlValue; };
  let i = 0;
  while (i < n) {
    if (ctrlBits === 0) beginGroup();
    let bestLen = 0, bestDist = 0;
    if (i + MIN_MATCH <= n) {
      const maxLen = Math.min(MAX_MATCH, n - i);
      let cand = head[hashAt(i)];
      let chain = 0;
      while (cand >= 0 && i - cand <= MAX_DISTANCE && chain < MAX_CHAIN && bestLen < maxLen) {
        let len = 0;
        while (len < maxLen && input[cand + len] === input[i + len]) len++;
        if (len > bestLen) { bestLen = len; bestDist = i - cand; }
        cand = prev[cand];
        chain++;
      }
    }
    if (bestLen >= MIN_MATCH) {
      out.push((bestDist - 1) & 255, ((bestDist - 1) >> 8) & 255, bestLen - 3);
      for (let p = i; p < i + bestLen; p++) { if (p + 3 < n) { const h = hashAt(p); prev[p] = head[h]; head[h] = p; } }
      i += bestLen;
    } else {
      ctrlValue |= (1 << ctrlBits);
      out.push(input[i]);
      if (i + 3 < n) { const h = hashAt(i); prev[i] = head[h]; head[h] = i; }
      i += 1;
    }
    ctrlBits++;
    if (ctrlBits === 8) { endGroup(); ctrlBits = 0; }
  }
  if (ctrlBits !== 0) endGroup();
  return Buffer.from(out);
}
// Byte-exact Node mirror of the emitted Luau inflate stub. Used by tests to
// prove the token format round-trips; the runtime itself uses emitInflateSource.
function inflateBytes(data) {
  if (!Buffer.isBuffer(data)) throw new TypeError('Expected a Buffer to inflate.');
  let out = Buffer.alloc(64);
  let pos = 0;
  const grow = (need) => { while (pos + need > out.length) { const nb = Buffer.alloc(out.length * 2); out.copy(nb, 0, 0, pos); out = nb; } };
  let i = 0;
  const n = data.length;
  while (i < n) {
    let ctrl = data[i];
    i++;
    for (let b = 0; b < 8 && i < n; b++) {
      if ((ctrl & 1) === 1) { grow(1); out[pos++] = data[i]; i++; }
      else {
        const o = data[i] + data[i + 1] * 256 + 1;
        const l = data[i + 2] + 3;
        i += 3;
        grow(l);
        for (let k = 0; k < l; k++) out[pos + k] = out[pos - o + k];
        pos += l;
      }
      ctrl >>>= 1;
    }
  }
  return out.subarray(0, pos);
}
function emitInflateSource() {
  return 'local function inflate(s)local n=#s local cap=64 local out=buffer.create(cap)local pos=0 local i=1 while i<=n do local ctrl=string.byte(s,i) i=i+1 local b=0 while b<8 and i<=n do if bit32.band(ctrl,1)==1 then if pos>=cap then local nb=buffer.create(cap*2) buffer.copy(nb,0,out,0,pos) out=nb cap=cap*2 end buffer.writeu8(out,pos,string.byte(s,i)) pos=pos+1 i=i+1 else local o=string.byte(s,i)+string.byte(s,i+1)*256+1 local l=string.byte(s,i+2)+3 i=i+3 while pos+l>cap do local nb=buffer.create(cap*2) buffer.copy(nb,0,out,0,pos) out=nb cap=cap*2 end for k=0,l-1 do buffer.writeu8(out,pos+k,buffer.readu8(out,pos-o+k)) end pos=pos+l end ctrl=bit32.rshift(ctrl,1) b=b+1 end end local fin=buffer.create(pos) if pos>0 then buffer.copy(fin,0,out,0,pos) end return buffer.tostring(fin) end return inflate';
}
module.exports = { compressBytes, inflateBytes, emitInflateSource };