const { randomInt } = require('./rng'); // deterministic under --seed, CSPRNG otherwise

// DockFuscate symbols layer v3.1 — private "soup" representation.
// AEAD provides integrity; this layer only keeps load-time secrecy.
//
// v3.1 change: the alphabet no longer contains the backtick (` / 0x60),
// because full_moon (the Luau parser behind Stylua & co.) treats it as the
// start of an interpolated string and panics on some inputs. 91 symbols
// still pack 4 bytes into 5 chars (91^5 > 2^32) and the tail math holds.
//
// Design:
//  * Payload is packed 4 bytes -> 5 symbols of a 91-symbol alphabet
//    (ASCII 33..126 minus '"', '\' and '`'): letters, digits AND punctuation
//    mixed — nothing that reads as base64.
//  * The alphabet is never shipped: four alphabets are rebuilt at runtime
//    by an LCG-driven Fisher-Yates shuffle.
//  * Order-dependent seeds (hidden chain state): encode() must be called
//    in the same order the emitted expressions appear in the final file.
//  * Per-file random slopes; cfg carries alphabet index, slope index and
//    decoy junk bits; the real seed never appears in the file.
//  * Polymorphic emission: plain / hex cfg / literal concatenation / long
//    brackets (with collision-checked '=' levels).

const MASK31 = 2147483648;
const LCG_A = 1664525;
const LCG_C = 1013904223;
const FNV0 = 2166136261 % MASK31; // keep every hash operand below 2^31
const POOL = (() => {
  const chars = [];
  for (let i = 33; i <= 126; i++) {
    if (i !== 34 && i !== 92 && i !== 96) chars.push(String.fromCharCode(i));
  }
  return chars.join('');
})();
// Tail offsets indexed by remaining byte count k=1..3 (emits k+1 symbols).
const TAIL_OFF = [4096, 100000, 1000000];

function shuffleAlphabets(seed) {
  let s = seed;
  const out = [];
  for (let k = 0; k < 4; k++) {
    const t = POOL.split('');
    for (let i = 90; i >= 1; i--) {
      s = (s * LCG_A + LCG_C) % MASK31;
      const j = s % (i + 1);
      const q = t[i]; t[i] = t[j]; t[j] = q;
    }
    out.push(t.join(''));
  }
  return out;
}

const LUAU_RESERVED = new Set(['and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'export', 'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while']);

function randomName() {
  const head = 'abcdefghijklmnopqrstuvwxyz';
  const body = head + '0123456789';
  let name = head[randomInt(head.length)];
  for (let i = 0; i < 3 + randomInt(3); i++) name += body[randomInt(body.length)];
  // v3.13.13.2: a generated symbol name must never be a LuaU keyword.
  // Seeded builds are deterministic and never retry, so a collision was
  // a hard, repeatable build failure (Unexpected identifier). Redrawing
  // only on collision keeps every other seeded stream unchanged.
  if (LUAU_RESERVED.has(name)) return randomName();
  return name;
}

function createSymbols(options = {}) {
  const name = options.name || randomName();
  const S0 = randomInt(2 ** 28);
  const C0 = randomInt(2 ** 28);
  const slopePool = [13, 17, 21, 29, 37, 41, 53, 61];
  for (let i = slopePool.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [slopePool[i], slopePool[j]] = [slopePool[j], slopePool[i]];
  }
  const slopes = slopePool.slice(0, 4);
  const alphabets = shuffleAlphabets(S0);
  let state = C0;

  function encodeBytes(bytes) {
    const alphIdx = randomInt(4);
    const slopeIdx = randomInt(4);
    const cfg = alphIdx + 4 * slopeIdx + 16 * randomInt(2 ** 16);
    state = (state * LCG_A + LCG_C) % MASK31;
    const seed = state % 256;
    const slope = slopes[slopeIdx];
    const alphabet = alphabets[alphIdx];
    let previous = seed;
    let h = FNV0;
    const masked = Buffer.alloc(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      const m = bytes[i] ^ ((seed + (i + 1) * slope + previous) & 255);
      previous = m;
      h = (h * 31 + m) % MASK31;
      masked[i] = m;
    }
    let text = '';
    for (let i = 0; i < masked.length; i += 4) {
      const k = Math.min(4, masked.length - i);
      let v;
      let r;
      if (k === 4) {
        v = masked[i] + masked[i + 1] * 256 + masked[i + 2] * 65536 + masked[i + 3] * 16777216;
        r = 5;
      } else {
        v = 0;
        for (let j = 0; j < k; j++) v += masked[i + j] * 256 ** j;
        v += TAIL_OFF[k - 1];
        r = k + 1;
      }
      const digits = [];
      for (let j = 0; j < r; j++) {
        digits.push(v % 91);
        v = Math.floor(v / 91);
      }
      for (let j = r - 1; j >= 0; j--) text += alphabet[digits[j]];
    }
    state = ((state ^ h) >>> 0) % MASK31;
    return { text, cfg };
  }

  function emit(text, cfg) {
    const r = randomInt(100);
    const cfgText = r < 25 ? '0x' + cfg.toString(16) : String(cfg);
    return name + '("' + text + '",' + cfgText + ')';
  }

  // Returns a Luau expression evaluating to the original bytes.
  function encode(value) {
    const { text, cfg } = encodeBytes(Buffer.from(value));
    return emit(text, cfg);
  }

  // Valid chain participant that decodes to junk printable text.
  // Emit it in dead code BEFORE the next encode() call.
  function decoy(length = 24) {
    const bytes = Buffer.alloc(length);
    for (let i = 0; i < length; i++) bytes[i] = 32 + randomInt(95);
    const { text, cfg } = encodeBytes(bytes);
    return emit(text, cfg);
  }

  function reset() {
    state = C0;
  }

  const decoder = `local ${name}
do
local S,T=${S0},table.create(91)
do local n=0
for i=33,126 do
if i~=34 and i~=92 and i~=96 then n+=1 T[n]=i end
end
if n~=91 then error("Invalid encoded data",0) end
end
local L=table.create(4)
for k=1,4 do
local a=table.create(91)
for i=1,91 do a[i]=T[i] end
for i=91,2,-1 do
S=(S*${LCG_A}+${LCG_C})%${MASK31}
local j=S%i+1
local q=a[i]a[i]=a[j]a[j]=q
end
local l=table.create(127)
for i=1,91 do l[a[i]]=i-1 end
L[k]=l
end
local SP={${slopes.join(',')}}
local OFF={${TAIL_OFF.join(',')}}
local C=${C0}
${name}=function(text,cfg)
local x=cfg%4
local slope=SP[(cfg%16-x)/4+1]
C=(C*${LCG_A}+${LCG_C})%${MASK31}
local seed=C%256
local l=L[x+1]
local full=math.floor(#text/5)*4
local r=#text%5
if r==1 then error("Invalid encoded data",0) end
local o=buffer.create(full+(r==0 and 0 or r-1))
local previous,h,idx=seed,${FNV0},0
local function push(m)
idx+=1
buffer.writeu8(o,idx-1,bit32.bxor(m,(seed+idx*slope+previous)%256))
previous=m
h=(h*31+m)%${MASK31}
end
for i=1,#text,5 do
local w=#text-i+1
local v,cnt=0,w>=5 and 4 or w-1
if cnt<1 then error("Invalid encoded data",0) end
for j=0,math.min(4,w-1) do
local d=l[string.byte(text,i+j)]
if d==nil then error("Invalid encoded data",0) end
v=v*91+d
end
if w<5 then v-=OFF[cnt] end
for j=1,cnt do
push(v%256)
v=math.floor(v/256)
end
end
C=bit32.bxor(C,h)%${MASK31}
return buffer.tostring(o)
end
end`;

  return { encode, decoy, reset, decoder, name, alphabets };
}

module.exports = { createSymbols };
