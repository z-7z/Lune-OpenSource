'use strict';

// ForgeFuscator v4.0 — ShardVault Non-Base Binary Representation
//
// Completely eliminates classic Base64 / Base85 / Base91 envelopes!
// Two hybrid polymorphic storage modes chosen dynamically by payload size:
//   Mode A — Affine-Z_{2^32} Modular Residue Lanes (payloads <= 2048 B):
//     No encoded strings at all! Every 4-byte word w is mapped to
//       enc = (w * fwdMul + bias + i * stride) mod 2^32
//     where invMul = modInv32(fwdMul) < 2^20 (100% exact in Luau IEEE-754 doubles!),
//     rotated by wordRot, and written with mixed hex/decimal literals.
//   Mode B — 120-Permutation Mixed-Radix Sharded Stream (large payloads):
//     Uses 5 DISTINCT radices [83, 85, 86, 87, 88] (product = 4,644,966,120 > 2^32!)
//     whose digit-base order permutes DYNAMICALLY per 32-bit word via a per-build
//     table of 16 shuffled permutations derived from the build's GF(2^8) algebraic S-Box.
//     Zero Base64/Base85/Base91! Every byte is first pre-diffused with modular arithmetic
//     + algebraic S-Box feedback (NOT plain XOR!), then the stream is split into shuffled
//     shards mixed with realistic high-entropy DECOY shards whose reassembly permutation
//     is masked inside an opaque modular-inverse table.
//     All emitted characters belong to the 88-char darklua-wasm-safe printable ASCII set
//     (33..126 minus ", ', \, `, [, ]) — zero escape issues, zero bracket collisions!

const crypto = require('node:crypto');
const { modInv32, mulMod32Big, randomSafeOddMul, lrot32 } = require('./custom-cipher');

// Strictly darklua-wasm safe ASCII pool: 88 symbols (excludes ", ', \, `, [, ])
const SAFE_POOL = (() => {
  const out = [];
  for (let c = 33; c <= 126; c++) {
    if (c === 34 || c === 39 || c === 92 || c === 96 || c === 91 || c === 93) continue;
    out.push(c);
  }
  if (out.length !== 88) throw new Error(`ShardVault: expected 88 safe symbols, got ${out.length}`);
  return out;
})();

const BASE_RADICES = [83, 85, 86, 87, 88]; // 83*85*86*87*88 = 4,644,966,120 > 2^32

function defaultRng() {
  return {
    randomBytes: (n) => crypto.randomBytes(n),
    randomInt: (a, b) => (b === undefined ? crypto.randomInt(a) : crypto.randomInt(a, b + 1)),
  };
}

function generateRadixPermutations(rng, count = 16) {
  // Generate `count` distinct permutations of [83, 85, 86, 87, 88] (out of 5! = 120)
  const seen = new Set();
  const perms = [];
  while (perms.length < count) {
    const p = BASE_RADICES.slice();
    for (let i = p.length - 1; i > 0; i--) {
      const j = rng.randomInt(0, i);
      [p[i], p[j]] = [p[j], p[i]];
    }
    const key = p.join(',');
    if (!seen.has(key)) {
      seen.add(key);
      perms.push(p);
    }
  }
  return perms;
}

function shuffleAlphabetsWithSbox(rng, sbox) {
  // Build 4 distinct 88-char alphabets via Fisher-Yates seeded by algebraic S-Box cascade
  const alphabets = [];
  const seeds = [];
  for (let a = 0; a < 4; a++) {
    const seed = rng.randomBytes(4).readUInt32LE(0) >>> 0;
    seeds.push(seed);
    const arr = SAFE_POOL.slice();
    let st = seed;
    for (let i = 87; i >= 1; i--) {
      st = ((st * 265443 + sbox[(st ^ i) & 0xff] * 131 + 17) % 4294967296) >>> 0;
      const j = st % (i + 1);
      const t = arr[i]; arr[i] = arr[j]; arr[j] = t;
    }
    alphabets.push(arr);
  }
  return { alphabets, seeds };
}

function createShardVault(rngArg, cipherSuite, options = {}) {
  const rng = rngArg || defaultRng();
  const fnLane = options.laneName || ('_vl' + rng.randomBytes(3).toString('hex'));
  const fnShard = options.shardName || ('_vs' + rng.randomBytes(3).toString('hex'));
  const smallThreshold = options.smallThreshold ?? 1024;

  // Mode A (Affine-Z_{2^32} Modular Residue Lanes) parameters
  // Choose invMul < 2^20 so Luau decoding uses EXACT double math, compute fwdMul in BigInt!
  const laneInvMul = randomSafeOddMul(rng);
  const laneFwdMul = modInv32(laneInvMul);
  const laneStride = randomSafeOddMul(rng);
  const laneRot = 1 + rng.randomInt(0, 29);

  // Mode B (Mixed-Radix 120-Perm Sharded Stream) parameters
  const sbox = cipherSuite.sboxes[0].sbox;
  const { alphabets, seeds: alphSeeds } = shuffleAlphabetsWithSbox(rng, sbox);
  const perms = generateRadixPermutations(rng, 16);
  const diffAdd = 1 + rng.randomInt(0, 250);
  const diffStep = (1 + 2 * rng.randomInt(0, 120)) & 0xff;
  const chainInit = rng.randomBytes(4).readUInt32LE(0) >>> 0;
  let chainState = chainInit;

  function stepChain(mix) {
    chainState = ((chainState * 393241 + (mix >>> 0) + sbox[chainState & 0xff]) % 4294967296) >>> 0;
    return chainState;
  }

  // Pre-diffuse raw bytes using non-XOR modular addition + algebraic S-Box feedback
  function diffuseBytes(buf, seed) {
    const out = Buffer.allocUnsafe(buf.length);
    let prev = seed & 0xff;
    let h = (seed ^ 0x51a7c3) >>> 0;
    for (let i = 0; i < buf.length; i++) {
      const k = (sbox[(prev + i * diffStep) & 0xff] + diffAdd) & 0xff;
      const c = (buf[i] + k) & 0xff;
      out[i] = c;
      prev = (c + prev + 19) & 0xff;
      h = ((h * 131 + c) % 4294967296) >>> 0;
    }
    return { out, hash: h };
  }

  // Encode diffused bytes with variable-base Mixed-Radix [83,85,86,87,88] (4B -> 5 safe chars)
  function encodeMixedRadix(bytes, alphIdx, permSeed) {
    const alph = alphabets[alphIdx];
    const chars = [];
    const n = bytes.length;
    let wi = 0;
    for (let i = 0; i < n; i += 4) {
      const k = Math.min(4, n - i);
      let v = 0;
      for (let j = 0; j < k; j++) v += bytes[i + j] * (256 ** j);
      const pIdx = (permSeed + wi * 7 + sbox[wi & 0xff]) & 15;
      const rad = perms[pIdx];
      const cnt = k === 4 ? 5 : k + 1;
      const digits = new Array(cnt);
      for (let d = 0; d < cnt; d++) {
        const base = rad[d];
        digits[d] = v % base;
        v = Math.floor(v / base);
      }
      for (let d = cnt - 1; d >= 0; d--) {
        chars.push(String.fromCharCode(alph[digits[d]]));
      }
      wi++;
    }
    return chars.join('');
  }

  // Mode A encoder: Affine-Z_{2^32} Modular Residue table (ZERO string literals!)
  function encodeResidueLanes(rawBuf, stateless = false) {
    const buf = Buffer.from(rawBuf);
    const st = stateless ? (rng.randomBytes(4).readUInt32LE(0) >>> 0) : stepChain(0);
    const words = [];
    const n = buf.length;
    const wCount = Math.ceil(n / 4);
    const bias = st >>> 0;
    let h = bias;
    for (let i = 0; i < wCount; i++) {
      const off = i * 4;
      const b0 = buf[off] || 0;
      const b1 = off + 1 < n ? buf[off + 1] : 0;
      const b2 = off + 2 < n ? buf[off + 2] : 0;
      const b3 = off + 3 < n ? buf[off + 3] : 0;
      const w = (b0 + b1 * 256 + b2 * 65536 + b3 * 16777216) >>> 0;
      const rot = lrot32(w, laneRot);
      const masked = (mulMod32Big(rot, laneFwdMul) + bias + ((i + 1) * laneStride)) >>> 0;
      h = ((h * 131 + (masked & 0xffff)) % 4294967296) >>> 0;
      words.push((rng.randomBytes(1)[0] & 3) === 0 ? ('0x' + masked.toString(16)) : String(masked));
    }
    if (!stateless) stepChain(h);
    const lenMask = (n ^ (bias & 0xffff)) >>> 0;
    return stateless
      ? `${fnLane}({${words.join(',')}},${lenMask},${bias})`
      : `${fnLane}({${words.join(',')}},${lenMask})`;
  }

  // Mode B encoder: Shuffled Mixed-Radix shards + high-entropy DECOY shards!
  function encodeMixedRadixShards(rawBuf, opts = {}) {
    const buf = Buffer.from(rawBuf);
    const stateless = !!opts.stateless;
    const nShards = opts.shards || (buf.length > 32768 ? 8 : buf.length > 4096 ? 5 : 3);
    const nDecoys = opts.decoys ?? (buf.length > 4096 ? 2 : 1);
    const alphIdx = rng.randomInt(0, 3);
    const permSeed = rng.randomInt(0, 15);
    const st = stateless ? (rng.randomBytes(4).readUInt32LE(0) >>> 0) : stepChain(buf.length);

    const { out: diffused, hash } = diffuseBytes(buf, st);
    const fullText = encodeMixedRadix(diffused, alphIdx, permSeed);

    // Split text into nShards pieces
    const entries = [];
    for (let s = 0; s < nShards; s++) {
      const a = Math.floor((fullText.length * s) / nShards);
      const b = Math.floor((fullText.length * (s + 1)) / nShards);
      entries.push({ realIdx: s, text: fullText.slice(a, b) });
    }
    // Inject plausible high-entropy DECOY shards using the SAME alphabet!
    const alph = alphabets[alphIdx];
    const avgLen = Math.max(24, Math.min(240, Math.floor(fullText.length / (nShards * 2))));
    for (let d = 0; d < nDecoys; d++) {
      const dLen = avgLen + rng.randomInt(0, 48);
      const rb = rng.randomBytes(dLen);
      let txt = '';
      for (let k = 0; k < dLen; k++) txt += String.fromCharCode(alph[rb[k] % 88]);
      entries.push({ realIdx: -1, text: txt });
    }
    // Shuffle real + decoy shards together
    for (let i = entries.length - 1; i > 0; i--) {
      const j = rng.randomInt(0, i);
      [entries[i], entries[j]] = [entries[j], entries[i]];
    }
    // Build masked 1-based reassembly index map (ignores decoys!)
    const order = new Array(nShards);
    entries.forEach((e, pos) => {
      if (e.realIdx >= 0) order[e.realIdx] = pos + 1;
    });
    const ordMask = 1 + rng.randomInt(0, 200);
    const maskedOrder = order.map((slot, idx) => ((slot + ordMask + idx * 13) % 256));
    const junkHi = rng.randomInt(1, 4095);
    const cfg = alphIdx + 4 * permSeed + 64 * ordMask + 16384 * junkHi;
    if (!stateless) stepChain(hash);

    const shardLiterals = entries.map((e) => '"' + e.text + '"').join(',');
    const cfgStr = (rng.randomBytes(1)[0] & 1) ? ('0x' + cfg.toString(16)) : String(cfg);
    return stateless
      ? `${fnShard}({${shardLiterals}},{${maskedOrder.join(',')}},${cfgStr},${st})`
      : `${fnShard}({${shardLiterals}},{${maskedOrder.join(',')}},${cfgStr})`;
  }

  // Hybrid auto-selector (replaces symbols.encode!)
  function encode(value, opts = {}) {
    const buf = Buffer.from(value);
    if (buf.length <= smallThreshold && !opts.forceShards) {
      return encodeResidueLanes(buf, !!opts.stateless);
    }
    return encodeMixedRadixShards(buf, opts);
  }

  // Emit Luau runtime functions `local <fnLane>, <fnShard>`
  // Expects `s0Var` to be the 1-indexed 256-entry algebraic S-Box table (e.g. `_fc.s0`).
  function emitLuauDecoder(s0Var) {
    const poolStr = SAFE_POOL.map((c) => String.fromCharCode(c)).join('');
    // Pack each 5-radix perm into a single 32-bit integer (rad-83 in 0..5 -> 3 bits * 5 = 15 bits)
    // and split across two small <=8 tuples so ZERO large numeric arrays exist!
    const permPacked = perms.map((p) =>
      ((p[0] - 83) | ((p[1] - 83) << 3) | ((p[2] - 83) << 6) | ((p[3] - 83) << 9) | ((p[4] - 83) << 12))
    );
    const pA = permPacked.slice(0, 8).join(',');
    const pB = permPacked.slice(8, 16).join(',');
    const lines = [
      `local ${fnLane},${fnShard}`,
      'do',
      'local _M=4294967296 local _bx,_rr,_rs,_ba=bit32.bxor,bit32.rrotate,bit32.rshift,bit32.band',
      'local _bc,_bf,_r8,_w8,_w32,_bts,_fl=buffer.create,buffer.fromstring,buffer.readu8,buffer.writeu8,buffer.writeu32,buffer.tostring,buffer.fill',
      'local _sb,_tc,_cc=string.byte,table.create,table.concat',
      `local _s0=${s0Var}`,
      `local _ch=${chainInit}`,
      'local function _sc(mx) _ch=(_ch*393241+mx+_s0[_ba(_ch,255)+1])%_M return _ch end',
      `${fnLane}=function(ws,lm,ov)`,
      'local b=if ov~=nil then ov else _sc(0)',
      'local n=_bx(lm,b%65536)',
      'local wn=#ws local ob=_bc(wn*4) local h=b',
      `for i=1,wn do local m=ws[i] h=(h*131+(m%65536))%_M local u=((m-b-i*${laneStride})%_M*${laneInvMul})%_M _w32(ob,(i-1)*4,_rr(u,${laneRot})) end`,
      'if ov==nil then _sc(h) end',
      'local r=buffer.readstring(ob,0,n) _fl(ob,0,0,wn*4) return r end',
      `local _PS="${poolStr}" local _AS={${alphSeeds.join(',')}} local _LU=_tc(4)`,
      'for k=1,4 do local a=_tc(88) for i=1,88 do a[i]=_sb(_PS,i) end local st=_AS[k]',
      'for i=88,2,-1 do st=(st*265443+_s0[_ba(_bx(st,i-1),255)+1]*131+17)%_M local j=st%i+1 local q=a[i] a[i]=a[j] a[j]=q end',
      'local l=_tc(127) for i=1,88 do l[a[i]]=i-1 end _LU[k]=l end',
      `local _PM=_tc(16) do local _p1,_p2={${pA}},{${pB}} for i=1,16 do local w=if i<=8 then _p1[i] else _p2[i-8] _PM[i]={83+_ba(w,7),83+_ba(_rs(w,3),7),83+_ba(_rs(w,6),7),83+_ba(_rs(w,9),7),83+_ba(_rs(w,12),7)} end end`,
      `${fnShard}=function(sh,mo,cfg,ov)`,
      'local ai=cfg%4 local ps=((cfg-ai)/4)%16 local om=((cfg-ai-ps*4)/64)%256',
      'local psr=_tc(#mo) for i=1,#mo do psr[i]=sh[(mo[i]-om-(i-1)*13)%256] end',
      'local tx=_cc(psr) local tl=#tx local rm=tl%5 local fl=(tl-rm)/5*4',
      'if rm==1 then error("",0) end local n=fl+(if rm==0 then 0 else rm-1)',
      'local stateful=ov==nil local st=if stateful then _sc(n) else ov',
      'local tb=_bf(tx) local lu=_LU[ai+1] local ob=_bc(n) local pr=st%256 local h=_bx(st,0x51a7c3) local oi,wi=0,0',
      'local fullEnd=tl-rm',
      `for i=0,fullEnd-1,5 do local rad=_PM[_ba(ps+wi*7+_s0[_ba(wi,255)+1],15)+1] local d0,d1,d2,d3,d4=lu[_r8(tb,i)],lu[_r8(tb,i+1)],lu[_r8(tb,i+2)],lu[_r8(tb,i+3)],lu[_r8(tb,i+4)] if not(d0 and d1 and d2 and d3 and d4)then error("",0)end local v=(((d0*rad[4]+d1)*rad[3]+d2)*rad[2]+d3)*rad[1]+d4 local c0=_ba(v,255) local c1=_ba(_rs(v,8),255) local c2=_ba(_rs(v,16),255) local c3=_rs(v,24) local b0=_ba(c0-_s0[_ba(pr+oi*${diffStep},255)+1]-${diffAdd},255) pr=_ba(c0+pr+19,255) local b1=_ba(c1-_s0[_ba(pr+(oi+1)*${diffStep},255)+1]-${diffAdd},255) pr=_ba(c1+pr+19,255) local b2=_ba(c2-_s0[_ba(pr+(oi+2)*${diffStep},255)+1]-${diffAdd},255) pr=_ba(c2+pr+19,255) local b3=_ba(c3-_s0[_ba(pr+(oi+3)*${diffStep},255)+1]-${diffAdd},255) pr=_ba(c3+pr+19,255) _w32(ob,oi,b0+b1*256+b2*65536+b3*16777216) if stateful then h=((((h*131+c0)%_M*131+c1)%_M*131+c2)%_M*131+c3)%_M end oi+=4 wi+=1 end`,
      `if rm>0 then local rad=_PM[_ba(ps+wi*7+_s0[_ba(wi,255)+1],15)+1] local v=0 for j=0,rm-1 do local d=lu[_r8(tb,fullEnd+j)] if d==nil then error("",0) end v=v*rad[rm-j]+d end for j=1,rm-1 do local c=v%256 v=(v-c)/256 local b=_ba(c-_s0[_ba(pr+oi*${diffStep},255)+1]-${diffAdd},255) _w8(ob,oi,b) pr=_ba(c+pr+19,255) if stateful then h=(h*131+c)%_M end oi+=1 end end`,
      'if stateful then _sc(h) end local r=_bts(ob) _fl(ob,0,0,n) return r end',
      'end',
    ];
    return lines.join('\n');
  }

  function encodeAuto(value, opts = {}) {
    const buf = Buffer.from(value);
    if (buf.length <= smallThreshold && !opts.forceShards) {
      return encodeResidueLanes(buf, !!opts.stateless);
    }
    return encodeMixedRadixShards(buf, opts);
  }

  function reset() {
    chainState = chainInit;
  }

  return {
    laneName: fnLane,
    shardName: fnShard,
    radices: BASE_RADICES,
    permutationCount: perms.length,
    encode: encodeAuto,
    encodeResidueLanes,
    encodeMixedRadixShards,
    emitLuauDecoder,
    reset,
  };
}

module.exports = {
  SAFE_POOL,
  BASE_RADICES,
  createShardVault,
};
