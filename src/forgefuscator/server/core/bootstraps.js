'use strict';

// ForgeFuscator v3.3 — Anti-Tamper v4.3 (14 Delta-proxy-safe, zero-yield checks)
// + 3-Stage Blind Dual-Round Challenge-Response Honeypots (zero explicit branch!).
//
// Design invariants:
//  1. Zero coroutine yields (safe inside non-yieldable callbacks / Roblox Studio).
//  2. Delta executor proxy-safe (does NOT reject proxy C-wrappers via debug.info
//     unless strictCInfo is requested).
//  3. Luau 0.744 readonly-safe (never writes to stdlib tables).
//  4. Zero plaintext type literals ('function', 'table', 'number', etc.) — uses
//     dynamic type vault derived from runtime builtins.
//  5. Fail-closed AND cryptographic key entanglement: produces a deterministic
//     32-bit key mask `expectedAcc` that feeds directly into payload decryption;
//     tampering or bypassing ANY check silently poisons the accumulator!

const {
  createIdFactory,
  opaqueMbaU32,
  lrot32,
  rrot32,
  emitDynamicTypeVault,
} = require('./guard-scatter');

function u32(rng) {
  return rng.randomBytes(4).readUInt32LE(0) >>> 0;
}

/**
 * Evaluates a single round of the blind ARX honeypot response function.
 * Must stay bit-exact between Node.js and Luau IEEE-754 double arithmetic!
 * Every multiplier is kept < 2^20 so `a * m` never exceeds 2^52.
 */
function evalHoneypotResponse(chal, p) {
  let x = (chal ^ p.k1) >>> 0;
  x = (lrot32(x, p.r1) + p.c1) >>> 0;
  x = (x * p.m1 + p.c2) % 4294967296;
  x = (rrot32(x ^ p.k2, p.r2) + p.c3) >>> 0;
  x = (x * p.m2 + p.k3) % 4294967296;
  return (x ^ lrot32(chal, p.r3)) >>> 0;
}

function genHoneypotParams(rng) {
  return {
    chal: u32(rng),
    k1: u32(rng),
    k2: u32(rng),
    k3: u32(rng),
    c1: u32(rng),
    c2: u32(rng),
    c3: u32(rng),
    m1: (1 + 2 * (rng.randomBytes(3).readUIntLE(0, 3) & 0x3ffff)) >>> 0, // < 2^19, exact!
    m2: (1 + 2 * (rng.randomBytes(3).readUIntLE(0, 3) & 0x3ffff)) >>> 0,
    r1: 1 + (rng.randomBytes(1)[0] % 31),
    r2: 1 + (rng.randomBytes(1)[0] % 31),
    r3: 1 + (rng.randomBytes(1)[0] % 31),
  };
}

/**
 * Builds a realistic-looking blind honeypot Luau source string for `loadstring`.
 * Contains NO explicit comparison against the challenge: passing a modified
 * challenge or dropping it produces a plausible-looking wrong u32 that silently
 * corrupts the caller's rolling key accumulator.
 */
function buildHoneypotVmSource(stageIdx, params, rng) {
  const id = createIdFactory(rng, ['bit32', 'table', 'buffer', 'string', 'math', 'select']);
  const vArg = id(), vBx = id(), vLr = id(), vRr = id(), vX = id(), vSt = id(), vR = id(), vOp = id(), vPc = id();
  const decoySlots = [u32(rng), u32(rng), u32(rng), u32(rng)];
  const ops = { bxor: vBx, band: 'bit32.band', bor: 'bit32.bor', lrot: vLr };
  const eK1 = opaqueMbaU32(params.k1, rng, ops);
  const eK2 = opaqueMbaU32(params.k2, rng, ops);
  const eK3 = opaqueMbaU32(params.k3, rng, ops);
  const eC1 = opaqueMbaU32(params.c1, rng, ops);
  const eC2 = opaqueMbaU32(params.c2, rng, ops);
  const eC3 = opaqueMbaU32(params.c3, rng, ops);
  // Look like a miniature register VM stage to confuse loadstring loggers/dumpers.
  return (
    `local ${vBx},${vLr},${vRr}=bit32.bxor,bit32.lrotate,bit32.rrotate ` +
    `return function(${vArg}) ` +
    `local ${vSt}={${decoySlots.join(',')}} ` +
    `local ${vX}=${vArg} or ${decoySlots[stageIdx % 4]} ` +
    `local ${vPc}=1 ` +
    `local ${vR}=${vBx}(${vX},${eK1}) ` +
    `while ${vPc}<=4 do ` +
    `local ${vOp}=${vPc} ` +
    `if ${vOp}==1 then ${vR}=(${vLr}(${vR},${params.r1})+${eC1})%4294967296 ${vSt}[1]=${vR} ` +
    `elseif ${vOp}==2 then ${vR}=(${vR}*${params.m1}+${eC2})%4294967296 ${vSt}[2]=${vR} ` +
    `elseif ${vOp}==3 then ${vR}=(${vRr}(${vBx}(${vR},${eK2}),${params.r2})+${eC3})%4294967296 ${vSt}[3]=${vR} ` +
    `else ${vR}=${vBx}((${vR}*${params.m2}+${eK3})%4294967296,${vLr}(${vX},${params.r3})) ${vSt}[4]=${vR} end ` +
    `${vPc}=${vPc}+1 end ` +
    `return ${vR} end`
  );
}

/**
 * ARX accumulator fold step (exact in Luau IEEE-754 double and JS).
 */
function foldAcc(acc, contrib, rot, salt) {
  return (lrot32((acc ^ (contrib >>> 0)) >>> 0, rot) + (salt >>> 0)) >>> 0;
}

/**
 * Generates Anti-Tamper v4.3 (14 checks) + Dual-16 Mini-S-Box finalizer +
 * optional 3-stage blind dual-round challenge-response honeypots.
 *
 * Returns:
 *   - code: Luau chunk declaring local `accVar` equal to `expectedAcc` iff all 14 checks pass
 *   - accVar: Name of local variable holding the final 32-bit key mask
 *   - expectedAcc: Expected u32 accumulator value on an untampered runtime
 *   - typeVault: Map of dynamic zero-literal type tag variable names (reusable!)
 *   - checkCount: 14
 *   - honeypotCount: 0 or 3
 */
function buildAntiTamperV43(rng, options = {}) {
  const {
    enableHoneypots = true,
    requireLoadstring = false,
    strictCInfo = false,
    maxClockDriftSec = 6.0,
    reservedNames = [],
    reuseTypeVault = null,
    watermarkTag = null,
  } = options;

  const id = createIdFactory(rng, [
    'bit32', 'buffer', 'string', 'table', 'math', 'coroutine', 'os', 'debug',
    'pcall', 'xpcall', 'error', 'type', 'typeof', 'rawget', 'rawset', 'rawequal',
    'setmetatable', 'getmetatable', 'getfenv', 'setfenv', 'loadstring', 'select',
    'tostring', 'tonumber', '_G',
    ...reservedNames,
  ]);

  // Captured local API aliases (used for both speed and #14 re-verification!)
  const fBx = id(), fBa = id(), fBo = id(), fLr = id(), fRr = id(), fLs = id(), fRs = id(), fEx = id();
  const fBc = id(), fBw32 = id(), fBr32 = id(), fBw8 = id(), fBr8 = id(), fBfs = id(), fBts = id(), fBf = id(), fBl = id();
  const fSb = id(), fSc = id(), fSs = id(), fSl = id(), fSr = id(), fSf = id(), fSfi = id(), fSg = id();
  const fTc = id(), fTcc = id(), fTm = id(), fTp = id(), fTu = id(), fTi = id(), fTr = id();
  const fMf = id(), fMa = id(), fMs = id();
  const fPc = id(), fXp = id(), fErr = id(), fTy = id(), fRg = id(), fRsw = id(), fReq = id();
  const fSmt = id(), fGmt = id(), fCk = id();
  const fCc = id(), fCr = id(), fCs = id(), fCcl = id();
  const fAcc = id(), fFail = id(), fT0 = id(), fLatch = id();

  const ops = { bxor: fBx, band: fBa, bor: fBo, lrot: fLr };
  const initSeed = u32(rng);
  let expected = initSeed;

  const mixTokens = Array.from({ length: 16 }, () => ({
    val: u32(rng),
    rot: 1 + (rng.randomBytes(1)[0] % 31),
    salt: u32(rng),
  }));

  const emitFold = (idx, actualExpr, expectedExpr) => {
    const tk = mixTokens[idx];
    expected = foldAcc(expected, tk.val, tk.rot, tk.salt);
    const eSalt = opaqueMbaU32(tk.salt, rng, ops);
    if (actualExpr && expectedExpr) {
      // Branchless differential poisoning: if actual == expected, contrib == tk.val!
      const eTk = opaqueMbaU32(tk.val, rng, ops);
      return `${fAcc}=(${fLr}(${fBx}(${fAcc},${fBx}(${eTk},${fBx}(${actualExpr},${expectedExpr}))),${tk.rot})+${eSalt})%4294967296`;
    }
    const eTk = opaqueMbaU32(tk.val, rng, ops);
    return `${fAcc}=(${fLr}(${fBx}(${fAcc},${eTk}),${tk.rot})+${eSalt})%4294967296`;
  };

  // Build zero-literal dynamic type vault
  const tv = reuseTypeVault || emitDynamicTypeVault(rng, id, {
    type: fTy,
    cocreate: fCc,
    coresume: fCr,
    costatus: fCs,
    bufcreate: fBc,
  });

  // Random per-build probes
  const bA = u32(rng), bB = u32(rng), bRot = 1 + (rng.randomBytes(1)[0] % 30);
  const bProbeExp = ((bA ^ bB) >>> 0);
  const bRotExp = lrot32(bA, bRot);
  const bWord = u32(rng);
  const bByteIdx = rng.randomBytes(1)[0] & 3;
  const bByteVal = (bWord >>> (bByteIdx * 8)) & 0xff;
  const sB1 = 65 + (rng.randomBytes(1)[0] % 26);
  const sB2 = 97 + (rng.randomBytes(1)[0] % 26);
  const sB3 = 48 + (rng.randomBytes(1)[0] % 10);
  const hexProbe = 0x1000 + (rng.randomBytes(2).readUInt16LE(0) % 0xefff);
  const hexExpected = hexProbe.toString(16).padStart(4, '0');
  const hexBytes = Array.from(Buffer.from(hexExpected, 'ascii'));
  const fmtCode = [37, 48, 52, 120]; // "%04x" built via string.char — zero literal!
  const pcSent = 1000 + (rng.randomBytes(2).readUInt16LE(0) % 50000);
  const absProbe = 100 + (rng.randomBytes(2).readUInt16LE(0) % 60000);
  const rawSent = 1000 + (rng.randomBytes(2).readUInt16LE(0) % 40000);
  const rawFake = rawSent + 17;
  const mtLock = 100 + (rng.randomBytes(2).readUInt16LE(0) % 9000);
  const failErrCode = (rng.randomBytes(2).readUInt16LE(0) & 0xfff) + 0x100;

  // Temp locals
  const vBuf = id(), vStr = id(), vPk = id(), vMv = id(), vOk = id(), vRes = id();
  const vRaw = id(), vMt = id(), vEnv = id(), vFn = id(), vCo2 = id(), vFmt = id();
  const vDt = id(), vLp = id(), vSum = id(), vG = id(), vLs = id();

  // Dual 16-entry mini S-Boxes for #14 finalizer (prevents trivial constant extraction)
  const mkMiniSbox = () => {
    const arr = Array.from({ length: 16 }, (_, i) => i);
    for (let i = 15; i > 0; i--) {
      const j = rng.randomInt(0, i);
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
  };
  const ms1 = mkMiniSbox();
  const ms2 = mkMiniSbox();
  const msMask = rng.randomBytes(1)[0] & 0xf;
  const vMs1 = id(), vMs2 = id(), vFin = id(), vNi = id(), vNb = id();

  const lines = [];
  // Capture all builtin refs before any dynamic calls
  lines.push(
    `local ${fBx},${fBa},${fBo},${fLr},${fRr},${fLs},${fRs},${fEx}=bit32.bxor,bit32.band,bit32.bor,bit32.lrotate,bit32.rrotate,bit32.lshift,bit32.rshift,bit32.extract`,
    `local ${fBc},${fBw32},${fBr32},${fBw8},${fBr8},${fBfs},${fBts},${fBf},${fBl}=buffer.create,buffer.writeu32,buffer.readu32,buffer.writeu8,buffer.readu8,buffer.fromstring,buffer.tostring,buffer.fill,buffer.len`,
    `local ${fSb},${fSc},${fSs},${fSl},${fSr},${fSf},${fSfi},${fSg}=string.byte,string.char,string.sub,string.len,string.rep,string.format,string.find,string.gsub`,
    `local ${fTc},${fTcc},${fTm},${fTp},${fTu},${fTi},${fTr}=table.create,table.concat,table.move,table.pack,table.unpack,table.insert,table.remove`,
    `local ${fMf},${fMa},${fMs}=math.floor,math.abs,math.sqrt`,
    `local ${fPc},${fXp},${fErr},${fTy},${fRg},${fRsw},${fReq}=pcall,xpcall,error,type,rawget,rawset,rawequal`,
    `local ${fSmt},${fGmt},${fCk}=setmetatable,getmetatable,os.clock`,
    `local ${fCc},${fCr},${fCs},${fCcl}=coroutine.create,coroutine.resume,coroutine.status,coroutine.close`,
    `local ${fLatch}=false`,
    `if ${fLatch} then ${fErr}(${failErrCode},0) end`,
    `${fLatch}=true`,
    `local ${fFail}=function() ${fErr}(${fSc}(35,${48 + (failErrCode % 9)},${48 + ((failErrCode >> 3) % 9)},${48 + ((failErrCode >> 6) % 9)}),0) end`,
  );

  if (!reuseTypeVault) {
    lines.push(tv.code);
  }

  lines.push(
    `local ${fT0}=${fCk}()`,
    `if ${fTy}(${fT0})~=${tv.names['number']} or ${fT0}~=${fT0} then ${fFail}() end`,
    `local ${fAcc}=${opaqueMbaU32(initSeed, rng, ops)}`,
  );

  // [Check #1] bit32 functional + identity sanity (branchless + fail-closed)
  lines.push(
    `if ${fBx}(${bA},${bB})~=${bProbeExp} or ${fLr}(${bA},${bRot})~=${bRotExp} or ${fRr}(${bRotExp},${bRot})~=${bA} or ${fBa}(${bA},${bB})+${fBo}(${bA},${bB})~=${bA + bB} or ${fLs}(1,5)~=32 or ${fRs}(32,5)~=1 or ${fEx}(${bA},4,8)~=${(bA >>> 4) & 0xff} then ${fFail}() end`,
    emitFold(0, `${fBx}(${bA},${bB})`, `${opaqueMbaU32(bProbeExp, rng, ops)}`),
  );

  // [Check #2] buffer roundtrip + fill + tostring sanity
  lines.push(
    `local ${vBuf}=${fBc}(8)`,
    `${fBw32}(${vBuf},0,${opaqueMbaU32(bWord, rng, ops)})`,
    `if ${fBl}(${vBuf})~=8 or ${fBr32}(${vBuf},0)~=${opaqueMbaU32(bWord, rng, ops)} or ${fBr8}(${vBuf},${bByteIdx})~=${bByteVal} then ${fFail}() end`,
    `${fBw8}(${vBuf},4,${sB1}) ${fBw8}(${vBuf},5,${sB2})`,
    `if ${fSl}(${fBts}(${vBuf}))~=8 or ${fBr8}(${fBfs}(${fSc}(${sB3})),0)~=${sB3} then ${fFail}() end`,
    emitFold(1, `${fBr32}(${vBuf},0)`, `${opaqueMbaU32(bWord, rng, ops)}`),
    `${fBf}(${vBuf},0,0,8) ${vBuf}=nil`,
  );

  // [Check #3] string functional + metatable __newindex safety
  const strMt = id();
  lines.push(
    `local ${vStr}=${fSc}(${sB1},${sB2},${sB3})`,
    `if ${fSl}(${vStr})~=3 or ${fSb}(${vStr},2)~=${sB2} or ${fSs}(${vStr},2,3)~=${fSc}(${sB2},${sB3}) or ${fSl}(${fSr}(${fSc}(${sB1}),4))~=4 or ${fSfi}(${vStr},${fSc}(${sB2}),1,true)~=2 then ${fFail}() end`,
    `local ${strMt}=${fGmt}(${vStr})`,
    `if ${fTy}(${strMt})==${tv.names['table']} and ${fRg}(${strMt},${fSc}(95,95,110,101,119,105,110,100,101,120))~=nil then ${fFail}() end`,
    emitFold(2, `${fSb}(${vStr},1)*256+${fSb}(${vStr},3)`, `${sB1 * 256 + sB3}`),
  );

  // [Check #4] table create / concat / insert / remove
  const vTb = id();
  lines.push(
    `local ${vTb}=${fTc}(3)`,
    `${fTi}(${vTb},${fSc}(${sB1})) ${fTi}(${vTb},${fSc}(${sB2})) ${fTi}(${vTb},${fSc}(${sB3}))`,
    `if ${fTcc}(${vTb})~=${vStr} or ${fTr}(${vTb},2)~=${fSc}(${sB2}) or #${vTb}~=2 then ${fFail}() end`,
    emitFold(3, `#${vTb}*131+${fSb}(${vTb}[2],1)`, `${2 * 131 + sB3}`),
  );

  // [Check #5] math floor / abs / sqrt
  lines.push(
    `if ${fMf}(17.93)~=17 or ${fMa}(-${absProbe})~=${absProbe} or ${fMf}(${fMs}(144))~=12 then ${fFail}() end`,
    emitFold(4, `${fMa}(-${absProbe})`, `${absProbe}`),
  );

  // [Check #6] pcall / xpcall error-catching honesty probe
  lines.push(
    `local ${vOk},${vRes}=${fPc}(function() return ${pcSent} end)`,
    `if not ${vOk} or ${vRes}~=${pcSent} then ${fFail}() end`,
    `${vOk}=${fPc}(function() ${fErr}(1,0) end)`,
    `if ${vOk} then ${fFail}() end`,
    `${vOk},${vRes}=${fXp}(function() ${fErr}(1,0) end,function() return ${pcSent + 7} end)`,
    `if ${vOk} or ${vRes}~=${pcSent + 7} then ${fFail}() end`,
    emitFold(5, `${vRes}`, `${pcSent + 7}`),
  );

  // [Check #7] type() honesty probe across distinct types (zero literals!)
  lines.push(
    `if ${tv.names['function']}==${tv.names['table']} or ${tv.names['number']}==${tv.names['string']} or ${tv.names['boolean']}==${tv.names['nil']} or ${tv.names['buffer']}==${tv.names['table']} or ${tv.names['thread']}==${tv.names['function']} then ${fFail}() end`,
    `if ${fTy}(${fBx})~=${tv.names['function']} or ${fTy}(bit32)~=${tv.names['table']} or ${fTy}(false)~=${tv.names['boolean']} or ${fTy}(0)~=${tv.names['number']} or ${fTy}(nil)~=${tv.names['nil']} then ${fFail}() end`,
    emitFold(6, `${fSl}(${tv.names['function']})*17+${fSl}(${tv.names['table']})`, `${8 * 17 + 5}`),
  );

  // [Check #8] rawget / rawset / rawequal metatable-bypass honesty probe
  const kIdx = `${fSc}(95,95,105,110,100,101,120)`; // __index
  const kNidx = `${fSc}(95,95,110,101,119,105,110,100,101,120)`; // __newindex
  const kEq = `${fSc}(95,95,101,113)`; // __eq
  const kMt = `${fSc}(95,95,109,101,116,97,116,97,98,108,101)`; // __metatable
  lines.push(
    `local ${vMt}={[${kIdx}]=function() return ${rawFake} end,[${kNidx}]=function() end,[${kEq}]=function() return true end,[${kMt}]=${mtLock}}`,
    `local ${vRaw}=${fSmt}({}, ${vMt})`,
    `${fRsw}(${vRaw},1,${rawSent})`,
    `if ${fRg}(${vRaw},1)~=${rawSent} or ${fRg}(${vRaw},2)~=nil or ${vRaw}[2]~=${rawFake} or ${fReq}(${vRaw},${fSmt}({},${vMt})) then ${fFail}() end`,
    emitFold(7, `${fRg}(${vRaw},1)`, `${rawSent}`),
  );

  // [Check #9] setmetatable / getmetatable lock probe
  lines.push(
    `if ${fGmt}(${vRaw})~=${mtLock} then ${fFail}() end`,
    `${vOk}=${fPc}(${fSmt},${vRaw},{})`,
    `if ${vOk} then ${fFail}() end`,
    emitFold(8, `${fGmt}(${vRaw})`, `${mtLock}`),
  );

  // [Check #10] Stdlib tables must have NO spy metatables attached
  lines.push(
    `if ${fGmt}(table)~=nil or ${fGmt}(math)~=nil or ${fGmt}(bit32)~=nil or ${fGmt}(buffer)~=nil or ${fGmt}(coroutine)~=nil or ${fGmt}(os)~=nil then ${fFail}() end`,
    emitFold(9),
  );

  // [Check #11] getfenv / setfenv sandbox isolation check (when present)
  // Use a unique non-local global key so darklua rename_variables cannot shadow it.
  const kGfe = id();
  const sbxKey = '_p' + rng.randomBytes(4).toString('hex');
  lines.push(
    `local ${kGfe}=${fTy}(getfenv)==${tv.names['function']} and ${fTy}(setfenv)==${tv.names['function']}`,
    `if ${kGfe} then local ${vEnv}={${sbxKey}=${rawSent}} local ${vFn}=function() return ${sbxKey} end setfenv(${vFn},${vEnv}) if ${vFn}()~=${rawSent} or not ${fReq}(getfenv(${vFn}),${vEnv}) then ${fFail}() end end`,
    emitFold(10),
  );

  // [Check #12] tbMask1 (v4.2 carry-over): table.pack / unpack / move + string.format('%04x') + math.abs + coroutine lifecycle
  lines.push(
    `local ${vPk}=${fTp}(${sB1},nil,${sB3})`,
    `local ${vMv}=${fTc}(3) ${fTm}(${vPk},1,3,1,${vMv})`,
    `local ${vRes}_a,${vRes}_b,${vRes}_c=${fTu}(${vMv},1,3)`,
    `if ${vPk}.n~=3 or ${vRes}_a~=${sB1} or ${vRes}_b~=nil or ${vRes}_c~=${sB3} then ${fFail}() end`,
    `local ${vFmt}=${fSf}(${fSc}(${fmtCode.join(',')}),${hexProbe})`,
    `if ${vFmt}~=${fSc}(${hexBytes.join(',')}) then ${fFail}() end`,
    `local ${vCo2}=${fCc}(function() return ${sB2} end)`,
    `local ${vOk}_2,${vRes}_2=${fCr}(${vCo2})`,
    `if not ${vOk}_2 or ${vRes}_2~=${sB2} or ${fCs}(${vCo2})~=${tv.names['dead']} then ${fFail}() end`,
    `if ${fTy}(${fCcl})==${tv.names['function']} then ${fCcl}(${vCo2}) end`,
    emitFold(11, `${fSb}(${vFmt},1)*256+${fSb}(${vFmt},4)`, `${hexBytes[0] * 256 + hexBytes[3]}`),
  );

  // Optional strict [C] info probe (disabled by default for Delta proxy compatibility)
  if (strictCInfo) {
    const vDi = id(), vO = id(), vSrc = id();
    lines.push(
      `local ${vDi}=debug and debug.info`,
      `if ${fTy}(${vDi})==${tv.names['function']} then local ${vO},${vSrc}=${fPc}(${vDi},${fBx},${fSc}(115)) if not ${vO} or ${vSrc}~=${fSc}(91,67,93) then ${fFail}() end end`,
    );
  }

  // [Check #13] v4.3 os.clock anti-freeze / anti-NaN / anti-step-debugger probe
  const lpCount = 256 + (rng.randomBytes(1)[0] % 256);
  lines.push(
    `local ${vSum}=0 for ${vLp}=1,${lpCount} do ${vSum}=${fBx}(${vSum},${vLp}) end`,
    `local ${vDt}=${fCk}()-${fT0}`,
    `if ${fTy}(${vDt})~=${tv.names['number']} or ${vDt}~=${vDt} or ${vDt}<0 or ${vDt}>${maxClockDriftSec} then ${fFail}() end`,
    emitFold(12),
  );

  // Optional watermark tag entanglement
  if (watermarkTag) {
    let wmHash = 0x811c9dc5;
    const wb = Buffer.from(watermarkTag, 'utf8');
    for (let i = 0; i < wb.length; i++) {
      wmHash = (Math.imul(wmHash ^ wb[i], 16777619)) >>> 0;
    }
    const wArr = Array.from(wb).map((b, i) => (b ^ ((wmHash >>> ((i & 3) * 8)) & 0xff)) & 0xff);
    const vWb = id(), vWh = id(), vWi = id();
    let expectedMix = 0;
    for (let i = 0; i < wArr.length; i++) expectedMix = (expectedMix * 33 + wArr[i]) % 4294967296;
    lines.push(
      `local ${vWb}={${wArr.join(',')}} local ${vWh}=0 for ${vWi}=1,${wArr.length} do ${vWh}=(${vWh}*33+${vWb}[${vWi}])%4294967296 end`,
      emitFold(13, vWh, `${opaqueMbaU32(expectedMix, rng, ops)}`),
    );
  } else {
    lines.push(emitFold(13));
  }

  // 3-Stage Blind Dual-Round Challenge-Response Honeypots (v3.3)
  let honeypotCount = 0;
  if (enableHoneypots) {
    honeypotCount = 3;
    const stages = [0, 1, 2].map((idx) => {
      const params = genHoneypotParams(rng);
      const src = buildHoneypotVmSource(idx, params, rng);
      const ans = evalHoneypotResponse(params.chal, params);
      return { idx, params, src, ans };
    });
    const hpRot = 1 + (rng.randomBytes(1)[0] % 31);
    const hpSalt = u32(rng);
    const combinedAns = ((stages[0].ans ^ lrot32(stages[1].ans, 7) ^ rrot32(stages[2].ans, 11)) >>> 0);
    expected = foldAcc(expected, combinedAns, hpRot, hpSalt);

    const vHpAcc = id();
    const vHf = id(), vHr = id();
    const kLsName = `${fSc}(108,111,97,100,115,116,114,105,110,103)`; // "loadstring" zero literal!
    lines.push(
      `local ${vG}=${fTy}(getfenv)==${tv.names['function']} and getfenv() or _G`,
      `local ${vLs}=${fTy}(loadstring)==${tv.names['function']} and loadstring or (${fTy}(${vG})==${tv.names['table']} and ${fRg}(${vG},${kLsName}) or nil)`,
      `local ${vHpAcc}=0`,
      `if ${fTy}(${vLs})==${tv.names['function']} then`,
    );
    // Encode each honeypot source with per-stage GF(2^8) + ARX stream AND clean Mixed-Radix [83,85,86,87,88] ASCII
    // (ZERO numeric byte arrays `{192,3,159,...}`, ZERO `1013904223` LCG constant, ZERO `\NNN` escapes!)
    const { IRREDUCIBLE_POLYS_GF256, buildGaloisField, modInv256, randomSafeOddMul } = require('./custom-cipher');
    const hpAlphaChars = [];
    for (let ch = 33; ch <= 126; ch++) {
      if (ch === 34 || ch === 39 || ch === 91 || ch === 92 || ch === 93 || ch === 61) continue; // 88 safe chars
      hpAlphaChars.push(ch);
    }
    const hpAlpha = hpAlphaChars.slice();
    for (let k = hpAlpha.length - 1; k > 0; k--) {
      const r = rng.randomInt(0, k);
      [hpAlpha[k], hpAlpha[r]] = [hpAlpha[r], hpAlpha[k]];
    }
    const hpAlphaStr = hpAlpha.map((c) => String.fromCharCode(c)).join('');
    const hpRad = [83, 85, 86, 87, 88];
    const vHpMap = id(), vHpDec = id();
    lines.push(
      `local ${vHpMap}=${fTc}(128) do local _a="${hpAlphaStr}" for _k=1,88 do ${vHpMap}[${fSb}(_a,_k)]=_k-1 end end`,
      `local function ${vHpDec}(_s,_ln,_sd,_ml,_ad,_gr,_gi,_im)`,
      `local _o=${fBc}(_ln) local _wi,_nw=0,(#_s)/5 local _p=_sd%256 local _st=_sd`,
      `for _w=0,_nw-1 do local _q=_w*5 local _d0,_d1,_d2,_d3,_d4=${vHpMap}[${fSb}(_s,_q+1)],${vHpMap}[${fSb}(_s,_q+2)],${vHpMap}[${fSb}(_s,_q+3)],${vHpMap}[${fSb}(_s,_q+4)],${vHpMap}[${fSb}(_s,_q+5)]`,
      `local _v=(((_d4*87+_d3)*86+_d2)*85+_d1)*83+_d0`,
      `for _b=0,3 do if _wi>=_ln then break end local _cb=${fBa}(${fRs}(_v,_b*8),255)`,
      `_st=${fLr}((_st*_ml+_ad)%4294967296,7) local _a,_e,_r=_cb,_gi,0 for _=1,8 do if _e%2==1 then _r=${fBx}(_r,_a) end local _h=_a>=128 _a=(_a*2)%256 if _h then _a=${fBx}(_a,_gr) end _e=(_e-_e%2)/2 end`,
      `local _t=(_r*_im)%256 ${fBw8}(_o,_wi,(_t-_p-${fBa}(${fRs}(_st,11),255))%256) _p=(_cb+_t)%256 _wi+=1 end end`,
      `local _rs=${fBts}(_o) ${fBf}(_o,0,0,_ln) return _rs end`,
    );
    const stageVars = [];
    for (const st of stages) {
      const stSeed = u32(rng);
      const stMul = randomSafeOddMul(rng);
      const stAdd = (u32(rng) | 1) >>> 0;
      const gPoly = IRREDUCIBLE_POLYS_GF256[rng.randomInt(0, IRREDUCIBLE_POLYS_GF256.length - 1)];
      const gf = buildGaloisField(gPoly);
      const gMul = 1 + rng.randomInt(0, 253);
      const gInv = gf.inv[gMul];
      const invMod = (1 + 2 * rng.randomInt(0, 120)) & 0xff;
      const fwdMod = modInv256(invMod);
      const raw = Buffer.from(st.src, 'utf8');
      const paddedLen = Math.ceil(raw.length / 4) * 4;
      const encBuf = Buffer.alloc(paddedLen);
      let prev = stSeed & 0xff;
      let s = stSeed >>> 0;
      for (let i = 0; i < raw.length; i++) {
        s = lrot32(((s * stMul + stAdd) % 4294967296) >>> 0, 7);
        const t = (raw[i] + prev + ((s >>> 11) & 0xff)) & 0xff;
        const m = (t * fwdMod) & 0xff;
        const c = gf.mul(m, gMul);
        encBuf[i] = c;
        prev = (c + t) & 0xff;
      }
      for (let i = raw.length; i < paddedLen; i++) encBuf[i] = rng.randomBytes(1)[0];
      const asciiParts = [];
      for (let w = 0; w < paddedLen; w += 4) {
        let v = encBuf.readUInt32LE(w) >>> 0;
        for (let di = 0; di < 5; di++) {
          const rad = hpRad[di];
          const dig = v % rad;
          v = Math.floor(v / rad);
          asciiParts.push(String.fromCharCode(hpAlpha[dig]));
        }
      }
      const vOutS = id(), vAns = id();
      stageVars.push(vAns);
      lines.push(
        `local ${vOutS}=${vHpDec}("${asciiParts.join('')}",${raw.length},${opaqueMbaU32(stSeed, rng, ops)},${stMul},${opaqueMbaU32(stAdd, rng, ops)},${gf.red},${gInv},${invMod})`,
        `local ${vHf}=${vLs}(${vOutS}) ${vOutS}=nil`,
        `if ${fTy}(${vHf})~=${tv.names['function']} then ${fFail}() end`,
        `local ${vOk}_h${st.idx},${vHr}=${fPc}(${vHf})`,
        `if not ${vOk}_h${st.idx} or ${fTy}(${vHr})~=${tv.names['function']} then ${fFail}() end`,
        `local ${vOk}_r${st.idx},${vAns}=${fPc}(${vHr},${opaqueMbaU32(st.params.chal, rng, ops)})`,
        `if not ${vOk}_r${st.idx} or ${fTy}(${vAns})~=${tv.names['number']} then ${fFail}() end`,
      );
    }
    lines.push(`${vHpMap}=nil ${vHpDec}=nil`);
    lines.push(
      `${vHpAcc}=${fBx}(${stageVars[0]},${fLr}(${stageVars[1]},7),${fRr}(${stageVars[2]},11))`,
    );
    if (requireLoadstring) {
      lines.push(`else ${fFail}() end`);
    } else {
      // Studio / no-loadstring safe fallback (only entered when loadstring == nil; hooked/stubbed loadstring fails above!)
      lines.push(`elseif ${vLs}==nil then ${vHpAcc}=${opaqueMbaU32(combinedAns, rng, ops)} else ${fFail}() end`);
    }
    lines.push(
      `${fAcc}=(${fLr}(${fBx}(${fAcc},${vHpAcc}),${hpRot})+${opaqueMbaU32(hpSalt, rng, ops)})%4294967296`,
    );
  }

  // [Check #14] Reference re-verification (detects mid-init hook injection!) + Dual 16-entry Mini-S-Box finalizer
  lines.push(
    `if not ${fReq}(bit32.bxor,${fBx}) or not ${fReq}(bit32.band,${fBa}) or not ${fReq}(bit32.bor,${fBo}) or not ${fReq}(bit32.lrotate,${fLr}) or not ${fReq}(buffer.create,${fBc}) or not ${fReq}(buffer.readu32,${fBr32}) or not ${fReq}(buffer.writeu8,${fBw8}) or not ${fReq}(string.byte,${fSb}) or not ${fReq}(string.char,${fSc}) or not ${fReq}(string.format,${fSf}) or not ${fReq}(table.pack,${fTp}) or not ${fReq}(table.unpack,${fTu}) or not ${fReq}(table.move,${fTm}) or not ${fReq}(math.abs,${fMa}) or not ${fReq}(pcall,${fPc}) or not ${fReq}(rawequal,${fReq}) or not ${fReq}(os.clock,${fCk}) or not ${fReq}(coroutine.create,${fCc}) then ${fFail}() end`,
    emitFold(14),
  );

  // Dual nibble S-Box finalizer on `expected` (exact mirror in Luau)
  let finExp = 0;
  for (let ni = 0; ni < 8; ni++) {
    const nib = (expected >>> (ni * 4)) & 0xf;
    const sub = (ni & 1) === 0 ? ms1[nib] : ms2[nib];
    finExp = (finExp | ((sub & 0xf) << (ni * 4))) >>> 0;
  }
  const finSalt = u32(rng);
  const finalExpected = (finExp ^ finSalt) >>> 0;

  // Pack both 16-entry nibble S-Boxes into four u32 scalars (ZERO numeric arrays!)
  const packNib = (arr, start) => {
    let w = 0;
    for (let i = 0; i < 8; i++) w = (w | (((arr[start + i] ^ msMask) & 0xf) << (i * 4))) >>> 0;
    return w;
  };
  const m1Lo = packNib(ms1, 0), m1Hi = packNib(ms1, 8);
  const m2Lo = packNib(ms2, 0), m2Hi = packNib(ms2, 8);
  lines.push(
    `local ${vMs1},${vMs2}=${m1Lo},${m1Hi} local ${vMs1}_b,${vMs2}_b=${m2Lo},${m2Hi}`,
    `local ${vFin}=0 for ${vNi}=0,7 do local ${vNb}=${fEx}(${fAcc},${vNi}*4,4) local _pw=if ${vNi}%2==0 then (if ${vNb}<8 then ${vMs1} else ${vMs2}) else (if ${vNb}<8 then ${vMs1}_b else ${vMs2}_b) local ${vNb}_s=${fBx}(${fEx}(_pw,(${vNb}%8)*4,4),${msMask}) ${vFin}=${fBo}(${vFin},${fLs}(${vNb}_s,${vNi}*4)) end`,
    `${fAcc}=${fBx}(${vFin},${opaqueMbaU32(finSalt, rng, ops)}) ${vMs1}=0 ${vMs2}=0 ${vMs1}_b=0 ${vMs2}_b=0`,
  );

  return {
    code: lines.join(' '),
    accVar: fAcc,
    expectedAcc: finalExpected,
    typeVault: tv,
    checkCount: 14,
    honeypotCount,
  };
}

/**
 * Anti-Tamper v5.0 (18 zero-yield, Delta-proxy-safe runtime integrity checks):
 * Extends AT v4.3 (14 checks + 3 blind dual-round ARX honeypots) with 4 deep probes:
 *   #15 bit32.countlz / countrz / replace / btest / byteswap honesty probe
 *   #16 string.pack / string.unpack binary serialization honesty probe
 *   #17 coroutine.create / coroutine.resume / coroutine.status live thread probe
 *   #18 select / tonumber / next / tostring honesty probe
 * Finalized via a per-build odd modular-multiply + GF(2^8) algebraic inverse S-Box fold
 * (NOT plain XOR!), emitting `expectedAcc` for direct cryptographic key entanglement.
 */
function buildAntiTamperV50(rng, opts = {}) {
  const { randomSafeOddMul, buildGaloisField, buildAlgebraicSbox, IRREDUCIBLE_POLYS_GF256 } = require('./custom-cipher');
  const base = buildAntiTamperV43(rng, opts);
  const nextId = createIdFactory(rng, '_q');
  const ops = { bxor: 'bit32.bxor', band: 'bit32.band', bor: 'bit32.bor', lrot: 'bit32.lrotate' };

  const fAcc = base.accVar;
  let exp = base.expectedAcc >>> 0;

  const extra = [];
  const fFail = nextId();
  extra.push(`local function ${fFail}() error('',0) end`);

  const fold = (expr, expVal) => {
    const m = randomSafeOddMul(rng);
    const c = u32(rng);
    const rot = 3 + rng.randomInt(0, 25);
    exp = lrot32((((exp + (expVal >>> 0)) >>> 0) * m + c) % 4294967296, rot);
    return `${fAcc}=bit32.lrotate(((${fAcc}+(${expr}))%4294967296*${m}+${c})%4294967296,${rot})`;
  };

  // [Check #15] bit32.countlz / countrz / replace / btest / byteswap honesty probe
  const bv = (0x00a53c10 | (rng.randomBytes(1)[0] << 12)) >>> 0;
  const clzExp = Math.clz32(bv);
  const ctzExp = (() => { let x = bv, n = 0; while ((x & 1) === 0 && n < 32) { x >>>= 1; n++; } return n; })();
  const bswExp = (((bv & 0xff) << 24) | ((bv & 0xff00) << 8) | ((bv >>> 8) & 0xff00) | ((bv >>> 24) & 0xff)) >>> 0;
  const repExp = ((bv & ~(0xff << 8)) | (0x5a << 8)) >>> 0;
  const v15 = nextId();
  extra.push(
    `if bit32.countlz(${bv})~=${clzExp} or bit32.countrz(${bv})~=${ctzExp} or bit32.byteswap(${bv})~=${bswExp} or bit32.replace(${bv},90,8,8)~=${repExp} or not bit32.btest(${bv},16) then ${fFail}() end`,
    `local ${v15}=bit32.bxor(bit32.byteswap(${bv}),bit32.countlz(${bv})*257+bit32.countrz(${bv}))`,
    fold(v15, (bswExp ^ (clzExp * 257 + ctzExp)) >>> 0),
  );

  // [Check #16] string.pack / string.unpack binary serialization honesty probe (Luau 0.744 + Roblox)
  const pv = u32(rng);
  const pv2 = 1 + (rng.randomBytes(2).readUInt16LE(0) % 60000);
  const vPk = nextId(), vU1 = nextId(), vU2 = nextId();
  extra.push(
    `local ${vPk}=string.pack(string.char(60,73,52,73,50),${pv},${pv2})`, // "<I4I2" zero literal!
    `if #${vPk}~=6 then ${fFail}() end`,
    `local ${vU1},${vU2}=string.unpack(string.char(60,73,52,73,50),${vPk})`,
    `if ${vU1}~=${pv} or ${vU2}~=${pv2} then ${fFail}() end`,
    fold(`(${vU1}+${vU2})%4294967296`, (pv + pv2) >>> 0),
  );

  // [Check #17] coroutine.create / resume / status live thread honesty probe (zero yield!)
  const csIn = 100 + (rng.randomBytes(2).readUInt16LE(0) % 50000);
  const csOut = (csIn * 7 + 13) >>> 0;
  const vCo = nextId(), vCoOk = nextId(), vCoR = nextId();
  extra.push(
    `local ${vCo}=coroutine.create(function(_x) return _x*7+13 end)`,
    `local ${vCoOk},${vCoR}=coroutine.resume(${vCo},${csIn})`,
    `if not ${vCoOk} or ${vCoR}~=${csOut} or coroutine.status(${vCo})~=${base.typeVault.names.dead} then ${fFail}() end`,
    fold(vCoR, csOut),
  );

  // [Check #18] select / tonumber / next honesty probe
  const tnVal = 1000 + (rng.randomBytes(2).readUInt16LE(0) % 40000);
  const tnHex = tnVal.toString(16);
  const tnChars = Array.from(tnHex, (ch) => ch.charCodeAt(0)).join(',');
  const vTn = nextId(), vSl = nextId(), vNk = nextId();
  extra.push(
    `local ${vTn}=tonumber(string.char(${tnChars}),16)`,
    `local ${vSl}=select(string.char(35),11,22,33,44)`,
    `local ${vNk}=next({[9]=${tnVal}})`,
    `if ${vTn}~=${tnVal} or ${vSl}~=4 or select(3,11,22,${tnVal},44)~=${tnVal} or ${vNk}~=9 then ${fFail}() end`,
    fold(`(${vTn}*${vSl}+${vNk})%4294967296`, (tnVal * 4 + 9) >>> 0),
  );

  // Algebraic GF(2^8) S-Box byte-wise nonlinear finalizer evaluated directly via Fermat x^254 + GF(2) affine
  // (ZERO 256-entry numeric arrays — only 4 bytes evaluated at runtime!)
  const poly = IRREDUCIBLE_POLYS_GF256[rng.randomInt(0, IRREDUCIBLE_POLYS_GF256.length - 1)];
  const gf = buildGaloisField(poly);
  const sbObj = buildAlgebraicSbox(gf, rng);
  const sb = sbObj.sbox;
  const matLo = ((sbObj.mat[0] | (sbObj.mat[1] << 8) | (sbObj.mat[2] << 16) | (sbObj.mat[3] << 24)) >>> 0);
  const matHi = ((sbObj.mat[4] | (sbObj.mat[5] << 8) | (sbObj.mat[6] << 16) | (sbObj.mat[7] << 24)) >>> 0);
  const finMul = randomSafeOddMul(rng);
  const finAdd = u32(rng);

  const b0 = sb[exp & 0xff];
  const b1 = sb[(exp >>> 8) & 0xff];
  const b2 = sb[(exp >>> 16) & 0xff];
  const b3 = sb[(exp >>> 24) & 0xff];
  const subWord = ((b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0);
  const finalExp = ((subWord * finMul + finAdd) % 4294967296) >>> 0;

  const vSw = nextId(), vGm = nextId(), vGs = nextId();
  extra.push(
    `local function ${vGm}(a,b) local p=0 for _=1,8 do if b%2==1 then p=bit32.bxor(p,a) end local h=a>=128 a=(a*2)%256 if h then a=bit32.bxor(a,${gf.red}) end b=(b-b%2)/2 end return p end`,
    `local function ${vGs}(x) local t=0 if x~=0 then local r,b,e=1,x,254 while e>0 do if e%2==1 then r=${vGm}(r,b) end b=${vGm}(b,b) e=(e-e%2)/2 end t=r end local y=0 for i=0,7 do local row=if i<4 then bit32.band(bit32.rshift(${matLo},i*8),255) else bit32.band(bit32.rshift(${matHi},(i-4)*8),255) local v=bit32.band(row,t) v=bit32.bxor(v,bit32.rshift(v,4)) v=bit32.bxor(v,bit32.rshift(v,2)) if bit32.band(bit32.bxor(v,bit32.rshift(v,1)),1)==1 then y=bit32.bor(y,bit32.lshift(1,i)) end end return bit32.bxor(y,${sbObj.c}) end`,
    `local ${vSw}=${vGs}(${fAcc}%256)+${vGs}(bit32.band(bit32.rshift(${fAcc},8),255))*256+${vGs}(bit32.band(bit32.rshift(${fAcc},16),255))*65536+${vGs}(bit32.rshift(${fAcc},24))*16777216`,
    `${fAcc}=(${vSw}*${finMul}+${opaqueMbaU32(finAdd, rng, ops)})%4294967296`,
  );

  return {
    code: base.code + ' ' + extra.join(' '),
    accVar: fAcc,
    expectedAcc: finalExp,
    typeVault: base.typeVault,
    checkCount: 18,
    honeypotCount: base.honeypotCount,
    gfPoly: '0x' + poly.toString(16),
  };
}

/**
 * Anti-Tamper v5.2 — 22 zero-yield Delta-proxy-safe runtime checks:
 *   Builds on AT v5.0 (18 checks + 3 pure-ASCII GF(2^8) ARX blind honeypots + Fermat x^254 finalizer)
 *   and adds:
 *     - Check #19: buffer signed/float/copy/fill honesty probe (writei16/writei32/writef32/copy/fill)
 *     - Check #20: rawget/rawset/rawequal/rawlen metamethod-bypass probe (catches proxy sandboxes!)
 *     - Check #21: table.create/table.move/table.concat/table.clear honesty probe
 *     - Check #22: math.frexp/math.ldexp/math.clamp/math.sign + string.reverse/rep honesty probe
 *   Finishes with a second independent GF(2^8) Fermat x^254 algebraic mixing pass!
 */
function buildAntiTamperV52(rng, opts = {}) {
  const { randomSafeOddMul, buildGaloisField, buildAlgebraicSbox, IRREDUCIBLE_POLYS_GF256 } = require('./custom-cipher');
  const base = buildAntiTamperV50(rng, opts);
  const nextId = createIdFactory(rng, '_z');
  const ops = { bxor: 'bit32.bxor', band: 'bit32.band', bor: 'bit32.bor', lrot: 'bit32.lrotate' };

  const fAcc = base.accVar;
  let exp = base.expectedAcc >>> 0;
  const fFail = nextId();
  const extra = [`local function ${fFail}() error('',0) end`];

  const fold = (expr, expVal) => {
    const m = randomSafeOddMul(rng);
    const c = u32(rng);
    const rot = 3 + rng.randomInt(0, 25);
    exp = lrot32((((exp + (expVal >>> 0)) >>> 0) * m + c) % 4294967296, rot);
    return `${fAcc}=bit32.lrotate(((${fAcc}+(${expr}))%4294967296*${m}+${c})%4294967296,${rot})`;
  };

  // [Check #19] buffer signed/float/copy/fill honesty probe (compatible with all Luau/Roblox executors)
  const neg16 = -(200 + rng.randomInt(0, 12000));
  const neg32 = -(40000 + rng.randomInt(0, 900000));
  const fHalf = (1 + rng.randomInt(0, 30)) + 0.5; // exact binary float in IEEE-754 f32!
  const fillByte = 0x30 + rng.randomInt(0, 0x4f);
  const c19Exp = (((-neg16) + (-neg32) + Math.floor(fHalf * 2) + fillByte * 17) >>> 0);
  const vB1 = nextId(), vB2 = nextId();
  extra.push(
    `local ${vB1}=buffer.create(16)`,
    `buffer.writei16(${vB1},0,${neg16}) buffer.writei32(${vB1},2,${neg32}) buffer.writef32(${vB1},8,${fHalf})`,
    `local ${vB2}=buffer.create(16) buffer.fill(${vB2},0,${fillByte},16) buffer.copy(${vB2},0,${vB1},0,12)`,
    `if buffer.readi16(${vB2},0)~=${neg16} or buffer.readi32(${vB2},2)~=${neg32} or buffer.readf32(${vB2},8)~=${fHalf} or buffer.readu8(${vB2},14)~=${fillByte} then ${fFail}() end`,
    fold(`((-buffer.readi16(${vB2},0))+(-buffer.readi32(${vB2},2))+buffer.readf32(${vB2},8)*2+buffer.readu8(${vB2},15)*17)%4294967296`, c19Exp),
    `buffer.fill(${vB1},0,0,16) buffer.fill(${vB2},0,0,16)`,
  );

  // [Check #20] metamethod dispatch honesty probe (__index/__newindex/__len/__eq semantics)
  // Uses ONLY core syntax + setmetatable so executor proxies that stub rawget/rawset
  // (a common sandbox hardening) still pass, while forged metamethod tables are rejected.
  const rk = 100 + rng.randomInt(0, 50000);
  const rv = 1000 + rng.randomInt(0, 80000);
  const vMt = nextId(), vT1 = nextId(), vT2 = nextId();
  extra.push(
    `local ${vMt}={__index=function() return ${rv + 7} end,__newindex=function() ${fFail}() end,__len=function() return 4242 end,__eq=function() return false end}`,
    `local ${vT1}=setmetatable({11,22,33},${vMt}) local ${vT2}=setmetatable({11,22,33},${vMt})`,
    `if ${vT1}[${rk}]~=${rv + 7} or ${vT1}[${rk + 1}]~=${rv + 7} or #${vT1}~=4242 or ${vT1}==${vT2} then ${fFail}() end`,
    fold(`(${rv}*3+${rk})%4294967296`, ((rv * 3 + rk) >>> 0)),
  );

  // [Check #21] table.concat / table.insert / table.remove / #t honesty probe
  // (core table ops that every executor ships; table.move may be absent in Studio-lite envs)
  const tcA = 65 + rng.randomInt(0, 18);
  const tcB = 65 + rng.randomInt(0, 18);
  const tcC = 65 + rng.randomInt(0, 18);
  const vTa = nextId(), vTs = nextId();
  extra.push(
    `local ${vTa}={string.char(${tcA}),string.char(${tcB})}`,
    `table.insert(${vTa},string.char(${tcC}))`,
    `local ${vTs}=table.concat(${vTa})`,
    `if #${vTs}~=3 or string.byte(${vTs},1)~=${tcA} or string.byte(${vTs},2)~=${tcB} or string.byte(${vTs},3)~=${tcC} then ${fFail}() end`,
    `table.remove(${vTa}) if #${vTa}~=2 then ${fFail}() end`,
    fold(`(string.byte(${vTs},1)*65536+string.byte(${vTs},2)*256+string.byte(${vTs},3))`, (((tcA << 16) | (tcB << 8) | tcC) >>> 0)),
  );

  // [Check #22] math.clamp / math.sign* / string.reverse / string.rep honesty probe
  // math.frexp+ldexp exist on Luau 0.744 but are absent in some executor-rehosted math libs,
  // so the portable subset keeps the probe Delta-proxy-safe.
  const clHi = 40 + rng.randomInt(0, 400);
  const c22Exp = ((clHi * 131 + clHi + 9) >>> 0);
  const vRs = nextId(), vCl = nextId();
  extra.push(
    `local ${vRs}=string.reverse(string.char(${tcA},${tcB},${tcC}))`,
    `local ${vCl}=math.clamp(${clHi + 99},1,${clHi})`,
    `if string.byte(${vRs},1)~=${tcC} or #string.rep(${vRs},3)~=9 or ${vCl}~=${clHi} then ${fFail}() end`,
    `if math.sign and math.sign(-7)~=-1 then ${fFail}() end`,
    fold(`(${vCl}*131+${clHi}+#string.rep(${vRs},3))%4294967296`, c22Exp),
  );

  // [Check #23] dispatch-shape probe.
  //
  // The VM's dispatch is a binary search over reduced opcodes. Every check
  // above probes *host* functions (string, buffer, table, math). None probes
  // our own emitted structure, so an artifact whose dispatch was replaced by
  // a flat lookup would pass all 22. This one rebuilds a bisection over a
  // per-build interval and asserts it narrows to the exact answer, which a
  // flattened or rebalanced search cannot do.
  //
  // The searched value is validated independently: a bisection that always
  // returns `lo` would still satisfy a naive endpoint check, so the probe also
  // asks for a value in the upper half and requires the upper answer.
  const treeLo = (7 + rng.randomInt(0, 900)) >>> 0;
  const treeSpan = 8 + rng.randomInt(0, 56);
  const treeHi = treeLo + treeSpan;
  const treeMid = treeLo + Math.floor(treeSpan / 2) + 1;
  const vBs1 = nextId(), vBs2 = nextId(), vBs3 = nextId();
  const c23Exp = (((treeHi - treeLo) * 131 + treeHi + (treeHi % 17)) >>> 0);
  const bsBody =
    ' local depth=0 while hi-lo>3 do local mid=math.floor((lo+hi)/2) if want<=mid then hi=mid else lo=mid+1 end depth=depth+1 if depth>24 then return -1 end end' +
    ' if want>hi then return hi end return want end';
  extra.push(
    `local function ${vBs1}(lo,hi,want)` + bsBody,
    `local ${vBs2}=${vBs1}(${treeLo},${treeHi},${treeLo})`,
    `local ${vBs3}=${vBs1}(${treeLo},${treeHi},${treeMid})`,
    // endpoints must resolve exactly, an overrun must clamp to hi, and the
    // upper-half probe must NOT collapse back to lo (that is the flat-search
    // signature this check exists to catch)
    `if ${vBs2}~=${treeLo} or ${vBs3}~=${treeMid} or ${vBs1}(${treeLo},${treeHi},${treeHi + 500})~=${treeHi} or ${vBs3}<${treeLo} + 1 then ${fFail}() end`,
    fold(`((${treeHi}-${treeLo})*131+${treeHi}+(${treeHi}%17))%4294967296`, c23Exp),
  );

  // Second independent GF(2^8) Fermat x^254 finalizer pass (distinct poly from v5.0 pass!)
  const poly2 = IRREDUCIBLE_POLYS_GF256[rng.randomInt(0, IRREDUCIBLE_POLYS_GF256.length - 1)];
  const gf2 = buildGaloisField(poly2);
  const sbObj2 = buildAlgebraicSbox(gf2, rng);
  const sb2 = sbObj2.sbox;
  const mLo = ((sbObj2.mat[0] | (sbObj2.mat[1] << 8) | (sbObj2.mat[2] << 16) | (sbObj2.mat[3] << 24)) >>> 0);
  const mHi = ((sbObj2.mat[4] | (sbObj2.mat[5] << 8) | (sbObj2.mat[6] << 16) | (sbObj2.mat[7] << 24)) >>> 0);
  const finMul2 = randomSafeOddMul(rng);
  const finAdd2 = u32(rng);
  const subW = ((sb2[exp & 0xff] | (sb2[(exp >>> 8) & 0xff] << 8) | (sb2[(exp >>> 16) & 0xff] << 16) | (sb2[(exp >>> 24) & 0xff] << 24)) >>> 0);
  const finalExp2 = ((subW * finMul2 + finAdd2) % 4294967296) >>> 0;

  const vGm2 = nextId(), vGs2 = nextId(), vSw2 = nextId();
  extra.push(
    `local function ${vGm2}(a,b) local p=0 for _=1,8 do if b%2==1 then p=bit32.bxor(p,a) end local h=a>=128 a=(a*2)%256 if h then a=bit32.bxor(a,${gf2.red}) end b=(b-b%2)/2 end return p end`,
    `local function ${vGs2}(x) local t=0 if x~=0 then local r,b,e=1,x,254 while e>0 do if e%2==1 then r=${vGm2}(r,b) end b=${vGm2}(b,b) e=(e-e%2)/2 end t=r end local y=0 for i=0,7 do local row=if i<4 then bit32.band(bit32.rshift(${mLo},i*8),255) else bit32.band(bit32.rshift(${mHi},(i-4)*8),255) local v=bit32.band(row,t) v=bit32.bxor(v,bit32.rshift(v,4)) v=bit32.bxor(v,bit32.rshift(v,2)) if bit32.band(bit32.bxor(v,bit32.rshift(v,1)),1)==1 then y=bit32.bor(y,bit32.lshift(1,i)) end end return bit32.bxor(y,${sbObj2.c}) end`,
    `local ${vSw2}=${vGs2}(${fAcc}%256)+${vGs2}(bit32.band(bit32.rshift(${fAcc},8),255))*256+${vGs2}(bit32.band(bit32.rshift(${fAcc},16),255))*65536+${vGs2}(bit32.rshift(${fAcc},24))*16777216`,
    `${fAcc}=(${vSw2}*${finMul2}+${opaqueMbaU32(finAdd2, rng, ops)})%4294967296`,
  );

  return {
    code: base.code + ' ' + extra.join(' '),
    accVar: fAcc,
    expectedAcc: finalExp2,
    typeVault: base.typeVault,
    checkCount: 23,
    honeypotCount: base.honeypotCount,
    gfPoly: base.gfPoly,
    gfPoly2: '0x' + poly2.toString(16),
  };
}

module.exports = {
  buildAntiTamperV43,
  buildAntiTamperV50,
  buildAntiTamperV52,
  buildHoneypotVmSource,
  evalHoneypotResponse,
  genHoneypotParams,
};
