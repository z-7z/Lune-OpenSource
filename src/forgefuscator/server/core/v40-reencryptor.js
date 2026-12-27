'use strict';

// ForgeFuscator v6.0-beta — Deep Payload Re-Encryptor
//
// Upgrades over v5.0:
//   - Live ENTANGLED TRIPLE-BST Split-Array (SoA) micro-VM (`modeA -> modeB -> modeC`)
//     with 2 self-modifying instructions & zero static opcode/return variable names
//   - Rolling Keyed CFF State Machine (`o._st`) mixed directly with the SoA VM salt:
//     any tamper hijacks CFF into decoy states before blob decryption even starts!
//   - ZERO plaintext `slotDir` string table (`[1]="K3"` removed!): every encrypted blob
//     lives at an affine-permuted numeric key `300 + ((id * dirMul + dirBias) & 0x3fff)`
//   - Register-unrolled ForgeCipher-4 + unrolled ShardVault (~30% faster decode)
//   - Cooperative frame-yield for large blobs (>= 80 KB) on executor non-ModuleScript
//     threads (eliminates main-thread freeze / Error 277 / anti-cheat timeout kicks!)
//   - Optional encrypted `postReturnHookLua` (e.g. runtime patches & auto-contrast guard)
//   - Strict zero-exposure guarantee: 0 big numeric arrays (>=12), 0 \NNN escapes,
//     0 backslashes (`\`), 0 LCG constants, 0 plaintext runtime type literals.

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { tool, root } = require('./tools');
const { compile } = require('./compiler');
const { createCipherSuite, lrot32 } = require('./custom-cipher');
const { createShardVault } = require('./shard-vault');
const { buildAntiTamperV52 } = require('./bootstraps');
const { BUILD_VERSION, RIGHTS_WATERMARK_V50, stripForgeWatermark, opaqueMbaU32, eraseTypeLiterals } = require('./guard-scatter');
const { evalV32KeyExpr, locateV32TailCall } = require('./v33-entangler');
const {
  allocateStdlibSlots,
  createMethodNameGen,
  decodeLuaQuotedBytes,
  scrubSourceArtifacts,
  packStringPool,
  packArrayPool,
  buildLiveEntangledSoaDispatcher,
  emitLuraphTableEnvelope,
  rewriteStdlibToTable,
} = require('./luraph-emitter');

const DARKLUA_CONFIG = path.join(root, '.darklua.json');

function defaultRng() {
  return {
    randomBytes: (n) => crypto.randomBytes(n),
    randomInt: (a, b) => (b === undefined ? crypto.randomInt(a) : crypto.randomInt(a, b + 1)),
  };
}

function minifyLuau(code) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ff-v51-re-'));
  try {
    const inp = path.join(dir, 'in.luau');
    const out = path.join(dir, 'out.luau');
    fs.writeFileSync(inp, code, 'utf8');
    const run = spawnSync(tool('darklua'), ['process', inp, out, '--config', DARKLUA_CONFIG], {
      encoding: 'utf8',
      timeout: 30000,
    });
    if (run.error) throw run.error;
    if (run.status !== 0) {
      throw new Error(`darklua failed: ${run.stderr || run.stdout}`);
    }
    return fs.readFileSync(out, 'utf8').replace(/[\r\n]+/g, ' ').trim();
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function findLargeStringLiterals(src, minLen = 500) {
  const spans = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === '-' && src[i + 1] === '-') {
      if (src[i + 2] === '[') {
        let k = i + 3;
        while (k < n && src[k] === '=') k++;
        if (src[k] === '[') {
          const close = ']' + '='.repeat(k - i - 3) + ']';
          const end = src.indexOf(close, k + 1);
          i = end >= 0 ? end + close.length : n;
          continue;
        }
      }
      const nl = src.indexOf('\n', i + 2);
      i = nl >= 0 ? nl + 1 : n;
      continue;
    }
    if (c === '[' && (src[i + 1] === '[' || src[i + 1] === '=')) {
      let k = i + 1;
      while (k < n && src[k] === '=') k++;
      if (src[k] === '[') {
        const eq = k - i - 1;
        const close = ']' + '='.repeat(eq) + ']';
        const end = src.indexOf(close, k + 1);
        if (end >= 0) {
          const innerStart = src[k + 1] === '\n' ? k + 2 : k + 1;
          const fullEnd = end + close.length;
          if (fullEnd - i >= minLen) {
            spans.push({
              start: i,
              end: fullEnd,
              kind: 'long',
              raw: Buffer.from(src.slice(innerStart, end), 'latin1'),
            });
          }
          i = fullEnd;
          continue;
        }
      }
    }
    if (c === '"' || c === "'") {
      const start = i;
      let j = i + 1;
      while (j < n && src[j] !== c) {
        if (src[j] === '\\') j += 2;
        else j++;
      }
      const end = j < n ? j + 1 : n;
      if (end - start >= minLen) {
        spans.push({
          start,
          end,
          kind: 'quoted',
          raw: decodeLuaQuotedBytes(src, start, end),
        });
      }
      i = end;
      continue;
    }
    i++;
  }
  return spans;
}

function stripLeadingWatermark(src) {
  // Handles the v6 banner, the legacy v3.3/v4.0/v5.x `([[...]]):gsub(...)`
  // banner, and a plain leading `--` comment line.
  return stripForgeWatermark(src).code;
}

function deriveSubKey(masterKey, slotId) {
  const subKey = Buffer.alloc(32);
  for (let w = 0; w < 8; w++) {
    const mw = masterKey.readUInt32LE(w * 4);
    subKey.writeUInt32LE(((mw + slotId * (w + 5) * 17881 + w * 265443) % 4294967296) >>> 0, w * 4);
  }
  return subKey;
}

function reencryptV32ToV40(source, options = {}) {
  if (typeof source !== 'string' || source.length < 1000) {
    throw new Error('reencryptV32ToV40: expected a pre-compiled ForgeFuscator artifact');
  }
  const rng = options.rng || defaultRng();
  const rounds = options.rounds ?? 6;
  const minBlobLen = options.minBlobLen ?? 500;
  const enableHoneypots = options.enableHoneypots !== false;
  const requireLoadstring = !!options.requireLoadstring;
  const maxClockDriftSec = options.maxClockDriftSec ?? 8.0;
  const decoyMethodCount = options.decoyMethodCount ?? 46;
  const cooperativeYield = options.cooperativeYield !== false;
  const postReturnHookLua = typeof options.postReturnHookLua === 'string' && options.postReturnHookLua.trim().length > 0
    ? options.postReturnHookLua.trim()
    : null;
  const watermark = options.watermark ?? RIGHTS_WATERMARK_V50;

  let inner = stripLeadingWatermark(source).trim();
  const tail = locateV32TailCall(inner);
  if (!tail) {
    throw new Error('reencryptV32ToV40: could not locate v3.2 tail loader call');
  }
  const exactKey = evalV32KeyExpr(tail.keyExpr);
  if (exactKey === null) {
    throw new Error(`reencryptV32ToV40: unsupported tail key expression: ${tail.keyExpr}`);
  }

  const usedIds = new Set();
  const mkId = () => {
    for (;;) {
      const a = 'xyzqwkmpv'[rng.randomInt(0, 8)];
      const b = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'[rng.randomInt(0, 25)];
      const c = String(rng.randomInt(0, 9));
      const d = 'abcdefghjkmnpqrstuvwxyz'[rng.randomInt(0, 22)];
      const s = a + b + c + d;
      if (!usedIds.has(s) && !inner.includes(s)) {
        usedIds.add(s);
        return s;
      }
    }
  };

  // 1) Allocate scattered stdlib slots & build LIVE ENTANGLED TRIPLE-BST SoA micro-VM
  const std = allocateStdlibSlots(rng);
  const { slot } = std;
  const nextName = createMethodNameGen(rng);
  const soa = buildLiveEntangledSoaDispatcher(rng, slot);

  // 2) Build per-build ForgeCipher-4 suite + unrolled ShardVault (smallThreshold=40 => 0 big arrays!)
  const suite = createCipherSuite(rng, { rounds });
  const sv = createShardVault(rng, suite, { smallThreshold: 40, laneName: mkId(), shardName: mkId() });

  // 3) Build Anti-Tamper v5.2 (22 zero-yield checks + 3 pure-ASCII GF(2^8) ARX honeypots
  //    + DOUBLE Fermat x^254 finalizer on two independent irreducible polynomials)
  const at = buildAntiTamperV52(rng, {
    enableHoneypots,
    requireLoadstring,
    maxClockDriftSec,
    watermarkTag: 'FF-V52-LPH',
  });

  // 4) Extract & re-encrypt EVERY large payload literal (>= 500 B)
  const spans = findLargeStringLiterals(inner, minBlobLen);
  if (spans.length === 0) {
    throw new Error('reencryptV32ToV40: no embedded payload blobs found to re-encrypt');
  }

  const vGetBlob = mkId();
  const vGetStr = mkId();
  const vGetArr = mkId();
  const vAcc = mkId();
  const vTbl = mkId();

  const extraDecoys = 3;
  const masterKey = rng.randomBytes(32);
  const aadSalt = rng.randomBytes(4).readUInt32LE(0) >>> 0;

  // QUAD key entanglement: masterKey XORed with AT v5.2 expectedAcc (double GF finalizer)
  // AND BOTH 32-bit salts returned by the Live Quad-BST SoA micro-VM!
  const combinedEnt = ((at.expectedAcc >>> 0) ^ (soa.expectedSalt >>> 0) ^ (soa.expectedSaltB >>> 0)) >>> 0;
  const maskedMaster = Buffer.from(masterKey);
  for (let i = 0; i < 32; i += 4) {
    const w = maskedMaster.readUInt32LE(i);
    const mask = ((lrot32(at.expectedAcc >>> 0, (i * 3 + 5) & 31) ^ lrot32(soa.expectedSalt >>> 0, (i * 5 + 11) & 31)) ^ lrot32(soa.expectedSaltB >>> 0, (i * 7 + 19) & 31)) >>> 0;
    maskedMaster.writeUInt32LE((w ^ mask) >>> 0, i);
  }

  const totalBlobSlots = spans.length + extraDecoys + 2; // +1 string pool, +1 array pool
  const slotPerm = Array.from({ length: totalBlobSlots }, (_, i) => i + 1);
  for (let i = slotPerm.length - 1; i > 0; i--) {
    const j = rng.randomInt(0, i);
    [slotPerm[i], slotPerm[j]] = [slotPerm[j], slotPerm[i]];
  }

  // Bijective affine numeric key mapping in [300 .. 16683] (NO collision with stdlib [1..210], NO string slotDir table!)
  const dirMul = (rng.randomInt(101, 4095) * 2 + 1) & 0x3fff; // odd => invertible mod 2^14
  const dirBias = rng.randomInt(1, 0x3ffe);
  const dirBase = 260 + rng.randomInt(0, 120);
  const slotToNumKey = (slotId) => dirBase + (((slotId * dirMul + dirBias) & 0x3fff));

  const extraFields = [];
  let totalPlainBytes = 0;
  let totalShards = 0;
  let totalDecoyShards = 0;

  const fnLaneKey = nextName();
  const fnShardKey = nextName();

  function addEncryptedSlot(slotId, rawBuf, shardCount, decoyCount) {
    const nonce = rng.randomBytes(16);
    const aad = Buffer.alloc(8);
    aad.writeUInt32LE((slotId ^ aadSalt) >>> 0, 0);
    aad.writeUInt32LE(rawBuf.length >>> 0, 4);
    const subKey = deriveSubKey(masterKey, slotId);
    const sealed = suite.encryptBlob(rawBuf, subKey, nonce, aad);
    const eData = sv.encodeMixedRadixShards(sealed, {
      shards: shardCount,
      decoys: decoyCount,
      stateless: true,
    }).replace(sv.shardName, `j.${fnShardKey}`);
    const eNonce = sv.encodeResidueLanes(nonce, true).replace(sv.laneName, `j.${fnLaneKey}`);
    const eLen = (rawBuf.length ^ ((aadSalt + slotId * 37) >>> 0)) >>> 0;
    const nKey = slotToNumKey(slotId);
    extraFields.push({
      key: `[${nKey}]`,
      val: `function(j)return ${eData},${eNonce},${eLen} end`,
    });
    totalShards += shardCount;
    totalDecoyShards += decoyCount;
  }

  const rewritePieces = [];
  let cursor = 0;
  for (let idx = 0; idx < spans.length; idx++) {
    const sp = spans[idx];
    const slotId = slotPerm[idx];
    totalPlainBytes += sp.raw.length;
    const sc = sp.raw.length > 200000 ? 8 : (sp.raw.length > 50000 ? 6 : (sp.raw.length > 8000 ? 4 : 3));
    const dc = sc >= 6 ? 3 : 1;
    addEncryptedSlot(slotId, sp.raw, sc, dc);
    const prevCh = sp.start > 0 ? inner[sp.start - 1] : '';
    const isCallSugar = /[A-Za-z0-9_)\]}]/.test(prevCh);
    rewritePieces.push(inner.slice(cursor, sp.start));
    rewritePieces.push(isCallSugar ? `(${vGetBlob}(${slotId}))` : `${vGetBlob}(${slotId})`);
    cursor = sp.end;
  }
  rewritePieces.push(inner.slice(cursor));
  inner = rewritePieces.join('');

  // 5) Scrub ALL escaped binary strings, ALL >= 12 numeric arrays, AND ALL LCG constants!
  const lcgConstants = {
    '1013904223': { val: 1013904223, key: nextName(), mask: rng.randomBytes(4).readUInt32LE(0) >>> 0 },
    '1664525': { val: 1664525, key: nextName(), mask: rng.randomBytes(4).readUInt32LE(0) >>> 0 },
    '214013': { val: 214013, key: nextName(), mask: rng.randomBytes(4).readUInt32LE(0) >>> 0 },
    '2531011': { val: 2531011, key: nextName(), mask: rng.randomBytes(4).readUInt32LE(0) >>> 0 },
  };
  const constReplacements = {};
  for (const [tok, info] of Object.entries(lcgConstants)) {
    constReplacements[tok] = `${vTbl}.${info.key}`;
  }
  const scrubbed = scrubSourceArtifacts(inner, {
    strGetter: vGetStr,
    arrGetter: vGetArr,
    minArrayLen: 12,
    constReplacements,
    scrubAllBackslashes: true,
  });
  inner = scrubbed.code;

  // Encrypt optional post-return runtime hook (minified + type-erased + scrubbed so 0 leaks!)
  let postHookKey = null;
  if (postReturnHookLua) {
    const rawHookMin = minifyLuau(`return (${postReturnHookLua})`).replace(/^return\s*/, '');
    const hookScrub = scrubSourceArtifacts(rawHookMin, {
      strGetter: vGetStr,
      arrGetter: vGetArr,
      minArrayLen: 12,
      constReplacements: {},
      scrubAllBackslashes: true,
    });
    // Append any newly extracted hook strings/arrays to the SAME encrypted pools (re-index IDs!)
    const strBase = scrubbed.extractedStrings.length;
    const arrBase = scrubbed.extractedArrays.length;
    for (const b of hookScrub.extractedStrings) scrubbed.extractedStrings.push(b);
    for (const a of hookScrub.extractedArrays) scrubbed.extractedArrays.push(a);
    let hookCode = hookScrub.code;
    if (strBase > 0 && hookScrub.extractedStrings.length > 0) {
      hookCode = hookCode.replace(new RegExp(`${vGetStr}\\((\\d+)\\)`, 'g'), (_, id) => `${vGetStr}(${Number(id) + strBase})`);
    }
    if (arrBase > 0 && hookScrub.extractedArrays.length > 0) {
      hookCode = hookCode.replace(new RegExp(`${vGetArr}\\((\\d+)\\)`, 'g'), (_, id) => `${vGetArr}(${Number(id) + arrBase})`);
    }
    // Encrypt EVERY quoted string literal inside the post-hook into the encrypted string pool (0 readable patch strings!)
    const hookAllStrs = [];
    const hookStrMap = new Map();
    const hookRedacted = hookCode.replace(/(["'])((?:\\.|(?!\1).)*)\1/g, (m, q, innerStr, off) => {
      if (innerStr.length === 0) return m;
      const rawBuf = Buffer.from(innerStr, 'latin1');
      const k = rawBuf.toString('latin1');
      let id = hookStrMap.get(k);
      if (id === undefined) {
        id = scrubbed.extractedStrings.length + 1;
        scrubbed.extractedStrings.push(rawBuf);
        hookStrMap.set(k, id);
        hookAllStrs.push(id);
      }
      const prev = off > 0 ? hookCode[off - 1] : '';
      return /[A-Za-z0-9_)\]}]/.test(prev) ? `(${vGetStr}(${id}))` : `${vGetStr}(${id})`;
    });
    const hookErased = eraseTypeLiterals(hookRedacted, {
      function: '_HT[1]', table: '_HT[2]', number: '_HT[3]', boolean: '_HT[4]',
      string: '_HT[5]', thread: '_HT[6]', buffer: '_HT[7]', dead: '_HT[8]', nil: '_HT[9]',
    }).code;
    postHookKey = nextName();
    extraFields.push({
      key: postHookKey,
      val: `function(j,_HR,_HT,${vGetStr},${vGetArr})local _hf=${hookErased};return _hf(_HR)end`,
    });
  }

  const strPoolSlot = slotPerm[spans.length + extraDecoys];
  const strPoolBuf = packStringPool(scrubbed.extractedStrings);
  totalPlainBytes += strPoolBuf.length;
  addEncryptedSlot(strPoolSlot, strPoolBuf, strPoolBuf.length > 8000 ? 4 : 2, 1);

  const arrPoolSlot = slotPerm[spans.length + extraDecoys + 1];
  const arrPoolBuf = packArrayPool(scrubbed.extractedArrays);
  totalPlainBytes += arrPoolBuf.length;
  addEncryptedSlot(arrPoolSlot, arrPoolBuf, 2, 1);

  for (let d = 0; d < extraDecoys; d++) {
    const slotId = slotPerm[spans.length + d];
    const junk = rng.randomBytes(280 + rng.randomInt(0, 340));
    const dNonce = rng.randomBytes(16);
    const dSealed = suite.encryptBlob(junk, rng.randomBytes(32), dNonce, rng.randomBytes(8));
    const eData = sv.encodeMixedRadixShards(dSealed, { shards: 2, decoys: 1, stateless: true })
      .replace(sv.shardName, `j.${fnShardKey}`);
    const eNonce = sv.encodeResidueLanes(dNonce, true).replace(sv.laneName, `j.${fnLaneKey}`);
    const eLen = (junk.length ^ ((aadSalt + slotId * 37) >>> 0)) >>> 0;
    extraFields.push({
      key: `[${slotToNumKey(slotId)}]`,
      val: `function(j)return ${eData},${eNonce},${eLen} end`,
    });
    totalShards += 2;
    totalDecoyShards += 1;
  }

  // 6) Re-locate tail loader call & triple-entangle with AT v5.0 XOR live Triple-BST SoA salt
  const newTail = locateV32TailCall(inner);
  if (!newTail) {
    throw new Error('reencryptV32ToV40: tail call vanished after literal rewrite');
  }
  const ops = { bxor: `${vTbl}[${slot.bx}]`, band: `${vTbl}[${slot.ba}]`, bor: `${vTbl}[${slot.bo}]`, lrot: `${vTbl}[${slot.lr}]` };
  const maskedTailKey = (exactKey ^ combinedEnt) >>> 0;
  const entTailKey = `${vTbl}[${slot.bx}](${opaqueMbaU32(maskedTailKey, rng, ops)},${vAcc})`;
  const entTailAj = `${vTbl}[${slot.bx}](${newTail.ajVar},${vTbl}[${slot.bx}](${vAcc},${opaqueMbaU32(combinedEnt, rng, ops)}))`;
  const vTk = mkId(), vTa = mkId();
  const replacementTail = `local ${newTail.akVar}=${newTail.jVar} ${newTail.jVar}=nil local ${vTk}=${entTailKey} local ${vTa}=${entTailAj} ${vAcc}=0 return ${newTail.akVar}(${vTk},${vTa},${newTail.abVar},${newTail.aaVar},...)`;
  inner = inner.slice(0, newTail.index) + replacementTail;

  // 7) Erase ALL plaintext runtime type literals -> 0
  const tvNames = {
    function: mkId(), table: mkId(), number: mkId(), boolean: mkId(),
    string: mkId(), thread: mkId(), buffer: mkId(), dead: mkId(), nil: mkId(),
  };
  const erased = eraseTypeLiterals(inner, tvNames);
  inner = erased.code;

  // 8) Minify AT v5.0, ForgeCipher-4, and ShardVault — scatter ALL THREE as separate methods inside `j`!
  const atIife = minifyLuau(
    `return (function() ${at.code} return ${at.accVar},` +
    `${at.typeVault.names.function},${at.typeVault.names.table},${at.typeVault.names.number},` +
    `${at.typeVault.names.boolean},${at.typeVault.names.string},${at.typeVault.names.thread},` +
    `${at.typeVault.names.buffer},${at.typeVault.names.dead},${at.typeVault.names.nil} end)`
  ).replace(/^return\s*/, '');

  const fcMin = rewriteStdlibToTable(
    eraseTypeLiterals(
      minifyLuau(`return (function() local _r=${suite.emitLuauRuntime()} return _r end)`).replace(/^return\s*/, ''),
      {
        function: '_LO[1]', table: '_LO[2]', number: '_LO[3]', boolean: '_LO[4]',
        string: '_LO[5]', thread: '_LO[6]', buffer: '_LO[7]', dead: '_LO[8]', nil: '_LO[9]',
      }
    ).code,
    slot,
    '_LJ'
  );
  const svMin = rewriteStdlibToTable(
    minifyLuau(`return (function(_s0) ${sv.emitLuauDecoder('_s0')} return ${sv.laneName},${sv.shardName} end)`).replace(/^return\s*/, ''),
    slot,
    '_LJ'
  );

  const innerKey = nextName();
  const atKey = nextName();
  const fcKey = nextName();
  const svKey = nextName();
  const tvParamList = [
    tvNames.function, tvNames.table, tvNames.number, tvNames.boolean,
    tvNames.string, tvNames.thread, tvNames.buffer, tvNames.dead, tvNames.nil,
  ].join(',');

  extraFields.push({ key: innerKey, val: `function(${vTbl},${vAcc},${vGetBlob},${vGetStr},${vGetArr},${tvParamList},...) ${inner} end` });
  extraFields.push({ key: atKey, val: atIife.replace(/^\(function\(\)/, 'function(j,j,j)').replace(/\)$/, '') });
  extraFields.push({ key: fcKey, val: `function(_LJ,_LO)return(${fcMin})()end` });
  extraFields.push({ key: svKey, val: `function(_LJ,_s0)return(${svMin})(_s0)end` });

  const maskedMasterExpr = sv.encodeResidueLanes(maskedMaster, true).replace(sv.laneName, `j.${fnLaneKey}`);
  const lcgInitLua = Object.values(lcgConstants)
    .map((info) => `j.${info.key}=j[${slot.bx}](${(info.val ^ info.mask) >>> 0},${info.mask});`)
    .join('');

  // Safe cooperative frame yield ONLY on yieldable executor non-ModuleScript threads (prevents freeze/kick!)
  const yieldInit = cooperativeYield
    ? `local _isMod=script~=nil;local _cy=(not _isMod)and(j[${slot.ty}](task)==o._tv[2])and(j[${slot.ty}](task.wait)==o._tv[1])and(not coroutine or not coroutine.isyieldable or coroutine.isyieldable());local _tw=if _cy then task.wait else nil;`
    : `local _tw=nil;`;
  const yieldStep = cooperativeYield
    ? `if _tw and _ln>=32768 then j[${slot.pc}](_tw)end;`
    : '';

  // 9) 8 Real CFF boot steps with ROLLING KEYED transitions + SoA salt mixed directly at step 1!
  const realSteps = [
    // Step 0: Run Anti-Tamper v5.0 & erase factory
    () => `local _a,_t1,_t2,_t3,_t4,_t5,_t6,_t7,_t8,_t9=j:${atKey}(0,0);o._a=_a;o._tv={_t1,_t2,_t3,_t4,_t5,_t6,_t7,_t8,_t9};j.${atKey}=nil;`,
    // Step 1: Run LIVE QUAD-BST SoA micro-VM (entry `[firstDispSlot]`) — emitter mixes `o._sl` into rolling `o._st`!
    (_sid, _ns, soaObj, dispSlot, aux) => soaObj.invokeSnippet(dispSlot, 'o._sl', 'o._s2') + `j.${aux.uv}=j[${slot.bc}](8);`,
    // Step 2: Derive obfuscated LCG constants & instantiate ForgeCipher-4 (and erase factory)
    () => `${lcgInitLua}o._fc=j:${fcKey}(o._tv);j.${fcKey}=nil;`,
    // Step 3: Instantiate unrolled ShardVault decoders (and erase factory)
    () => `local _ln,_sh=j:${svKey}(o._fc.s0);j.${fnLaneKey}=_ln;j.${fnShardKey}=_sh;j.${svKey}=nil;`,
    // Step 4: Unmask triple-entangled 256-bit masterKey & install affine numeric-slot one-shot blob reader
    () =>
      `local _mks=${maskedMasterExpr};local _mkb=j[${slot.bf}](_mks);` +
      `for _i=0,28,4 do local _m=j[${slot.bx}](j[${slot.bx}](j[${slot.lr}](o._a,(_i*3+5)%32),j[${slot.lr}](o._sl,(_i*5+11)%32)),j[${slot.lr}](o._s2,(_i*7+19)%32));` +
      `j[${slot.w32}](_mkb,_i,j[${slot.bx}](j[${slot.r32}](_mkb,_i),_m));end;` +
      `local _fc=o._fc;${yieldInit}` +
      `o._gb=function(_id)local _nk=${dirBase}+j[${slot.ba}](_id*${dirMul}+${dirBias},16383);` +
      `local _fn=j[_nk];if not _fn then j[${slot.er}]("",0)end;j[_nk]=nil;` +
      `local _ct,_nn,_lm=_fn(j);local _ln=j[${slot.bx}](_lm,(${aadSalt}+_id*37)%4294967296);` +
      `local _skb=j[${slot.bc}](32);for _w=0,7 do j[${slot.w32}](_skb,_w*4,(j[${slot.r32}](_mkb,_w*4)+_id*(_w+5)*17881+_w*265443)%4294967296)end;` +
      `local _ab=j[${slot.bc}](8);j[${slot.w32}](_ab,0,j[${slot.bx}](_id,${aadSalt}));j[${slot.w32}](_ab,4,_ln);` +
      `local _pt=_fc.dec(_ct,j[${slot.bts}](_skb),_nn,j[${slot.bts}](_ab));` +
      `j[${slot.bfl}](_skb,0,0,32);j[${slot.bfl}](_ab,0,0,8);${yieldStep}return _pt;end;` +
      `o._mkb=_mkb;`,
    // Step 5: Decrypt packed escaped-strings pool
    () =>
      `local _raw=o._gb(${strPoolSlot});local _b=j[${slot.bf}](_raw);local _cnt=j[${slot.r32}](_b,0);` +
      `local _sp=j[${slot.tc}](_cnt);local _p=4;` +
      `for _i=1,_cnt do local _l=j[${slot.r32}](_b,_p);_p+=4;_sp[_i]=j[${slot.brs}](_b,_p,_l);_p+=_l;end;` +
      `j[${slot.bfl}](_b,0,0,j[${slot.bl}](_b));o._gs=function(_id)return _sp[_id]end;`,
    // Step 6: Decrypt packed numeric-arrays pool
    () =>
      `local _raw=o._gb(${arrPoolSlot});local _b=j[${slot.bf}](_raw);local _cnt=j[${slot.r32}](_b,0);` +
      `local _ap=j[${slot.tc}](_cnt);local _p=4;` +
      `for _i=1,_cnt do local _ib=j[${slot.r8}](_b,_p);local _l=j[${slot.r16}](_b,_p+1);_p+=3;` +
      `local _ar=j[${slot.tc}](_l);if _ib==1 then for _k=1,_l do _ar[_k]=j[${slot.r8}](_b,_p);_p+=1;end ` +
      `else for _k=1,_l do _ar[_k]=j[${slot.r32}](_b,_p);_p+=4;end end _ap[_i]=_ar;end;` +
      `j[${slot.bfl}](_b,0,0,j[${slot.bl}](_b));` +
      `o._ga=function(_id)local _src=_ap[_id];local _cp=j[${slot.tc}](#_src);j[${slot.tm}](_src,1,#_src,1,_cp);return _cp;end;`,
    // Step 7: Erase staging secrets, run inner core, wipe masterKey buffer, optionally apply post-hook
    () => {
      const invokeInner = `_run(j,_comb,_gb,_gs,_ga,_tv[1],_tv[2],_tv[3],_tv[4],_tv[5],_tv[6],_tv[7],_tv[8],_tv[9],...)`;
      if (postHookKey) {
        return `local _comb=j[${slot.bx}](o._a,j[${slot.bx}](o._sl,o._s2));local _tv=o._tv;local _gb,_gs,_ga,_mkb=o._gb,o._gs,o._ga,o._mkb;` +
          `local _run,_ph=j.${innerKey},j.${postHookKey};j.${innerKey}=nil;j.${postHookKey}=nil;o._a=0;o._sl=0;o._s2=0;o._fc=nil;o._mkb=nil;` +
          `o._fn=function(...)local _res=_run(j,_comb,_gb,_gs,_ga,_tv[1],_tv[2],_tv[3],_tv[4],_tv[5],_tv[6],_tv[7],_tv[8],_tv[9],...);j[${slot.bfl}](_mkb,0,0,32);return _ph(j,_res,_tv,_gs,_ga)end;`;
      }
      return `local _comb=j[${slot.bx}](o._a,j[${slot.bx}](o._sl,o._s2));local _tv=o._tv;local _gb,_gs,_ga,_mkb=o._gb,o._gs,o._ga,o._mkb;` +
        `local _run=j.${innerKey};j.${innerKey}=nil;o._a=0;o._sl=0;o._s2=0;o._fc=nil;o._mkb=nil;` +
        `o._fn=function(...)local _pk=j[${slot.tp}](${invokeInner});j[${slot.bfl}](_mkb,0,0,32);return j[${slot.tu}](_pk,1,_pk.n)end;`;
    },
  ];

  const env = emitLuraphTableEnvelope(rng, {
    realSteps,
    extraFields,
    decoyMethodCount,
    mixSaltAtStep: 1,
    watermark,
    std,
    nextName,
    soa,
  });

  const code = env.code;
  if (/[\r\n]/.test(code)) {
    throw new Error('reencryptV32ToV40: output contains newline');
  }
  compile(code);

  const residualBigArrays = (code.match(/\{(?:\s*(?:0x[0-9a-fA-F]+|\d+)\s*,){11,}\s*(?:0x[0-9a-fA-F]+|\d+)\s*\}/g) || []).length;
  const residualDecEscapes = (code.match(/\\(?:[0-9]+|x[0-9a-fA-F]{2})/g) || []).length;
  const residualBackslashes = (code.match(/\\/g) || []).length;
  const residualLcg = (code.match(/\b(?:1013904223|1664525|214013|2531011|43395)\b/g) || []).length;

  return {
    code,
    stats: {
      version: BUILD_VERSION,
      architecture: 'setmetatable + Rolling-Keyed CFF BST + Live Triple-BST SoA VM + Affine Numeric Slots',
      cipher: 'ForgeCipher-4 (register-unrolled GF(2^8) runtime S-Boxes + Hill-4x4 PCBC + ForgeFeistel-128 + WhiteBox-SPN + ForgeSponge-256 MAC)',
      encoding: 'ShardVault (unrolled 16-Perm Mixed-Radix [83,85,86,87,88] pure ASCII + Affine-Z_{2^32})',
      gfPoly: '0x' + suite.poly.toString(16),
      feistelRounds: rounds,
      inputBytes: source.length,
      outputBytes: code.length,
      deltaBytes: code.length - source.length,
      reencryptedBlobs: spans.length,
      decoyBlobs: extraDecoys,
      scrubbedEscapedStrings: scrubbed.extractedStrings.length,
      scrubbedNumericArrays: scrubbed.extractedArrays.length,
      scrubbedLcgConstants: scrubbed.lcgReplaced,
      reencryptedPlainBytes: totalPlainBytes,
      totalShards,
      totalDecoyShards,
      tableEntries: env.totalTableEntries,
      decoyStateMethods: env.decoyMethodCount,
      antiTamperChecks: at.checkCount,
      honeypots: at.honeypotCount,
      typeLiteralsErased: erased.replaced,
      retMarker: env.retMarker,
      residualBigArrays,
      residualDecEscapes,
      residualBackslashes,
      residualLcg,
      singleLine: true,
    },
  };
}

module.exports = {
  reencryptV32ToV40,
  reencryptToV50: reencryptV32ToV40,
  reencryptToV51: reencryptV32ToV40,
  reencryptToV52: reencryptV32ToV40,
  findLargeStringLiterals,
  decodeQuotedLuaString: decodeLuaQuotedBytes,
};
