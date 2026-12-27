// Optional checks are diagnostic hardening, not a trust boundary on a hostile host.
// v3.13.2: verifyRuntime() keeps covering wrapped environment functions; the
// one-time gethook probe at bootstrap catches a debug hook installed BEFORE
// the script runs (sandbox loggers/dumpers set one up before execution) while
// never firing against a payload that legitimately uses debug.sethook later.
// v3.13.25: the guard is polymorphic per build. Identifier names and every
// probe constant (buffer word, xor/rotate operands, pcall sentinel, byte pair)
// are drawn from the build RNG, so the artifact carries no fixed numeric or
// textual fingerprint of the guard. v3.13.37: the detection messages no
// longer ship as plaintext either - each is rebuilt at runtime from a
// per-build LCG-masked byte table, and the raised text is byte-for-byte
// identical, so the stderr contracts asserted by tests keep passing. antiHook stays default off and
// forced off in robloxMode (the guard references getfenv/setfenv identifiers
// that restricted hosts reject).
const rng = require('./rng');

const LUAU_RESERVED = new Set(['and', 'break', 'continue', 'do', 'else', 'elseif', 'end', 'export', 'false', 'for', 'function', 'if', 'in', 'local', 'nil', 'not', 'or', 'repeat', 'return', 'then', 'true', 'until', 'while']);
const GUARD_GLOBALS = new Set(['debug', 'string', 'buffer', 'bit32', 'table', 'math', 'os', 'pcall', 'type', 'error', 'getfenv', 'setfenv', 'verifyRuntime']);

function runtimeGuards() {
  const used = new Set();
  const identifier = () => {
    for (;;) {
      let name = String.fromCharCode(97 + rng.randomInt(26));
      const length = 4 + rng.randomInt(5);
      for (let i = 1; i < length; i++) {
        const b = rng.randomInt(36);
        name += String.fromCharCode(b < 26 ? 97 + b : 48 + (b - 26));
      }
      if (!LUAU_RESERVED.has(name) && !GUARD_GLOBALS.has(name) && !used.has(name)) {
        used.add(name);
        return name;
      }
    }
  };
  const probeWord = rng.randomBytes(4).readUInt32LE(0);
  const xorA = 1 + rng.randomInt(254);
  const xorB = 1 + rng.randomInt(254);
  const xorC = xorA ^ xorB;
  const rotateR = 1 + rng.randomInt(31);
  const rotateExpected = 2 ** rotateR;
  const charA = String.fromCharCode(65 + rng.randomInt(26));
  const charB = String.fromCharCode(65 + rng.randomInt(26));
  const sentinel = 100 + rng.randomInt(900);
  // v3.13.37 (stealth): per-build masked message literals.
  const maskMsg = (text) => {
    const seed = rng.randomBytes(4).readUInt32LE(0);
    const mulA = 1 + 2 * rng.randomInt(0, 524287);
    const addC = rng.randomBytes(4).readUInt32LE(0);
    let st = seed;
    const bytes = Array.from(Buffer.from(text, 'utf8'), (b) => { st = (st * mulA + addC) % 4294967296; return (b ^ st) >>> 0; });
    const arr = identifier(), out = identifier(), chain = identifier(), idx = identifier();
    return { varName: out, code: 'local ' + arr + '={' + bytes.join(',') + '} local ' + out + '=' + String.fromCharCode(39,39) + ' local ' + chain + '=' + seed + ' for ' + idx + '=1,' + bytes.length + ' do ' + chain + '=(' + chain + '*' + mulA + '+' + addC + ')%4294967296 ' + out + '=' + out + '..string.char(bit32.bxor(' + arr + '[' + idx + '],' + chain + ')) end' };
  };
  const mChanged = maskMsg('Runtime reference changed');
  const mHook = maskMsg('Runtime hook detected');
  const mFailed = maskMsg('Runtime check failed');
  const n = {
    type: identifier(), err: identifier(), pcall: identifier(),
    byte: identifier(), xor: identifier(), rotate: identifier(),
    create: identifier(), write: identifier(), read: identifier(),
    changed: mChanged.varName, hook: mHook.varName, failed: mFailed.varName,
    info: identifier(), hookRead: identifier(), refs: identifier(),
    current: identifier(), index: identifier(),
    ok: identifier(), origin: identifier(), buf: identifier(),
    okv: identifier(), value: identifier(),
    ghok: identifier(), ghfn: identifier(), ghmode: identifier(),
  };
  // Extended with the members a hooked host would reach for next. The previous
  // list stopped at the functions obfuscate() itself calls during bootstrap;
  // these are the ones the *payload* calls, so a hook installed after startup
  // still gets caught when verifyRuntime() runs again from the checkpoint.
  const refs = 'string.byte,string.char,string.sub,string.rep,string.format,string.find,string.gsub,string.len,string.lower,string.upper,buffer.create,buffer.readu32,buffer.writeu32,buffer.writeu8,buffer.readu8,buffer.tostring,buffer.fromstring,buffer.fill,buffer.len,bit32.bxor,bit32.band,bit32.bor,bit32.bnot,bit32.lrotate,bit32.lshift,bit32.rshift,table.clone,table.create,table.unpack,table.concat,table.insert,table.remove,table.move,table.find,math.floor,math.ceil,math.abs,math.min,math.max,math.sqrt,pcall,type,typeof,tostring,tonumber,select,next,rawget,rawset,rawequal,getfenv,setfenv';
  return `local ${n.type},${n.err},${n.pcall}=type,error,pcall
local ${n.byte},${n.xor},${n.rotate}=string.byte,bit32.bxor,bit32.lrotate
local ${n.create},${n.write},${n.read}=buffer.create,buffer.writeu32,buffer.readu32
${mChanged.code} ${mHook.code} ${mFailed.code}
local ${n.info}=debug and debug.info
local ${n.hookRead}=debug and debug.gethook
local ${n.refs}={${refs}}
local function verifyRuntime()
local ${n.current}={${refs}}
for ${n.index}=1,#${n.refs} do
if ${n.current}[${n.index}]~=${n.refs}[${n.index}] then ${n.err}(${n.changed},0) end
if ${n.info} then
local ${n.ok},${n.origin}=${n.pcall}(${n.info},${n.refs}[${n.index}],"s")
if not ${n.ok} or ${n.origin}~="[C]" then ${n.err}(${n.hook},0) end
end
end
if debug and debug.info~=${n.info} then ${n.err}(${n.changed},0) end
local ${n.buf}=${n.create}(4)
${n.write}(${n.buf},0,${probeWord})
if ${n.read}(${n.buf},0)~=${probeWord} or ${n.byte}("${charA}${charB}",2)~=${charB.charCodeAt(0)} or ${n.xor}(${xorA},${xorB})~=${xorC} or ${n.rotate}(1,${rotateR})~=${rotateExpected} then ${n.err}(${n.failed},0) end
local ${n.okv},${n.value}=${n.pcall}(function() return ${sentinel} end)
if not ${n.okv} or ${n.value}~=${sentinel} or ${n.type}(${n.buf})~="buffer" then ${n.err}(${n.failed},0) end
end
verifyRuntime()
if ${n.hookRead} then
local ${n.ghok},${n.ghfn},${n.ghmode}=${n.pcall}(${n.hookRead})
if ${n.ghok} and ${n.ghfn}~=nil then ${n.err}(${n.hook},0) end
if ${n.ghok} and ${n.ghfn}==nil and ${n.ghmode}~=nil and ${n.ghmode}~="" then ${n.err}(${n.hook},0) end
end`;
}
module.exports = { runtimeGuards };
