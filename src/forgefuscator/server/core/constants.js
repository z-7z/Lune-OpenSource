const { randomInt } = require('./rng'); // deterministic under --seed, CSPRNG otherwise

// DockFuscate constants layer — numeric vault.
// Second disguise layer: hides literal numbers in the scaffold behind
// runtime-computed expressions so no meaningful constant (opcode-related
// numbers, hash targets, sizes...) appears directly in the file.
//  * A per-file vault table is filled by an LCG at load time.
//  * hideNumber(n) emits one of four randomized identities: xor with a vault
//    entry, modular add with a vault entry, literal subtraction, or a bit
//    shift-split. The target value never appears as a single literal.
//  * decoyNumber() emits a valid but unused expression.
// Emit vaultCode() once, before the first hidden number.

const MASK31 = 2147483648;
const A32 = 4294967296;
const LCG_A = 1664525;
const LCG_C = 1013904223;

function randomName() {
  const head = 'abcdefghijklmnopqrstuvwxyz';
  const body = head + '0123456789';
  let name = head[randomInt(head.length)];
  for (let i = 0; i < 3 + randomInt(3); i++) name += body[randomInt(body.length)];
  return name;
}

function createConstants(options = {}) {
  const name = options.name || randomName();
  const size = options.size || 12;
  const seed = randomInt(2 ** 28);
  let z = seed;
  const vault = [];
  for (let i = 0; i < size; i++) {
    z = (z * LCG_A + LCG_C) % MASK31;
    vault.push(z);
  }

  function vaultCode() {
    return `local ${name}=table.create(${size})
do local z=${seed}
for i=1,${size} do z=(z*${LCG_A}+${LCG_C})%${MASK31} ${name}[i]=z end
end`;
  }

  // Returns a Luau expression that evaluates to n (mod 2^32).
  function hideNumber(n) {
    n = ((Math.trunc(n) % A32) + A32) % A32;
    const op = randomInt(4);
    if (op === 0) {
      const i = randomInt(size);
      const b = (n ^ vault[i]) >>> 0;
      return `bit32.bxor(${name}[${i + 1}],${b})`;
    }
    if (op === 1) {
      const i = randomInt(size);
      const b = (n - vault[i] + A32) % A32;
      return `(${name}[${i + 1}]+${b})%${A32}`;
    }
    if (op === 2) {
      const r = randomInt(2 ** 20) + 1;
      const a = n + r;
      return `(${a}-${r})`;
    }
    const k = 4 + randomInt(9);
    // Random multiples of the bit32 wrap window keep the value identical
    // after truncation but make the emitted literals unique per build.
    const hi = Math.floor(n / 2 ** k) + (1 + randomInt(2 ** 10)) * 2 ** (32 - k);
    const lo = (n % 2 ** k) + (1 + randomInt(2 ** 10)) * A32;
    return `bit32.bor(bit32.lshift(${hi},${k}),${lo})`;
  }

  // Valid but unused numeric expression; place in dead code.
  function decoyNumber() {
    return hideNumber(randomInt(A32));
  }

  return { vaultCode, hideNumber, decoyNumber, name };
}

module.exports = { createConstants };
