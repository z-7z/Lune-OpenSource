const { createHash, randomBytes: cryptoRandomBytes, randomInt: cryptoRandomInt } = require('node:crypto');

// Deterministic build seed for the obfuscation layers only.
// With an active seed every structural choice (symbol alphabets, field
// names, chunk splits, decoy placement, scatter cuts, flatten layouts)
// replays identically, so a --seed build can be reproduced and diffed.
// IMPORTANT: key material, nonces, HKDF salts, Poly1305 tags and the
// per-build key circuit NEVER go through this module — encryption
// randomness always stays CSPRNG (Rule 1).

let state = null;

function setBuildSeed(seed) {
  const text = String(seed);
  if (text.length === 0 || text.length > 64) throw new Error('seed must be 1 to 64 characters');
  state = {
    key: createHash('sha256').update('LUAU-BUILD-SEED-v1:').update(text).digest(),
    counter: 0,
    buffer: Buffer.alloc(0),
  };
}

function clearBuildSeed() {
  state = null;
}

function fill(count) {
  while (state.buffer.length < count) {
    const block = Buffer.alloc(4);
    block.writeUInt32LE(state.counter++, 0);
    state.buffer = Buffer.concat([state.buffer, createHash('sha256').update(state.key).update(block).digest()]);
  }
}

function seededRandomBytes(count) {
  if (state.buffer.length < count) fill(count);
  const out = Buffer.from(state.buffer.subarray(0, count));
  state.buffer = state.buffer.subarray(count);
  return out;
}

// Rejection sampling over 48-bit draws keeps the seeded path unbiased.
function seededRandomInt(min, max) {
  const range = max - min;
  if (range <= 0) throw new Error('randomInt range must be positive');
  const maxUint = Math.floor(2 ** 48 / range) * range;
  for (;;) {
    const v = seededRandomBytes(6).readUIntBE(0, 6);
    if (v < maxUint) return min + (v % range);
  }
}

function randomBytes(count) {
  return state ? seededRandomBytes(count) : cryptoRandomBytes(count);
}

function randomInt(a, b) {
  if (b === undefined) { b = a; a = 0; }
  return state ? seededRandomInt(a, b) : cryptoRandomInt(a, b);
}

module.exports = { randomBytes, randomInt, setBuildSeed, clearBuildSeed };
