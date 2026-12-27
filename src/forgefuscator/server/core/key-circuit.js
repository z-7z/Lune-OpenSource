const { randomBytes } = require('node:crypto');
// Per-build randomized key derivation circuit.
// Each build generates a unique op sequence over a 32-byte state, so an
// attacker who reverses one build learns nothing reusable about the next.
// evaluateCircuit (Node) and emitCircuitSource (Luau) must stay in exact
// numeric parity: every op works on 0-255 bytes with %256 arithmetic.
const OP_COUNT_MIN = 64;
const OP_COUNT_SPAN = 65;
function generateKeyCircuit() {
  const opCount = OP_COUNT_MIN + (randomBytes(1)[0] % OP_COUNT_SPAN);
  const ops = [];
  for (let i = 0; i < opCount; i++) {
    let kind = randomBytes(1)[0] % 7;
    let p = randomBytes(1)[0] % 32;
    let q = randomBytes(1)[0] % 32;
    // avoid degenerate self-referencing ops (e.g. xor with self would zero bytes)
    while ((kind === 2 || kind === 3 || kind === 4 || kind === 6) && p === q) {
      q = randomBytes(1)[0] % 32;
    }
    ops.push({ kind, p, q, c: 1 + (randomBytes(1)[0] % 255), s: 2 + (randomBytes(1)[0] % 6) });
  }
  return { tableA: randomBytes(32), tableB: randomBytes(32), ops };
}
function applyOp(state, op) {
  const p = op.p, q = op.q, c = op.c;
  switch (op.kind) {
    case 0: state[p] ^= c; break;
    case 1: state[p] = (state[p] + c) & 255; break;
    case 2: { const t = state[p]; state[p] = state[q]; state[q] = t; break; }
    case 3: state[p] ^= state[q]; break;
    case 4: state[p] = (state[p] + state[q]) & 255; break;
    case 5: {
      const size = Math.min(op.s, 32);
      const tmp = new Uint8Array(size);
      for (let i = 0; i < size; i++) tmp[i] = state[(p + i) % 32];
      for (let i = 0; i < size; i++) state[(p + i) % 32] = tmp[(i - 1 + size) % size];
      break;
    }
    case 6: state[p] = ((state[p] ^ c) + state[q]) & 255; break;
  }
}
function evaluateCircuit(circuit) {
  const state = new Uint8Array(32);
  for (let i = 0; i < 32; i++) state[i] = circuit.tableA[i] ^ circuit.tableB[i];
  for (const op of circuit.ops) applyOp(state, op);
  return Buffer.from(state);
}
function randomSuffix() {
  return Array.from(randomBytes(4), b => b.toString(16).padStart(2, '0')).join('');
}
function emitCircuitSource(circuit) {
  const nA = 'a' + randomSuffix(), nB = 'b' + randomSuffix(), nS = 's' + randomSuffix();
  const nT = 't' + randomSuffix(), nO = 'o' + randomSuffix(), nW = 'w' + randomSuffix();
  const a = Array.from(circuit.tableA).join(',');
  const b = Array.from(circuit.tableB).join(',');
  const lines = [];
  for (const op of circuit.ops) {
    const P = op.p + 1, Q = op.q + 1;
    switch (op.kind) {
      case 0: lines.push(nS + '[' + P + ']=bit32.bxor(' + nS + '[' + P + '],' + op.c + ')'); break;
      case 1: lines.push(nS + '[' + P + ']=(' + nS + '[' + P + ']+' + op.c + ')%256'); break;
      case 2: lines.push(nT + '=' + nS + '[' + P + ']' + nS + '[' + P + ']=' + nS + '[' + Q + ']' + nS + '[' + Q + ']=' + nT); break;
      case 3: lines.push(nS + '[' + P + ']=bit32.bxor(' + nS + '[' + P + '],' + nS + '[' + Q + '])'); break;
      case 4: lines.push(nS + '[' + P + ']=(' + nS + '[' + P + ']+' + nS + '[' + Q + '])%256'); break;
      case 5: {
        const size = Math.min(op.s, 32);
        let emit = nW + '=table.create(' + size + ')';
        for (let i = 1; i <= size; i++) emit += nW + '[' + i + ']=' + nS + '[' + (((op.p - 1 + i) % 32) + 1) + ']';
        for (let i = 1; i <= size; i++) emit += nS + '[' + (((op.p - 1 + i) % 32) + 1) + ']=' + nW + '[' + (((i - 2 + size) % size) + 1) + ']';
        lines.push(emit);
        break;
      }
      case 6: lines.push(nS + '[' + P + ']=(bit32.bxor(' + nS + '[' + P + '],' + op.c + ')+' + nS + '[' + Q + '])%256'); break;
    }
  }
  const NL = String.fromCharCode(10);
  return 'local ' + nA + '={' + a + '}local ' + nB + '={' + b + '}' + NL +
    'local ' + nS + '=table.create(32)for i=1,32 do ' + nS + '[i]=bit32.bxor(' + nA + '[i],' + nB + '[i])end' + NL +
    lines.join(NL) + NL +
    'local ' + nO + '=table.create(32)for i=1,32 do ' + nO + '[i]=' + nS + '[i]end return string.char(table.unpack(' + nO + '))';
}

module.exports = { generateKeyCircuit, evaluateCircuit, emitCircuitSource };
