const defaults = Object.freeze({
  antiTamper: true, antiHook: false, renameVM: true, hideVM: true, hybrid: false,
  controlFlow: false, controlFlowPartial: false, runtimeLease: false, runtimeStateChain: true,
  lazyRegions: true, sensitiveProfiles: false, robloxMode: false, compact: false,
  antiDumper: false, antiConstant: false, stringSplit: false, compress: false,
  decoys: false, bogusFlow: false, seed: null, randomVM: false,
  doubleEncryption: false, tripleEncryption: false, quadrupleEncryption: false,
  antiEnvProbe: false, antiLogger: false, traceResistant: false, coroutineIsolate: false,
  integrityHmac: false, nativeExec: false, dumperGuard: false,
  // v3.3 options (preserved for compatibility)
  protoVault: false, antiTamperV43: false, honeypots: false, zeroTypeLiterals: true,
  // Cipher strength. Range clamped by createCipherSuite to 8..16. Default 10.
  cipherRounds: null,
  cipherRounds: null,
  shardCount: null,
  shardDecoys: null,
  // v4.0/v5.0 next-generation options: ForgeVM + ForgeCipher-4 + ShardVault (non-Base) + Anti-Tamper v5.0 + forged table layout
  forgeVm4: false, customCipher: false, shardVault: false, antiTamperV50: false, luraphLayout: false,
});

const PRESETS = Object.freeze({
  balanced: Object.freeze({ controlFlow: true, antiDumper: true, antiConstant: true, compact: true, compress: true }),
  max: Object.freeze({ controlFlow: true, controlFlowPartial: true, antiHook: true, antiDumper: true, antiConstant: true, stringSplit: true, sensitiveProfiles: true, decoys: true, bogusFlow: true, compact: true, compress: true, antiLogger: true, traceResistant: true, coroutineIsolate: true }),
  roblox: Object.freeze({ robloxMode: true, antiDumper: true, antiConstant: true, decoys: true, compact: true, compress: true }),
  // v5.0 flagship presets (CFF BST table + Live Dual-BST SoA VM + ForgeVM + ForgeCipher-4 + ShardVault + AT v5.0!)
  executor: Object.freeze({
    forgeVm4: true, customCipher: true, shardVault: true, antiTamperV50: true, luraphLayout: true,
    honeypots: true, zeroTypeLiterals: true, hideVM: false, renameVM: true, compact: true, compress: true,
    decoys: true, bogusFlow: true, runtimeStateChain: true, lazyRegions: false,
    antiEnvProbe: true, doubleEncryption: true,
  }),
  safe: Object.freeze({
    forgeVm4: true, customCipher: true, shardVault: true, antiTamperV50: true, luraphLayout: true,
    honeypots: false, zeroTypeLiterals: true, robloxMode: true, hideVM: false, renameVM: true, compact: true,
    compress: true, decoys: true, lazyRegions: false,
  }),
  maximum: Object.freeze({
    forgeVm4: true, customCipher: true, shardVault: true, antiTamperV50: true, luraphLayout: true,
    honeypots: true, zeroTypeLiterals: true, hideVM: false, renameVM: true, compact: true, compress: true,
    decoys: true, bogusFlow: true, runtimeStateChain: true, lazyRegions: false,
    antiEnvProbe: true, traceResistant: true, doubleEncryption: true, tripleEncryption: true,
    integrityHmac: true,
  }),
  fortress: Object.freeze({
    forgeVm4: true, customCipher: true, shardVault: true, antiTamperV50: true, luraphLayout: true,
    honeypots: true, zeroTypeLiterals: true, hideVM: false, renameVM: true, compact: true, compress: true,
    decoys: true, bogusFlow: true, runtimeStateChain: true, lazyRegions: false,
    antiEnvProbe: true, traceResistant: true, doubleEncryption: true, tripleEncryption: true,
    integrityHmac: true, antiConstant: true, stringSplit: true,
  }),
  // Legacy v3.3 PV33 preset retained for direct comparison / backward compatibility
  v33: Object.freeze({
    protoVault: true, antiTamperV43: true, honeypots: true, zeroTypeLiterals: true,
    hideVM: false, renameVM: true, compact: true, compress: true, decoys: true,
    bogusFlow: true, runtimeStateChain: true, lazyRegions: false, antiEnvProbe: true,
    doubleEncryption: true,
  }),
});

const PROTECTION_LEVELS = Object.freeze({
  fast: Object.freeze({ compact: true, compress: true }),
  balanced: Object.freeze({ ...PRESETS.balanced, antiEnvProbe: true }),
  max: Object.freeze({ ...PRESETS.max, antiEnvProbe: true, randomVM: true, doubleEncryption: true, tripleEncryption: true, quadrupleEncryption: true, dumperGuard: true }),
  roblox: Object.freeze({ ...PRESETS.roblox, antiEnvProbe: true, dumperGuard: true }),
  executor: PRESETS.executor,
  safe: PRESETS.safe,
  maximum: PRESETS.maximum,
  fortress: PRESETS.fortress,
  v33: PRESETS.v33,
});

function normalizeOptions(options = {}) {
  if (!options || typeof options !== 'object' || Array.isArray(options)) throw new Error('Options must be an object.');
  let protection = null;
  for (const [key, value] of Object.entries(options)) {
    if (key === 'seed') {
      if (value !== null && typeof value !== 'string' && typeof value !== 'number') throw new Error('Option seed must be a string, number or null.');
      if (value !== null && (String(value).length === 0 || String(value).length > 64)) throw new Error('Option seed must be 1 to 64 characters.');
      continue;
    }
    if (key === 'protection') {
      if (value !== null && typeof value !== 'string') throw new Error('Option protection must be a string (fast, balanced, max, roblox, executor, safe, maximum, fortress, v33) or null.');
      if (value !== null && !Object.hasOwn(PROTECTION_LEVELS, value)) throw new Error('Unknown protection level: ' + value + ' (use: fast, balanced, max, roblox, executor, safe, maximum, fortress, v33).');
      protection = value;
      continue;
    }
    if (!Object.hasOwn(defaults, key)) throw new Error('Unknown option: ' + key);
    if (key === 'cipherRounds') {
      if (value !== null && (typeof value !== 'number' || value < 8 || value > 16)) {
        throw new Error('Option cipherRounds must be a number 8..16 or null.');
      }
      continue;
    }
    if (key === 'cipherRounds') {
      if (value !== null && (typeof value !== 'number' || value < 8 || value > 16)) {
        throw new Error('Option cipherRounds must be a number 8..16 or null.');
      }
      continue;
    }
    if (key === 'shardCount' || key === 'shardDecoys') {
      if (value !== null && (typeof value !== 'number' || value < 1 || value > 64)) {
        throw new Error('Option ' + key + ' must be a number 1..64 or null.');
      }
      continue;
    }
    if (typeof value !== 'boolean') throw new Error('Option must be boolean: ' + key);
  }
  return { ...defaults, ...(protection ? PROTECTION_LEVELS[protection] : {}), ...options };
}

module.exports = { defaults, normalizeOptions, PRESETS, PROTECTION_LEVELS };
