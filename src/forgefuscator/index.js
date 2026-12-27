'use strict';

const { obfuscate, RIGHTS_WATERMARK } = require('./server/core/obfuscator');
const { compile } = require('./server/core/compiler');
const { signArtifact, verifyArtifact, createManifest, keyId } = require('./server/core/signing');
// v3.3 exports (preserved)
const { entangleV32ToV33 } = require('./server/core/v33-entangler');
const { sealBytecodeVault, PV_VERSION, CLONE_SOURCE_OPS, TOTAL_OPS } = require('./server/core/proto-vault');
// v4.0 next-generation exports (ForgeCipher-4 + ShardVault + ForgeVM 4.0 PV40 + Anti-Tamper v5.0)
const {
  IRREDUCIBLE_POLYS_GF256,
  createCipherSuite,
  maskTextAlgebraic,
} = require('./server/core/custom-cipher');
const { createShardVault, BASE_RADICES } = require('./server/core/shard-vault');
const {
  PV40_VERSION,
  HASH_PRIMES,
  CLONE_SOURCE_OPS_V4,
  TOTAL_OPS_V4,
  BST_DECOY_COUNT_V4,
  sealBytecodeVaultV4,
  buildPv40VmRuntime,
  emitPv40SettingsConfig,
} = require('./server/core/forge-vm4');
const { reencryptV32ToV40, reencryptToV50, reencryptToV51, reencryptToV52 } = require('./server/core/v40-reencryptor');
const {
  allocateStdlibSlots,
  scrubSourceArtifacts,
  buildLiveEntangledSoaDispatcher,
  emitLuraphTableEnvelope,
  rewriteStdlibToTable,
} = require('./server/core/luraph-emitter');
const { buildAntiTamperV43, buildAntiTamperV50, buildAntiTamperV52 } = require('./server/core/bootstraps');
const {
  BUILD_VERSION,
  RIGHTS_WATERMARK_V33,
  RIGHTS_WATERMARK_V40,
  RIGHTS_WATERMARK_V50,
  opaqueMbaU32,
  MBA_IDENTITY_COUNT,
  eraseTypeLiterals,
} = require('./server/core/guard-scatter');

module.exports = {
  obfuscate,
  compile,
  signArtifact,
  verifyArtifact,
  createManifest,
  keyId,
  RIGHTS_WATERMARK,
  RIGHTS_WATERMARK_V33,
  RIGHTS_WATERMARK_V40,
  RIGHTS_WATERMARK_V50,
  BUILD_VERSION,
  // v5.0 / v5.1 / v5.2 / v6.0-beta structural emitter
  reencryptToV50,
  reencryptToV51,
  reencryptToV52,
  allocateStdlibSlots,
  scrubSourceArtifacts,
  buildLiveEntangledSoaDispatcher,
  emitLuraphTableEnvelope,
  rewriteStdlibToTable,
  // v4.0 PV40 / ForgeVM 4.0 / ForgeCipher-4 / ShardVault
  PV40_VERSION,
  HASH_PRIMES,
  CLONE_SOURCE_OPS_V4,
  TOTAL_OPS_V4,
  BST_DECOY_COUNT_V4,
  IRREDUCIBLE_POLYS_GF256,
  BASE_RADICES,
  createCipherSuite,
  createShardVault,
  maskTextAlgebraic,
  sealBytecodeVaultV4,
  buildPv40VmRuntime,
  emitPv40SettingsConfig,
  reencryptV32ToV40,
  buildAntiTamperV50,
  buildAntiTamperV52,
  // v3.3 legacy exports
  PV_VERSION,
  CLONE_SOURCE_OPS,
  TOTAL_OPS,
  MBA_IDENTITY_COUNT,
  sealBytecodeVault,
  buildAntiTamperV43,
  entangleV32ToV33,
  opaqueMbaU32,
  eraseTypeLiterals,
};
