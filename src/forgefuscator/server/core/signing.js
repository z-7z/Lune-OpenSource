const { createHash, createPrivateKey, createPublicKey, sign, verify } = require('node:crypto');

function keyId(publicKey) {
  const key = publicKey?.type === 'public' ? publicKey : createPublicKey(publicKey);
  const der = key.export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(der).digest('hex').slice(0, 16);
}

function signArtifact(code, privateKey = process.env.LUAU_SIGNING_PRIVATE_KEY) {
  if (!privateKey) return null;
  const key = createPrivateKey(privateKey);
  const publicKey = createPublicKey(key);
  const signature = sign(null, Buffer.from(code, 'utf8'), key).toString('base64url');
  return {
    algorithm: 'Ed25519',
    keyId: keyId(publicKey),
    signature
  };
}

function verifyArtifact(code, signature, publicKey) {
  if (!publicKey || !signature || signature.algorithm !== 'Ed25519' || typeof signature.signature !== 'string') return false;
  return verify(null, Buffer.from(code, 'utf8'), createPublicKey(publicKey), Buffer.from(signature.signature, 'base64url'));
}

function createManifest(code, options = {}, privateKey = process.env.LUAU_SIGNING_PRIVATE_KEY) {
  if (!privateKey) return null;
  const key = createPrivateKey(privateKey);
  const publicKey = createPublicKey(key);
  const artifactHash = createHash('sha256').update(code, 'utf8').digest('hex');
  const optionsHash = createHash('sha256').update(JSON.stringify(options, Object.keys(options).sort()), 'utf8').digest('hex');
  const payload = JSON.stringify({
    version: 1,
    runtimeVersion: process.env.RUNTIME_VERSION || 'luau-vm-14',
    layoutVersion: 'poly-v2',
    artifactHash,
    optionsHash,
    issuedAt: new Date().toISOString(),
  });
  return {
    payload,
    algorithm: 'Ed25519',
    keyId: keyId(publicKey),
    signature: sign(null, Buffer.from(payload, 'utf8'), key).toString('base64url'),
  };
}

module.exports = { signArtifact, verifyArtifact, createManifest, keyId };
