const {createPrivateKey,sign}=require('node:crypto');
function issueLease({buildId,artifactHash,ttlMs=Number(process.env.RUNTIME_LEASE_TTL_MS||300000),privateKey=process.env.LUAU_SIGNING_PRIVATE_KEY}={}){
if(typeof buildId!=='string'||!/^[a-f0-9]{32}$/.test(buildId))throw new Error('Invalid build ID.');
if(typeof artifactHash!=='string'||!/^[a-f0-9]{64}$/.test(artifactHash))throw new Error('Invalid artifact hash.');
if(!privateKey)throw new Error('Signing key unavailable.');
const issuedAt=Date.now();const expiresAt=issuedAt+Math.max(1000,Math.min(ttlMs,3600000));
const payload=JSON.stringify({v:1,buildId,artifactHash,issuedAt,expiresAt});
const signature=sign(null,Buffer.from(payload),createPrivateKey(privateKey)).toString('base64url');
return {payload,signature,algorithm:'Ed25519',expiresAt};
}
module.exports={issueLease};
