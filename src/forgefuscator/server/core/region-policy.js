const MIN_LAZY_BYTES=512;
const MAX_REGIONS=8;
function regionPolicy(byteLength,{enabled=true,hybrid=false}={}){if(!enabled||hybrid||byteLength<MIN_LAZY_BYTES)return {enabled:false,count:1,targetBytes:byteLength};const targetBytes=byteLength>=262144?16384:byteLength>=65536?8192:4096;const count=Math.min(MAX_REGIONS,Math.max(2,Math.ceil(byteLength/targetBytes)));return {enabled:true,count,targetBytes}}
module.exports={regionPolicy,MIN_LAZY_BYTES,MAX_REGIONS};
