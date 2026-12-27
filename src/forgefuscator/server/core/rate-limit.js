const buckets=new Map();
const WINDOW_MS=60_000;
const MAX_HITS=Number(process.env.OBFUSCATOR_RATE_LIMIT||30);
function clientKey(req){return String(req.headers['x-forwarded-for']||req.socket?.remoteAddress||'unknown').split(',')[0].trim()}
function allow(req){const now=Date.now();const key=clientKey(req);const old=buckets.get(key);if(!old||now-old.started>=WINDOW_MS){buckets.set(key,{started:now,hits:1});return true}if(old.hits>=MAX_HITS)return false;old.hits+=1;return true}
function reset(){buckets.clear()}
module.exports={allow,reset,WINDOW_MS}
