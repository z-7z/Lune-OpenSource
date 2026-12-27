const { performance } = require('node:perf_hooks');
const { obfuscate } = require('./obfuscator');
function percentile(values, p){const sorted=[...values].sort((a,b)=>a-b);return sorted[Math.min(sorted.length-1,Math.floor((sorted.length-1)*p))]}
function benchmark(source, options={}, rounds=3){if(!Number.isInteger(rounds)||rounds<1||rounds>20)throw new Error('Rounds must be between 1 and 20.');const times=[];let bytes=0;for(let i=0;i<rounds;i++){const start=performance.now();const code=obfuscate(source,options);times.push(performance.now()-start);bytes=Buffer.byteLength(code)}return {rounds,outputBytes:bytes,minMs:Math.min(...times),medianMs:percentile(times,.5),p95Ms:percentile(times,.95),maxMs:Math.max(...times)}}
module.exports={benchmark};
