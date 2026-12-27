const LARGE_SOURCE_BYTES=128*1024;
// Large builds adopt the compact size policy: a single shared symbol decoder
// for every sealed envelope plus LZSS compression before sealing. These are
// representation and size layers only; encryption primitives are untouched.
function applyPerformancePolicy(config,sourceBytes){const large=sourceBytes>=LARGE_SOURCE_BYTES;return {...config,controlFlow:config.controlFlow&&!large,performanceProfile:large?'light':'balanced',compact:large?true:config.compact,compress:large?true:config.compress}}
module.exports={applyPerformancePolicy,LARGE_SOURCE_BYTES};
