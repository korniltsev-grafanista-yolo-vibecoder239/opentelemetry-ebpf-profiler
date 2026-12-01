'use strict';
// Many distinct functions, each kept in Sparkplug baseline so the profiler
// walks baseline frames and decodes their BytecodeArray.
function mk(n){ return new Function('x', 'let s=x;for(let i=0;i<50;i++){s=(s*33+'+n+')>>>0;s^=s>>7;}return s;'); }
const fns=[]; for(let n=0;n<64;n++) fns.push(mk(n));
let acc=0;
setInterval(()=>{ for(let k=0;k<2000;k++){ for(const f of fns) acc=(acc+f(acc))>>>0; } }, 1);
setInterval(()=>{}, 1000);
