function G(n){return Module.getGlobalExportByName(n)}
function dec(p, max){try{
  const L=new NativeFunction(G('CFStringGetLength'),'long',['pointer']);
  const C=new NativeFunction(G('CFStringGetCString'),'int',['pointer','pointer','long','int']);
  const len=L(p); if(len<4||len>120000)return null;
  const n=Math.min(len+8, max||40000);
  const b=Memory.alloc(n+16);
  if(!C(p,b,n+8,0x08000100))return null; return b.readUtf8String();}catch(e){return null}}

let hitCount=0;
function checkStr(p,tag){
  const s=dec(p,60000);
  if(!s)return;
  const low=s.toLowerCase();
  const t=s.trim();
  const isJWT = t.startsWith('eyJ') && t.length>150;
  const isB64 = /^[A-Za-z0-9+/=_-]{300,}$/.test(t);
  const isJSON = /^[{[]/.test(t) && t.length>1500;
  const isMask = low.includes('fetchauthtokens')||low.includes('x-mask')||low.includes('subscription-token')||
     low.includes('acsegateway')||low.includes('token-request')||low.includes('mask-api')||low.includes('blinded');
  if(isMask||isJWT||isB64||isJSON){
    hitCount++;
    send('\n##### STR['+tag+'] len='+s.length+' jwt='+isJWT+' b64='+isB64+' json='+isJSON+'\n'+s.slice(0,20000)+'\n');
  }
}
['CFStringCreateWithCharacters','CFStringCreateWithCString','CFStringCreateMutableCopy',
 'CFStringCreateWithBytes'].forEach(fn=>{
  let a;try{a=G(fn)}catch(e){return}
  try{
    Interceptor.attach(a,{onEnter(args){this.a0=args[0];this.a1=args[1]},onLeave(ret){checkStr(ret,fn)}});
  }catch(e){}
});

let bodyCount=0;
function checkData(p,tag,len){
  if(len<8000||len>60000)return;
  try{
    const head=p.readUtf8String(16);
    if(head && head.includes('bplist'))return; // skip token-store bplists
    const b=p.readByteArray(len);
    bodyCount++; send({ev:'body',tag:tag,len:len},b);
  }catch(e){}
}
['CFDataCreate','CFDataCreateWithBytesNoCopy'].forEach(fn=>{
  let a;try{a=G(fn)}catch(e){return}
  try{
    Interceptor.attach(a,{onEnter(args){this.a1=args[1];this.a2=args[2]},onLeave(ret){
      const len=this.a2?this.a2.toInt32():0;
      checkData(ret,fn,len);
    }});
  }catch(e){}
});
console.log('cf hooks armed');

// --- CFHTTPMessage layer: header name+value pairs and body ---
const CFDataGetLength=new NativeFunction(G('CFDataGetLength'),'long',['pointer']);
const CFDataGetBytePtr=new NativeFunction(G('CFDataGetBytePtr'),'pointer',['pointer']);
function checkCFStrArg(p,tag){
  const s=dec(p,60000);
  if(!s)return;
  const low=s.toLowerCase(); const t=s.trim();
  if(low.includes('x-mask')||t.startsWith('eyJ')||t.length>280){
    send('\n##### HDR['+tag+'] len='+s.length+'\n'+s.slice(0,20000)+'\n');
  }
}
function GF(n){ try{return G(n);}catch(e){} for(const m of Process.enumerateModules()){ try{ const a=m.getExportByName(n); if(a && !a.isNull()) return a; }catch(e){} } throw new Error('no export '+n); }
try{
  const A=GF('CFHTTPMessageAddHeader');
  Interceptor.attach(A,{onEnter(args){
    checkCFStrArg(args[1],'AddHeader-name');
    checkCFStrArg(args[2],'AddHeader-value');
  }});
  const B=GF('CFHTTPMessageSetBody');
  Interceptor.attach(B,{onEnter(args){
    try{
      const d=args[1]; if(d.isNull())return;
      const len=CFDataGetLength(d);
      if(len<100||len>60000)return;
      const ptr=CFDataGetBytePtr(d);
      const b=ptr.readByteArray(len);
      send({ev:'body',tag:'CFHTTPMessageSetBody',len:len},b);
    }catch(e){}
  }});
  const M=GF('CFHTTPMessageCreateRequest');
  Interceptor.attach(M,{onLeave(ret){
    checkCFStrArg(ret,'CreateRequest');
  }});
}catch(e){console.log('cfhttp hooks miss: '+e)}
console.log('cfhttp hooks armed');
