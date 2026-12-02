function G(n){return Module.getGlobalExportByName(n)}
function dec(p){try{
  const L=new NativeFunction(G('CFStringGetLength'),'long',['pointer']);
  const C=new NativeFunction(G('CFStringGetCString'),'int',['pointer','pointer','long','int']);
  const len=L(p); if(len<8||len>2000)return null;
  const b=Memory.alloc(2048);
  if(!C(p,b,2048,0x08000100))return null; return b.readUtf8String();}catch(e){return null}}
let hits=0;
function check(p,tag){
  const s=dec(p);
  if(!s)return;
  if(/PrivateToken|Preshared|key-id|key_id|proxy-authorization/i.test(s) ||
     (/^[A-Za-z0-9+\/_-]{80,}={0,2}$/.test(s.trim()) && s.length>120)){
    hits++; if(hits<40){
      console.log(`\n[${tag}] len=${s.length} ${s.slice(0,300)}`);
      console.log(Thread.backtrace(this?this.context:null,Backtracer.FUZZY).slice(0,8).map(DebugSymbol.fromAddress).join('\n'));
    }
  }
}
['CFStringCreateWithCharacters','CFStringCreateWithCString','CFStringCreateMutableCopy'].forEach(fn=>{
  let a;try{a=G(fn)}catch(e){console.log('miss',fn);return}
  Interceptor.attach(a,{onEnter(args){this.a1=args[1]},onLeave(ret){check.call(this,ret,fn)}});
  console.log('hooked',fn);
});
console.log('cfstring capture ready');
