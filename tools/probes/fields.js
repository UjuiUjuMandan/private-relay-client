function G(n){return Module.getGlobalExportByName(n)}
function cfstr(p){try{
  const L=new NativeFunction(G('CFStringGetLength'),'long',['pointer']);
  const C=new NativeFunction(G('CFStringGetCString'),'int',['pointer','pointer','long','int']);
  const len=L(p); if(len<=0||len>4096)return null;
  const b=Memory.alloc(4096);
  if(!C(p,b,4096,0x08000100))return null; return b.readUtf8String();}catch(e){return null}}
let seen=0;
function scan(args,count,tag){
  for(let i=0;i<count;i++){
    const s=cfstr(args[i]);
    if(s){ seen++; if(seen<200) console.log(`[${tag} arg${i}] ${s.slice(0,300)}`); }
    else if(!args[i].isNull()){
      // try pointer-to-pointer (field structs)
      try{
        for(let w=0;w<6;w++){
          const wp=args[i].add(w*8).readPointer();
          const ws=cfstr(wp);
          if(ws&&ws.length>2){ seen++; if(seen<200) console.log(`[${tag} arg${i}+${w}] ${ws.slice(0,300)}`);}
        }
      }catch(e){}
    }
  }
}
['nw_http_fields_append','nw_http_fields_set_value_by_name','nw_http_request_set_header_fields',
 'nw_http_fields_append_advanced','nw_http_parsed_fields_add'].forEach(name=>{
  let a;try{a=G(name)}catch(e){a=null}
  if(!a){ // try local symbol in Network
    const m=Process.getModuleByName('Network');
    for(const s of m.enumerateSymbols()){ if(s.name==='_'+name){a=s.address;break} }
  }
  if(!a){console.log('miss',name);return}
  Interceptor.attach(a,{onEnter(args){scan(args,4,name)}});
  console.log('hooked',name);
});
console.log('fields capture ready');
