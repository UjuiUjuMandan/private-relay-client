function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
const objc_msgSend3 = new NativeFunction(G('objc_msgSend'), 'void', ['pointer', 'pointer', 'int']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const objc_getClass = new NativeFunction(G('objc_getClass'), 'pointer', ['pointer']);
const objc_getMetaClass = new NativeFunction(G('objc_getMetaClass'), 'pointer', ['pointer']);
const class_getInstanceMethod = new NativeFunction(G('class_getInstanceMethod'), 'pointer', ['pointer', 'pointer']);
const class_getClassMethod = new NativeFunction(G('class_getClassMethod'), 'pointer', ['pointer', 'pointer']);
const method_getImplementation = new NativeFunction(G('method_getImplementation'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function cfstr(p, max) { try { const len = CFStringGetLength(p); if (len <= 0) return null; const n = Math.min(len + 8, max || 30000); const b = Memory.alloc(n + 16); if (!CFStringGetCString(p, b, n, 0x08000100)) return null; return b.readUtf8String(); } catch (e) { return null; } }
function desc(p, max) { if (!p || p.isNull()) return '(null)'; try { return cfstr(objc_msgSend(p, sel('description')), max) || '(nodesc)'; } catch (e) { return '(err ' + e + ')'; } }
function msg(obj, name) { if (!obj || obj.isNull()) return NULL; return objc_msgSend(obj, sel(name)); }
function nsdataBytes(d) { try { if (!d || d.isNull()) return null; const len = msg(d, 'length').toInt32(); if (len <= 0 || len > 500000) return null; const p = msg(d, 'bytes'); return { len: len, buf: p.readByteArray(len) }; } catch (e) { return null; } }
const seen = {};
function emitStr(tag, txt) { if (!txt) return; const k = tag + txt.slice(0, 300); if (seen[k]) return; seen[k] = 1; send('\n##### ' + tag + '\n' + txt.slice(0, 40000) + '\n'); }

// --- redirect BAA_Anisette → Anisette with authType=0 ---
const selS = sel('sendRequestForTokens:tokenFetchURLSession:tokenActivationQuery:completionHandler:');
const selSetAuth = sel('setAuthType:');
const baaCls = objc_getMetaClass(Memory.allocUtf8String('NSPBAA_Anisette'));
const aniCls = objc_getMetaClass(Memory.allocUtf8String('NSPAnisette'));
const baaM = class_getClassMethod(baaCls, selS), aniM = class_getClassMethod(aniCls, selS);
if (!baaM.isNull() && !aniM.isNull()) {
  const baaImp = method_getImplementation(baaM), aniImp = method_getImplementation(aniM);
  const fwd = new NativeFunction(aniImp, 'void', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']);
  const orig = new NativeFunction(baaImp, 'void', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']);
  let n = 0;
  Interceptor.replace(baaImp, new NativeCallback(function (self, _cmd, a2, a3, a4, a5) {
    try {
      n++;
      send('REDIRECT#' + n + ' query=' + desc(a4, 1500));
      if (n <= 3) {
        objc_msgSend3(a4, selSetAuth, 0);
        fwd(aniCls, selS, a2, a3, a4, a5);
        return;
      }
    } catch (e) { send('REDIRECT ERR ' + e); }
    orig(self, _cmd, a2, a3, a4, a5);
  }, 'void', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']));
  console.log('redirect armed');
} else console.log('redirect: missing methods');

// --- NSURLSession capture ---
const cls = objc_getClass(Memory.allocUtf8String('NSURLSession'));
const URLRE = /fetchAuthTokens|mask-api|token-request|attester/i;
for (const s of ['dataTaskWithRequest:completionHandler:', 'dataTaskWithRequest:', 'uploadTaskWithRequest:fromData:completionHandler:', 'uploadTaskWithRequest:fromData:']) {
  try {
    const m = class_getInstanceMethod(cls, sel(s)); if (m.isNull()) continue;
    Interceptor.attach(method_getImplementation(m), { onEnter(args) {
      try {
        const req = args[2]; if (!req || req.isNull()) return;
        const url = desc(msg(req, 'URL'), 2000);
        if (!url || !URLRE.test(url)) return;
        emitStr('NSURLSESSION.' + s, 'URL=' + url + '\nMETHOD=' + desc(msg(req, 'HTTPMethod'), 100) + '\nHEADERS=' + desc(msg(req, 'allHTTPHeaderFields'), 30000) + '\n');
        const bd = nsdataBytes(msg(req, 'HTTPBody'));
        if (bd) send({ ev: 'body', tag: 'reqbody ' + url.slice(0, 90), len: bd.len, url: url }, bd.buf);
      } catch (e) { send('ERR ' + e); }
    }});
  } catch (e) { console.log('fail ' + s + ' ' + e); }
}
console.log('redirect script armed');
