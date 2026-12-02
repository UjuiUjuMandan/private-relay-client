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
const CFStringCreateWithCString = new NativeFunction(G('CFStringCreateWithCString'), 'pointer', ['pointer', 'pointer', 'uint32']);
const CFDictionaryCreate = new NativeFunction(G('CFDictionaryCreate'), 'pointer', ['pointer', 'pointer', 'pointer', 'long', 'pointer', 'pointer']);
const SecItemDelete = new NativeFunction(G('SecItemDelete'), 'int', ['pointer']);
const SecItemCopyMatching = new NativeFunction(G('SecItemCopyMatching'), 'int', ['pointer', 'pointer']);
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function cfstr(p, max) { try { const len = CFStringGetLength(p); if (len <= 0) return null; const n = Math.min(len + 8, max || 30000); const b = Memory.alloc(n + 16); if (!CFStringGetCString(p, b, n, 0x08000100)) return null; return b.readUtf8String(); } catch (e) { return null; } }
function desc(p, max) { if (!p || p.isNull()) return '(null)'; try { return cfstr(objc_msgSend(p, sel('description')), max) || '(nodesc)'; } catch (e) { return '(err ' + e + ')'; } }
function msg(obj, name) { if (!obj || obj.isNull()) return NULL; return objc_msgSend(obj, sel(name)); }
function nsdataBytes(d) { try { if (!d || d.isNull()) return null; const len = msg(d, 'length').toInt32(); if (len <= 0 || len > 500000) return null; const p = msg(d, 'bytes'); return { len: len, buf: p.readByteArray(len) }; } catch (e) { return null; } }
const seen = {};
function emitStr(tag, txt) { if (!txt) return; const k = tag + txt.slice(0, 300); if (seen[k]) return; seen[k] = 1; send('\n##### ' + tag + '\n' + txt.slice(0, 40000) + '\n'); }
function cfsym(n) { const a = G(n); try { return a.readPointer(); } catch (e) { return a; } }

// --- delete DP keychain items (access group com.apple.networkserviceproxy) ---
function dpDelete(label) {
  try {
    const keys = Memory.alloc(4 * Process.pointerSize), vals = Memory.alloc(4 * Process.pointerSize);
    keys.writePointer(cfsym('kSecClass')); vals.writePointer(cfsym('kSecClassGenericPassword'));
    keys.add(Process.pointerSize).writePointer(cfsym('kSecAttrAccessGroup')); vals.add(Process.pointerSize).writePointer(CFStringCreateWithCString(NULL, Memory.allocUtf8String('com.apple.networkserviceproxy'), 0x08000100));
    keys.add(2 * Process.pointerSize).writePointer(cfsym('kSecAttrLabel')); vals.add(2 * Process.pointerSize).writePointer(CFStringCreateWithCString(NULL, Memory.allocUtf8String(label), 0x08000100));
    keys.add(3 * Process.pointerSize).writePointer(cfsym('kSecUseDataProtectionKeychain')); vals.add(3 * Process.pointerSize).writePointer(cfsym('kCFBooleanTrue'));
    const d = CFDictionaryCreate(NULL, keys, vals, 4, G('kCFTypeDictionaryKeyCallBacks'), G('kCFTypeDictionaryValueCallBacks'));
    const out = Memory.alloc(Process.pointerSize);
    const st = SecItemCopyMatching(d, out);
    send('DP lookup ' + label + ' status=' + st + (st === 0 ? ' size=' + desc(out.readPointer(), 300) : ''));
    const st2 = SecItemDelete(d);
    send('DP delete ' + label + ' status=' + st2);
  } catch (e) { send('DP err ' + e); }
}
setTimeout(function () { dpDelete('PrivacyProxy-combined-ucrt'); }, 1500);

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
    try { n++; send('REDIRECT#' + n + ' query=' + desc(a4, 2500));
      if (n <= 2) { objc_msgSend3(a4, selSetAuth, 0); fwd(aniCls, selS, a2, a3, a4, a5); return; } } catch (e) { send('REDIRECT ERR ' + e); }
    orig(self, _cmd, a2, a3, a4, a5);
  }, 'void', ['pointer', 'pointer', 'pointer', 'pointer', 'pointer', 'pointer']));
  console.log('redirect armed');
}
// --- NSURLSession capture ---
const cls = objc_getClass(Memory.allocUtf8String('NSURLSession'));
const URLRE = /fetchAuthTokens|mask-api|token-request|attester/i;
for (const s of ['dataTaskWithRequest:completionHandler:', 'dataTaskWithRequest:', 'uploadTaskWithRequest:fromData:completionHandler:', 'uploadTaskWithRequest:fromData:']) {
  try { const m = class_getInstanceMethod(cls, sel(s)); if (m.isNull()) continue;
    Interceptor.attach(method_getImplementation(m), { onEnter(args) { try {
      const req = args[2]; if (!req || req.isNull()) return;
      const url = desc(msg(req, 'URL'), 2000); if (!url || !URLRE.test(url)) return;
      emitStr('NSURLSESSION.' + s, 'URL=' + url + '\nMETHOD=' + desc(msg(req, 'HTTPMethod'), 100) + '\nHEADERS=' + desc(msg(req, 'allHTTPHeaderFields'), 30000) + '\n');
      const bd = nsdataBytes(msg(req, 'HTTPBody')); if (bd) send({ ev: 'body', tag: 'reqbody ' + url.slice(0, 90), len: bd.len, url: url }, bd.buf);
    } catch (e) { send('ERR ' + e); } } });
  } catch (e) {}
}
// --- also capture response: hook NSP's HTTP response log path via SecItem? use NSURLSessionTask response: skip

// --- capture every header NSP sets on mutable requests (incl. NSURLProtocol-injected anisette) ---
const hdrSeen = {};
for (const sn of ['setValue:forHTTPHeaderField:', 'addValue:forHTTPHeaderField:', 'setAllHTTPHeaderFields:']) {
  try {
    const reqCls = objc_getClass(Memory.allocUtf8String('NSMutableURLRequest'));
    const m = class_getInstanceMethod(reqCls, sel(sn));
    if (m.isNull()) { console.log('no ' + sn); continue; }
    Interceptor.attach(method_getImplementation(m), { onEnter(args) {
      try {
        if (sn === 'setAllHTTPHeaderFields:') { const d = desc(args[2], 20000); if (d && /X-Apple|X-Mask|X-Mme/.test(d)) emitStr('HDR.setAll', d); return; }
        const field = desc(args[3], 300), val = desc(args[2], 2000);
        if (/^(X-Apple|X-Mask|X-Mme|X-MMe|Accept-Language|User-Agent|Content-Type)/i.test(field)) { const k = field + val.slice(0, 40); if (hdrSeen[k]) return; hdrSeen[k] = 1; emitStr('HDR', field + ': ' + val); }
      } catch (e) {}
    }});
    console.log('hdr hook ' + sn);
  } catch (e) { console.log('hdr fail ' + sn); }
}
console.log('combined armed');
