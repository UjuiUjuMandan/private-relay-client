function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
const CFDictionaryGetCount = new NativeFunction(G('CFDictionaryGetCount'), 'long', ['pointer']);
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function desc(p, max) { if (!p || p.isNull()) return '(null)'; try { const r = objc_msgSend(p, sel('description')); const len = CFStringGetLength(r); const n = Math.min(len + 8, max || 6000); const b = Memory.alloc(n + 16); CFStringGetCString(r, b, n, 0x08000100); return b.readUtf8String(); } catch (e) { return '(err ' + e + ')'; } }
const seen = {};
function emit(tag, txt) { if (!txt) return; const k = tag + txt.slice(0, 200); if (seen[k]) return; seen[k] = 1; send('\n##### ' + tag + '\n' + txt + '\n'); }
for (const fn of ['SecItemCopyMatching', 'SecItemAdd', 'SecItemUpdate', 'SecItemDelete']) {
  const a = G(fn);
  Interceptor.attach(a, { onEnter(args) {
    try {
      const q = desc(args[0], 6000);
      if (/ProxyToken|PrivateAccessTokens|MaskToken|networkserviceproxy|NetworkServiceProxy|patd|PrivateAccess/i.test(q)) emit('KC.' + fn, q);
    } catch (e) {}
  }});
}
console.log('kc hooks armed');
