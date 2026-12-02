function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
const objc_msgSend3 = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer', 'pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const objc_getClass = new NativeFunction(G('objc_getClass'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function desc(p, max) { if (!p || p.isNull()) return '(null)'; try { const r = objc_msgSend(p, sel('description')); const len = CFStringGetLength(r); const n = Math.min(len + 8, max || 20000); const b = Memory.alloc(n + 16); CFStringGetCString(r, b, n, 0x08000100); return b.readUtf8String(); } catch (e) { return '(err ' + e + ')'; } }
try {
  const cls = objc_getClass(Memory.allocUtf8String('AKAnisetteProvisioningController'));
  const ctrl = objc_msgSend(objc_msgSend(cls, sel('alloc')), sel('init'));
  send('ctrl=' + ctrl);
  const data = objc_msgSend3(ctrl, sel('anisetteDataWithError:'), NULL);
  send('ANSETTE_DATA\n' + desc(data, 20000));
} catch (e) { send('ERR ' + e); }
