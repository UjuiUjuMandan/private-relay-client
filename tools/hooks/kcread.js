function G(n){return Module.getGlobalExportByName(n)}
const CFStringCreateWithCString = new NativeFunction(G('CFStringCreateWithCString'), 'pointer', ['pointer', 'pointer', 'uint32']);
const CFDictionaryCreate = new NativeFunction(G('CFDictionaryCreate'), 'pointer', ['pointer', 'pointer', 'pointer', 'long', 'pointer', 'pointer']);
const SecItemCopyMatching = new NativeFunction(G('SecItemCopyMatching'), 'int', ['pointer', 'pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
const CFDataGetLength = new NativeFunction(G('CFDataGetLength'), 'long', ['pointer']);
const CFDataGetBytePtr = new NativeFunction(G('CFDataGetBytePtr'), 'pointer', ['pointer']);
const CFDictionaryGetValue = new NativeFunction(G('CFDictionaryGetValue'), 'pointer', ['pointer', 'pointer']);
function cfsym(n) { const a = G(n); try { return a.readPointer(); } catch (e) { return a; } }
function cfs(s) { return CFStringCreateWithCString(NULL, Memory.allocUtf8String(s), 0x08000100); }
function desc(p, max) { try { const len = CFStringGetLength(p); const n = Math.min(len + 8, max || 20000); const b = Memory.alloc(n + 16); CFStringGetCString(p, b, n, 0x08000100); return b.readUtf8String(); } catch (e) { return '(err)'; } }
function lookup(label, isKey) {
  const keys = Memory.alloc(6 * Process.pointerSize), vals = Memory.alloc(6 * Process.pointerSize);
  let n = 0;
  const add = (k, v) => { keys.add(n * Process.pointerSize).writePointer(k); vals.add(n * Process.pointerSize).writePointer(v); n++; };
  add(cfsym(isKey ? 'kSecClass' : 'kSecClass'), cfsym(isKey ? 'kSecClassKey' : 'kSecClassGenericPassword'));
  add(cfsym('kSecAttrAccessGroup'), cfs('com.apple.networkserviceproxy'));
  add(cfsym('kSecAttrLabel'), cfs(label));
  add(cfsym('kSecUseDataProtectionKeychain'), cfsym('kCFBooleanTrue'));
  add(cfsym('kSecReturnData'), cfsym('kCFBooleanTrue'));
  if (!isKey) add(cfsym('kSecReturnAttributes'), cfsym('kCFBooleanTrue'));
  const d = CFDictionaryCreate(NULL, keys, vals, n, G('kCFTypeDictionaryKeyCallBacks'), G('kCFTypeDictionaryValueCallBacks'));
  const out = Memory.alloc(Process.pointerSize);
  const st = SecItemCopyMatching(d, out);
  if (st !== 0) { send('LOOKUP ' + label + ' status=' + st); return; }
  const r = out.readPointer();
  const data = CFDictionaryGetValue(r, cfsym('kSecValueData'));
  if (data.isNull()) { send('LOOKUP ' + label + ' ok but no data: ' + desc(r, 3000)); return; }
  const len = CFDataGetLength(data); const p = CFDataGetBytePtr(data);
  const buf = p.readByteArray(len);
  send({ ev: 'cert', label: label, len: len }, buf);
  const attrs = CFDictionaryGetValue(r, cfsym('kSecReturnAttributes'));
  send('LOOKUP ' + label + ' ok len=' + len + ' attrs: ' + desc(r, 1500));
}
setTimeout(function () { lookup('PrivacyProxy-combined-ucrt', false); }, 800);
console.log('kcread armed');
