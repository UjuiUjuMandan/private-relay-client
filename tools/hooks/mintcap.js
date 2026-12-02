// mintcap.js — capture everything needed to assemble Private Relay token blobs
// from a mint cycle, WITHOUT any user traffic (works with policyblock active):
//   1. setHTTPBody  → the fetchAuthTokens request (keyID f2 + EMs f3, per issuer)
//   2. SecRandomCopyBytes / arc4random_buf (32 B) → msg candidates
//   3. addActivatedTokenList: → the blind sigs (index-paired with EMs) + expiry
function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer','pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const objc_getClass = new NativeFunction(G('objc_getClass'), 'pointer', ['pointer']);
const class_getInstanceMethod = new NativeFunction(G('class_getInstanceMethod'), 'pointer', ['pointer','pointer']);
const method_getImplementation = new NativeFunction(G('method_getImplementation'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer','pointer','long','int']);
const CFDataGetLength = new NativeFunction(G('CFDataGetLength'), 'long', ['pointer']);
const CFDataGetBytePtr = new NativeFunction(G('CFDataGetBytePtr'), 'pointer', ['pointer']);
const dispatch_data_create_map = new NativeFunction(G('dispatch_data_create_map'), 'pointer', ['pointer','pointer','pointer']);
const dispatch_data_get_size = new NativeFunction(G('dispatch_data_get_size'), 'uint64', ['pointer']);
function S(p){ try { const len=CFStringGetLength(p); const b=Memory.alloc(len*4+16); CFStringGetCString(p,b,len*4+8,0x08000100); return b.readUtf8String(); } catch(e){ return ''; } }
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function hex(p, len){ const b = p.readByteArray(len); const u = new Uint8Array(b); let s=''; for (let i=0;i<u.length;i++) s += ('0'+u[i].toString(16)).slice(-2); return s; }

// 1. request bodies
const reqCls = objc_getClass(Memory.allocUtf8String('NSMutableURLRequest'));
Interceptor.attach(method_getImplementation(class_getInstanceMethod(reqCls, sel('setHTTPBody:'))), { onEnter(a) {
  try {
    const req = a[0];
    const url = S(objc_msgSend(req, sel('URL')));
    if (!/fetchAuthTokens/.test(url)) return;
    const body = a[2];
    if (body.isNull()) return;
    const len = +CFDataGetLength(body);
    if (len <= 0 || len > 200000) return;
    send({ ev: 'req', url: url.slice(0, 80), len: len }, CFDataGetBytePtr(body).readByteArray(len));
  } catch (e) { send({ ev: 'reqerr', err: '' + e }); }
}});
send({ ev: 'armed req' });

// 2. RNG taps (msg candidates are 32-byte randoms)
Interceptor.attach(G('SecRandomCopyBytes'), { onEnter(a) { this.len = a[1].toInt32(); this.buf = a[2]; }, onLeave() {
  try { if (this.len === 32) send({ ev: 'rng32', src: 'sec' }, this.buf.readByteArray(32)); } catch(e) {}
}});
const arc4 = G('arc4random_buf');
if (arc4) Interceptor.attach(arc4, { onEnter(a) { this.len = a[1].toInt32(); this.buf = a[0]; }, onLeave() {
  try { if (this.len === 32) send({ ev: 'rng32', src: 'arc4' }, this.buf.readByteArray(32)); } catch(e) {}
}});
send({ ev: 'armed rng' });

// 3. activation response sigs
const respCls = objc_getClass(Memory.allocUtf8String('NSPPrivacyProxyTokenActivationResponse'));
const addSel = sel('addActivatedTokenList:');
const addImp = method_getImplementation(class_getInstanceMethod(respCls, addSel));
Interceptor.attach(addImp, { onEnter(a) {
  try {
    const d = a[2];
    if (d.isNull()) return;
    const size = +dispatch_data_get_size(d);
    if (size !== 256) return;
    const szPtr = Memory.alloc(8);
    const flat = dispatch_data_create_map(d, NULL, szPtr);
    if (flat.isNull()) return;
    const self = a[0];
    // expiry: read the ivar via description parse on the python side; send self desc too
    let desc = '';
    try { desc = S(objc_msgSend(self, sel('description'))); } catch(e) {}
    send({ ev: 'sig', self: '' + self, exp: (desc.match(/tokenExpiryTimestamp = (\d+)/) || [,''])[1] }, flat.readByteArray(256));
  } catch (e) { send({ ev: 'sigerr', err: '' + e }); }
}});
send({ ev: 'armed sig' });
console.log('mintcap armed');
