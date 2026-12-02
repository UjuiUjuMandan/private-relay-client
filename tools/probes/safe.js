// SAFE: only touch known-CFString pointers; NativeFunctions built once.
const G = (n) => Module.getGlobalExportByName(n);
const CFStringLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
const sbuf = Memory.alloc(8192);
function cf(p) {
    try {
        const len = CFStringLength(p);
        if (len <= 0 || len > 8000) return null;
        if (!CFStringGetCString(p, sbuf, 8192, 0x08000100)) return null;
        return sbuf.readUtf8String();
    } catch (e) { return null; }
}
function interesting(s) {
    return /PrivateToken|Preshared|proxy-authorization|proxy-authenticate|key-id|key_id|token|geohash/i.test(s) ||
           /^[A-Za-z0-9+\/_-]{100,}={0,2}\s*$/.test(s);
}
let logged = 0;
// 1) CFStringCreate* returns — always CFStrings
for (const fn of ['CFStringCreateWithCharacters', 'CFStringCreateWithCString']) {
    Interceptor.attach(G(fn), {
        onLeave(ret) {
            if (logged > 120) return;
            const s = cf(ret);
            if (s && interesting(s)) { logged++; console.log(`[CF ${fn.slice(16)}] ${s.slice(0, 400)}`); }
        }
    });
}
// 2) ObjC NSURLRequest header APIs — args are NSString*
const getClass = new NativeFunction(G('objc_getClass'), 'pointer', ['pointer']);
const selReg = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const cim = new NativeFunction(G('class_getInstanceMethod'), 'pointer', ['pointer', 'pointer']);
const mi = new NativeFunction(G('method_getImplementation'), 'pointer', ['pointer']);
function hookSel(clsName, selName, tag, argIdxs) {
    const cls = getClass(Memory.allocUtf8String(clsName));
    if (cls.isNull()) { console.log('no class', clsName); return; }
    const m = cim(cls, selReg(Memory.allocUtf8String(selName)));
    if (m.isNull()) { console.log('no sel', selName); return; }
    Interceptor.attach(mi(m), {
        onEnter(a) {
            if (logged > 120) return;
            for (const i of argIdxs) {
                const s = cf(a[i]);
                if (s && interesting(s)) { logged++; console.log(`[${tag}] ${s.slice(0, 400)}`); }
            }
        }
    });
    console.log('hooked', tag);
}
hookSel('NSMutableURLRequest', 'setValue:forHTTPHeaderField:', 'setVal', [2, 3]);
hookSel('NSMutableURLRequest', 'setAllHTTPHeaderFields:', 'setAll', [2]);
hookSel('NSURLRequest', 'valueForHTTPHeaderField:', 'getVal', [2]);
console.log('safe capture ready');
