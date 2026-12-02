const mod = Process.getModuleByName('libapple_nghttp2.dylib');
function nvDump(nva, nvlen) {
    const out = [];
    for (let i = 0; i < nvlen && i < 32; i++) {
        const nv = nva.add(i * Process.pointerSize * 5);
        let n = '', v = '';
        try { n = nv.readPointer().readUtf8String(nv.add(16).readULong()); } catch (e) {}
        try { v = nv.add(8).readPointer().readUtf8String(nv.add(24).readULong()); } catch (e) {}
        out.push([n, v]);
    }
    return out;
}
let n = 0;
for (const e of mod.enumerateExports()) {
    if (!e.name.startsWith('nghttp2_submit_')) continue;
    try {
        Interceptor.attach(e.address, {
            onEnter(args) {
                if (n > 300) return;
                const hs = nvDump(args[2], Number(args[3]));
                if (hs.length === 0) return;
                n++;
                console.log(`\n=== ${e.name}`);
                for (const [k, v] of hs) console.log(`  ${k}: ${(v || '').slice(0, 300)}`);
            }
        });
    } catch (err) {}
}
// server->client frames for completeness
try {
    const mr = mod.enumerateExports().find(e => e.name === 'nghttp2_session_mem_recv');
    Interceptor.attach(mr.address, { onEnter(a) { if (n <= 300) console.log('mem_recv len=', Number(a[2])); } });
} catch (e) {}
console.log('nghttp2 hooks armed');
