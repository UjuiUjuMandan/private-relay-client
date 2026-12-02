const m = Process.getModuleByName('Network');
let addr = null;
for (const s of m.enumerateSymbols()) {
    if (s.name === 'lsqpack_enc_enc_str') { addr = s.address; break; }
}
if (!addr) { console.log('lsqpack_enc_enc_str not found'); } else {
    Interceptor.attach(addr, {
        onEnter(args) {
            try {
                const len = Number(args[4]);
                if (len <= 0 || len > 4000) return;
                const s = args[3].readUtf8String(len);
                console.log(`[qpack-enc len=${len}] ${s.slice(0, 400)}`);
            } catch (e) { console.log('qpack err', e.message); }
        }
    });
    console.log('hooked lsqpack_enc_enc_str');
}
console.log('ready');
