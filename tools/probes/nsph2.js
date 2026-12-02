// NSP frida: hook Network.framework h2/masque submission chain + enumerate nghttp2 API surface
const net = Process.getModuleByName('Network');
const seen = new Set();
const targets = [];
const pat = /nw_masque_send_connect|nw_http2_stream_make_and_submit_headers|nw_http2_submit_message|nghttp2_submit_request|nghttp2_submit_headers|nghttp2_hd_deflate|nghttp2_nv_array_copy/;
for (const s of net.enumerateSymbols()) {
    if (pat.test(s.name) && !seen.has(s.name)) {
        seen.add(s.name);
        try { const a = s.address; if (!a.isNull()) targets.push({ name: s.name, addr: a }); } catch (e) {}
    }
}
// also libapple_nghttp2 exports
try {
    const lag = Process.getModuleByName('libapple_nghttp2.dylib');
    for (const e of lag.enumerateExports()) {
        if (pat.test(e.name) && !seen.has(e.name)) { seen.add(e.name); targets.push({ name: e.name, addr: e.address }); }
    }
} catch (e) { console.log('no libapple_nghttp2: ' + e); }

console.log('targets:');
for (const t of targets) console.log('  ' + t.name.slice(0, 110));

function tryNV(base, n) {
    const out = [];
    for (let i = 0; i < n && i < 64; i++) {
        try {
            const p = base.add(i * 40);
            const np = p.readPointer(), vp = p.add(8).readPointer();
            const nl = Number(p.add(16).readU64()), vl = Number(p.add(24).readU64());
            if (nl > 0 && nl < 256 && vl > 0 && vl < 8192) {
                out.push('  ' + np.readUtf8String(Math.min(nl, 120)) + ': ' + vp.readUtf8String(Math.min(vl, 400)));
            }
        } catch (e) { return out; }
    }
    return out;
}

for (const t of targets) {
    try {
        Interceptor.attach(t.addr, {
            onEnter(args) {
                try {
                    let line = '[HIT] ' + t.name.slice(0, 100) + '\n';
                    for (const [ai, bi] of [[2, 3], [3, 4], [1, 2]]) {
                        try {
                            const n = args[bi].toInt32();
                            if (n > 0 && n < 64) {
                                const rows = tryNV(args[ai], n);
                                if (rows.length === n && rows.some(r => r.includes(':method'))) {
                                    line += '(x' + (ai + 1) + ',x' + (bi + 1) + ' nv)\n' + rows.join('\n') + '\n';
                                    break;
                                }
                            }
                        } catch (e) {}
                    }
                    send(line);
                } catch (e) { send('ERR ' + e); }
            }
        });
    } catch (e) { console.log('attach fail: ' + t.name.slice(0, 60) + ' ' + e); }
}
console.log('armed ' + targets.length + ' hooks');
