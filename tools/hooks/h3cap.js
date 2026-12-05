// h3cap.js — capture NSP's live h2/h3/MASQUE request headers.
// Ports the lldb recipe (tools/hooks/llcmds2.txt) to frida:
//   lsqpack_enc_enc_str          — every QPACK-encoded h3 header string
//   nw_http3_stream_send_fields  — the field-block send (x0 struct + x1/x2)
//   nw_masque_send_connect       — the masque CONNECT submission
//   nghttp2_submit_request/headers — the h2 nv arrays (egress over h2)
function findSym(name) {
    try {
        const a = Module.findGlobalExportByName(name);
        if (a) return a;
    } catch (e) {}
    // targeted scan: network-ish modules first, then everything
    const mods = Process.enumerateModules();
    const pri = mods.filter(m => /network|quic|lsquic|http/i.test(m.name));
    for (const m of pri.concat(mods)) {
        try {
            for (const s of m.enumerateSymbols())
                if (s.name === name) return s.address;
        } catch (e) {}
    }
    return null;
}
function hex(buf) {
    return Array.from(new Uint8Array(buf)).map(x => ('0' + x.toString(16)).slice(-2)).join('');
}
function str(buf) {
    const b = new Uint8Array(buf);
    let printable = true;
    for (let i = 0; i < b.length; i++)
        if (b[i] < 0x20 || b[i] > 0x7e) { printable = false; break; }
    if (printable) {
        let s = '';
        for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
        return s;
    }
    return 'hex:' + hex(buf);
}

// lsqpack_enc_enc_str(enc, dst, dst_sz, str, str_len): x3=ptr x4=len
(function () {
    const a = findSym('lsqpack_enc_enc_str');
    if (!a) { send('[h3cap] lsqpack_enc_enc_str: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const len = args[4].toInt32();
                if (len <= 2 || len > 4000) return;
                send('[lsqpack] ' + str(args[3].readByteArray(len)));
            } catch (e) {}
        }
    });
    send('[h3cap] hooked lsqpack_enc_enc_str');
})();

// nw_http3_stream_send_fields: dump x0 (384 B) + x1/x2 as the lldb hook did
(function () {
    const a = findSym('nw_http3_stream_send_fields');
    if (!a) { send('[h3cap] nw_http3_stream_send_fields: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                send('[send_fields x0] hex:' + hex(args[0].readByteArray(384)));
            } catch (e) {}
            try {
                send('[send_fields x1] hex:' + hex(args[1].readByteArray(256)));
            } catch (e) {}
            try {
                const x2v = args[2].toInt32();
                if (x2v > 0 && x2v < 4096) {
                    send('[send_fields x2 len] ' + x2v);
                    send('[send_fields qpack] hex:' + hex(args[1].readByteArray(x2v)));
                } else {
                    send('[send_fields x2] hex:' + hex(args[2].readByteArray(256)));
                }
            } catch (e) {}
        }
    });
    send('[h3cap] hooked nw_http3_stream_send_fields');
})();

// nw_masque_send_connect: x0 struct head
(function () {
    const a = findSym('nw_masque_send_connect');
    if (!a) { send('[h3cap] nw_masque_send_connect: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                send('[masque_connect x0] hex:' + hex(args[0].readByteArray(256)));
            } catch (e) {}
        }
    });
    send('[h3cap] hooked nw_masque_send_connect');
})();

// nghttp2 nv array dumper: nva at x2, nvlen at x3
function dumpNva(nva, nvlen, tag) {
    try {
        if (nva.isNull() || nvlen <= 0 || nvlen > 200) return;
        for (let i = 0; i < nvlen; i++) {
            const e = nva.add(i * 40); // nghttp2_nv: ptr,len,ptr,len,flags
            const np = e.readPointer(), nl = e.add(8).readU64();
            const vp = e.add(16).readPointer(), vl = e.add(24).readU64();
            if (nl > 0 && nl < 256) {
                let line = '[' + tag + '] ' + str(np.readByteArray(Number(nl)));
                if (vl > 0 && vl < 4096) line += ': ' + str(vp.readByteArray(Number(vl)));
                send(line);
            }
        }
    } catch (e) { send('[h3cap] nva err ' + e); }
}
(function () {
    const a = findSym('nghttp2_submit_request');
    if (!a) { send('[h3cap] nghttp2_submit_request: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) { dumpNva(args[2], args[3].toInt32(), 'h2req'); }
    });
    send('[h3cap] hooked nghttp2_submit_request');
})();
(function () {
    const a = findSym('nghttp2_submit_headers');
    if (!a) { send('[h3cap] nghttp2_submit_headers: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) { dumpNva(args[4], args[5].toInt32(), 'h2hdr'); }
    });
    send('[h3cap] hooked nghttp2_submit_headers');
})();
