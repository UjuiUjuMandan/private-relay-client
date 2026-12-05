// h3cap3.js — capture the relay's h2/h3 request headers on live NSP.
// The relay data plane = Network.framework's nw_http3 stack. Per-header
// encoding goes through:
//   nw_http3_stream_fields_process_field(void *stream, lsxpack_header *h)
// The lsxpack_header is a documented public struct:
//   u32 buf_len@0, u32 val_len@4, u64 app_data@8, u8* buf_addr@16,
//   u16 name_offset@24, u16 val_offset@26, u16 name_len@28, ...
// We dump the raw struct hex AND the primary-layout parse; validate
// offline. Also: nw_proxy_hop_create_masque (C-string arg probe) and
// the CFNetwork request ctor (URL).
function g(n) { return Module.findGlobalExportByName(n); }
const CFCopyDescription = new NativeFunction(g('CFCopyDescription'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(g('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCStringPtr = new NativeFunction(g('CFStringGetCStringPtr'), 'pointer', ['pointer', 'uint32']);
const CFStringGetCString = new NativeFunction(g('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'uint32']);

function cfstr(p) {
    if (!p || p.isNull()) return null;
    try {
        const d = CFStringGetCStringPtr(p, 0x08000100);
        if (!d.isNull()) return d.readUtf8String();
        const len = CFStringGetLength(p);
        if (len < 0 || len > 8192) return null;
        const buf = Memory.alloc(2 * len + 16);
        if (CFStringGetCString(p, buf, 2 * len + 16, 0x08000100).toInt32() !== 0)
            return buf.readUtf8String();
    } catch (e) {}
    return null;
}
function hex(buf) {
    return Array.from(new Uint8Array(buf)).map(x => ('0' + x.toString(16)).slice(-2)).join('');
}
function findSym(name) {
    for (const m of Process.enumerateModules()) {
        if (!/^(Network|CFNetwork|networkserviceproxy)$/.test(m.name)) continue;
        try {
            for (const s of m.enumerateSymbols())
                if (s.name === name) return s.address;
        } catch (e) {}
    }
    return null;
}
function readBytes(p, off, len) {
    try {
        return p.add(off).readByteArray(len);
    } catch (e) { return null; }
}

// nw_http3_stream_fields_process_field(stream, lsxpack_header*)
(function () {
    const a = findSym('_ZL36nw_http3_stream_fields_process_fieldPvP14lsxpack_header');
    if (!a) { send('[h3cap] process_field: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const h = args[1];
                const raw = h.readByteArray(64);
                // primary layout
                let line = null;
                try {
                    const bufAddr = h.add(16).readPointer();
                    const nameOff = h.add(24).readU16();
                    const valOff = h.add(26).readU16();
                    const nameLen = h.add(28).readU16();
                    const valLen = h.add(4).readU32();
                    if (!bufAddr.isNull() && nameLen > 0 && nameLen < 256) {
                        const nm = bufAddr.add(nameOff).readUtf8String(nameLen);
                        let vl = '';
                        if (valLen > 0 && valLen < 8192)
                            vl = bufAddr.add(valOff).readUtf8String(valLen);
                        line = nm + ' :: ' + vl;
                    }
                } catch (e) {}
                if (line) send('[field] ' + line);
                else send('[fieldraw] ' + hex(raw));
            } catch (e) {}
        }
    });
    send('[h3cap] hooked process_field');
})();

// nw_proxy_hop_create_masque — probe args for C strings
(function () {
    const a = g('nw_proxy_hop_create_masque');
    if (!a) { send('[h3cap] nw_proxy_hop_create_masque: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            let parts = [];
            for (let i = 0; i < 4; i++) {
                try {
                    const s = args[i].readCString();
                    if (s && s.length > 0 && s.length < 512) parts.push(i + ':' + s);
                } catch (e) {}
            }
            if (parts.length) send('[masque_hop] ' + parts.join(' | '));
            else send('[masque_hop] raw x0=' + hex(args[0].readByteArray(32)));
        }
    });
    send('[h3cap] hooked nw_proxy_hop_create_masque');
})();

// CFNetwork request ctor — the URL for every CFNetwork-level request
(function () {
    const a = findSym('_ZN18HTTPRequestMessageC2ERK20HTTPMethodMixedValuePK7__CFURLRK21HTTPVersionMixedValue');
    if (!a) { send('[h3cap] HTTPRequestMessage ctor: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const s = cfstr(CFCopyDescription(args[2]));
                if (s) send('[requrl] ' + s);
            } catch (e) {}
        }
    });
    send('[h3cap] hooked HTTPRequestMessage ctor');
})();
