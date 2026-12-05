// h3cap5.js — combined capture for a fresh relay-session establishment.
// Union of the verified hooks:
//   nw_http3_stream_fields_process_field(stream, lsxpack_header*) — the
//     nw h3 per-field encoder input (primary-layout parse + raw fallback)
//   nw_proxy_hop_create_masque — hop creation, endpoint describe
//   nw_http_request_set_{method,scheme,authority,path,extended_connect_protocol}
//   nw_http_request_set_header_fields — count
//   nw_http_fields_set_value_by_name / _append — C-string header pairs
//   lsqpack_enc_enc_str — CFNetwork h3 header strings
//   HTTPRequestMessage ctor — CFNetwork request URLs
function g(n) { try { return Module.findGlobalExportByName(n); } catch (e) { return null; } }
const CFStringGetLength = new NativeFunction(g('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCStringPtr = new NativeFunction(g('CFStringGetCStringPtr'), 'pointer', ['pointer', 'uint32']);
const CFStringGetCString = new NativeFunction(g('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'uint32']);
const CFCopyDescription = new NativeFunction(g('CFCopyDescription'), 'pointer', ['pointer']);
const nw_endpoint_copy_address_string = new NativeFunction(g('nw_endpoint_copy_address_string'), 'pointer', ['pointer']);
const nw_endpoint_get_port = new NativeFunction(g('nw_endpoint_get_port'), 'uint32', ['pointer']);
const nw_http_fields_get_count = new NativeFunction(g('nw_http_fields_get_count'), 'uint32', ['pointer']);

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
function readArg(p) {
    if (!p || p.isNull()) return null;
    let s = null;
    try { s = p.readCString(); if (s && s.length > 0 && s.length < 8192 && /^[\x20-\x7e]+$/.test(s)) return s; } catch (e) {}
    s = cfstr(p);
    if (s && s.length > 0 && s.length < 8192) return 'cf:' + s;
    return null;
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

// nw_http3_stream_fields_process_field(stream, lsxpack_header*)
(function () {
    const a = findSym('_ZL36nw_http3_stream_fields_process_fieldPvP14lsxpack_header');
    if (!a) { send('[h3cap] process_field: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const h = args[1];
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
                else send('[fieldraw] ' + hex(h.readByteArray(64)));
            } catch (e) {}
        }
    });
    send('[h3cap] hooked process_field');
})();

// nw_proxy_hop_create_masque — endpoint describe
(function () {
    const a = g('nw_proxy_hop_create_masque');
    if (!a) { send('[h3cap] masque_hop: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            for (let i = 0; i < 4; i++) {
                try {
                    const as = nw_endpoint_copy_address_string(args[i]);
                    if (!as.isNull()) {
                        const s = cfstr(as);
                        const port = nw_endpoint_get_port(args[i]);
                        if (s) send('[masque_hop] arg' + i + ' = ' + s + ':' + port);
                    }
                } catch (e) {}
            }
        }
    });
    send('[h3cap] hooked masque_hop');
})();

// request-line setters
function hookSetter(name, tag) {
    const a = g(name);
    if (!a) { send('[h3cap] ' + name + ': not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const v = readArg(args[1]);
                if (v) send('[' + tag + '] ' + v);
            } catch (e) {}
        }
    });
    send('[h3cap] hooked ' + name);
}
hookSetter('nw_http_request_set_method', 'method');
hookSetter('nw_http_request_set_scheme', 'scheme');
hookSetter('nw_http_request_set_authority', 'authority');
hookSetter('nw_http_request_set_path', 'path');
hookSetter('nw_http_request_set_extended_connect_protocol', 'xproto');

// header fields attach (count only; the fields API hooks below give values)
(function () {
    const a = g('nw_http_request_set_header_fields');
    if (!a) { send('[h3cap] set_header_fields: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const n = nw_http_fields_get_count(args[1]);
                send('[fields_attach] count=' + n);
            } catch (e) {}
        }
    });
    send('[h3cap] hooked set_header_fields');
})();

// nw_http_fields C API (C-string args)
function hookNwFn(name, tag) {
    const a = g(name);
    if (!a) { send('[h3cap] ' + name + ': not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const n = readArg(args[1]);
                const v = readArg(args[2]);
                if (n || v) send('[' + tag + '] ' + (n || '?') + ' :: ' + (v || '(empty)'));
            } catch (e) {}
        }
    });
    send('[h3cap] hooked ' + name);
}
hookNwFn('nw_http_fields_set_value_by_name', 'nwset');
hookNwFn('nw_http_fields_append', 'nwapp');

// lsqpack (CFNetwork h3)
(function () {
    const a = findSym('lsqpack_enc_enc_str');
    if (!a) { send('[h3cap] lsqpack: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const len = args[4].toInt32();
                if (len <= 2 || len > 4000) return;
                const raw = args[3].readByteArray(len);
                const b = new Uint8Array(raw);
                let s = '', ok = true;
                for (let i = 0; i < b.length; i++) if (b[i] < 0x20 || b[i] > 0x7e) { ok = false; break; }
                if (ok) { for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); send('[lsqpack] ' + s); }
            } catch (e) {}
        }
    });
    send('[h3cap] hooked lsqpack');
})();

// CFNetwork request ctor
(function () {
    const a = findSym('_ZN18HTTPRequestMessageC2ERK20HTTPMethodMixedValuePK7__CFURLRK21HTTPVersionMixedValue');
    if (!a) { send('[h3cap] reqctor: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const s = cfstr(CFCopyDescription(args[2]));
                if (s) send('[requrl] ' + s);
            } catch (e) {}
        }
    });
    send('[h3cap] hooked reqctor');
})();

// nw_endpoint_create_host(host, port) — every dial target incl. SNI
(function () {
    const a = g('nw_endpoint_create_host');
    if (!a) { send('[h3cap] ep_host: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const h = readArg(args[0]);
                const p = readArg(args[1]);
                if (h) send('[dial] ' + h + (p ? ':' + p : ''));
            } catch (e) {}
        }
    });
    send('[h3cap] hooked ep_host');
})();
