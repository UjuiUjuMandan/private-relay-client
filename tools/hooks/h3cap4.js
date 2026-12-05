// h3cap4.js — capture the relay's outbound h2/h3 REQUEST LINES.
// Network.framework's exported C API:
//   nw_http_request_set_method / set_scheme / set_authority / set_path /
//   set_extended_connect_protocol   — the request line per hop
//   nw_http_request_set_header_fields — header dict attach point
//   nw_endpoint_copy_address_string  — safe endpoint describe
function g(n) { return Module.findGlobalExportByName(n); }
const CFStringGetLength = new NativeFunction(g('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCStringPtr = new NativeFunction(g('CFStringGetCStringPtr'), 'pointer', ['pointer', 'uint32']);
const CFStringGetCString = new NativeFunction(g('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'uint32']);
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
function readArg(p) {
    if (!p || p.isNull()) return null;
    let s = null;
    try { s = p.readCString(); if (s && s.length > 0 && s.length < 8192 && /^[\x20-\x7e]+$/.test(s)) return s; } catch (e) {}
    s = cfstr(p);
    if (s && s.length > 0 && s.length < 8192) return 'cf:' + s;
    return null;
}

// ---- request-line setters ----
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

// ---- header fields attach ----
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

// ---- masque hop creation: describe endpoint args ----
(function () {
    const a = g('nw_proxy_hop_create_masque');
    if (!a) { send('[h3cap] nw_proxy_hop_create_masque: not found'); return; }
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
    send('[h3cap] hooked nw_proxy_hop_create_masque (endpoint describe)');
})();
