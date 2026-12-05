// h2cap.js — capture the MASQUE h2 CONNECT request shapes.
// Hooks the internal builders:
//   nw_masque_create_http_request_for_connect(masque) -> request
//     -> dump via public getters: copy_url, copy_header_fields +
//        copy_value_by_name probes, access_method/authority/path
//   nw_masque_add_extra_headers_to_request(masque, fields, char[37]*, bool*)
//     -> dump the C-string header-name list
//   nw_masque_send_connect(masque) -> marker
function g(n) { try { return Module.findGlobalExportByName(n); } catch (e) { return null; } }
const CFStringGetLength = new NativeFunction(g('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCStringPtr = new NativeFunction(g('CFStringGetCStringPtr'), 'pointer', ['pointer', 'uint32']);
const CFStringGetCString = new NativeFunction(g('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'uint32']);
const CFCopyDescription = new NativeFunction(g('CFCopyDescription'), 'pointer', ['pointer']);
const CFURLCopyStringPtr = null;

function cfstr(p) {
    if (!p || p.isNull()) return null;
    try {
        const d = CFStringGetCStringPtr(p, 0x08000100);
        if (!d.isNull()) return d.readUtf8String();
        const len = CFStringGetLength(p);
        if (len <= 0 || len > 8192) return null;
        const buf = Memory.alloc(2 * len + 16);
        if (CFStringGetCString(p, buf, 2 * len + 16, 0x08000100).toInt32() !== 0)
            return buf.readUtf8String();
    } catch (e) {}
    return null;
}

const req_copy_url = g('nw_http_request_copy_url');
const req_copy_fields = g('nw_http_request_copy_header_fields');
const req_access_method = g('nw_http_request_access_method');
const req_access_authority = g('nw_http_request_access_authority');
const req_access_path = g('nw_http_request_access_path');
const req_access_proto = g('nw_http_request_access_extended_connect_protocol');
const fields_get_count = g('nw_http_fields_get_count');
const fields_copy_val = g('nw_http_fields_copy_value_by_name');
const fields_access_val = g('nw_http_fields_access_value_by_name');

// internal (mangled, hidden) symbols — resolve by enumeration
function findSym(name) {
    for (const m of Process.enumerateModules()) {
        if (!/^Network$/.test(m.name)) continue;
        try {
            for (const s of m.enumerateSymbols())
                if (s.name === name) return s.address;
        } catch (e) {}
    }
    return null;
}

const PROBE_NAMES = [
    'proxy-authorization', 'capsule-protocol', 'user-agent', 'accept',
    'sec-ch-geohash', 'listener-association', 'proxy', 'host',
    'date', 'primary-listener-association', 'x-apple-hke',
    'hke-public-key', 'authorization'
];

// create_http_request_for_connect(nw_masque*) -> request
(function () {
    const a = findSym('_ZL41nw_masque_create_http_request_for_connectP9nw_masque');
    if (!a) { send('[h2cap] create_req: not found'); return; }
    Interceptor.attach(a, {
        onLeave(ret) {
            const req = ret.returnValue;
            if (!req || req.isNull()) { send('[h2cap] create_req -> null'); return; }
            try {
                if (req_copy_url) {
                    const url = new NativeFunction(req_copy_url, 'pointer', ['pointer'])(req);
                    if (url && !url.isNull()) {
                        const d = cfstr(CFCopyDescription(url));
                        send('[req-url] ' + (d || '(no desc)'));
                    } else send('[req-url] null');
                }
                if (req_access_method) {
                    const m = new NativeFunction(req_access_method, 'pointer', ['pointer'])(req);
                    send('[req-method] ' + (cfstr(m) || (m ? 'ptr' : 'null')));
                }
                if (req_access_authority) {
                    const v = new NativeFunction(req_access_authority, 'pointer', ['pointer'])(req);
                    send('[req-authority] ' + (cfstr(v) || (v ? 'ptr' : 'null')));
                }
                if (req_access_path) {
                    const v = new NativeFunction(req_access_path, 'pointer', ['pointer'])(req);
                    send('[req-path] ' + (cfstr(v) || (v ? 'ptr' : 'null')));
                }
                if (req_access_proto) {
                    const v = new NativeFunction(req_access_proto, 'pointer', ['pointer'])(req);
                    send('[req-proto] ' + (cfstr(v) || (v ? 'ptr' : 'null')));
                }
                if (req_copy_fields && fields_get_count) {
                    const f = new NativeFunction(req_copy_fields, 'pointer', ['pointer'])(req);
                    if (f && !f.isNull()) {
                        const n = new NativeFunction(fields_get_count, 'uint32', ['pointer'])(f);
                        send('[req-fields] count=' + n);
                        const copyV = fields_copy_val ? new NativeFunction(fields_copy_val, 'pointer', ['pointer', 'pointer']) : null;
                        const accV = fields_access_val ? new NativeFunction(fields_access_val, 'pointer', ['pointer', 'pointer']) : null;
                        for (const nm of PROBE_NAMES) {
                            let v = null;
                            try { if (copyV) v = copyV(f, Memory.allocUtf8String(nm)); } catch (e) {}
                            if (!v || v.isNull()) { try { if (accV) v = accV(f, Memory.allocUtf8String(nm)); } catch (e) {} }
                            const s = v ? cfstr(v) : null;
                            if (s) send('[req-hdr] ' + nm + ' :: ' + s.substring(0, 300));
                        }
                    } else send('[req-fields] null');
                }
            } catch (e) { send('[h2cap] dump err: ' + e); }
        }
    });
    send('[h2cap] hooked create_req');
})();

// add_extra_headers_to_request(masque, fields, char[37]* names, bool*)
(function () {
    const a = findSym('_ZL38nw_masque_add_extra_headers_to_requestP9nw_masqueP14nw_http_fieldsPA37_cPb');
    if (!a) { send('[h2cap] extra_hdrs: not found'); return; }
    Interceptor.attach(a, {
        onEnter(args) {
            try {
                const names = args[2];
                if (!names || names.isNull()) return;
                let out = [];
                for (let i = 0; i < 24; i++) {
                    let s;
                    try { s = names.add(i * 37).readCString(); } catch (e) { break; }
                    if (!s || s.length === 0 || s.length > 36) break;
                    out.push(s);
                }
                if (out.length) send('[extra-hdrs] ' + out.join(' | '));
            } catch (e) {}
        }
    });
    send('[h2cap] hooked extra_hdrs');
})();

// send_connect marker
(function () {
    const a = findSym('_ZL22nw_masque_send_connectP9nw_masque');
    if (!a) { send('[h2cap] send_connect: not found'); return; }
    Interceptor.attach(a, {
        onEnter() { send('[send_connect] fired'); }
    });
    send('[h2cap] hooked send_connect');
})();
