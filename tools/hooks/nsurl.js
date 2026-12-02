function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
const objc_getClass = new NativeFunction(G('objc_getClass'), 'pointer', ['pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const class_getInstanceMethod = new NativeFunction(G('class_getInstanceMethod'), 'pointer', ['pointer', 'pointer']);
const method_getImplementation = new NativeFunction(G('method_getImplementation'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function cfstr(p, max) { try { const len = CFStringGetLength(p); if (len <= 0) return null; const n = Math.min(len + 8, max || 30000); const b = Memory.alloc(n + 16); if (!CFStringGetCString(p, b, n, 0x08000100)) return null; return b.readUtf8String(); } catch (e) { return null; } }
function desc(p, max) { if (!p || p.isNull()) return '(null)'; try { return cfstr(objc_msgSend(p, sel('description')), max) || '(nodesc)'; } catch (e) { return '(err ' + e + ')'; } }
function msg(obj, name) { if (!obj || obj.isNull()) return NULL; return objc_msgSend(obj, sel(name)); }
function nsdataBytes(d) {
    try { if (!d || d.isNull()) return null; const len = msg(d, 'length').toInt32(); if (len <= 0 || len > 500000) return null; const p = msg(d, 'bytes'); return { len: len, buf: p.readByteArray(len) }; } catch (e) { return null; } }
const seen = {};
function emitStr(tag, txt) { if (!txt) return; const k = tag + txt.slice(0, 300); if (seen[k]) return; seen[k] = 1; send('\n##### ' + tag + '\n' + txt.slice(0, 40000) + '\n'); }

const taskSels = ['dataTaskWithRequest:completionHandler:', 'dataTaskWithRequest:', 'uploadTaskWithRequest:fromData:completionHandler:', 'uploadTaskWithRequest:fromData:', 'dataTaskWithURL:completionHandler:'];
for (const s of taskSels) {
    try {
        const cls = objc_getClass(Memory.allocUtf8String('NSURLSession'));
        const m = class_getInstanceMethod(cls, sel(s)); if (m.isNull()) { console.log('no method ' + s); continue; }
        Interceptor.attach(method_getImplementation(m), { onEnter(args) {
            try {
                const req = args[2]; if (!req || req.isNull()) return;
                const url = desc(msg(req, 'URL'), 2000);
                if (!url || !/fetchAuthTokens|mask-api|token-request|attester|acsegateway/i.test(url)) return;
                const method_ = desc(msg(req, 'HTTPMethod'), 100);
                const headers = desc(msg(req, 'allHTTPHeaderFields'), 30000);
                let out = 'URL=' + url + '\nMETHOD=' + method_ + '\nHEADERS=' + headers + '\n';
                const body = msg(req, 'HTTPBody');
                const bd = nsdataBytes(body);
                emitStr('NSURLSESSION.' + s, out);
                if (bd) send({ ev: 'body', tag: 'reqbody ' + s, len: bd.len, url: url }, bd.buf);
                else send('\n##### BODY-STREAM? ' + url + ' stream=' + desc(msg(req, 'HTTPBodyStream'), 500) + '\n');
            } catch (e) { send('ERR ' + e); }
        }});
        console.log('hooked ' + s);
    } catch (e) { console.log('fail ' + s + ' ' + e); }
}

// response: NSP's protobuf readFrom: on activation/success response objects
const nsp = Process.getModuleByName('NetworkServiceProxy');
for (const s of nsp.enumerateSymbols()) {
    if (/^-\[(NSPPrivacyProxyTokenActivationResponse|NSPPrivacyProxySuccessResponse|NSPPrivateAccessTokenResponse) readFrom:\]$/.test(s.name)) {
        Interceptor.attach(s.address, { onLeave(ret) { emitStr('RESPONSE.' + s.name.slice(0, 60), desc(this.context.x0, 30000)); } });
        console.log('hooked ' + s.name);
    }
}
console.log('nsurl hooks armed');
