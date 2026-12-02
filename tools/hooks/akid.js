function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
function sel(n){ return sel_registerName(Memory.allocUtf8String(n)); }
function cfstr(p, max) { try { const len = CFStringGetLength(p); if (len <= 0) return null; const n = Math.min(len + 8, max || 30000); const b = Memory.alloc(n + 16); if (!CFStringGetCString(p, b, n, 0x08000100)) return null; return b.readUtf8String(); } catch (e) { return null; } }
function desc(p, max) { if (!p || p.isNull()) return '(null)'; try { return cfstr(objc_msgSend(p, sel('description')), max) || '(nodesc)'; } catch (e) { return '(err ' + e + ')'; } }
function msg(obj, name) { if (!obj || obj.isNull()) return NULL; return objc_msgSend(obj, sel(name)); }
function nsdataBytes(d) { try { if (!d || d.isNull()) return null; const len = msg(d, 'length').toInt32(); if (len <= 0 || len > 500000) return null; const p = msg(d, 'bytes'); return { len: len, buf: p.readByteArray(len) }; } catch (e) { return null; } }
const seen = {};
function emitStr(tag, txt) { if (!txt) return; const k = tag + txt.slice(0, 300); if (seen[k]) return; seen[k] = 1; send('\n##### ' + tag + '\n' + txt.slice(0, 40000) + '\n'); }

// NSP side: which token identifiers does it ask akd for?
try {
    const ak = Process.getModuleByName('AuthKit');
    for (const s of ak.enumerateSymbols()) {
        if (s.name === '-[AKAppleIDAuthenticationController fetchTokensWithAltDSID:tokenIdentifiers:completion:]') {
            Interceptor.attach(s.address, { onEnter(args) { emitStr('AK.fetchTokens', 'altDSID=' + desc(args[2], 500) + '\nidentifiers=' + desc(args[3], 5000)); } });
            console.log('hooked AK.fetchTokens');
        }
        if (s.name === '+[AKToken tokenWithValue:lifetime:]' || s.name === '+[AKToken tokenWithValue:lifetime:creationTime:]') {
            Interceptor.attach(s.address, { onEnter(args) { const v = desc(args[0], 4000); if (v && v.length > 150) emitStr('AK.Token', v); } });
            console.log('hooked ' + s.name);
        }
    }
} catch (e) { console.log('ak err ' + e); }

// NSURLSession side (works in akd too): dump full request for auth-ish URLs
const cls = G('objc_getClass') ? new NativeFunction(G('objc_getClass'), 'pointer', ['pointer'])(Memory.allocUtf8String('NSURLSession')) : NULL;
const class_getInstanceMethod = new NativeFunction(G('class_getInstanceMethod'), 'pointer', ['pointer', 'pointer']);
const method_getImplementation = new NativeFunction(G('method_getImplementation'), 'pointer', ['pointer']);
const URLRE = /fetchAuthTokens|mask-api|token-request|attester|acsegateway|gsa\.apple|setup\.icloud|idms|token|auth/i;
for (const s of ['dataTaskWithRequest:completionHandler:', 'dataTaskWithRequest:', 'uploadTaskWithRequest:fromData:completionHandler:', 'uploadTaskWithRequest:fromData:']) {
    try {
        const m = class_getInstanceMethod(cls, sel(s)); if (m.isNull()) continue;
        Interceptor.attach(method_getImplementation(m), { onEnter(args) {
            try {
                const req = args[2]; if (!req || req.isNull()) return;
                const url = desc(msg(req, 'URL'), 2000);
                if (!url || !URLRE.test(url)) return;
                const out = 'URL=' + url + '\nMETHOD=' + desc(msg(req, 'HTTPMethod'), 100) + '\nHEADERS=' + desc(msg(req, 'allHTTPHeaderFields'), 30000) + '\n';
                emitStr('NSURLSESSION.' + s, out);
                const bd = nsdataBytes(msg(req, 'HTTPBody'));
                if (bd) send({ ev: 'body', tag: 'reqbody ' + url.slice(0, 80), len: bd.len, url: url }, bd.buf);
            } catch (e) { send('ERR ' + e); }
        }});
        console.log('hooked ' + s);
    } catch (e) { console.log('fail ' + s + ' ' + e); }
}
console.log('akid hooks armed');
