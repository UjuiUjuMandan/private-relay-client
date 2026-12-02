function G(n){return Module.getGlobalExportByName(n)}
const objc_msgSend = new NativeFunction(G('objc_msgSend'), 'pointer', ['pointer', 'pointer', 'pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const CFStringGetLength = new NativeFunction(G('CFStringGetLength'), 'long', ['pointer']);
const CFStringGetCString = new NativeFunction(G('CFStringGetCString'), 'int', ['pointer', 'pointer', 'long', 'int']);
const descSel = sel_registerName(Memory.allocUtf8String('description'));

function cfstr(p, max) {
    try {
        const len = CFStringGetLength(p); if (len <= 0) return null;
        const n = Math.min(len + 8, max || 30000);
        const b = Memory.alloc(n + 16);
        if (!CFStringGetCString(p, b, n, 0x08000100)) return null;
        return b.readUtf8String();
    } catch (e) { return null; }
}
function desc(p, max) {
    if (!p || p.isNull || p.isNull()) return '(null)';
    try { const s = objc_msgSend(p, descSel); return cfstr(s, max) || '(nodesc)'; } catch (e) { return '(err ' + e + ')'; }
}
function hookAddr(addr, label, fn) {
    try { Interceptor.attach(ptr(addr), fn); console.log('hooked ' + label); }
    catch (e) { console.log('fail ' + label + ' ' + e); }
}
const seen = {};
function emit(tag, txt) {
    if (!txt || txt.length < 4) return;
    const key = tag + txt.slice(0, 200);
    if (seen[key]) return; seen[key] = 1;
    send('\n##### ' + tag + '\n' + txt.slice(0, 30000) + '\n');
}

// 1. setCustomAttester:headers:  (x2=attester NSURL, x3=headers NSDictionary)
hookAddr(0x1cdb61488, 'setCustomAttester:headers:', { onEnter(args) {
    emit('FETCHER.setCustomAttester', 'url=' + desc(args[2]) + '\nheaders=' + desc(args[3], 40000));
}});
// 2. NSPPrivateAccessTokenRequest initWithChallenge:tokenKey:tokenKeyID:originNameKey:selectedOrigin:blindedMessage:
hookAddr(0x1cdb5f40c, 'TokenRequest.init', { onEnter(args) {
    let out = '';
    for (let i = 2; i <= 7; i++) out += 'arg' + i + '=' + desc(args[i], 8000) + '\n';
    emit('TOKENREQUEST.init', out);
}});
// 3. handleTokenResponse:withQueue:completionHandler: (x2 = response)
hookAddr(0x1cdb64498, 'handleTokenResponse', { onEnter(args) {
    emit('FETCHER.handleTokenResponse', desc(args[2], 20000));
}});
// 4. fetchPrivateAccessTokenWithFetcher:allowRetry:completionHandler:
hookAddr(0x1cdb55b2c, 'ServerClient.fetchPAT', { onEnter(args) {
    emit('SERVERCLIENT.fetchPAT', 'fetcher=' + desc(args[2], 6000));
}});
// 5. TokenActivationQuery setters — baaParameters / authInfo / tokenInfo / auxiliaryAuthArrays
hookAddr(0x1cdb3e640, 'Query.setBaaParameters', { onEnter(args) { emit('QUERY.setBaaParameters', desc(args[2], 20000)); }});
hookAddr(0x1cdb3e708, 'Query.setAuthInfo', { onEnter(args) { emit('QUERY.setAuthInfo', desc(args[2], 20000)); }});
hookAddr(0x1cdb3e6a4, 'Query.setTokenInfo', { onEnter(args) { emit('QUERY.setTokenInfo', desc(args[2], 20000)); }});
hookAddr(0x1cdb3e76c, 'Query.setAuxiliaryAuthArrays', { onEnter(args) { emit('QUERY.setAuxAuth', desc(args[2], 20000)); }});
// 6. AuthenticationInfo setAccessTokenURL / addAccessTokenTypes
hookAddr(0x1cdb44c68, 'AuthInfo.setAccessTokenURL', { onEnter(args) { emit('AUTHINFO.setAccessTokenURL', desc(args[2], 2000)); }});
console.log('PAT hooks armed');
