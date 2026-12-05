// h2tls.js — dump plaintext at the BoringSSL boundary (libssl.48.dylib):
//   SSL_write(ssl, buf, num)  -> outgoing h2 frames (preface, SETTINGS, HEADERS)
//   SSL_read(ssl, buf, num)   -> incoming frames (onLeave, actual length)
function g(n) { try { return Module.findGlobalExportByName(n); } catch (e) { return null; } }
let sslw = g('SSL_write'), sslr = g('SSL_read');
if (!sslw || !sslr) {
    for (const m of Process.enumerateModules()) {
        if (!/libssl/.test(m.name)) continue;
        for (const s of m.enumerateSymbols()) {
            if (!sslw && s.name === 'SSL_write') sslw = s.address;
            if (!sslr && s.name === 'SSL_read') sslr = s.address;
        }
    }
}
function dump(tag, p, n) {
    try {
        if (n <= 0 || n > 16384) n = Math.max(0, Math.min(n, 16384));
        const b = new Uint8Array(p.readByteArray(Math.min(n, 1600)));
        let s = '', hexs = '';
        for (let i = 0; i < b.length; i++) {
            const c = b[i];
            if (c >= 0x20 && c <= 0x7e) s += String.fromCharCode(c); else s += '.';
            hexs += ('0' + c.toString(16)).slice(-2);
        }
        send('[' + tag + ' ' + b.length + 'B] ' + s);
        send('[' + tag + '-hex] ' + hexs.substring(0, 3200));
    } catch (e) {}
}
if (sslw) {
    Interceptor.attach(sslw, {
        onEnter(a) { this.p = a[1]; this.n = a[2].toInt32(); },
        onLeave(r) { try { dump('SSLwrite', this.p, this.n); } catch (e) {} }
    });
    send('[h2tls] hooked SSL_write');
} else send('[h2tls] SSL_write not found');
if (sslr) {
    Interceptor.attach(sslr, {
        onEnter(a) { this.p = a[1]; },
        onLeave(r) {
            try { const n = r.toInt32(); if (n > 0) dump('SSLread', this.p, n); } catch (e) {}
        }
    });
    send('[h2tls] hooked SSL_read');
} else send('[h2tls] SSL_read not found');
