// nspcap.js — per-process capture of NSP's own DNS + dials, via frida
// Interceptor (no interpose recursion: the engine wraps the real symbols).
// Filters: real names only, deduped. Prints host, dest ip:port.
function g(n) { try { return Module.findGlobalExportByName(n); } catch (e) { return null; } }
const seen = {};
function dedup(key) {
    if (seen[key]) return false;
    seen[key] = 1;
    if (Object.keys(seen).length > 400) { for (const k in seen) { delete seen[k]; break; } }
    return true;
}
const real_gai = g('getaddrinfo');
const real_connect = g('connect');
const real_sendto = g('sendto');
function saHost(sa) {
    try {
        const fam = sa.readU16(); // little-endian sa_family low byte
        if ((fam & 0xff) === 2) { // AF_INET
            const port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
            const ip = [0,1,2,3].map(i => sa.add(4 + i).readU8()).join('.');
            return ip + ':' + port;
        }
        if ((fam & 0xff) === 30) { // AF_INET6
            const port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
            const b = sa.add(8).readByteArray(16);
            const a = new Uint8Array(b);
            let parts = [];
            for (let i = 0; i < 16; i += 2) parts.push(((a[i] << 8) | a[i+1]).toString(16));
            return parts.join(':') + ':' + port;
        }
        return 'fam' + (fam & 0xff);
    } catch (e) { return 'err'; }
}
if (real_gai) {
    Interceptor.attach(real_gai, {
        onEnter(a) {
            const node = a[0].isNull() ? null : a[0].readCString();
            if (!node || node === '127.0.0.1' || node === 'localhost' || node === '0.0.0.0') return;
            const svc = a[1].isNull() ? '*' : a[1].readCString();
            const key = 'DNS ' + node + ':' + svc;
            if (dedup(key)) send('[' + key + ']');
        }
    });
    send('[nspcap] getaddrinfo armed');
} else send('[nspcap] no getaddrinfo');
if (real_connect) {
    Interceptor.attach(real_connect, {
        onEnter(a) {
            const h = saHost(a[1]);
            if (h === 'err') return;
            if (h.startsWith('127.') || h.startsWith('0.0.') || h.startsWith('::1')) return;
            const key = 'CONN ' + h;
            if (dedup(key)) send('[' + key + ']');
        }
    });
    send('[nspcap] connect armed');
} else send('[nspcap] no connect');
if (real_sendto) {
    Interceptor.attach(real_sendto, {
        onEnter(a) {
            if (a[4].isNull()) return;
            const h = saHost(a[4]);
            if (h === 'err') return;
            if (h.startsWith('127.') || h.startsWith('0.0.')) return;
            const key = 'SENDTO ' + h;
            if (dedup(key)) send('[' + key + ']');
        }
    });
    send('[nspcap] sendto armed');
} else send('[nspcap] no sendto');
