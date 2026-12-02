const m = Process.getModuleByName('Network');
function sym(n){ for (const s of m.enumerateSymbols()) if (s.name === n) return s.address; return null; }
function xstr(p, len){ try { return p.readUtf8String(len); } catch(e){ return null; } }
const pe = sym('lsqpack_enc_push_entry');
if (pe) {
    Interceptor.attach(pe, {
        onEnter(args) {
            try {
                const hdr = args[1];
                if (hdr.isNull()) return;
                const nameP = hdr.readPointer(), valP = hdr.add(8).readPointer();
                const nameL = hdr.add(16).readU32(), valL = hdr.add(20).readU32();
                if (nameL > 200 || valL > 4000 || nameL === 0) return;
                const n = xstr(nameP, nameL), v = xstr(valP, Math.min(valL, 400));
                console.log(`[push] ${n}: ${v}`);
            } catch (e) { console.log('pe err', e.message); }
        }
    });
    console.log('hooked push_entry');
} else console.log('push_entry missing');
const hd = sym('lsqpack_huff_decode');
if (hd) {
    let c = 0;
    Interceptor.attach(hd, {
        onEnter(args) {
            if (c++ > 60) return;
            try {
                const len = Number(args[4]);
                if (len > 0 && len < 3000) console.log('[huff-dec]', args[3].readUtf8String(Math.min(len, 300)));
            } catch (e) {}
        }
    });
    console.log('hooked huff_decode');
}
console.log('lsq ready');
