const found = new Set();
const ranges = Process.enumerateRanges('r--');
let cnt = 0;
for (const r of ranges) {
    if (r.size > 64*1024*1024) continue;
    const hex = s => Array.from(s).map(c => c.charCodeAt(0).toString(16).padStart(2,'0')).join(' ');
    for (const pat0 of ['ANISETTE', 'BAA', 'fetchAuthTokens']) { const pat = hex(pat0);
        let hits; try { hits = Memory.scanSync(r.base, r.size, pat); } catch (e) { continue; }
        for (const h of hits) {
            cnt++;
            try {
                let start = h.address;
                for (let i = 0; i < 100; i++) { if (start.sub(1).readU8() === 0) break; start = start.sub(1); }
                const s = start.readCString(140);
                if (s) found.add(pat0 + ' :: ' + s.replace(/[^\x20-\x7e]/g, '.'));
            } catch (e) {}
        }
    }
}
console.log('hits ' + cnt + ' strings: ' + found.size);
for (const s of Array.from(found).sort().slice(0, 80)) console.log('   ' + s);
