const m = Process.getModuleByName('NetworkServiceProxy');
const syms = m.enumerateSymbols();
const classes = {};
for (const s of syms) {
    const mm = s.name.match(/^[-+]\[(\w+) (.+)\]$/);
    if (!mm) continue;
    const cls = mm[1], sel = mm[2];
    if (!/Token|Fetch|Blind|Activate|ServerClient|Auth|Redeem|Subscribe|JWT/i.test(cls + ' ' + sel)) continue;
    (classes[cls] = classes[cls] || []).push(s.name[0] + '[' + cls + ' ' + sel + ']  @' + s.address);
}
for (const c in classes) {
    console.log('### ' + c + ' (' + classes[c].length + ')');
    for (const x of classes[c].slice(0, 80)) console.log('   ' + x.slice(0, 140));
}
