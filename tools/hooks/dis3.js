function G(n){return Module.getGlobalExportByName(n)}
const objc_getMetaClass = new NativeFunction(G('objc_getMetaClass'), 'pointer', ['pointer']);
const class_getClassMethod = new NativeFunction(G('class_getClassMethod'), 'pointer', ['pointer', 'pointer']);
const method_getImplementation = new NativeFunction(G('method_getImplementation'), 'pointer', ['pointer']);
const sel_registerName = new NativeFunction(G('sel_registerName'), 'pointer', ['pointer']);
const sel = n => sel_registerName(Memory.allocUtf8String(n));
const targets = [['NSPAnisette','sendRequestForTokens:tokenFetchURLSession:tokenActivationQuery:completionHandler:'],
                 ['NSPBAA_Anisette','sendRequestForTokens:tokenFetchURLSession:tokenActivationQuery:completionHandler:']];
for (const [cn, sn] of targets) {
  const cls = objc_getMetaClass(Memory.allocUtf8String(cn));
  const imp = method_getImplementation(class_getClassMethod(cls, sel(sn)));
  let pc = imp; const lines = [];
  for (let i = 0; i < 140; i++) {
    try { const ins = Instruction.parse(pc); let s = ins.toString();
      const m = ins.mnemonic;
      if (m === 'bl' || m === 'b') { const t = ins.operands[0]; try { const sym = DebugSymbol.fromAddress(t.value); if (sym && sym.name) s += '   ; ' + sym.name.slice(0, 90); } catch (e) {} }
      if (/ldr/.test(m) && /\[x\d+, #0x[0-9a-f]+\]/.test(s)) { /* try selref */ }
      lines.push(s); pc = ins.next; } catch (e) { lines.push('..end'); break; }
    if (/ret$/.test(lines[lines.length-1].split('\n')[0]) && i > 20) break;
  }
  send('### ' + cn + ' ' + sn + ' @' + imp + '\n' + lines.join('\n'));
}
