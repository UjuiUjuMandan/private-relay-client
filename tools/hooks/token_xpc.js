function G(n){return Module.getGlobalExportByName(n)}
const xpc_data_create = G('xpc_data_create');
Interceptor.attach(xpc_data_create, { onEnter(a) {
  try {
    const len = a[1].toInt32();
    if (len < 300 || len > 420) return;
    const bytes = a[0].readByteArray(len);
    send({ where: 'xpc_data_create', len: len, bt: Thread.backtrace(this.context, Backtracer.FUZZY).slice(0,6).map(x => x.sub(Process.getModuleByName('networkserviceproxy').base).toString()) }, bytes);
  } catch(e) {}
}});
// also array appends of data
const xpc_array_append_value = G('xpc_array_append_value');
Interceptor.attach(xpc_array_append_value, { onEnter(a) {
  try {
    const v = a[2];
    const xpc_data_get_length = new NativeFunction(G('xpc_data_get_length'), 'uint64', ['pointer']);
    const l = +xpc_data_get_length(v);
    if (l < 300 || l > 420) return;
    const xpc_data_get_bytes_ptr = new NativeFunction(G('xpc_data_get_bytes_ptr'), 'pointer', ['pointer']);
    const p = xpc_data_get_bytes_ptr(v);
    send({ where: 'xpc_array_append', len: l }, p.readByteArray(l));
  } catch(e) {}
}});
console.log('xpchook2 armed');
