import frida, time, binascii

NSP = 64335
out = open('/tmp/cfcap.log', 'a', buffering=1)

def on_msg(m, data):
    p = m.get('payload')
    if isinstance(p, str):
        out.write(p + '\n')
    elif isinstance(p, dict) and p.get('ev') == 'body' and data:
        out.write(f"\n##### DATA[{p['tag']}] len={p['len']}\n")
        out.write('HEX:' + binascii.hexlify(bytes(data)).decode() + '\n')
        txt = bytes(data).decode('utf8', 'replace')
        out.write('ASCII:' + ''.join(c if 32 <= ord(c) < 127 else '.' for c in txt) + '\n')

s = frida.attach(NSP)
sc = s.create_script(open('/tmp/cfhook.js').read())
sc.on('message', on_msg)
sc.load()
print('armed', flush=True)
deadline = time.time() + 1800
while time.time() < deadline:
    time.sleep(5)
