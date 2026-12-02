import frida, time

NSP = 64335
out = open('/tmp/patcap.log', 'a', buffering=1)

def on_msg(m, data):
    p = m.get('payload')
    if isinstance(p, str):
        out.write(p + '\n')
    elif m.get('type') == 'error':
        out.write('JSERR ' + str(m.get('description')) + '\n')

s = frida.attach(NSP)
sc = s.create_script(open('/tmp/pat.js').read())
sc.on('message', on_msg)
sc.load()
print('armed', flush=True)
deadline = time.time() + 1800
while time.time() < deadline:
    time.sleep(5)
