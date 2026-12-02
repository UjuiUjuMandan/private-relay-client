import frida, time, sys

NSP = 813
out = open('/tmp/nsp_h2hits.log', 'a', buffering=1)

def on_msg(m, data):
    p = m.get('payload')
    if p: out.write(p + '\n')

s = frida.attach(NSP)
sc = s.create_script(open('/tmp/nsph2.js').read())
sc.on('message', on_msg)
sc.load()
print('armed on NSP', NSP, flush=True)
deadline = time.time() + 1500
while time.time() < deadline:
    time.sleep(5)
s.detach()
print('window over', flush=True)
