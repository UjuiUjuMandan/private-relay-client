import frida, time, subprocess, json
out = open('/tmp/xpchook2.log', 'w', buffering=1)
import binascii
def on_msg(m, d):
    p = m.get('payload')
    if isinstance(p, dict):
        if d: p['hex'] = binascii.hexlify(bytes(d)).decode()
        out.write(json.dumps(p) + '\n')
    elif m.get('type') == 'error':
        out.write('JSERR ' + str(m.get('description')) + '\n')
    elif isinstance(p, str):
        out.write(p + '\n')
r = subprocess.run(['pgrep','-x','networkserviceproxy'], capture_output=True, text=True).stdout.split()
pid = int(r[0])
out.write('attached %d\n' % pid)
s = frida.attach(pid)
sc = s.create_script(open('/tmp/xpchook2.js').read())
sc.on('message', on_msg)
sc.load()
deadline = time.time() + 600
while time.time() < deadline: time.sleep(5)
