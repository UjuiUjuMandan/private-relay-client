#!/usr/bin/env python3
"""mintcap.py — drive mintcap.js against networkserviceproxy and log JSON lines.

Captures (per mint cycle, no user traffic needed — works with policyblock):
  req  : fetchAuthTokens body hex (keyID f2 + EMs f3, per issuer)
  rng32: 32-byte SecRandom/arc4random outputs (msg candidates)
  sig  : 256-byte activation sigs + expiry timestamp
"""
import frida, time, subprocess, json, binascii, sys, os

LOG = os.environ.get('MINTCAP_LOG', '/tmp/mintcap.log')
out = open(LOG, 'a', buffering=1)

def on_msg(m, d):
    p = m.get('payload')
    if isinstance(p, dict):
        if d:
            p['hex'] = binascii.hexlify(bytes(d)).decode()
        out.write(json.dumps(p) + '\n')
    elif m.get('type') == 'error':
        out.write('JSERR ' + str(m.get('description')) + '\n')
    elif isinstance(p, str):
        out.write(p + '\n')

def wait_pid(timeout=60):
    for _ in range(timeout):
        r = subprocess.run(['pgrep', '-x', 'networkserviceproxy'],
                           capture_output=True, text=True).stdout.split()
        if r:
            return int(r[0])
        time.sleep(1)
    return None

pid = wait_pid()
if not pid:
    sys.exit('no networkserviceproxy running')
out.write(json.dumps({'ev': 'attached', 'pid': pid}) + '\n')
s = frida.attach(pid)
sc = s.create_script(open(os.path.join(os.path.dirname(__file__), 'mintcap.js')).read())
sc.on('message', on_msg)
sc.load()
while True:
    time.sleep(0.5)
    r = subprocess.run(['pgrep', '-x', 'networkserviceproxy'],
                       capture_output=True, text=True).stdout.split()
    if not r or int(r[0]) != pid:
        out.write(json.dumps({'ev': 'nsp-gone'}) + '\n')
        pid = wait_pid()
        if not pid:
            sys.exit('nsp gone for good')
        out.write(json.dumps({'ev': 'reattached', 'pid': pid}) + '\n')
        try:
            s.detach()
        except Exception:
            pass
        s = frida.attach(pid)
        sc = s.create_script(open(os.path.join(os.path.dirname(__file__), 'mintcap.js')).read())
        sc.on('message', on_msg)
        sc.load()
