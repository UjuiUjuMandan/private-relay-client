#!/usr/bin/env python3
"""h3cap.py — attach frida to the live networkserviceproxy and log
h3cap.js output. To catch session-establishment headers, attach first
(hooks take ~3 s), then force the tunnel to re-dial (e.g. drop the
Apple ingress UDP on the router for ~10 s, then remove the drop).
"""
import sys
import time

import frida

OUT = '/tmp/h3cap.log'
JS = sys.argv[2] if len(sys.argv) > 2 else '/Users/v/git/private-relay-client/tools/hooks/h3cap.js'
DURATION = int(sys.argv[1]) if len(sys.argv) > 1 else 45

out = open(OUT, 'a', buffering=1)


def main():
    session = None
    for _ in range(40):
        try:
            session = frida.attach('networkserviceproxy')
            break
        except Exception:
            time.sleep(0.25)
    if session is None:
        sys.exit('could not attach to networkserviceproxy')

    src = open(JS).read()
    script = session.create_script(src)

    def on_msg(m, data):
        if m.get('type') == 'send':
            out.write(str(m.get('payload')) + '\n')
        elif m.get('type') == 'error':
            out.write('JSERR ' + str(m.get('description')) + '\n')

    script.on('message', on_msg)
    script.load()
    print('armed on live NSP, capturing %ds -> %s' % (DURATION, OUT), flush=True)
    time.sleep(DURATION)
    try:
        script.unload()
        session.detach()
    except Exception:
        pass
    print('done', flush=True)


main()
