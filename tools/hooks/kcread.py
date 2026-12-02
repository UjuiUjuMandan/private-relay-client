import frida, time, binascii, sys
s=frida.attach(int(sys.argv[1])); out=open('/tmp/kcread.log','wb')
def on_msg(m, data):
    p=m.get('payload')
    if isinstance(p,str): print(p); out.write((p+'\n').encode())
    elif isinstance(p,dict) and data:
        open('/tmp/ucrt_combined.der','wb').write(bytes(data)); print('saved /tmp/ucrt_combined.der', len(data))
    elif m.get('type')=='error': print('JSERR', m.get('description'))
sc=s.create_script(open('/tmp/kcread.js').read()); sc.on('message', on_msg); sc.load(); time.sleep(6)
