import frida, time, sys
s=frida.attach(int(sys.argv[1])); sc=s.create_script(open('/tmp/anidata2.js').read())
sc.on('message', lambda m,d: print(m.get('payload') or str(m.get('description','?'))))
sc.load(); time.sleep(10)
