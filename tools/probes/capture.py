import frida, sys, time
pid = int(sys.argv[1]) if len(sys.argv) > 1 else 686
secs = float(sys.argv[2]) if len(sys.argv) > 2 else 90
session = frida.attach(pid)
js = open("/Users/v/git/private-relay-client/tools/probes/capture.js").read()
script = session.create_script(js)
def on_msg(m, data):
    if m["type"] == "send": print(m["payload"], flush=True)
    elif m["type"] == "error": print("ERR:", m.get("description", m), flush=True)
script.on("message", on_msg)
script.load()
print(f"attached pid={pid}, capturing {secs}s", flush=True)
time.sleep(secs)
session.detach()
