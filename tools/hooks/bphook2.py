import lldb, struct, os

fh2 = None
f3 = None
PID = str(os.getpid())  # lldb host pid, not target — replaced below

def log2(msg):
    global fh2
    if fh2 is None: fh2 = open('/tmp/h2dump.log','a')
    fh2.write(msg+'\n'); fh2.flush()

def log3(msg):
    global f3
    if f3 is None: f3 = open('/tmp/h3dump.log','a')
    f3.write(msg+'\n'); f3.flush()

def read_mem(process, addr, size):
    err = lldb.SBError()
    data = process.ReadMemory(addr, size, err)
    if err.Fail(): return None
    return data

def reg(frame, name):
    v = frame.FindRegister(name).GetValue()
    return int(v, 16)

def tpid(frame):
    return str(frame.GetThread().GetProcess().GetProcessID())

def decode_nva(proc, nva, nvlen):
    raw = read_mem(proc, nva, nvlen*40)
    if raw is None: return None
    out = []
    connect = False
    for i in range(nvlen):
        b = raw[i*40:(i+1)*40]
        nptr = struct.unpack('<Q', b[0:8])[0]
        vptr = struct.unpack('<Q', b[8:16])[0]
        nlen = struct.unpack('<Q', b[16:24])[0]
        vlen = struct.unpack('<Q', b[24:32])[0]
        n = read_mem(proc, nptr, min(nlen, 200))
        v = read_mem(proc, vptr, min(vlen, 4000))
        n = n.decode('utf8','replace') if n else '?'
        v = v.decode('utf8','replace') if v else '?'
        if n == ':method' and v == 'CONNECT': connect = True
        out.append(f"  {n}: {v}")
    return (out, connect)

def dumpNVA(frame, bp_loc, internal_dict):
    # nghttp2_submit_request(session=x0, pri=x1, nva=x2, nvlen=x3)
    try:
        proc = frame.GetThread().GetProcess()
        nva = reg(frame,'x2'); nvlen = reg(frame,'x3')
        if nvlen == 0 or nvlen > 64: return False
        r = decode_nva(proc, nva, nvlen)
        if r and r[1]:
            log2(f"\n=== pid{tpid(frame)} submit_request nvlen={nvlen}\n" + "\n".join(r[0]))
    except Exception as e:
        log2('ERR '+str(e))
    return False

def dumpNVA4(frame, bp_loc, internal_dict):
    # nghttp2_submit_headers(session=x0, flags=x1, sid=x2, nva=x3, nvlen=x4)
    # nghttp2_hd_deflate_hd(z=x0, buf=x1, len=x2, nva=x3, nvlen=x4)
    try:
        proc = frame.GetThread().GetProcess()
        nva = reg(frame,'x3'); nvlen = reg(frame,'x4')
        if nvlen == 0 or nvlen > 64: return False
        r = decode_nva(proc, nva, nvlen)
        if r:
            log2(f"\n=== pid{tpid(frame)} submit/deflate nvlen={nvlen} pc={hex(reg(frame,'pc'))}\n" + "\n".join(r[0]))
    except Exception as e:
        log2('ERR4 '+str(e))
    return False

def dumpNVA2(frame, bp_loc, internal_dict):
    # nghttp2_nv_array_copy(nva_out=x0, nva_src=x1, nvlen=x2, mem=x3)
    try:
        proc = frame.GetThread().GetProcess()
        nva = reg(frame,'x1'); nvlen = reg(frame,'x2')
        if nvlen == 0 or nvlen > 64: return False
        r = decode_nva(proc, nva, nvlen)
        if r:
            log2(f"\n=== pid{tpid(frame)} nv_array_copy nvlen={nvlen}\n" + "\n".join(r[0]))
    except Exception as e:
        log2('ERR2 '+str(e))
    return False

def dumpBT(frame, bp_loc, internal_dict):
    # only log when interesting: make_and_submit_headers frame, or masque in bt
    try:
        proc = frame.GetThread().GetProcess()
        t = frame.GetThread()
        names = []
        for i, f in enumerate(t):
            if i > 6: break
            names.append(f.GetFunctionName() or '?')
        bt = " <- ".join(n for n in names if n)
        if 'make_and_submit_headers' not in bt and 'masque' not in bt.lower():
            return False
        out = f"### pid{tpid(frame)} hit: {bt}\n"
        for ri in ('x0','x1','x2','x3'):
            a = reg(frame, ri)
            if a > 0x1000:
                raw = read_mem(proc, a, 96)
                if raw: out += f"  {ri}={hex(a)}: {raw.hex()}\n"
        log2(out)
    except Exception as e:
        log2('BT ERR '+str(e))
    return False

def dumpSF(frame, bp_loc, internal_dict):
    try:
        proc = frame.GetThread().GetProcess()
        addr = reg(frame,'x0')
        raw = read_mem(proc, addr, 384)
        if raw:
            log3(f'### pid{tpid(frame)} send_fields\n'+raw.hex())
        # [relayd-debug] also dump x1/x2 — the QPACK-encoded field block +
        # stream id, so the full field VALUES can be decoded offline
        x1 = reg(frame, 'x1'); x2 = reg(frame, 'x2')
        r1 = read_mem(proc, x1, 256); r2 = read_mem(proc, x2, 256)
        if r1: log3(f'### pid{tpid(frame)} SF.x1\n'+r1.hex())
        if r2: log3(f'### pid{tpid(frame)} SF.x2\n'+r2.hex())
    except Exception as e:
        log3('ERR '+str(e))
    return False

def dumpENC(frame, bp_loc, internal_dict):
    try:
        proc = frame.GetThread().GetProcess()
        ptr = reg(frame,'x3'); ln = reg(frame,'x4')
        if ln <= 2 or ln > 4000: return False
        raw = read_mem(proc, ptr, ln)
        if raw:
            log3(f'[enc_str pid{tpid(frame)}] '+raw.decode('utf8','replace'))
    except Exception as e:
        log3('ENC ERR '+str(e))
    return False
