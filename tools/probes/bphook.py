import lldb, struct

fh2 = None
f3 = None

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

def dumpNVA(frame, bp_loc, internal_dict):
    try:
        proc = frame.GetThread().GetProcess()
        nva = reg(frame,'x2'); nvlen = reg(frame,'x3')
        if nvlen == 0 or nvlen > 64: return False
        raw = read_mem(proc, nva, nvlen*40)
        if raw is None: return False
        out = f"\n=== h2 submit nvlen={nvlen}\n"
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
            out += f"  {n}: {v}\n"
        if connect:
            log2(out)
    except Exception as e:
        log2('ERR '+str(e))
    return False

def dumpSF(frame, bp_loc, internal_dict):
    try:
        proc = frame.GetThread().GetProcess()
        addr = reg(frame,'x0')
        raw = read_mem(proc, addr, 384)
        if raw:
            log3('### send_fields\n'+raw.hex())
    except Exception as e:
        log3('ERR '+str(e))
    return False

def dumpHUFF(frame, bp_loc, internal_dict):
    try:
        proc = frame.GetThread().GetProcess()
        ptr = reg(frame,'x3'); ln = reg(frame,'x4')
        if ln <= 3 or ln > 2000: return False
        raw = read_mem(proc, ptr, ln)
        if raw:
            log3('[huffdec] '+raw.decode('utf8','replace'))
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
            log3('[enc_str] '+raw.decode('utf8','replace'))
    except Exception as e:
        log3('ENC ERR '+str(e))
    return False

def dumpADD(frame, bp_loc, internal_dict):
    try:
        proc = frame.GetThread().GetProcess()
        # scan args x0..x2 for C-strings
        for ri in ('x0','x1','x2'):
            p = reg(frame,ri)
            if p < 0x1000: continue
            raw = read_mem(proc, p, 80)
            if raw:
                pr = raw.decode('utf8','replace')
                pr = ''.join(ch if 32<=ord(ch)<127 else '.' for ch in pr)
                if any(c.isalpha() for c in pr[:40]):
                    log3(f'[adder {ri}] {pr[:78]}')
    except Exception as e:
        pass
    return False
