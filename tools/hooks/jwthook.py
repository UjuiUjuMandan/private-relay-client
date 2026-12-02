import lldb, struct

fh = None

def log(msg):
    global fh
    if fh is None: fh = open('/tmp/jwtcap.log','a')
    fh.write(msg+'\n'); fh.flush()

def read_mem(process, addr, size):
    err = lldb.SBError()
    data = process.ReadMemory(addr, size, err)
    if err.Fail(): return None
    return data

def reg(frame, name):
    v = frame.FindRegister(name).GetValue()
    return int(v, 16)

def dumpSSLW(frame, bp_loc, internal_dict):
    # SSL_write(ssl=x0, buf=x1, num=x2) — capture request plaintext
    try:
        proc = frame.GetThread().GetProcess()
        buf = reg(frame,'x1'); ln = reg(frame,'x2')
        if ln <= 0 or ln > 200000: return False
        raw = read_mem(proc, buf, min(ln, 16000))
        if raw is None: return False
        if b'fetchAuthTokens' in raw or b'X-Mask' in raw or b'acsegateway' in raw or b'mask-api' in raw:
            log(f"\n########## SSL_write pid={proc.GetProcessID()} len={ln}\n"
                + raw.decode('utf8','replace'))
    except Exception as e:
        log('W ERR '+str(e))
    return False

def dumpNVA(frame, bp_loc, internal_dict):
    # nghttp2_nv_array_copy(out=x0, nva=x1, nvlen=x2, mem=x3) — filtered to mask headers
    try:
        proc = frame.GetThread().GetProcess()
        nva = reg(frame,'x1'); nvlen = reg(frame,'x2')
        if nvlen == 0 or nvlen > 80: return False
        raw = read_mem(proc, nva, nvlen*40)
        if raw is None: return False
        rows = []
        hit = False
        for i in range(nvlen):
            b = raw[i*40:(i+1)*40]
            nptr = struct.unpack('<Q', b[0:8])[0]
            vptr = struct.unpack('<Q', b[8:16])[0]
            nlen = struct.unpack('<Q', b[16:24])[0]
            vlen = struct.unpack('<Q', b[24:32])[0]
            if nlen > 200 or vlen > 60000: return False
            n = read_mem(proc, nptr, min(nlen, 200))
            v = read_mem(proc, vptr, min(vlen, 60000))
            n = n.decode('utf8','replace') if n else '?'
            v = v.decode('utf8','replace') if v else '?'
            low = (n+v).lower()
            if 'mask' in low or 'subscription' in low or 'baa' in low or 'acsegateway' in low:
                hit = True
            rows.append(f"  {n}: {v[:8000]}")
        if hit:
            log(f"\n=== NVA pid={proc.GetProcessID()} nvlen={nvlen}\n" + "\n".join(rows))
    except Exception as e:
        log('NVA ERR '+str(e))
    return False

def dumpBODY(frame, bp_loc, internal_dict):
    # CFURLRequestSetHTTPRequestBody(req=x0, body=x1): check URL first, dump body if token fetch
    try:
        proc = frame.GetThread().GetProcess()
        opts = lldb.SBExpressionOptions()
        opts.SetLanguage(lldb.eLanguageTypeObjC)
        opts.SetTryAllThreads(False)
        opts.SetTimeoutInMicroseconds(2000000)
        req = reg(frame,'x0'); body = reg(frame,'x1')
        if req < 0x1000 or body < 0x1000: return False
        vurl = proc.EvaluateExpression(f"[(NSString*)[(NSURLRequest*){req:#x} URL] absoluteString]", opts)
        url = vurl.GetSummary() if vurl and vurl.GetSummary() else (vurl.GetValue() if vurl else None)
        if not url or ('fetchAuthTokens' not in url and 'token-request' not in url and 'acsegateway' not in url):
            return False
        log(f"\n##### TOKENREQ url={url}")
        vlen = proc.EvaluateExpression(f"[(NSUInteger)[(NSData*){body:#x} length]]", opts)
        ln = int(vlen.GetValue() or 0, 0) if vlen.GetValue() else 0
        log(f"bodylen={ln}")
        if 100 < ln < 200000:
            vptr = proc.EvaluateExpression(f"[(const unsigned char*)[(NSData*){body:#x} bytes]]", opts)
            pv = vptr.GetValue()
            if pv:
                ptr = int(pv, 0)
                raw = read_mem(proc, ptr, min(ln, 120000))
                if raw:
                    log("BODYHEX:" + raw.hex())
                    log("BODYASCII:" + ''.join(chr(c) if 32<=c<127 else '.' for c in raw[:12000]))
    except Exception as e:
        log('B ERR '+str(e))
    return False

def dumpOBJCBODY(frame, bp_loc, internal_dict):
    # -[NSMutableURLRequest setHTTPBody:] body=x2 — use ObjC evaluator for length/bytes
    try:
        proc = frame.GetThread().GetProcess()
        data = reg(frame,'x2')
        if data < 0x1000: return False
        opts = lldb.SBExpressionOptions()
        opts.SetLanguage(lldb.eLanguageTypeObjC)
        opts.SetTryAllThreads(False)
        opts.SetTimeoutInMicroseconds(2000000)
        vlen = proc.EvaluateExpression(f"[(NSUInteger)[(NSData*){data:#x} length]]", opts)
        ln = int(vlen.GetValue() or 0, 0) if vlen.GetValue() else 0
        if not (100 < ln < 100000): return False
        vptr = proc.EvaluateExpression(f"[(const unsigned char*)[(NSData*){data:#x} bytes]]", opts)
        pv = vptr.GetValue()
        if not pv: return False
        ptr = int(pv, 0)
        body = read_mem(proc, ptr, min(ln, 60000))
        if body:
            log(f"\n##### OBJCBODY2 len={ln}\nBODYHEX:" + body.hex())
            log("BODYASCII:" + ''.join(chr(c) if 32<=c<127 else '.' for c in body[:8000]))
    except Exception as e:
        log('O2 ERR '+str(e))
    return False

def dumpNVA3(frame, bp_loc, internal_dict):
    # generic: for lsqpack_enc_enc_str(enc=x0?, str=x3, len=x4) and SSL_write(ssl=x0,buf=x1,len=x2)
    try:
        proc = frame.GetThread().GetProcess()
        name = frame.GetFunctionName() or ''
        cands = [('x1','x2'), ('x3','x4'), ('x2','x3')]
        for pi, li in cands:
            try:
                ln = reg(frame, li)
            except Exception:
                continue
            if ln <= 8 or ln > 100000: continue
            ptr = reg(frame, pi)
            if ptr < 0x1000: continue
            raw = read_mem(proc, ptr, min(ln, 60000))
            if not raw: continue
            txt = raw.decode('utf8','replace')
            if ('fetchAuthTokens' in txt or 'X-Mask' in txt or 'subscription' in txt.lower()
                    or 'token-request' in txt or 'acsegateway' in txt):
                log(f"\n##### [{name[:70]}] x{pi[1]} len={ln}\n" + txt[:20000])
            break
    except Exception as e:
        log('G ERR '+str(e))
    return False
