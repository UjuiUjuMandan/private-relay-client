import ctypes, ctypes.util, sys

class CV(ctypes.Structure):
    _fields_=[("typ",ctypes.c_uint32),("ts",ctypes.c_uint32),("len",ctypes.c_size_t),("data",ctypes.c_void_p)]
class KD(ctypes.Structure):
    _fields_=[("len",ctypes.c_uint32),("data",ctypes.c_void_p)]

c=ctypes.CDLL(ctypes.util.find_library("Security"))
Sec=ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
f=Sec.CFStringCreateWithCString; f.restype=ctypes.c_void_p; f.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_uint32]
d=Sec.CFDataCreate; d.restype=ctypes.c_void_p; d.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_long]
num=Sec.CFNumberCreate; num.restype=ctypes.c_void_p; num.argtypes=[ctypes.c_void_p,ctypes.c_long,ctypes.c_void_p]
ad=Sec.CFDictionaryAddValue; ad.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p]
cd=Sec.CFDictionaryCreateMutable; cd.restype=ctypes.c_void_p; cd.argtypes=[ctypes.c_void_p,ctypes.c_long,ctypes.c_void_p,ctypes.c_void_p]
rel=Sec.CFRelease; rel.argtypes=[ctypes.c_void_p]
cfw=Sec.CFStringCreateWithFileSystemRepresentation; cfw.restype=ctypes.c_void_p; cfw.argtypes=[ctypes.c_void_p,ctypes.c_char_p]
None_ = ctypes.c_void_p(0)
K=c.CFSTR = lambda s: f(None_, s.encode(), 0x08000100)
c.SecItemCopyMatching.restype=ctypes.c_uint32; c.SecItemCopyMatching.argtypes=[ctypes.c_void_p,ctypes.c_void_p]

CLASS_GENP = c.CFSTR("genp") if hasattr(c,'CFSTR') else None
def q(service, account):
    qd = cd(None_,0,None_,None_)
    ad(qd, K("class"), K("genp"))
    ad(qd, K("svce"), K(service))
    ad(qd, K("acct"), K(account))
    ad(qd, K("m_limited"), K("true"))
    # request data
    res = ctypes.c_void_p()
    ad(qd, K("r_Data"), K("x"))  # placeholder replaced below
    return qd

# simpler: build with literal keys
def build(service, account):
    keys=[b"class",b"svce",b"acct",b"r_Data"]
    vals=[b"genp",service.encode(),account.encode(),b"x"]
    qd=cd(None_,0,None_,None_)
    for kk,vv in zip(keys,vals):
        ad(qd,K(kk),K(vv))
    return qd

def grab(service, account):
    q=build(service,account)
    # replace r_Data "x" with kSecReturnData true CFBoolean
    kTrue = ctypes.c_void_p.in_dll(Sec,"kCFBooleanTrue")
    # rebuild properly: need kSecReturnData constant string "r_Data" -> value bool
    out=ctypes.c_void_p()
    st=c.SecItemCopyMatching(q,ctypes.byref(out))
    return st,out

print("NOTE: r_Data placeholder hack — using real kSecReturnData now")
def build2(service, account):
    qd=cd(None_,0,None_,None_)
    ad(qd,K("class"),K("genp"))
    ad(qd,K("svce"),K(service))
    ad(qd,K("acct"),K(account))
    bt=ctypes.c_void_p.in_dll(Sec,"kCFBooleanTrue")
    ad(qd,K("r_Data"),bt)
    return qd

svc="com.apple.NetworkServiceProxy.ProxyToken"
for acct in sys.argv[1:]:
    st,out=grab2=None,None
    q=build2(svc,acct)
    out=ctypes.c_void_p()
    st=c.SecItemCopyMatching(q,ctypes.byref(out))
    if st==0 and out.value:
        dr=ctypes.cast(out,ctypes.POINTER(CV)).contents
        data=ctypes.string_at(dr.data,dr.len)
        open(f"/tmp/iprtok/secret_{acct}.bin","wb").write(data)
        print(f"{acct}: OK {len(data)} bytes head={data[:16].hex()}")
        rel(out)
    else:
        print(f"{acct}: err {st}")
