// policyblock.m — loaded into networkserviceproxy via DYLD_INSERT_LIBRARIES.
// 1. Mode-gated policy control (POLICY env, set by relayd):
//      pin   → remove*/disable paths stubbed + tier forced 2: once the
//              divert is up, nothing can tear it back down
//      allow → everything intact (user can toggle)
//      off   → tier forced 1 + the upward "Disabled" report swallowed:
//              NSP tears the divert down internally, but the account
//              iPR toggle is never flipped off
// 2. CAPTURES each mint cycle to a log file so the bundle can be assembled without
//    any user traffic:
//      REQ <hex>   — fetchAuthTokens request body (keyID f2 + EMs f3)
//      RNG <hex>   — 32-byte SecRandomCopyBytes / arc4random_buf outputs (msg candidates)
//      SIG <hex>   — 256-byte activation-response sigs (index-paired with EMs)
//
// Build:
//   clang -dynamiclib -framework Foundation -fobjc-arc -O2 \
//         -arch arm64 -arch arm64e -o policyblock.dylib policyblock.m
//   codesign --force --sign - policyblock.dylib
#import <Foundation/Foundation.h>
#import <os/log.h>
#import <objc/runtime.h>
#import "good_config_embed.h"
#import <objc/message.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <xpc/xpc.h>

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void* replacement; const void* replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = \
    { (const void*)(unsigned long)&_replacement, (const void*)(unsigned long)&_replacee };

// ---- agent-error report suppression (pf / filtered-network survival) ----
// NOTE: xpc_send interposes (plain + with-reply + sync) were tried and
// REVERTED: NSP exited cleanly (no crash report) while armed, and not a
// single reportErrorForAgent message passed the interposed senders —
// the report travels over a different transport (XPC transactions).
// The listener-side hunt continues: see RESEARCH.md §18.
static void wline(const char *tag, const unsigned char *buf, int len);

static pthread_mutex_t g_loglock = PTHREAD_MUTEX_INITIALIZER;
static FILE *g_log = NULL;
static FILE *mintlog(void) {
    if (!g_log) {
        const char *p = getenv("POLICY_LOG");
        if (!p) p = "/Users/v/git/private-relay-client/tokens/mint_events.log";
        g_log = fopen(p, "a");
    }
    return g_log;
}
static void wline(const char *tag, const unsigned char *buf, int len) {
    FILE *f = mintlog();
    char *hex = NULL;
    if (len > 0 && len < 262144) {
        hex = (char *)malloc((size_t)len * 2 + 2);
        if (hex) {
            static const char *d = "0123456789abcdef";
            for (int i = 0; i < len; i++) { hex[2*i] = d[buf[i] >> 4]; hex[2*i+1] = d[buf[i] & 15]; }
            hex[2*len] = 0;
        }
    }
    if (f) {
        pthread_mutex_lock(&g_loglock);
        fprintf(f, "%s %s\n", tag, hex ? hex : "");
        fflush(f);
        pthread_mutex_unlock(&g_loglock);
    }
    // NSP's sandbox denies file writes; the unified log redacts %s dynamic
    // strings — os_log with %{public}s survives both. log show truncates
    // dynamic strings > 1024 chars with "<...>", so keep chunks at 900.
    if (hex && *hex) {
        size_t hl = strlen(hex);
        if (hl <= 900) {
            os_log(OS_LOG_DEFAULT, "[pb-cap] %s %{public}s", tag, hex);
        } else {
            size_t nch = (hl + 899) / 900;
            for (size_t c = 0, off = 0; c < nch; c++, off += 900) {
                size_t n = (hl - off < 900) ? hl - off : 900;
                char piece[904];
                memcpy(piece, hex + off, n); piece[n] = 0;
                os_log(OS_LOG_DEFAULT, "[pb-cap] %{public}s|c%03zu/%03zu %{public}s", tag, c + 1, nch, piece);
            }
        }
    }
    if (hex) free(hex);
}

// ---- good config (served instead of the region-broken fetchConfigFile) ----
static unsigned char *g_goodcfg = NULL;
static int g_goodcfg_len = 0;
static void load_goodcfg(void) {
    // NSP's sandbox denies fopen — embed the known-good config bytes in the
    // binary (tools/policyblock/good_config.bin via xxd -i).
    if (g_goodcfg) return;
    g_goodcfg = good_config_bin;
    g_goodcfg_len = (int)sizeof(good_config_bin);
}

// ---- policy block ----
static void stub_imp(id self, SEL _cmd, id a, id b, id c) { }

// pf detection off: swallow the System-Incompatible report, log it.
static void our_reportSystemIncompatibility(id self, SEL _cmd) {
    wline("NOINCOMPAT", (const unsigned char *)"reportSystemIncompatibility swallowed", 36);
}

// ---- tier force: rewrite the tier arg per mode ----
static int g_takeover = 0;  // takeover modes -> tier forcing active
static IMP g_orig_setUserTier = NULL, g_orig_setUserTier2 = NULL, g_orig_setUserPrefTier = NULL;
static id our_force2(id val) {
    // Tier force is mode-gated:
    //   pin    → force 2 (the disable flow sets 1; we bounce it back so
    //            NSP never goes Disabled — divert + toggle stay on)
    //   proxy  → pass-through (the user must be able to toggle off)
    //   direct → pass-through
    //   off    → force 1: NSP goes Disabled — the spawn reconcile is
    //            the ONLY proven kill of an established kernel divert;
    //            nothing is stubbed, so the Disabled report reaches the
    //            account stack and the iPR toggle flips OFF.
    static int s_mode = -1; // -1 unknown, 0 off, 1 passive, 2 pin
    if (s_mode < 0) {
        const char *m = getenv("POLICY");
        s_mode = (m && strcmp(m, "pin") == 0) ? 2
               : (m && (strcmp(m, "allow") == 0 || strcmp(m, "proxy") == 0 ||
                        strcmp(m, "direct") == 0)) ? 1
               : 0;
    }
    @try {
        if ([val isKindOfClass:[NSNumber class]]) {
            long long n = [(NSNumber *)val longLongValue];
            long long want = s_mode == 2 ? 2 : s_mode == 0 ? 1 : n;
            if (n != want) {
                char buf[40]; snprintf(buf, sizeof buf, "force %lld→%lld", n, want);
                wline("TIERF", (const unsigned char *)buf, strlen(buf));
                return [NSNumber numberWithLongLong:want];
            }
            char buf[40]; snprintf(buf, sizeof buf, "tier=%lld ok", n);
            wline("TIERF", (const unsigned char *)buf, strlen(buf));
        }
    } @catch (NSException *e) {}
    return val;
}
static void our_setTier(id self, SEL _cmd, id val) {
    id v = our_force2(val);
    IMP o = g_orig_setUserTier;
    if (_cmd == sel_registerName("setProxyAccountType:")) o = g_orig_setUserTier2;
    else if (_cmd == sel_registerName("setUserPreferredTier:")) o = g_orig_setUserPrefTier;
    if (o) ((void(*)(id, SEL, id))o)(self, _cmd, v);
    else ((void(*)(id, SEL, id))objc_msgSend)(self, _cmd, v);
}

// ---- geohash override: NSP derives sec-ch-geohash from Core Location;
// a CN geohash may gate the vendor/path selection (region-gated single-
// hop paths). POLICY_GEOHASH=<geohash> forces it everywhere.
static NSString *g_geohash = nil;
static IMP g_orig_geohashFromLocation = NULL;
static IMP g_orig_setLastGeohash = NULL;
static id our_geohashFromLocation(id self, SEL _cmd, id loc) {
    if (g_geohash) return g_geohash;
    return g_orig_geohashFromLocation
        ? ((id(*)(id, SEL, id))g_orig_geohashFromLocation)(self, _cmd, loc)
        : nil;
}
static void our_setLastGeohash(id self, SEL _cmd, id val) {
    ((void(*)(id, SEL, id))g_orig_setLastGeohash)(self, _cmd,
        g_geohash ? g_geohash : val);
    static int logged = 0;
    if (!logged) {
        logged = 1;
        char buf[64];
        snprintf(buf, sizeof buf, "forced=%s",
                 g_geohash.UTF8String ?: "(nil)");
        wline("GEOHASH", (const unsigned char *)buf, (int)strlen(buf));
    }
}

// ---- decoder-input capture: what does NSP feed NSKeyedUnarchiver? ----
static IMP g_orig_decInit = NULL;
static unsigned long g_slide = 0;
static id our_decInit(id self, SEL _cmd, NSData *data, id *error, BOOL legacy) {
    unsigned long ra = (unsigned long)__builtin_return_address(0);
    @try {
        if (data && [data length] >= 5) {
            unsigned long len = [data length];
            // dedupe: log each distinct (len, head8) once per process
            unsigned char head8[8] = {0};
            [data getBytes:head8 length:(len >= 8 ? 8 : len)];
            unsigned long key = len ^ (head8[0]<<24 | head8[1]<<16 | head8[2]<<8 | head8[3])
                              ^ (head8[4]<<24 | head8[5]<<16 | head8[6]<<8 | head8[7]);
            static unsigned long seen[32] = {0}; static int seen_n = 0;
            int dup = 0;
            for (int i = 0; i < seen_n; i++) if (seen[i] == key) { dup = 1; break; }
            if (!dup) {
                if (seen_n < 32) seen[seen_n++] = key;
                unsigned long off = g_slide ? (ra - g_slide) : 0;
                char tag[96];
                snprintf(tag, sizeof(tag), "DEC|len=%lu|ra=0x%lx|off=0x%lx", len, ra, off);
                wline(tag, (const unsigned char *)[data bytes], (int)(len < 256 ? len : 256));
            }
        }
    } @catch (NSException *e) {}
    return g_orig_decInit
        ? ((id(*)(id, SEL, NSData*, id*, BOOL))g_orig_decInit)(self, _cmd, data, error, legacy)
        : nil;
}

// ---- plist parse capture: NSP's "Failed to create a decoder" path ----
static IMP g_orig_plistData = NULL;
static id our_plistData(id self, SEL _cmd, NSData *data, unsigned long opt, void *fmt, void **error) {
    unsigned long ra = (unsigned long)__builtin_return_address(0);
    @try {
        if (data && [data length] > 1024) {
            unsigned long off = g_slide ? (ra - g_slide) : 0;
            char tag[96];
            snprintf(tag, sizeof(tag), "PDEC|len=%ld|ra=0x%lx|off=0x%lx",
                     (long)[data length], ra, off);
            wline(tag, (const unsigned char *)[data bytes], (int)[data length]);
        }
    } @catch (NSException *e) {}
    return g_orig_plistData
        ? ((id(*)(id, SEL, NSData*, unsigned long, void*, void**))g_orig_plistData)(self, _cmd, data, opt, fmt, error)
        : nil;
}

// ---- setHTTPBody swizzle ----
static IMP g_orig_setHTTPBody = NULL;
static void our_setHTTPBody(id self, SEL _cmd, NSData *body) {
    @try {
        if (body && [body length] > 0 && [body length] < 200000) {
            id url = ((id(*)(id, SEL))objc_msgSend)(self, sel_registerName("URL"));
            if (url) {
                const char *u = [[url description] UTF8String];
                if (u && strstr(u, "fetchAuthTokens")) {
                    wline("REQ", (const unsigned char *)[body bytes], (int)[body length]);
                }
            }
        }
    } @catch (NSException *e) {}
    if (g_orig_setHTTPBody) ((void(*)(id, SEL, NSData*))g_orig_setHTTPBody)(self, _cmd, body);
}

// ---- activation response swizzle ----
static IMP g_orig_addAct = NULL;
static IMP g_orig_readFrom = NULL;
static BOOL our_readFrom(id self, SEL _cmd, id data) {
    @try {
        if (data) {
            unsigned long len = ((unsigned long(*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
            if (len > 0 && len < 262144) {
                const unsigned char *bytes = (const unsigned char *)((const void*(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
                if (bytes) wline("RSP", bytes, (int)len);
            }
        }
    } @catch (NSException *e) {}
    if (g_orig_readFrom) return ((BOOL(*)(id, SEL, id))g_orig_readFrom)(self, _cmd, data);
    return YES;
}
static IMP g_orig_dtReq = NULL, g_orig_upData = NULL, g_orig_upDataHandler = NULL;
static IMP g_orig_setHTTPBodyStream = NULL;
static void our_setHTTPBodyStream(id self, SEL _cmd, id stream) {
    @try {
        id url = ((id(*)(id, SEL))objc_msgSend)(self, sel_registerName("URL"));
        if (url) {
            const char *u = [[((id(*)(id, SEL))objc_msgSend)(url, sel_registerName("absoluteString")) description] UTF8String];
            if (u) wline("BODYS", (const unsigned char *)u, (int)strlen(u));
        }
    } @catch (NSException *e) {}
    if (g_orig_setHTTPBodyStream) ((void(*)(id, SEL, id))g_orig_setHTTPBodyStream)(self, _cmd, stream);
}
static void tap_fetchAuthTokens_request(id request, id bodyData, const char *via) {
    @try {
        id url = request ? ((id(*)(id, SEL))objc_msgSend)(request, sel_registerName("URL")) : nil;
        if (!url) return;
        const char *u = [[((id(*)(id, SEL))objc_msgSend)(url, sel_registerName("absoluteString")) description] UTF8String];
        if (!u || !strstr(u, "fetchAuthTokens")) return;
        wline("REQURL", (const unsigned char *)u, (int)strlen(u));
        if (bodyData && [bodyData isKindOfClass:[NSData class]]) {
            wline(via, (const unsigned char *)[bodyData bytes], (int)[bodyData length]);
        }
    } @catch (NSException *e) {}
}
static id our_dtReq(id self, SEL _cmd, id request) {
    tap_fetchAuthTokens_request(request, ((id(*)(id, SEL))objc_msgSend)(request, sel_registerName("HTTPBody")), "REQ");
    return g_orig_dtReq ? ((id(*)(id, SEL, id))g_orig_dtReq)(self, _cmd, request) : nil;
}
static id our_upData(id self, SEL _cmd, id request, id data) {
    tap_fetchAuthTokens_request(request, data, "REQ2");
    return g_orig_upData ? ((id(*)(id, SEL, id, id))g_orig_upData)(self, _cmd, request, data) : nil;
}
static id our_upDataHandler(id self, SEL _cmd, id request, id data, void *handler) {
    tap_fetchAuthTokens_request(request, data, "REQ2");
    return g_orig_upDataHandler ? ((id(*)(id, SEL, id, id, void *))g_orig_upDataHandler)(self, _cmd, request, data, handler) : nil;
}
// dispatch_data may be a subrange of a larger buffer: create_map returns the
// PARENT buffer start (we were capturing heap structs, not sigs). The block
// form of dispatch_data_apply visits exactly the subrange bytes.
static void dump_proxytoken_stores(void);
static id our_addActivated(id self, SEL _cmd, void *d) {
    @try {
        if (d) {
            dispatch_data_t dd = (__bridge dispatch_data_t)d;
            if (dispatch_data_get_size(dd) == 256) {
                unsigned char *buf = (unsigned char *)malloc(256);
                __block size_t off = 0;
                dispatch_data_apply(dd, ^bool(dispatch_data_t region, size_t pos, const void *buffer, size_t size) {
                    size_t n = size; if (off + n > 256) n = 256 - off;
                    memcpy(buf + off, buffer, n); off += n; return true;
                });
                if (off == 256) wline("SIG", buf, 256);
                free(buf);
            }
        }
    } @catch (NSException *e) {}
    id r = g_orig_addAct ? ((id(*)(id, SEL, void*))g_orig_addAct)(self, _cmd, d) : nil;
    // stores were just rewritten by this activation — dump them now
    dump_proxytoken_stores();
    return r;
}


// Apple_Relay / Apple_Native_Relay: 64-byte ECDSA sigs arrive via
// addAuxiliaryAuthArray: (index-paired with the request's 256B messages)
static IMP g_orig_addAux = NULL;
static id our_addAux(id self, SEL _cmd, void *d) {
    @try {
        if (d) {
            dispatch_data_t dd = (__bridge dispatch_data_t)d;
            size_t sz = dispatch_data_get_size(dd);
            if (sz > 0 && sz <= 1024) {
                unsigned char *buf = (unsigned char *)malloc(sz);
                __block size_t off = 0;
                dispatch_data_apply(dd, ^bool(dispatch_data_t region, size_t pos, const void *buffer, size_t size) {
                    size_t n = size; if (off + n > sz) n = sz - off;
                    memcpy(buf + off, buffer, n); off += n; return true;
                });
                if (off == sz) {
                    char tag[32]; snprintf(tag, sizeof(tag), "AUX%zu", sz);
                    wline(tag, buf, (int)sz);
                }
                free(buf);
            }
        }
    } @catch (NSException *e) {}
    return g_orig_addAux ? ((id(*)(id, SEL, void*))g_orig_addAux)(self, _cmd, d) : nil;
}


// which response header does NSP read the config etag from?
static IMP g_orig_hdrField = NULL;
static id our_valueForHTTPHeaderField(id self, SEL _cmd, id field) {
    @try {
        id url = ((id(*)(id, SEL))objc_msgSend)(self, sel_registerName("URL"));
        if (url && field) {
            const char *u = [[((id(*)(id, SEL))objc_msgSend)(url, sel_registerName("absoluteString")) description] UTF8String];
            if (u && strstr(u, "fetchConfigFile")) {
                const char *f = ((const char*(*)(id, SEL))objc_msgSend)(field, sel_registerName("UTF8String"));
                if (f) wline("HDR", (const unsigned char *)f, (int)strlen(f));
            }
        }
    } @catch (NSException *e) {}
    return g_orig_hdrField ? ((id(*)(id, SEL, id))g_orig_hdrField)(self, _cmd, field) : nil;
}

// ---- C interpose: RNG taps ----
// Call the original? NO — dlsym resolves back to the interposed wrapper
// (recursion crash, seen in malloc init). getentropy(2) is the same kernel
// CSPRNG and cannot recurse through the interpose table.
#include <sys/random.h>
static int fill_random(unsigned char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t n = len - off > 256 ? 256 : len - off;
        if (getentropy(buf + off, n) != 0) return -1;
        off += n;
    }
    return 0;
}
// REAL signature: OSStatus SecRandomCopyBytes(kSecRandomDefault rnd, size_t count, void *bytes)
static int my_SecRandomCopyBytes(void *rnd, size_t count, void *bytes) {
    int r = fill_random((unsigned char *)bytes, count);
    if (r == 0 && count == 32) wline("RNG", (const unsigned char *)bytes, 32);
    return r;
}
DYLD_INTERPOSE(my_SecRandomCopyBytes, SecRandomCopyBytes)

// ---- SecItem interpose: dump the ProxyToken stores when NSP loads them ----
static void cstr_from_cf(void *cf, char *out, size_t outlen) {
    out[0] = 0;
    if (!cf) return;
    CFStringRef s = (CFStringRef)cf;
    if (CFGetTypeID(s) != CFStringGetTypeID()) return;
    if (!CFStringGetCString(s, out, (CFIndex)outlen, kCFStringEncodingUTF8)) out[0] = 0;
}

static void dump_kc_dict(CFDictionaryRef d, CFIndex idx) {
    CFStringRef svce = (CFStringRef)CFDictionaryGetValue(d, CFSTR("svce"));
    char svc[128]; cstr_from_cf(svce, svc, sizeof(svc));
    char svc_l[128];
    snprintf(svc_l, sizeof(svc_l), "%s", svc);
    for (char *p = svc_l; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
    if (!strstr(svc_l, "proxytoken") && !strstr(svc_l, "networkserviceproxy") &&
        !strstr(svc_l, "privateaccesstokens")) return;
    CFStringRef acct = (CFStringRef)CFDictionaryGetValue(d, CFSTR("acct"));
    CFDataRef data = (CFDataRef)CFDictionaryGetValue(d, CFSTR("r_Data"));
    char acc[128]; cstr_from_cf(acct, acc, sizeof(acc));
    if (data && CFGetTypeID(data) == CFDataGetTypeID()) {
        char tag[160];
        snprintf(tag, sizeof(tag), "KC|%s|%ld|%ld", acc, (long)idx, (long)CFDataGetLength(data));
        wline(tag, CFDataGetBytePtr(data), (int)CFDataGetLength(data));
    }
}

static OSStatus my_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    OSStatus rc = SecItemCopyMatching(query, result);
    @try {
        if (rc == errSecSuccess && result && *result) {
            CFTypeRef r = *result;
            CFTypeID tid = CFGetTypeID(r);
            if (tid == CFArrayGetTypeID()) {
                CFArrayRef arr = (CFArrayRef)r;
                for (CFIndex i = 0; i < CFArrayGetCount(arr); i++) {
                    CFTypeRef it = CFArrayGetValueAtIndex(arr, i);
                    if (it && CFGetTypeID(it) == CFDictionaryGetTypeID()) dump_kc_dict((CFDictionaryRef)it, i);
                }
            } else if (tid == CFDictionaryGetTypeID()) {
                dump_kc_dict((CFDictionaryRef)r, 0);
            }
        }
    } @catch (NSException *e) {}
    return rc;
}
DYLD_INTERPOSE(my_SecItemCopyMatching, SecItemCopyMatching)

static void my_arc4random_buf(void *buf, size_t len) {
    fill_random((unsigned char *)buf, len);
    if (len == 32) wline("RNG", (const unsigned char *)buf, 32);
}
DYLD_INTERPOSE(my_arc4random_buf, arc4random_buf)

// ---- config fetch interception ----
static IMP g_orig_dataTaskReq = NULL;  // dataTaskWithRequest:completionHandler:
static IMP g_orig_dataTaskURL = NULL;  // dataTaskWithURL:completionHandler:
static SEL  g_sel_req = NULL, g_sel_url = NULL;
static id our_dataTask(id self, SEL _cmd, id requestOrURL, void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    @try {
        id dbgurl = (_cmd == g_sel_url && requestOrURL) ? requestOrURL
                    : ((id(*)(id, SEL))objc_msgSend)(requestOrURL, sel_registerName("URL"));
        if (dbgurl) {
            const char *du = [[((id(*)(id, SEL))objc_msgSend)(dbgurl, sel_registerName("absoluteString")) description] UTF8String];
            char tag[64]; snprintf(tag, sizeof(tag), "DT|%.24s", sel_getName(_cmd));
            if (du) wline(tag, (const unsigned char *)du, (int)strlen(du));
            if (du && strstr(du, "fetchAuthTokens") && requestOrURL) {
                id body = ((id(*)(id, SEL))objc_msgSend)(requestOrURL, sel_registerName("HTTPBody"));
                if (body && [body isKindOfClass:[NSData class]] && [body length] > 0) {
                    wline("REQD", (const unsigned char *)[body bytes], (int)[body length]);
                }
            }
        }
        if (!g_goodcfg) load_goodcfg();
        // Legacy mint-era interception: fail fetchConfigFile so NSP falls
        // back to the stored config. The daemon gates this per mode:
        //   proxy/pin/off → FAIL NSP's own refetches (a direct refetch
        //     would replace the installed config and flip the state)
        //   direct        → NSP's own fetch must work (the daemon sets
        //     no fetch config of its own beyond the region-native one)
        // POLICY_FETCHFAIL must be exactly "1" (never set to "0").
        if (g_goodcfg && getenv("POLICY_FETCHFAIL")
            && strcmp(getenv("POLICY_FETCHFAIL"), "1") == 0) {
            id url;
            if (g_sel_url && _cmd == g_sel_url) {
                url = requestOrURL;
            } else {
                url = ((id(*)(id, SEL))objc_msgSend)(requestOrURL, sel_registerName("URL"));
            }
            if (url) {
                const char *u = [[((id(*)(id, SEL))objc_msgSend)(url, sel_registerName("absoluteString")) description] UTF8String];
                if (u && strstr(u, "fetchConfigFile")) {
                    // The wire body carries an ~8.5 KB signature envelope we cannot
                    // fabricate (NSP stores only the inner config). Instead FAIL the
                    // fetch: NSP then falls back to the stored (good) config — the
                    // same fallback that made the 08:04 and 08:42 mints work when
                    // the network path was failing. A real fetch would apply the
                    // broken CN config and stop the relay from minting.
                    if (handler) {
                        id err = ((id(*)(id, SEL, id, long, id))objc_msgSend)(
                            objc_getClass("NSError"), sel_registerName("errorWithDomain:code:userInfo:"),
                            @"NSURLErrorDomain", (long)-1001, nil);
                        handler(nil, nil, err);
                    }
                    wline("CFGFAIL", (const unsigned char *)"fetch", 5);
                    return nil; // NSP treats nil task as no-op; handler already invoked
                }
            }
        }
    } @catch (NSException *e) {}
        if (_cmd == g_sel_url)
        return g_orig_dataTaskURL ? ((id(*)(id, SEL, id, void*))g_orig_dataTaskURL)(self, _cmd, requestOrURL, (__bridge void *)handler) : nil;
    return g_orig_dataTaskReq ? ((id(*)(id, SEL, id, void*))g_orig_dataTaskReq)(self, _cmd, requestOrURL, (__bridge void *)handler) : nil;
}


// arm64e-safe hook: method_setImplementation returns the ORIGINAL IMP
// re-signed for plain function-pointer calls (blraaz, zero discriminator).// Capturing via method_getImplementation instead yields a method-IMP-signed
// pointer whose auth FAILS in a blraaz — the PAC crash we chased all night.
static int g_hooked = 0;
static IMP hook_method(Class c, const char *selName, IMP shim, IMP *store) {
    Method m = class_getInstanceMethod(c, sel_registerName(selName));
    if (!m) return NULL;
    if (method_getImplementation(m) == shim) return NULL;  // already hooked
    IMP old = method_setImplementation(m, shim);
    if (store && *store == NULL) *store = old;
    g_hooked++;
    return old;
}


// ---- ProxyToken store dump: run the same SecItem query NSP uses and pour the
// decrypted stores into the unified log (public hex). Runs once, shortly after
// spawn, on a background queue (keychain/XPC ready by then).
static void dump_proxytoken_stores(void) {
    @try {
        CFStringRef cls = CFSTR("class"), genp = CFSTR("genp"), svce = CFSTR("svce");
        NSMutableDictionary *qd = [NSMutableDictionary dictionary];
        qd[(__bridge NSString *)cls] = (__bridge NSString *)genp;
        qd[(__bridge NSString *)svce] = @"com.apple.NetworkServiceProxy.ProxyToken";
        qd[@"r_Data"] = @YES; qd[@"r_Attributes"] = @YES; qd[@"m_Limit"] = @"m_LimitAll";
        CFDictionaryRef q = (__bridge CFDictionaryRef)qd;
        CFTypeRef result = NULL;
        OSStatus rc = SecItemCopyMatching(q, &result);
        if (rc != errSecSuccess || !result) {
            os_log(OS_LOG_DEFAULT, "[pb-cap] STORE query failed rc=%d", rc);
            return;
        }
        CFArrayRef arr = NULL;
        if (CFGetTypeID(result) == CFArrayGetTypeID()) arr = (CFArrayRef)result;
        CFIndex n = arr ? CFArrayGetCount(arr) : 1;
        for (CFIndex i = 0; i < n; i++) {
            CFTypeRef it = arr ? CFArrayGetValueAtIndex(arr, i) : result;
            if (!it || CFGetTypeID(it) != CFDictionaryGetTypeID()) continue;
            CFDictionaryRef d = (CFDictionaryRef)it;
            CFDataRef data = (CFDataRef)CFDictionaryGetValue(d, CFSTR("v_Data"));
            CFStringRef acct = (CFStringRef)CFDictionaryGetValue(d, CFSTR("acct"));
            if (!data || CFGetTypeID(data) != CFDataGetTypeID()) continue;
            char acc[128] = "?"; CFStringGetCString(acct, acc, 128, kCFStringEncodingUTF8);
            long len = (long)CFDataGetLength(data);
            const unsigned char *bytes = CFDataGetBytePtr(data);
            char tag[160]; snprintf(tag, sizeof(tag), "STORE|%s|%ld", acc, len);
            // chunked public-hex dump
            size_t hl = (size_t)len * 2;
            char *hex = (char *)malloc(hl + 2);
            static const char *dig = "0123456789abcdef";
            for (long k = 0; k < len; k++) { hex[2*k] = dig[bytes[k] >> 4]; hex[2*k+1] = dig[bytes[k] & 15]; }
            hex[hl] = 0;
            size_t nch = (hl + 899) / 900;
            for (size_t c = 0, off = 0; c < nch; c++, off += 900) {
                size_t m = (hl - off < 900) ? hl - off : 900;
                char piece[904]; memcpy(piece, hex + off, m); piece[m] = 0;
                os_log(OS_LOG_DEFAULT, "[pb-cap] %{public}s|c%03zu/%03zu %{public}s", tag, c + 1, nch, piece);
            }
            free(hex);
        }
        if (arr) CFRelease(arr); else CFRelease(result);
    } @catch (NSException *e) {}
}

__attribute__((constructor))
static void policyblock_init(void) {
    char path[1024];
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) != 0) return;
    if (!strstr(path, "networkserviceproxy")) return;

    int hooked = 0;
    Class C = objc_getClass("NSPPrivacyProxyPolicyHandler");
    if (!C) return;

    // Network.framework's TLS honours SSLKEYLOGFILE (session keys in
    // NSSCH format) — lets us decrypt NSP's h2/h3 data plane in
    // Wireshark/tshark. Set before any session is created.
    setenv("SSLKEYLOGFILE", "/tmp/nspkeys.log", 1);
    // Takeover control — single env var:
    //   POLICY=proxy  → passive: capture-only, everything intact
    //   POLICY=direct → passive (same as proxy; the daemon's direct
    //                   fetch mode)
    //   POLICY=allow  → legacy passive alias
    //   POLICY=pin    → remove*/disable paths stubbed (the divert
    //                   cannot be torn down once up); installers stay
    //                   intact; the Disabled report is stubbed so the
    //                   toggle stays ON
    //   (unset / any other value) → off: nothing stubbed; the tier→FREE
    //                   force keeps NSP Disabled; the Disabled report
    //                   reaches the account stack → the toggle flips
    //                   OFF and stays off
    const char *mode = getenv("POLICY");
    int takeover = (mode && (strcmp(mode, "allow") == 0 || strcmp(mode, "proxy") == 0 ||
                             strcmp(mode, "direct") == 0 || strcmp(mode, "pin") == 0));
    int pin = (mode && strcmp(mode, "pin") == 0);
    g_takeover = takeover;
    // Stub policy, per mode:
    //   pin  → remove* paths stubbed: once the divert is up, nothing
    //          can tear it back down; installers stay live; the
    //          Disabled report is stubbed so the toggle stays ON.
    //   off  → nothing stubbed: NSP transitions Disabled (tier forced
    //          to 1 — the reconcile removes the kernel divert policies)
    //          and the account stack HEARS it → the toggle flips OFF.
    //   proxy/direct → nothing stubbed (toggle left as is).
    int blocked = 0;
    if (pin) {
        static const char *removes[] = {
            "removePreferredProxy:apply:",
            "removeObliviousProxyAgent:forHostname:apply:",
            "removeProxiedContentAgent:apply:",
            "removePoliciesForMPTCPConverterProxy:",
        };
        for (unsigned long i = 0; i < sizeof(removes) / sizeof(removes[0]); i++) {
            Method m = class_getInstanceMethod(C, sel_registerName(removes[i]));
            if (m) { method_setImplementation(m, (IMP)stub_imp); blocked++; }
        }
        Class SSM = objc_getClass("NSPServiceStatusManager");
        Method m = SSM ? class_getInstanceMethod(SSM, sel_registerName("reportServiceDisabledShouldReport:")) : NULL;
        if (m) { method_setImplementation(m, (IMP)stub_imp); blocked++; }
    }
    // pf detection OFF (all modes): -[NSPServiceStatusManager
    // reportSystemIncompatibility] is the exact call that flips the
    // service status to System Incompatible when the mask dial fails
    // (verified live Dec 5: Interceptor.replace kept status Active
    // through a full pf block/unblock cycle). Stubbing it keeps the
    // service Active while pf kills the tunnel, so pf is freely usable
    // as a capture-window tool.
    {
        Class SSM = objc_getClass("NSPServiceStatusManager");
        Method m = SSM ? class_getInstanceMethod(SSM, sel_registerName("reportSystemIncompatibility")) : NULL;
        if (m) {
            method_setImplementation(m, (IMP)our_reportSystemIncompatibility);
            blocked++;
        }
    }
    // geohash override (POLICY_GEOHASH): force NSP's derived geohash
    // (Core Location → CN here) to a chosen cell so region-gated vendor
    // path selection can be tested.
    {
        const char *gh = getenv("POLICY_GEOHASH");
        if (gh && *gh) {
            g_geohash = [NSString stringWithUTF8String:gh];
            Class LM = objc_getClass("NSPPrivacyProxyLocationMonitor");
            if (LM) {
                hook_method(LM, "geohashFromLocation:",
                            (IMP)our_geohashFromLocation, &g_orig_geohashFromLocation);
                hook_method(LM, "setLastGeohash:",
                            (IMP)our_setLastGeohash, &g_orig_setLastGeohash);
                NSLog(@"[policyblock] geohash forced to %s", gh);
            }
        }
    }
    NSLog(@"[policyblock] mode=%s takeover=%d pin=%d", mode ? mode : "(unset)", takeover, pin);
    g_slide = _dyld_get_image_vmaddr_slide(0);
    hook_method(objc_getClass("NSKeyedUnarchiver"),
                "_initForReadingFromData:error:throwLegacyExceptions:",
                (IMP)our_decInit, &g_orig_decInit);
    Class plsm = objc_getClass("NSPropertyListSerialization");
    if (plsm) hook_method(object_getClass(plsm),
                "propertyListWithData:options:format:error:",
                (IMP)our_plistData, &g_orig_plistData);

    // region-lock force: the subscription completion downgrades UserTier /
    // proxyAccountType to FREE (1) even when canUse=true. Force 2.
    Class cfgCls = objc_getClass("NSPConfiguration");
    if (cfgCls) {
        hook_method(cfgCls, "setUserTier:", (IMP)our_setTier, &g_orig_setUserTier);
        hook_method(cfgCls, "setProxyAccountType:", (IMP)our_setTier, &g_orig_setUserTier2);
        hook_method(cfgCls, "setUserPreferredTier:", (IMP)our_setTier, &g_orig_setUserPrefTier);
    }

    hook_method(objc_getClass("NSMutableURLRequest"), "setHTTPBody:",
                (IMP)our_setHTTPBody, &g_orig_setHTTPBody);
    Class respCls = objc_getClass("NSPPrivacyProxyTokenActivationResponse");
    hook_method(respCls, "addActivatedTokenList:", (IMP)our_addActivated, &g_orig_addAct);
    // full raw response dump (protobuf parse entry) — covers whatever path
    // assembles the token lists today
    hook_method(respCls, "readFrom:", (IMP)our_readFrom, &g_orig_readFrom);
    hook_method(respCls, "addAuxiliaryAuthArray:", (IMP)our_addAux, &g_orig_addAux);
    hook_method(objc_getClass("NSHTTPURLResponse"), "valueForHTTPHeaderField:", (IMP)our_valueForHTTPHeaderField, &g_orig_hdrField);
    // probe: bodies attached as streams (setHTTPBodyStream) — the likely path
    // for the requests whose bodies never hit setHTTPBody:
    hook_method(objc_getClass("NSMutableURLRequest"), "setHTTPBodyStream:",
                (IMP)our_setHTTPBodyStream, &g_orig_setHTTPBodyStream);
    // delegate-variant task creation (no completion handler) — request bodies
    hook_method(objc_getClass("__NSCFURLSession"), "dataTaskWithRequest:",
                (IMP)our_dtReq, &g_orig_dtReq);
    hook_method(objc_getClass("__NSCFURLSession"), "uploadTaskWithRequest:fromData:",
                (IMP)our_upData, &g_orig_upData);
    hook_method(objc_getClass("__NSCFURLSession"), "uploadTaskWithRequest:fromData:completionHandler:",
                (IMP)our_upDataHandler, &g_orig_upDataHandler);
    const char *sessClsNames[] = { "__NSCFURLSession", "__NSURLSessionLocal", "NSURLSession" };
    const char *taskSels[] = { "dataTaskWithRequest:completionHandler:", "dataTaskWithURL:completionHandler:" };
    for (unsigned long c = 0; c < sizeof(sessClsNames)/sizeof(sessClsNames[0]); c++) {
        Class SC = objc_getClass(sessClsNames[c]);
        if (!SC) continue;
        IMP o1 = hook_method(SC, taskSels[0], (IMP)our_dataTask, &g_orig_dataTaskReq);
        if (o1 && !g_sel_req) g_sel_req = sel_registerName(taskSels[0]);
        IMP o2 = hook_method(SC, taskSels[1], (IMP)our_dataTask, &g_orig_dataTaskURL);
        if (o2 && !g_sel_url) g_sel_url = sel_registerName(taskSels[1]);
    }
    NSLog(@"[policyblock] blocked %d installers, %d task hooks, capture+config armed (goodcfg=%d bytes)", blocked, g_hooked, g_goodcfg_len);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_BACKGROUND, 0), ^{ dump_proxytoken_stores(); });

}
