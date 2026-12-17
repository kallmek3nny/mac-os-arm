#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "../test_x509_fixtures.h"

typedef void *id;
typedef void *SEL;
typedef void *Class;

extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class super, const char *name, size_t extra);
extern void objc_registerClassPair(Class cls);
extern bool class_addMethod(Class cls, SEL sel, void *imp, const char *types);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern void *CFDataCreate(void *, const uint8_t *, long);
extern void *CFArrayCreate(void *, const void **, long, const void *);
extern long CFArrayGetCount(void *);
extern void *CFDictionaryCreateMutable(void *, long, const void *, const void *);
extern void CFDictionarySetValue(void *, const void *, const void *);
extern void *CFNumberCreate(void *, long, const void *);
extern void *CFStringCreateWithCString(void *, const char *, uint32_t);
extern void *CFDateCreate(void *, double);
extern void CFRelease(void *);
extern const void *kCFTypeArrayCallBacks;
extern const void *kCFTypeDictionaryKeyCallBacks;
extern const void *kCFTypeDictionaryValueCallBacks;

extern const void *kSecAttrKeyType;
extern const void *kSecAttrKeyTypeECSECPrimeRandom;
extern const void *kSecAttrKeyClass;
extern const void *kSecAttrKeyClassPrivate;
extern const void *kSecAttrKeySizeInBits;
extern void *SecCertificateCreateWithData(void *alloc, void *data);
extern void *SecKeyCreateWithData(void *data, void *attrs, void **err);
extern void *SecIdentityCreate(void *alloc, void *cert, void *privKey);
extern void *SecPolicyCreateSSL(signed char server, void *hostname);
extern int32_t SecTrustCreateWithCertificates(void *certs, void *policies, void **trust);
extern int32_t SecTrustSetAnchorCertificates(void *trust, void *anchors);
extern int32_t SecTrustSetAnchorCertificatesOnly(void *trust, signed char only);
extern int32_t SecTrustSetVerifyDate(void *trust, void *date);
extern signed char SecTrustEvaluateWithError(void *trust, void **err);
extern int32_t SecTrustGetTrustResult(void *trust, uint32_t *result);
extern long SecTrustGetCertificateCount(void *trust);
extern void *SecTrustCopyCertificateChain(void *trust);
extern void *sec_identity_create_with_certificates(void *identity, void *certs);
extern void *sec_trust_copy_ref(void *sec_trust);
extern void sec_protocol_options_set_local_identity(void *opts, void *sec_ident);
extern void sec_protocol_options_set_min_tls_protocol_version(void *opts, uint16_t ver);
extern void sec_protocol_options_set_verify_block(
    void *opts, void (^block)(void *metadata, void *sec_trust, void (^complete)(bool)), void *queue);
extern uint16_t sec_protocol_metadata_get_negotiated_tls_protocol_version(void *metadata);

extern const void * const _nw_parameters_configure_protocol_default_configuration;
extern const void * const _nw_content_context_default_message;
extern id nw_parameters_create_secure_tcp(void (^configure_tls)(id), const void *configure_tcp);
extern void *nw_tls_copy_sec_protocol_options(id tls_opts);
extern id nw_listener_create(id params);
extern void nw_listener_set_queue(id listener, void *queue);
extern void nw_listener_set_state_changed_handler(id listener, void (^handler)(int state, id error));
extern void nw_listener_set_new_connection_handler(id listener, void (^handler)(id conn));
extern void nw_listener_start(id listener);
extern void nw_listener_cancel(id listener);
extern uint16_t nw_listener_get_port(id listener);
extern id nw_endpoint_create_host(const char *hostname, const char *port);
extern id nw_connection_create(id endpoint, id params);
extern void nw_connection_set_queue(id conn, void *queue);
extern void nw_connection_set_state_changed_handler(id conn, void (^handler)(int state, id error));
extern void nw_connection_start(id conn);
extern void nw_connection_cancel(id conn);
extern void nw_connection_send(id conn, void *content, const void *ctx, bool is_complete, void (^completion)(id error));
extern void nw_connection_receive(id conn, uint32_t min_len, uint32_t max_len,
                                  void (^completion)(void *content, id ctx, bool is_complete, id error));

extern void *dispatch_queue_create(const char *label, void *attr);
extern void *dispatch_semaphore_create(long val);
extern long dispatch_semaphore_signal(void *sem);
extern long dispatch_semaphore_wait(void *sem, uint64_t timeout);
extern uint64_t dispatch_time(uint64_t when, int64_t delta);
extern void *dispatch_data_create(const void *buf, size_t size, void *queue, void (^destructor)(void));
extern void *dispatch_data_create_map(void *data, const void **buffer_ptr, size_t *size_ptr);

extern int curl_global_init(long flags);
extern void *curl_easy_init(void);
extern int curl_easy_setopt(void *curl, int opt, ...);
extern int curl_easy_perform(void *curl);
extern int curl_easy_getinfo(void *curl, int info, ...);
extern void curl_easy_cleanup(void *curl);

extern int open(const char *path, int oflag, ...);
extern long write(int fd, const void *buf, size_t n);
extern int close(int fd);
extern int snprintf(char *buf, size_t sz, const char *fmt, ...);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern size_t strlen(const char *s);
extern int puts(const char *s);

typedef struct {
    char buf[256];
    size_t len;
} CurlBuf;

static size_t curl_write_cb(const char *ptr, size_t size, size_t nmemb, void *ud) {
    CurlBuf *cb = (CurlBuf *)ud;
    size_t n = size * nmemb;
    size_t avail = sizeof(cb->buf) - 1 - cb->len;
    size_t take = n < avail ? n : avail;
    if (take > 0) {
        memcpy(cb->buf + cb->len, ptr, take);
        cb->len += take;
        cb->buf[cb->len] = '\0';
    }
    return n;
}

static void *g_root_anchors = 0;
static int g_delegate_trust_ok = 0;

static void delegate_challenge(id self, SEL _cmd, id session, id challenge,
                               void (^completion)(long disposition, id credential)) {
    (void)self; (void)_cmd; (void)session;
    id space = ((id (*)(id, SEL))objc_msgSend)(challenge, sel_registerName("protectionSpace"));
    void *serverTrust = ((void *(*)(id, SEL))objc_msgSend)(space, sel_registerName("serverTrust"));
    if (serverTrust && g_root_anchors) {
        SecTrustSetAnchorCertificates(serverTrust, g_root_anchors);
        SecTrustSetAnchorCertificatesOnly(serverTrust, 1);
        void *err = 0;
        if (SecTrustEvaluateWithError(serverTrust, &err)) {
            g_delegate_trust_ok = 1;
            id cred = ((id (*)(id, SEL, void *))objc_msgSend)(
                (id)objc_getClass("NSURLCredential"), sel_registerName("credentialForTrust:"), serverTrust);
            completion(0 /* NSURLSessionAuthChallengeUseCredential */, cred);
            return;
        }
    }
    completion(2 /* NSURLSessionAuthChallengeCancelAuthenticationChallenge */, 0);
}

static int eval_chain(void *certs, void *anchors, signed char anchors_only,
                      const char *host, double cf_date, uint32_t *out_res, long *out_count) {
    void *hostStr = host ? CFStringCreateWithCString(0, host, 0x08000100U) : 0;
    void *policy = SecPolicyCreateSSL(1, hostStr);
    void *trust = 0;
    if (SecTrustCreateWithCertificates(certs, policy, &trust) != 0 || !trust) return -1;
    if (anchors) SecTrustSetAnchorCertificates(trust, anchors);
    SecTrustSetAnchorCertificatesOnly(trust, anchors_only);
    if (cf_date != 0.0) {
        void *dt = CFDateCreate(0, cf_date);
        if (dt) {
            SecTrustSetVerifyDate(trust, dt);
            CFRelease(dt);
        }
    }
    void *err = 0;
    signed char ok = SecTrustEvaluateWithError(trust, &err);
    if (out_res) {
        uint32_t r = 0;
        SecTrustGetTrustResult(trust, &r);
        *out_res = r;
    }
    if (out_count) {
        *out_count = SecTrustGetCertificateCount(trust);
    }
    if (err) CFRelease(err);
    CFRelease(trust);
    CFRelease(policy);
    if (hostStr) CFRelease(hostStr);
    return ok ? 1 : 0;
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    void *rootCert = SecCertificateCreateWithData(0, CFDataCreate(0, kRootCaDer, (long)sizeof(kRootCaDer)));
    void *interCert = SecCertificateCreateWithData(0, CFDataCreate(0, kInterCaDer, (long)sizeof(kInterCaDer)));
    void *leafCert = SecCertificateCreateWithData(0, CFDataCreate(0, kLeafCertDer, (long)sizeof(kLeafCertDer)));
    void *evilCert = SecCertificateCreateWithData(0, CFDataCreate(0, kEvilChildDer, (long)sizeof(kEvilChildDer)));
    if (!rootCert || !interCert || !leafCert || !evilCert) return 1;

    uint8_t badLeafDer[sizeof(kLeafCertDer)];
    memcpy(badLeafDer, kLeafCertDer, sizeof(kLeafCertDer));
    badLeafDer[sizeof(badLeafDer) - 4] ^= 0x04U;
    void *badLeafCert = SecCertificateCreateWithData(0, CFDataCreate(0, badLeafDer, (long)sizeof(badLeafDer)));
    if (!badLeafCert) return 2;

    const void *rootPtrs[1] = { rootCert };
    void *rootArr = CFArrayCreate(0, rootPtrs, 1, &kCFTypeArrayCallBacks);
    g_root_anchors = rootArr;

    const void *chainPtrs[2] = { leafCert, interCert };
    void *chainArr = CFArrayCreate(0, chainPtrs, 2, &kCFTypeArrayCallBacks);

    const void *badChainPtrs[2] = { badLeafCert, interCert };
    void *badChainArr = CFArrayCreate(0, badChainPtrs, 2, &kCFTypeArrayCallBacks);

    const void *evilChainPtrs[3] = { evilCert, leafCert, interCert };
    void *evilChainArr = CFArrayCreate(0, evilChainPtrs, 3, &kCFTypeArrayCallBacks);

    const void *emptyArr = CFArrayCreate(0, 0, 0, &kCFTypeArrayCallBacks);

    // 1. Stock Security.framework + host com.apple.trustd.agent: 3-tier mixed PKI
    //    (RSA-2048 Root -> ECDSA P-384 Inter -> ECDSA P-256 Leaf) for DNS, wildcard, IPv4, IPv6.
    long chainCount = 0;
    uint32_t tr = 0;
    if (eval_chain(chainArr, rootArr, 1, "localhost", 0.0, &tr, &chainCount) != 1) return 10;
    if (chainCount != 3) return 11;
    if (eval_chain(chainArr, rootArr, 1, "api.test.local", 0.0, 0, 0) != 1) return 12;
    if (eval_chain(chainArr, rootArr, 1, "127.0.0.1", 0.0, 0, 0) != 1) return 13;
    if (eval_chain(chainArr, rootArr, 1, "::1", 0.0, 0, 0) != 1) return 14;

    // 2. Negative security enforcement via com.apple.trustd.agent:
    //    - wrong hostname & multi-level wildcard rejected
    //    - missing/untrusted anchor rejected
    //    - expired verifyDate (year 2045 = CFAbsoluteTime ~1.4e9) rejected
    //    - 1-bit tampered signature rejected with kSecTrustResultFatalTrustFailure (6)
    //    - non-CA leaf signing child (BasicConstraints CA=FALSE) rejected
    if (eval_chain(chainArr, rootArr, 1, "wrong.example.com", 0.0, 0, 0) != 0) return 20;
    if (eval_chain(chainArr, rootArr, 1, "a.b.test.local", 0.0, 0, 0) != 0) return 21;
    if (eval_chain(chainArr, (void *)emptyArr, 1, "localhost", 0.0, 0, 0) != 0) return 22;
    if (eval_chain(chainArr, rootArr, 1, "localhost", 1420000000.0, 0, 0) != 0) return 23;
    tr = 0;
    if (eval_chain(badChainArr, rootArr, 1, "localhost", 0.0, &tr, 0) != 0 || tr != 6U) return 24;
    if (eval_chain(evilChainArr, rootArr, 1, "evil.local", 0.0, 0, 0) != 0) return 25;

    // 3. Build server TLS identity (Leaf P-256 + Intermediate P-384 chain) for Network.framework TLS 1.3.
    void *kattrs = CFDictionaryCreateMutable(0, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int bits = 256;
    CFDictionarySetValue(kattrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(kattrs, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
    CFDictionarySetValue(kattrs, kSecAttrKeySizeInBits, CFNumberCreate(0, 3, &bits));
    void *privKey = SecKeyCreateWithData(CFDataCreate(0, kLeafKeyX963, (long)sizeof(kLeafKeyX963)), kattrs, 0);
    if (!privKey) return 30;
    void *ident = SecIdentityCreate(0, leafCert, privKey);
    const void *extraPtrs[1] = { interCert };
    void *extraArr = CFArrayCreate(0, extraPtrs, 1, &kCFTypeArrayCallBacks);
    void *secIdent = sec_identity_create_with_certificates(ident, extraArr);
    if (!secIdent) return 31;

    // 4. Stock Network.framework (libboringssl) TLS 1.3 loopback server + client verified by SecTrustEvaluateWithError!
    void *q = dispatch_queue_create("macosarm.tls13.test", 0);
    id srvParams = nw_parameters_create_secure_tcp(^(id tls_opts) {
        void *sec_opts = nw_tls_copy_sec_protocol_options(tls_opts);
        sec_protocol_options_set_min_tls_protocol_version(sec_opts, 0x0304U /* TLSv1.3 */);
        sec_protocol_options_set_local_identity(sec_opts, secIdent);
    }, _nw_parameters_configure_protocol_default_configuration);
    id listener = nw_listener_create(srvParams);
    if (!listener) return 32;

    void *ready_sem = dispatch_semaphore_create(0);
    static uint16_t tls_port = 0;
    nw_listener_set_queue(listener, q);
    nw_listener_set_state_changed_handler(listener, ^(int state, id lerr) {
        (void)lerr;
        if (state == 2) {
            tls_port = nw_listener_get_port(listener);
            dispatch_semaphore_signal(ready_sem);
        } else if (state == 3) {
            dispatch_semaphore_signal(ready_sem);
        }
    });
    nw_listener_set_new_connection_handler(listener, ^(id sconn) {
        nw_connection_set_queue(sconn, q);
        nw_connection_start(sconn);
        nw_connection_receive(sconn, 1U, 4096U, ^(void *content, id ctx, bool is_complete, id rerr) {
            (void)ctx; (void)is_complete;
            if (!rerr && content) {
                const void *ptr = 0;
                size_t sz = 0;
                void *mapped = dispatch_data_create_map(content, &ptr, &sz);
                if (mapped && ptr && sz == 11U && memcmp(ptr, "tls13-hello", 11U) == 0) {
                    void *reply = dispatch_data_create("tls13-world", 11U, q, 0);
                    nw_connection_send(sconn, reply, _nw_content_context_default_message, true, ^(id serr) {
                        (void)serr;
                        nw_connection_cancel(sconn);
                    });
                } else {
                    const char *http =
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        "Content-Length: 21\r\nConnection: close\r\n\r\nhttps_tls13_verified!";
                    void *reply = dispatch_data_create(http, strlen(http), q, 0);
                    nw_connection_send(sconn, reply, _nw_content_context_default_message, true, ^(id serr) {
                        (void)serr;
                        nw_connection_cancel(sconn);
                    });
                }
            }
        });
    });
    nw_listener_start(listener);
    if (dispatch_semaphore_wait(ready_sem, dispatch_time(0, 5000000000LL)) != 0 || tls_port == 0) return 33;

    void *nw_done = dispatch_semaphore_create(0);
    static int nw_tls_ok = 0;
    static uint16_t neg_ver = 0;
    static int nw_trust_ok = 0;

    id cliParams = nw_parameters_create_secure_tcp(^(id tls_opts) {
        void *sec_opts = nw_tls_copy_sec_protocol_options(tls_opts);
        sec_protocol_options_set_min_tls_protocol_version(sec_opts, 0x0304U);
        sec_protocol_options_set_verify_block(sec_opts, ^(void *metadata, void *sec_trust, void (^complete)(bool)) {
            neg_ver = sec_protocol_metadata_get_negotiated_tls_protocol_version(metadata);
            void *tref = sec_trust_copy_ref(sec_trust);
            bool ok = false;
            if (tref) {
                SecTrustSetAnchorCertificates(tref, rootArr);
                SecTrustSetAnchorCertificatesOnly(tref, 1);
                void *terr = 0;
                ok = SecTrustEvaluateWithError(tref, &terr) != 0;
                if (terr) CFRelease(terr);
                CFRelease(tref);
            }
            if (ok) nw_trust_ok = 1;
            complete(ok);
        }, q);
    }, _nw_parameters_configure_protocol_default_configuration);

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)tls_port);
    id ep = nw_endpoint_create_host("127.0.0.1", port_str);
    id client = nw_connection_create(ep, cliParams);
    nw_connection_set_queue(client, q);
    nw_connection_set_state_changed_handler(client, ^(int state, id cerr) {
        (void)cerr;
        if (state == 3) {
            void *msg = dispatch_data_create("tls13-hello", 11U, q, 0);
            nw_connection_send(client, msg, _nw_content_context_default_message, true, ^(id serr) {
                if (serr) { dispatch_semaphore_signal(nw_done); return; }
                nw_connection_receive(client, 1U, 64U, ^(void *content, id ctx, bool is_complete, id rerr) {
                    (void)ctx; (void)is_complete;
                    if (!rerr && content) {
                        const void *ptr = 0;
                        size_t sz = 0;
                        void *mapped = dispatch_data_create_map(content, &ptr, &sz);
                        if (mapped && ptr && sz == 11U && memcmp(ptr, "tls13-world", 11U) == 0) {
                            nw_tls_ok = 1;
                        }
                    }
                    dispatch_semaphore_signal(nw_done);
                });
            });
        } else if (state == 4 || state == 5) {
            dispatch_semaphore_signal(nw_done);
        }
    });
    nw_connection_start(client);
    dispatch_semaphore_wait(nw_done, dispatch_time(0, 6000000000LL));
    nw_connection_cancel(client);
    if (!nw_tls_ok || !nw_trust_ok || neg_ver != 0x0304U) return 34;

    // 5a. Stock NSURLSession negative test: without custom anchor delegate, unanchored HTTPS MUST fail!
    char url[128];
    snprintf(url, sizeof(url), "https://127.0.0.1:%u/untrusted", (unsigned)tls_port);
    id cfg0 = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSURLSessionConfiguration"), sel_registerName("ephemeralSessionConfiguration"));
    id sess0 = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("NSURLSession"), sel_registerName("sessionWithConfiguration:"), cfg0);
    id nsUrl0 = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("NSURL"), sel_registerName("URLWithString:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(
            (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), url));
    void *untrusted_sem = dispatch_semaphore_create(0);
    static int untrusted_rejected = 0;
    id task0 = ((id (*)(id, SEL, id, void (^)(id, id, id)))objc_msgSend)(
        sess0, sel_registerName("dataTaskWithURL:completionHandler:"), nsUrl0, ^(id data, id resp, id err) {
            (void)resp;
            if (err && !data) untrusted_rejected = 1;
            dispatch_semaphore_signal(untrusted_sem);
        });
    ((void (*)(id, SEL))objc_msgSend)(task0, sel_registerName("resume"));
    dispatch_semaphore_wait(untrusted_sem, dispatch_time(0, 6000000000LL));
    if (!untrusted_rejected) return 40;

    // 5b. Stock NSURLSession HTTPS with delegate calling SecTrustEvaluateWithError against our Root CA!
    Class delCls = objc_allocateClassPair(objc_getClass("NSObject"), "TlsHttpsProbeDelegate", 0);
    class_addMethod(delCls, sel_registerName("URLSession:didReceiveChallenge:completionHandler:"),
                    (void *)delegate_challenge, "v@:@@@");
    objc_registerClassPair(delCls);
    id delegate = ((id (*)(id, SEL))objc_msgSend)((id)delCls, sel_registerName("new"));
    id cfg1 = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSURLSessionConfiguration"), sel_registerName("ephemeralSessionConfiguration"));
    id sess1 = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
        (id)objc_getClass("NSURLSession"),
        sel_registerName("sessionWithConfiguration:delegate:delegateQueue:"), cfg1, delegate, 0);
    snprintf(url, sizeof(url), "https://127.0.0.1:%u/nsurl", (unsigned)tls_port);
    id nsUrl1 = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("NSURL"), sel_registerName("URLWithString:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(
            (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), url));
    void *https_sem = dispatch_semaphore_create(0);
    static int nsurl_https_ok = 0;
    id task1 = ((id (*)(id, SEL, id, void (^)(id, id, id)))objc_msgSend)(
        sess1, sel_registerName("dataTaskWithURL:completionHandler:"), nsUrl1, ^(id data, id resp, id err) {
            (void)resp;
            if (!err && data) {
                const char *bytes = ((const char *(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
                size_t len = ((size_t (*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
                if (len == 21U && memcmp(bytes, "https_tls13_verified!", 21U) == 0) {
                    nsurl_https_ok = 1;
                }
            }
            dispatch_semaphore_signal(https_sem);
        });
    ((void (*)(id, SEL))objc_msgSend)(task1, sel_registerName("resume"));
    dispatch_semaphore_wait(https_sem, dispatch_time(0, 6000000000LL));
    if (!nsurl_https_ok || !g_delegate_trust_ok) return 41;

    // 6. Stock libcurl.4.dylib HTTPS with strict CA verification (CURLOPT_CAINFO + VERIFYPEER + VERIFYHOST)!
    int fd = open("/root_ca.pem", 0x0601 /* O_WRONLY | O_CREAT | O_TRUNC */, 0644);
    if (fd < 0) return 50;
    size_t pem_len = strlen(kRootCaPem);
    if (write(fd, kRootCaPem, pem_len) != (long)pem_len) { close(fd); return 51; }
    close(fd);

    snprintf(url, sizeof(url), "https://127.0.0.1:%u/curl", (unsigned)tls_port);
    curl_global_init(3L);
    void *curl = curl_easy_init();
    if (!curl) return 52;
    CurlBuf cb = {{0}, 0};
    curl_easy_setopt(curl, 10002 /* CURLOPT_URL */, url);
    curl_easy_setopt(curl, 10065 /* CURLOPT_CAINFO */, "/root_ca.pem");
    curl_easy_setopt(curl, 64 /* CURLOPT_SSL_VERIFYPEER */, 1L);
    curl_easy_setopt(curl, 81 /* CURLOPT_SSL_VERIFYHOST */, 2L);
    curl_easy_setopt(curl, 20011 /* CURLOPT_WRITEFUNCTION */, (void *)curl_write_cb);
    curl_easy_setopt(curl, 10001 /* CURLOPT_WRITEDATA */, &cb);
    int cres = curl_easy_perform(curl);
    long ccode = 0;
    curl_easy_getinfo(curl, 0x200002 /* CURLINFO_RESPONSE_CODE */, &ccode);
    curl_easy_cleanup(curl);
    nw_listener_cancel(listener);
    if (cres != 0 || ccode != 200L || cb.len != 21U || memcmp(cb.buf, "https_tls13_verified!", 21U) != 0) {
        return 53;
    }

    objc_autoreleasePoolPop(pool);
    return puts("stock tls13 trustd https") < 0 ? 54 : 43;
}
