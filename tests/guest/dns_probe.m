#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "../test_x509_fixtures.h"

typedef void *id;
typedef void *SEL;
typedef void *Class;

struct sockaddr {
    uint8_t sa_len;
    uint8_t sa_family;
    char sa_data[14];
};

struct sockaddr_in {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    char sin_zero[8];
};

struct addrinfo {
    int ai_flags;
    int ai_family;
    int ai_socktype;
    int ai_protocol;
    uint32_t ai_addrlen;
    char *ai_canonname;
    struct sockaddr *ai_addr;
    struct addrinfo *ai_next;
};

typedef void *DNSServiceRef;
typedef uint32_t DNSServiceFlags;
typedef uint32_t DNSServiceProtocol;
typedef int32_t DNSServiceErrorType;

typedef void (*DNSServiceGetAddrInfoReply)(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType errorCode,
    const char *hostname,
    const struct sockaddr *address,
    uint32_t ttl,
    void *context);

typedef void (*DNSServiceQueryRecordReply)(
    DNSServiceRef sdRef,
    DNSServiceFlags flags,
    uint32_t interfaceIndex,
    DNSServiceErrorType errorCode,
    const char *fullname,
    uint16_t rrtype,
    uint16_t rrclass,
    uint16_t rdlen,
    const void *rdata,
    uint32_t ttl,
    void *context);

extern int getaddrinfo(const char *host, const char *serv, const struct addrinfo *hints, struct addrinfo **res);
extern void freeaddrinfo(struct addrinfo *ai);
extern int getnameinfo(const struct sockaddr *sa, uint32_t salen, char *host, uint32_t hostlen,
                       char *serv, uint32_t servlen, int flags);

extern DNSServiceErrorType DNSServiceCreateConnection(DNSServiceRef *sdRef);
extern DNSServiceErrorType DNSServiceGetAddrInfo(
    DNSServiceRef *sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
    DNSServiceProtocol protocol, const char *hostname,
    DNSServiceGetAddrInfoReply callBack, void *context);
extern DNSServiceErrorType DNSServiceQueryRecord(
    DNSServiceRef *sdRef, DNSServiceFlags flags, uint32_t interfaceIndex,
    const char *fullname, uint16_t rrtype, uint16_t rrclass,
    DNSServiceQueryRecordReply callBack, void *context);
extern DNSServiceErrorType DNSServiceProcessResult(DNSServiceRef sdRef);
extern void DNSServiceRefDeallocate(DNSServiceRef sdRef);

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
extern void *CFDictionaryCreateMutable(void *, long, const void *, const void *);
extern void CFDictionarySetValue(void *, const void *, const void *);
extern void *CFNumberCreate(void *, long, const void *);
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
extern int32_t SecTrustSetAnchorCertificates(void *trust, void *anchors);
extern int32_t SecTrustSetAnchorCertificatesOnly(void *trust, signed char only);
extern signed char SecTrustEvaluateWithError(void *trust, void **err);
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
extern void *dispatch_data_create(const void *buf, size_t size, void *queue, void *destructor);
extern void *dispatch_data_create_map(void *data, const void **buf_ptr, size_t *size_ptr);

extern long curl_global_init(long flags);
extern void *curl_easy_init(void);
extern int curl_easy_setopt(void *curl, int opt, ...);
extern int curl_easy_perform(void *curl);
extern int curl_easy_getinfo(void *curl, int info, ...);
extern void curl_easy_cleanup(void *curl);

extern int open(const char *, int, ...);
extern long write(int, const void *, size_t);
extern int close(int);
extern int snprintf(char *, size_t, const char *, ...);
extern int memcmp(const void *, const void *, size_t);
extern void *memcpy(void *, const void *, size_t);
extern int strcmp(const char *, const char *);
extern size_t strlen(const char *);
extern int puts(const char *);

static void *g_root_arr = 0;
static int g_delegate_trust_ok = 0;

static void delegate_challenge(id self, SEL _cmd, id session, id challenge, void (^completion)(long, id)) {
    (void)self; (void)_cmd; (void)session;
    id space = ((id (*)(id, SEL))objc_msgSend)(challenge, sel_registerName("protectionSpace"));
    void *trust = ((void *(*)(id, SEL))objc_msgSend)(space, sel_registerName("serverTrust"));
    if (trust && g_root_arr) {
        SecTrustSetAnchorCertificates(trust, g_root_arr);
        SecTrustSetAnchorCertificatesOnly(trust, 1);
        void *err = 0;
        if (SecTrustEvaluateWithError(trust, &err)) {
            g_delegate_trust_ok = 1;
            id cred = ((id (*)(id, SEL, void *))objc_msgSend)(
                (id)objc_getClass("NSURLCredential"),
                sel_registerName("credentialForTrust:"), trust);
            completion(0, cred);
            return;
        }
        if (err) CFRelease(err);
    }
    completion(2, 0);
}

typedef struct {
    char buf[256];
    size_t len;
} CurlBuf;

static size_t curl_write_cb(const char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlBuf *cb = (CurlBuf *)userdata;
    size_t n = size * nmemb;
    if (cb->len + n < sizeof(cb->buf)) {
        memcpy(cb->buf + cb->len, ptr, n);
        cb->len += n;
        cb->buf[cb->len] = '\0';
    }
    return n;
}

typedef struct {
    int got_v4;
    int got_v6;
    int got_error;
} DnsCbState;

static void on_getaddrinfo(
    DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t ifindex,
    DNSServiceErrorType err, const char *hostname,
    const struct sockaddr *addr, uint32_t ttl, void *ctx) {
    (void)sdRef; (void)flags; (void)ifindex; (void)hostname; (void)ttl;
    DnsCbState *st = (DnsCbState *)ctx;
    if (err != 0) {
        st->got_error = err;
        return;
    }
    if (addr && addr->sa_family == 2 /* AF_INET */) {
        const uint8_t *raw = (const uint8_t *)addr;
        if (raw[4] == 127 && raw[5] == 0 && raw[6] == 0 && raw[7] == 1) {
            st->got_v4 = 1;
        }
    } else if (addr && addr->sa_family == 30 /* AF_INET6 */) {
        const uint8_t *raw = (const uint8_t *)addr;
        if (raw[23] == 1) {
            st->got_v6 = 1;
        }
    }
}

static void on_query_record(
    DNSServiceRef sdRef, DNSServiceFlags flags, uint32_t ifindex,
    DNSServiceErrorType err, const char *fullname,
    uint16_t rrtype, uint16_t rrclass, uint16_t rdlen,
    const void *rdata, uint32_t ttl, void *ctx) {
    (void)sdRef; (void)flags; (void)ifindex; (void)fullname; (void)ttl;
    DnsCbState *st = (DnsCbState *)ctx;
    if (err != 0) {
        st->got_error = err;
        return;
    }
    if (rrtype == 1 && rrclass == 1 && rdlen == 4 && rdata) {
        const uint8_t *ip = (const uint8_t *)rdata;
        if (ip[0] == 127 && ip[1] == 0 && ip[2] == 0 && ip[3] == 1) {
            st->got_v4 = 1;
        }
    }
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. POSIX getaddrinfo("localhost", "https") using virtual /etc/services + /var/run/mDNSResponder.
    struct addrinfo *res = 0;
    if (getaddrinfo("localhost", "https", 0, &res) != 0 || !res) return 10;
    int saw_v4_443 = 0, saw_v6_443 = 0;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        const uint8_t *sa = (const uint8_t *)p->ai_addr;
        if (!sa) continue;
        uint16_t port = (uint16_t)(((uint16_t)sa[2] << 8) | sa[3]);
        if (p->ai_family == 2 && sa[4] == 127 && sa[5] == 0 && sa[6] == 0 && sa[7] == 1 && port == 443) {
            saw_v4_443 = 1;
        } else if (p->ai_family == 30 && sa[23] == 1 && port == 443) {
            saw_v6_443 = 1;
        }
    }
    freeaddrinfo(res);
    if (!saw_v4_443 || !saw_v6_443) return 11;

    // 2. POSIX getaddrinfo("api.macosarm.test", "http") resolved from sysroot /etc/hosts via /var/run/mDNSResponder.
    res = 0;
    if (getaddrinfo("api.macosarm.test", "http", 0, &res) != 0 || !res) return 12;
    int saw_api_v4 = 0;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        const uint8_t *sa = (const uint8_t *)p->ai_addr;
        if (p->ai_family == 2 && sa) {
            uint16_t port = (uint16_t)(((uint16_t)sa[2] << 8) | sa[3]);
            if (sa[4] == 127 && sa[5] == 0 && sa[6] == 0 && sa[7] == 1 && port == 80) {
                saw_api_v4 = 1;
            }
        }
    }
    freeaddrinfo(res);
    if (!saw_api_v4) return 13;

    // 3. Negative getaddrinfo for nonexistent hostname must fail cleanly.
    res = 0;
    if (getaddrinfo("nonexistent.macosarm.invalid", "443", 0, &res) == 0) {
        if (res) freeaddrinfo(res);
        return 14;
    }

    // 4. Reverse DNS lookup via getnameinfo(127.0.0.1) -> PTR query.
    struct sockaddr_in lo_sa;
    lo_sa.sin_len = sizeof(lo_sa);
    lo_sa.sin_family = 2; // AF_INET
    lo_sa.sin_port = 0;
    lo_sa.sin_addr = 0x0100007fU; // 127.0.0.1 in network byte order (little-endian host)
    char rev_host[128] = {0};
    if (getnameinfo((const struct sockaddr *)&lo_sa, sizeof(lo_sa), rev_host, sizeof(rev_host), 0, 0, 0) != 0) {
        return 15;
    }
    if (strcmp(rev_host, "localhost") != 0 && strcmp(rev_host, "api.macosarm.test") != 0) return 16;

    // 5. Direct libsystem_dnssd DNSServiceGetAddrInfo("api.macosarm.test") -> standalone /var/run/mDNSResponder IPC.
    DNSServiceRef ai_ref = 0;
    DnsCbState ai_st = {0, 0, 0};
    if (DNSServiceGetAddrInfo(&ai_ref, 0, 0, 3 /* IPv4|IPv6 */, "api.macosarm.test", on_getaddrinfo, &ai_st) != 0) {
        return 20;
    }
    if (DNSServiceProcessResult(ai_ref) != 0) {
        DNSServiceRefDeallocate(ai_ref);
        return 21;
    }
    DNSServiceRefDeallocate(ai_ref);
    if (!ai_st.got_v4 || !ai_st.got_v6 || ai_st.got_error != 0) return 22;

    // 6. Direct libsystem_dnssd shared connection (DNSServiceCreateConnection + SCM_RIGHTS DNSServiceQueryRecord).
    DNSServiceRef main_ref = 0;
    if (DNSServiceCreateConnection(&main_ref) != 0 || !main_ref) return 23;
    DNSServiceRef sub_ref = main_ref;
    DnsCbState q_st = {0, 0, 0};
    if (DNSServiceQueryRecord(&sub_ref, 0x4000U /* kDNSServiceFlagsShareConnection */, 0,
                              "api.macosarm.test", 1 /* A */, 1 /* IN */, on_query_record, &q_st) != 0) {
        DNSServiceRefDeallocate(main_ref);
        return 24;
    }
    if (DNSServiceProcessResult(main_ref) != 0) {
        DNSServiceRefDeallocate(sub_ref);
        DNSServiceRefDeallocate(main_ref);
        return 25;
    }
    DNSServiceRefDeallocate(sub_ref); // exercises cancel_request (op=63)
    DNSServiceRefDeallocate(main_ref);
    if (!q_st.got_v4 || q_st.got_error != 0) return 26;

    // 7. In-process TLS 1.3 nw_listener + hostname resolution through com.apple.dnssd.service (Network.framework & NSURLSession)
    //    AND through /var/run/mDNSResponder (libcurl) with strict DNS:localhost SAN verification!
    void *rootData = CFDataCreate(0, kRootCaDer, (long)sizeof(kRootCaDer));
    void *intData = CFDataCreate(0, kInterCaDer, (long)sizeof(kInterCaDer));
    void *leafData = CFDataCreate(0, kLeafCertDer, (long)sizeof(kLeafCertDer));
    void *rootCert = SecCertificateCreateWithData(0, rootData);
    void *intCert = SecCertificateCreateWithData(0, intData);
    void *leafCert = SecCertificateCreateWithData(0, leafData);
    if (!rootCert || !intCert || !leafCert) return 30;
    const void *rootItems[1] = { rootCert };
    void *rootArr = CFArrayCreate(0, rootItems, 1, &kCFTypeArrayCallBacks);
    g_root_arr = rootArr;

    void *keyData = CFDataCreate(0, kLeafKeyX963, (long)sizeof(kLeafKeyX963));
    void *keyAttrs = CFDictionaryCreateMutable(0, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    int keyBits = 256;
    void *bitsNum = CFNumberCreate(0, 3 /* kCFNumberSInt32Type */, &keyBits);
    CFDictionarySetValue(keyAttrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom);
    CFDictionarySetValue(keyAttrs, kSecAttrKeyClass, kSecAttrKeyClassPrivate);
    CFDictionarySetValue(keyAttrs, kSecAttrKeySizeInBits, bitsNum);
    void *keyErr = 0;
    void *privKey = SecKeyCreateWithData(keyData, keyAttrs, &keyErr);
    if (!privKey) return 31;
    void *ident = SecIdentityCreate(0, leafCert, privKey);
    const void *extraCerts[1] = { intCert };
    void *extraArr = CFArrayCreate(0, extraCerts, 1, &kCFTypeArrayCallBacks);
    void *secIdent = sec_identity_create_with_certificates(ident, extraArr);
    if (!secIdent) return 32;

    void *q = dispatch_queue_create("dns.tls.probe", 0);
    id srvParams = nw_parameters_create_secure_tcp(^(id tls_opts) {
        void *sec_opts = nw_tls_copy_sec_protocol_options(tls_opts);
        sec_protocol_options_set_local_identity(sec_opts, secIdent);
        sec_protocol_options_set_min_tls_protocol_version(sec_opts, 0x0304U);
    }, _nw_parameters_configure_protocol_default_configuration);
    id listener = nw_listener_create(srvParams);
    if (!listener) return 33;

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
                if (mapped && ptr && sz == 9U && memcmp(ptr, "dns-hello", 9U) == 0) {
                    void *reply = dispatch_data_create("dns-world", 9U, q, 0);
                    nw_connection_send(sconn, reply, _nw_content_context_default_message, true, ^(id serr) {
                        (void)serr;
                        nw_connection_cancel(sconn);
                    });
                } else {
                    const char *http =
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                        "Content-Length: 17\r\nConnection: close\r\n\r\ndns_https_ok_2026";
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
    if (dispatch_semaphore_wait(ready_sem, dispatch_time(0, 5000000000LL)) != 0 || tls_port == 0) return 34;

    // 7a. Network.framework hostname resolution ("localhost") via com.apple.dnssd.service + TLS 1.3!
    void *nw_done = dispatch_semaphore_create(0);
    static int nw_ok = 0;
    static int nw_trust_ok = 0;
    static uint16_t neg_ver = 0;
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
    id ep = nw_endpoint_create_host("localhost", port_str);
    id client = nw_connection_create(ep, cliParams);
    nw_connection_set_queue(client, q);
    nw_connection_set_state_changed_handler(client, ^(int state, id cerr) {
        (void)cerr;
        if (state == 3) {
            void *msg = dispatch_data_create("dns-hello", 9U, q, 0);
            nw_connection_send(client, msg, _nw_content_context_default_message, true, ^(id serr) {
                if (serr) { dispatch_semaphore_signal(nw_done); return; }
                nw_connection_receive(client, 1U, 64U, ^(void *content, id ctx, bool is_complete, id rerr) {
                    (void)ctx; (void)is_complete;
                    if (!rerr && content) {
                        const void *ptr = 0;
                        size_t sz = 0;
                        void *mapped = dispatch_data_create_map(content, &ptr, &sz);
                        if (mapped && ptr && sz == 9U && memcmp(ptr, "dns-world", 9U) == 0) {
                            nw_ok = 1;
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
    if (!nw_ok || !nw_trust_ok || neg_ver != 0x0304U) return 35;

    // 7b. Stock NSURLSession HTTPS with hostname "localhost" (com.apple.dnssd.service + TLS 1.3 + trustd SAN check)!
    Class delCls = objc_allocateClassPair(objc_getClass("NSObject"), "DnsProbeDelegate", 0);
    class_addMethod(delCls, sel_registerName("URLSession:didReceiveChallenge:completionHandler:"),
                    (void *)delegate_challenge, "v@:@@@");
    objc_registerClassPair(delCls);
    id delegate = ((id (*)(id, SEL))objc_msgSend)((id)delCls, sel_registerName("new"));
    id cfg1 = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSURLSessionConfiguration"), sel_registerName("ephemeralSessionConfiguration"));
    id sess1 = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
        (id)objc_getClass("NSURLSession"),
        sel_registerName("sessionWithConfiguration:delegate:delegateQueue:"), cfg1, delegate, 0);
    char url[128];
    snprintf(url, sizeof(url), "https://localhost:%u/dns-nsurl", (unsigned)tls_port);
    id nsUrl1 = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("NSURL"), sel_registerName("URLWithString:"),
        ((id (*)(id, SEL, const char *))objc_msgSend)(
            (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), url));
    void *https_sem = dispatch_semaphore_create(0);
    static int nsurl_ok = 0;
    id task1 = ((id (*)(id, SEL, id, void (^)(id, id, id)))objc_msgSend)(
        sess1, sel_registerName("dataTaskWithURL:completionHandler:"), nsUrl1, ^(id data, id resp, id err) {
            (void)resp;
            if (!err && data) {
                const char *bytes = ((const char *(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
                size_t len = ((size_t (*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
                if (len == 17U && memcmp(bytes, "dns_https_ok_2026", 17U) == 0) {
                    nsurl_ok = 1;
                }
            }
            dispatch_semaphore_signal(https_sem);
        });
    ((void (*)(id, SEL))objc_msgSend)(task1, sel_registerName("resume"));
    dispatch_semaphore_wait(https_sem, dispatch_time(0, 6000000000LL));
    if (!nsurl_ok || !g_delegate_trust_ok) return 40;

    // 7c. Stock libcurl HTTPS with hostname "localhost" (/var/run/mDNSResponder + TLS + VERIFYHOST)!
    int fd = open("/root_ca.pem", 0x0601 /* O_WRONLY | O_CREAT | O_TRUNC */, 0644);
    if (fd < 0) return 50;
    size_t pem_len = strlen(kRootCaPem);
    if (write(fd, kRootCaPem, pem_len) != (long)pem_len) { close(fd); return 51; }
    close(fd);

    snprintf(url, sizeof(url), "https://localhost:%u/dns-curl", (unsigned)tls_port);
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
    if (cres != 0 || ccode != 200L || cb.len != 17U || memcmp(cb.buf, "dns_https_ok_2026", 17U) != 0) {
        return 53;
    }

    objc_autoreleasePoolPop(pool);
    return puts("stock dns mdns dnssd https") < 0 ? 54 : 43;
}
