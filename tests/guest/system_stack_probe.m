#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef struct { size_t location; size_t length; } NSRange_t;

extern Class objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern void *dispatch_queue_create(const char *label, void *attr);
extern void *dispatch_semaphore_create(long val);
extern long dispatch_semaphore_signal(void *sem);
extern long dispatch_semaphore_wait(void *sem, uint64_t timeout);
extern uint64_t dispatch_time(uint64_t when, int64_t delta);
extern void *dispatch_data_create(const void *buf, size_t size, void *queue, void (^destructor)(void));
extern void *dispatch_data_create_map(void *data, const void **buffer_ptr, size_t *size_ptr);
extern size_t dispatch_data_get_size(void *data);

// libcompression.dylib
extern size_t compression_encode_buffer(uint8_t *dst, size_t dst_size,
                                        const uint8_t *src, size_t src_size,
                                        void *scratch, int algorithm);
extern size_t compression_decode_buffer(uint8_t *dst, size_t dst_size,
                                        const uint8_t *src, size_t src_size,
                                        void *scratch, int algorithm);

// libcommonCrypto.dylib (re-exported via libSystem.B.dylib)
extern unsigned char *CC_SHA256(const void *data, uint32_t len, unsigned char *md);
extern void CCHmac(uint32_t algorithm, const void *key, size_t keyLength,
                   const void *data, size_t dataLength, void *macOut);
extern int CCCrypt(uint32_t op, uint32_t alg, uint32_t options,
                   const void *key, size_t keyLength, const void *iv,
                   const void *dataIn, size_t dataInLength,
                   void *dataOut, size_t dataOutAvailable, size_t *dataOutMoved);
extern int CCKeyDerivationPBKDF(uint32_t algorithm, const char *password, size_t passwordLen,
                                const uint8_t *salt, size_t saltLen, uint32_t prf,
                                uint32_t rounds, uint8_t *derivedKey, size_t derivedKeyLen);

// libxml2.2.dylib
typedef struct {
    int type;
    void *nodesetval;
    int boolval;
    double floatval;
    unsigned char *stringval;
} xmlXPathObject_t;
extern void *xmlReadMemory(const char *buf, int size, const char *url, const char *encoding, int options);
extern void xmlFreeDoc(void *doc);
extern void *xmlXPathNewContext(void *doc);
extern xmlXPathObject_t *xmlXPathEvalExpression(const unsigned char *str, void *ctx);
extern void xmlXPathFreeObject(xmlXPathObject_t *obj);
extern void xmlXPathFreeContext(void *ctx);

// Network.framework
extern const void * const _nw_parameters_configure_protocol_disable;
extern const void * const _nw_parameters_configure_protocol_default_configuration;
extern const void * const _nw_content_context_default_message;
extern id nw_parameters_create_secure_tcp(const void *configure_tls, const void *configure_tcp);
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
extern void nw_connection_send(id conn, void *content, const void *ctx, bool is_complete,
                               void (^completion)(id error));
extern void nw_connection_receive(id conn, uint32_t min_len, uint32_t max_len,
                                  void (^completion)(void *content, id ctx, bool is_complete, id error));

extern int snprintf(char *buf, size_t sz, const char *fmt, ...);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern size_t strlen(const char *s);
extern int puts(const char *s);

int main(void) {
    // 1. Stock libcompression.dylib: LZ4 (0x100), LZFSE (0x801), ZLIB (0x205)
    static uint8_t raw_in[4096];
    static uint8_t comp_buf[8192];
    static uint8_t decomp_buf[4096];
    for (size_t i = 0; i < sizeof(raw_in); ++i) {
        raw_in[i] = (uint8_t)("mac-os-arm-compression-block-0123456789ABCDEF!"[i % 46]);
    }
    const int algos[3] = {0x100 /* LZ4 */, 0x801 /* LZFSE */, 0x205 /* ZLIB */};
    for (int a = 0; a < 3; ++a) {
        size_t csz = compression_encode_buffer(comp_buf, sizeof(comp_buf), raw_in, sizeof(raw_in), 0, algos[a]);
        if (csz == 0 || csz >= sizeof(raw_in)) return 10 + a;
        size_t dsz = compression_decode_buffer(decomp_buf, sizeof(decomp_buf), comp_buf, csz, 0, algos[a]);
        if (dsz != sizeof(raw_in) || memcmp(decomp_buf, raw_in, sizeof(raw_in)) != 0) return 15 + a;
    }

    // 2. Stock CommonCrypto: SHA-256 (NIST), HMAC-SHA256 (RFC 4231), AES-256-CBC + PKCS7, PBKDF2
    unsigned char sha[32] = {0};
    CC_SHA256("abc", 3U, sha);
    const unsigned char want_sha[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    if (memcmp(sha, want_sha, 32) != 0) return 20;

    unsigned char mac[32] = {0};
    CCHmac(2U /* kCCHmacAlgSHA256 */, "Jefe", 4U, "what do ya want for nothing?", 28U, mac);
    const unsigned char want_mac[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
    };
    if (memcmp(mac, want_mac, 32) != 0) return 21;

    uint8_t key1[32] = {0}, key2[32] = {0};
    const uint8_t salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    if (CCKeyDerivationPBKDF(2U /* kCCPBKDF2 */, "hunter2", 7U, salt, 8U,
                             3U /* kCCPRFHmacAlgSHA256 */, 256U, key1, 32U) != 0) return 22;
    if (CCKeyDerivationPBKDF(2U, "hunter2", 7U, salt, 8U, 3U, 256U, key2, 32U) != 0) return 23;
    if (memcmp(key1, key2, 32) != 0) return 24;

    const uint8_t iv[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};
    const char *plain = "AES-256-CBC payload on macOS 27!";
    size_t plain_len = strlen(plain);
    uint8_t cipher[64] = {0}, decrypted[64] = {0};
    size_t clen = 0, dlen = 0;
    if (CCCrypt(0U /* kCCEncrypt */, 0U /* kCCAlgorithmAES */, 1U /* kCCOptionPKCS7Padding */,
                key1, 32U, iv, plain, plain_len, cipher, sizeof(cipher), &clen) != 0) return 25;
    if (clen <= plain_len || memcmp(cipher, plain, plain_len) == 0) return 26;
    if (CCCrypt(1U /* kCCDecrypt */, 0U, 1U,
                key1, 32U, iv, cipher, clen, decrypted, sizeof(decrypted), &dlen) != 0) return 27;
    if (dlen != plain_len || memcmp(decrypted, plain, plain_len) != 0) return 28;

    // 3. Stock libxml2.2.dylib: DOM parse + XPath string evaluation
    const char *xml = "<root><item id='1'>alpha</item><item id='2'>macos27-arm64</item></root>";
    void *doc = xmlReadMemory(xml, (int)strlen(xml), "probe.xml", 0, 0);
    if (!doc) return 30;
    void *xctx = xmlXPathNewContext(doc);
    if (!xctx) return 31;
    xmlXPathObject_t *xobj = xmlXPathEvalExpression((const unsigned char *)"string(//item[@id='2'])", xctx);
    if (!xobj || !xobj->stringval || strcmp((const char *)xobj->stringval, "macos27-arm64") != 0) return 32;
    xmlXPathFreeObject(xobj);
    xmlXPathFreeContext(xctx);
    xmlFreeDoc(doc);

    // 4. Stock Foundation ICU NSRegularExpression + NSKeyedArchiver/Unarchiver
    void *pool = objc_autoreleasePoolPush();
    id pat = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), "[a-z]+-([0-9]+)");
    id subject = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), "hello macos-27 world");
    id err = 0;
    id regex = ((id (*)(id, SEL, id, size_t, id *))objc_msgSend)(
        (id)objc_getClass("NSRegularExpression"),
        sel_registerName("regularExpressionWithPattern:options:error:"), pat, 0U, &err);
    if (!regex || err) return 40;
    NSRange_t full_range = {0U, 20U};
    id match = ((id (*)(id, SEL, id, size_t, NSRange_t))objc_msgSend)(
        regex, sel_registerName("firstMatchInString:options:range:"), subject, 0U, full_range);
    if (!match) return 41;
    NSRange_t grp1 = ((NSRange_t (*)(id, SEL, size_t))objc_msgSend)(match, sel_registerName("rangeAtIndex:"), 1U);
    id sub = ((id (*)(id, SEL, NSRange_t))objc_msgSend)(subject, sel_registerName("substringWithRange:"), grp1);
    const char *sub_c = ((const char *(*)(id, SEL))objc_msgSend)(sub, sel_registerName("UTF8String"));
    if (!sub_c || strcmp(sub_c, "27") != 0) return 42;

    id k1 = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), "ver");
    id dict = ((id (*)(id, SEL, id, id))objc_msgSend)(
        (id)objc_getClass("NSDictionary"), sel_registerName("dictionaryWithObject:forKey:"), sub, k1);
    id arch = ((id (*)(id, SEL, id, bool, id *))objc_msgSend)(
        (id)objc_getClass("NSKeyedArchiver"),
        sel_registerName("archivedDataWithRootObject:requiringSecureCoding:error:"), dict, true, &err);
    if (!arch || err) return 43;
    id unarch = ((id (*)(id, SEL, Class, id, id *))objc_msgSend)(
        (id)objc_getClass("NSKeyedUnarchiver"),
        sel_registerName("unarchivedObjectOfClass:fromData:error:"),
        objc_getClass("NSDictionary"), arch, &err);
    if (!unarch || err) return 44;
    id got_val = ((id (*)(id, SEL, id))objc_msgSend)(unarch, sel_registerName("objectForKey:"), k1);
    const char *got_c = got_val ? ((const char *(*)(id, SEL))objc_msgSend)(got_val, sel_registerName("UTF8String")) : 0;
    if (!got_c || strcmp(got_c, "27") != 0) return 45;

    // 5. Stock Apple Network.framework: nw_listener + nw_connection loopback echo!
    void *q = dispatch_queue_create("macosarm.nw.test", 0);
    id params = nw_parameters_create_secure_tcp(
        _nw_parameters_configure_protocol_disable,
        _nw_parameters_configure_protocol_default_configuration);
    id listener = nw_listener_create(params);
    if (!q || !params || !listener) return 50;

    void *ready_sem = dispatch_semaphore_create(0);
    void *done_sem = dispatch_semaphore_create(0);
    static uint16_t listen_port = 0;
    static int nw_echo_ok = 0;
    listen_port = 0;
    nw_echo_ok = 0;

    nw_listener_set_queue(listener, q);
    nw_listener_set_state_changed_handler(listener, ^(int state, id lerr) {
        (void)lerr;
        if (state == 2 /* nw_listener_state_ready */) {
            listen_port = nw_listener_get_port(listener);
            dispatch_semaphore_signal(ready_sem);
        } else if (state == 3 /* nw_listener_state_failed */) {
            dispatch_semaphore_signal(ready_sem);
        }
    });
    nw_listener_set_new_connection_handler(listener, ^(id server_conn) {
        nw_connection_set_queue(server_conn, q);
        nw_connection_start(server_conn);
        nw_connection_receive(server_conn, 1U, 64U, ^(void *content, id ctx, bool is_complete, id rerr) {
            (void)ctx; (void)is_complete;
            if (!rerr && content) {
                const void *ptr = 0;
                size_t sz = 0;
                void *mapped = dispatch_data_create_map(content, &ptr, &sz);
                if (mapped && ptr && sz == 7U && memcmp(ptr, "ping-nw", 7U) == 0) {
                    void *reply = dispatch_data_create("pong-nw", 7U, q, 0);
                    nw_connection_send(server_conn, reply, _nw_content_context_default_message, true, ^(id serr) {
                        (void)serr;
                    });
                }
            }
        });
    });
    nw_listener_start(listener);

    if (dispatch_semaphore_wait(ready_sem, dispatch_time(0, 5000000000LL)) != 0 || listen_port == 0) {
        nw_listener_cancel(listener);
        return 51;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)listen_port);
    id ep = nw_endpoint_create_host("127.0.0.1", port_str);
    id client = nw_connection_create(ep, params);
    if (!ep || !client) {
        nw_listener_cancel(listener);
        return 52;
    }
    nw_connection_set_queue(client, q);
    nw_connection_set_state_changed_handler(client, ^(int state, id cerr) {
        (void)cerr;
        if (state == 3 /* nw_connection_state_ready */) {
            void *msg = dispatch_data_create("ping-nw", 7U, q, 0);
            nw_connection_send(client, msg, _nw_content_context_default_message, true, ^(id serr) {
                if (serr) { dispatch_semaphore_signal(done_sem); return; }
                nw_connection_receive(client, 1U, 64U, ^(void *content, id ctx, bool is_complete, id rerr) {
                    (void)ctx; (void)is_complete;
                    if (!rerr && content) {
                        const void *ptr = 0;
                        size_t sz = 0;
                        void *mapped = dispatch_data_create_map(content, &ptr, &sz);
                        if (mapped && ptr && sz == 7U && memcmp(ptr, "pong-nw", 7U) == 0) {
                            nw_echo_ok = 1;
                        }
                    }
                    dispatch_semaphore_signal(done_sem);
                });
            });
        } else if (state == 4 /* nw_connection_state_failed */) {
            dispatch_semaphore_signal(done_sem);
        }
    });
    nw_connection_start(client);

    long waited = dispatch_semaphore_wait(done_sem, dispatch_time(0, 5000000000LL));
    nw_connection_cancel(client);
    nw_listener_cancel(listener);
    objc_autoreleasePoolPop(pool);
    if (waited != 0 || !nw_echo_ok) return 53;

    puts("stock system stack");
    return 43;
}
