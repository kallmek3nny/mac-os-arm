#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef void *pthread_t;
typedef struct {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
} sockaddr_in_t;

extern Class objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);
extern void *dispatch_semaphore_create(long val);
extern long dispatch_semaphore_signal(void *sem);
extern long dispatch_semaphore_wait(void *sem, uint64_t timeout);
extern uint64_t dispatch_time(uint64_t when, int64_t delta);

extern int socket(int domain, int type, int protocol);
extern int bind(int fd, const void *addr, uint32_t len);
extern int listen(int fd, int backlog);
extern int accept(int fd, void *addr, uint32_t *len);
extern int getsockname(int fd, void *addr, uint32_t *len);
extern int setsockopt(int fd, int level, int opt, const void *val, uint32_t len);
extern long recv(int fd, void *buf, size_t len, int flags);
extern long send(int fd, const void *buf, size_t len, int flags);
extern int close(int fd);
extern int pthread_create(pthread_t *t, const void *attr, void *(*fn)(void *), void *arg);
extern int pthread_join(pthread_t t, void **ret);

extern int curl_global_init(long flags);
extern void *curl_easy_init(void);
extern int curl_easy_setopt(void *curl, int opt, ...);
extern int curl_easy_perform(void *curl);
extern int curl_easy_getinfo(void *curl, int info, ...);
extern void curl_easy_cleanup(void *curl);
extern void *curl_slist_append(void *list, const char *str);
extern void curl_slist_free_all(void *list);

extern void *archive_write_new(void);
extern int archive_write_set_format_ustar(void *a);
extern int archive_write_open_memory(void *a, void *buf, size_t size, size_t *used);
extern void *archive_entry_new(void);
extern void archive_entry_set_pathname(void *e, const char *p);
extern void archive_entry_set_size(void *e, int64_t sz);
extern void archive_entry_set_filetype(void *e, unsigned int ft);
extern void archive_entry_set_perm(void *e, unsigned int perm);
extern int archive_write_header(void *a, void *e);
extern long archive_write_data(void *a, const void *data, size_t sz);
extern void archive_entry_free(void *e);
extern int archive_write_close(void *a);
extern int archive_write_free(void *a);
extern void *archive_read_new(void);
extern int archive_read_support_format_tar(void *a);
extern int archive_read_open_memory(void *a, const void *buf, size_t sz);
extern int archive_read_next_header(void *a, void **entry);
extern const char *archive_entry_pathname(void *e);
extern long archive_read_data(void *a, void *buf, size_t sz);
extern int archive_read_free(void *a);

extern int BZ2_bzBuffToBuffCompress(char *dst, unsigned int *dstLen, char *src, unsigned int srcLen,
                                    int blockSize100k, int verbosity, int workFactor);
extern int BZ2_bzBuffToBuffDecompress(char *dst, unsigned int *dstLen, char *src, unsigned int srcLen,
                                      int small, int verbosity);

extern int snprintf(char *buf, size_t sz, const char *fmt, ...);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memcpy(void *dst, const void *src, size_t n);
extern size_t strlen(const char *s);
extern char *strstr(const char *h, const char *n);
extern int puts(const char *s);

typedef struct {
    char buf[512];
    size_t len;
} CurlBuf;

static size_t curl_write_cb(const char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlBuf *cb = (CurlBuf *)userdata;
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

static int g_listen_fd = -1;
static int g_server_ok = 0;

static void *http_server_thread(void *arg) {
    (void)arg;
    for (int req_idx = 0; req_idx < 3; ++req_idx) {
        int cfd = accept(g_listen_fd, 0, 0);
        if (cfd < 0) return 0;

        char req[2048];
        size_t total = 0;
        while (total < sizeof(req) - 1) {
            long n = recv(cfd, req + total, sizeof(req) - 1 - total, 0);
            if (n <= 0) break;
            total += (size_t)n;
            req[total] = '\0';
            char *hdr_end = strstr(req, "\r\n\r\n");
            if (hdr_end) {
                if (req_idx != 1) break; // GETs have no body
                // POST expects "ping=42" (7 bytes) after header
                if ((size_t)(req + total - (hdr_end + 4)) >= 7) break;
            }
        }

        const char *resp = 0;
        if (req_idx == 0 && strstr(req, "GET /hello HTTP/1.1")) {
            resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nhello from macos27 http";
        } else if (req_idx == 1 && strstr(req, "POST /echo HTTP/1.1") &&
                   strstr(req, "X-Test: macosarm") && strstr(req, "ping=42")) {
            resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 14\r\nConnection: close\r\n\r\nposted:ping=42";
        } else if (req_idx == 2 && strstr(req, "GET /nsurl HTTP/1.1")) {
            resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 16\r\nConnection: close\r\n\r\nnsurlsession_ok!";
        } else {
            resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad";
        }

        size_t rlen = strlen(resp);
        size_t sent = 0;
        while (sent < rlen) {
            long n = send(cfd, resp + sent, rlen - sent, 0);
            if (n <= 0) break;
            sent += (size_t)n;
        }
        close(cfd);
        ++g_server_ok;
    }
    return 0;
}

int main(void) {
    // 1. Stock libarchive.2.dylib + libbz2.1.0.dylib round-trip (ustar -> bz2 -> untar)!
    const char *payload = "mac-os-arm tar+bz2 payload!";
    size_t plen = strlen(payload);
    static char tar_buf[16384];
    size_t tar_used = 0;
    void *aw = archive_write_new();
    if (!aw) return 1;
    if (archive_write_set_format_ustar(aw) != 0) return 2;
    if (archive_write_open_memory(aw, tar_buf, sizeof(tar_buf), &tar_used) != 0) return 3;
    void *ent = archive_entry_new();
    archive_entry_set_pathname(ent, "hello.txt");
    archive_entry_set_size(ent, (int64_t)plen);
    archive_entry_set_filetype(ent, 0100000U /* AE_IFREG */);
    archive_entry_set_perm(ent, 0644U);
    if (archive_write_header(aw, ent) != 0) return 4;
    if (archive_write_data(aw, payload, plen) != (long)plen) return 5;
    archive_entry_free(ent);
    archive_write_close(aw);
    archive_write_free(aw);
    if (tar_used < 512) return 6;

    static char bz2_buf[16384];
    unsigned int bz2_len = (unsigned int)sizeof(bz2_buf);
    if (BZ2_bzBuffToBuffCompress(bz2_buf, &bz2_len, tar_buf, (unsigned int)tar_used, 1, 0, 0) != 0) return 7;
    if (bz2_len == 0 || bz2_len >= tar_used) return 8;

    static char unbz2_buf[16384];
    unsigned int unbz2_len = (unsigned int)sizeof(unbz2_buf);
    if (BZ2_bzBuffToBuffDecompress(unbz2_buf, &unbz2_len, bz2_buf, bz2_len, 0, 0) != 0) return 9;
    if (unbz2_len != tar_used || memcmp(unbz2_buf, tar_buf, tar_used) != 0) return 10;

    void *ar = archive_read_new();
    if (!ar || archive_read_support_format_tar(ar) != 0) return 11;
    if (archive_read_open_memory(ar, unbz2_buf, unbz2_len) != 0) return 12;
    void *rent = 0;
    if (archive_read_next_header(ar, &rent) != 0 || !rent) return 13;
    const char *rpath = archive_entry_pathname(rent);
    if (!rpath || strcmp(rpath, "hello.txt") != 0) return 14;
    char extracted[64] = {0};
    if (archive_read_data(ar, extracted, sizeof(extracted)) != (long)plen) return 15;
    if (memcmp(extracted, payload, plen) != 0) return 16;
    archive_read_free(ar);

    // 2. Start multi-threaded loopback HTTP/1.1 server on 127.0.0.1:0.
    g_listen_fd = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
    if (g_listen_fd < 0) return 20;
    int one = 1;
    setsockopt(g_listen_fd, 0xffff /* SOL_SOCKET */, 0x0004 /* SO_REUSEADDR */, &one, sizeof(one));
    sockaddr_in_t addr = {sizeof(sockaddr_in_t), 2 /* AF_INET */, 0, 0x0100007fU /* 127.0.0.1 */, {0}};
    if (bind(g_listen_fd, &addr, sizeof(addr)) != 0) return 21;
    uint32_t alen = sizeof(addr);
    if (getsockname(g_listen_fd, &addr, &alen) != 0) return 22;
    uint16_t port = (uint16_t)((addr.sin_port >> 8) | (addr.sin_port << 8));
    if (port == 0) return 23;
    if (listen(g_listen_fd, 8) != 0) return 24;

    pthread_t srv = 0;
    if (pthread_create(&srv, 0, http_server_thread, 0) != 0) return 25;

    // 3. Unmodified stock macOS 27 libcurl.4.dylib HTTP/1.1 GET + POST over loopback TCP!
    if (curl_global_init(3L /* CURL_GLOBAL_ALL */) != 0) return 26;
    void *curl = curl_easy_init();
    if (!curl) return 27;

    char url[128];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/hello", (unsigned)port);
    CurlBuf cb1 = {{0}, 0};
    curl_easy_setopt(curl, 10002 /* CURLOPT_URL */, url);
    curl_easy_setopt(curl, 20011 /* CURLOPT_WRITEFUNCTION */, curl_write_cb);
    curl_easy_setopt(curl, 10001 /* CURLOPT_WRITEDATA */, &cb1);
    curl_easy_setopt(curl, 99 /* CURLOPT_NOSIGNAL */, 1L);
    curl_easy_setopt(curl, 13 /* CURLOPT_TIMEOUT */, 10L);
    int rc1 = curl_easy_perform(curl);
    long code1 = 0;
    curl_easy_getinfo(curl, 0x200002 /* CURLINFO_RESPONSE_CODE */, &code1);
    if (rc1 != 0 || code1 != 200L || strcmp(cb1.buf, "hello from macos27 http") != 0) {
        curl_easy_cleanup(curl);
        return 30 + (rc1 & 31);
    }

    // Request #2: HTTP POST with custom header & payload.
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/echo", (unsigned)port);
    CurlBuf cb2 = {{0}, 0};
    void *hdrs = curl_slist_append(0, "X-Test: macosarm");
    curl_easy_setopt(curl, 10002 /* CURLOPT_URL */, url);
    curl_easy_setopt(curl, 10001 /* CURLOPT_WRITEDATA */, &cb2);
    curl_easy_setopt(curl, 10015 /* CURLOPT_POSTFIELDS */, "ping=42");
    curl_easy_setopt(curl, 60 /* CURLOPT_POSTFIELDSIZE */, 7L);
    curl_easy_setopt(curl, 10023 /* CURLOPT_HTTPHEADER */, hdrs);
    int rc2 = curl_easy_perform(curl);
    long code2 = 0;
    curl_easy_getinfo(curl, 0x200002 /* CURLINFO_RESPONSE_CODE */, &code2);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(curl);
    if (rc2 != 0 || code2 != 200L || strcmp(cb2.buf, "posted:ping=42") != 0) {
        return 70 + (rc2 & 31);
    }

    // 4. Request #3: Unmodified Apple CFNetwork NSURLSession HTTP GET over loopback TCP!
    void *pool = objc_autoreleasePoolPush();
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/nsurl", (unsigned)port);
    id urlStr = ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), url);
    id nsurl = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("NSURL"), sel_registerName("URLWithString:"), urlStr);
    id cfg = ((id (*)(id, SEL))objc_msgSend)(
        (id)objc_getClass("NSURLSessionConfiguration"), sel_registerName("ephemeralSessionConfiguration"));
    id sess = ((id (*)(id, SEL, id))objc_msgSend)(
        (id)objc_getClass("NSURLSession"), sel_registerName("sessionWithConfiguration:"), cfg);
    if (!nsurl || !sess) return 101;

    static int ns_status = 0;
    static char ns_body[64];
    ns_status = 0;
    ns_body[0] = '\0';
    void *sem = dispatch_semaphore_create(0);
    id task = ((id (*)(id, SEL, id, void (^)(id, id, id)))objc_msgSend)(
        sess, sel_registerName("dataTaskWithURL:completionHandler:"), nsurl,
        ^(id data, id response, id error) {
            if (!error && response && data) {
                ns_status = (int)((long (*)(id, SEL))objc_msgSend)(response, sel_registerName("statusCode"));
                size_t len = ((size_t (*)(id, SEL))objc_msgSend)(data, sel_registerName("length"));
                const void *bytes = ((const void *(*)(id, SEL))objc_msgSend)(data, sel_registerName("bytes"));
                if (bytes && len > 0 && len < sizeof(ns_body)) {
                    memcpy(ns_body, bytes, len);
                    ns_body[len] = '\0';
                }
            } else if (error) {
                id d = ((id (*)(id, SEL))objc_msgSend)(error, sel_registerName("description"));
                if (d) puts(((const char *(*)(id, SEL))objc_msgSend)(d, sel_registerName("UTF8String")));
            }
            dispatch_semaphore_signal(sem);
        });
    if (!task) return 102;
    ((void (*)(id, SEL))objc_msgSend)(task, sel_registerName("resume"));
    long waited = dispatch_semaphore_wait(sem, dispatch_time(0, 5000000000LL));
    ((void (*)(id, SEL))objc_msgSend)(sess, sel_registerName("finishTasksAndInvalidate"));
    objc_autoreleasePoolPop(pool);
    if (waited != 0 || ns_status != 200 || strcmp(ns_body, "nsurlsession_ok!") != 0) {
        return 103 + (ns_status == 0 ? 1 : 0);
    }

    pthread_join(srv, 0);
    close(g_listen_fd);
    if (g_server_ok != 3) return 110;

    puts("stock http libcurl archive");
    return 43;
}
