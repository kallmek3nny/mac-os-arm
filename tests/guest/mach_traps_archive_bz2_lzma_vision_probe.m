#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int memcmp(const void* a, const void* b, size_t n);
extern int strcmp(const char* a, const char* b);
extern size_t strlen(const char* s);
extern int getpid(void);

// Mach traps
extern uint32_t mach_task_self_;
extern int task_dyld_process_info_notify_get(uint32_t* names, uint32_t* count);
extern int task_name_for_pid(uint32_t target, int pid, uint32_t* tn);
extern int pid_for_task(uint32_t task, int* pid);
extern int macx_swapon(uint64_t filename, int flags, int size, int priority);

static int raw_mach_trap(int64_t trap, uint64_t a0, uint64_t a1) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register int64_t x16 __asm__("x16") = trap;
    __asm__ volatile("svc #0x80" : "+r"(x0) : "r"(x1), "r"(x16) : "memory", "cc");
    return (int)x0;
}

// libbz2.1.0.dylib
extern int BZ2_bzBuffToBuffCompress(char* dest, unsigned int* destLen, char* source, unsigned int sourceLen, int blockSize100k, int verbosity, int workFactor);
extern int BZ2_bzBuffToBuffDecompress(char* dest, unsigned int* destLen, char* source, unsigned int sourceLen, int small, int verbosity);

// liblzma.5.dylib
extern int lzma_easy_buffer_encode(uint32_t preset, int check, const void* allocator, const uint8_t* in, size_t in_size, uint8_t* out, size_t* out_pos, size_t out_size);
extern int lzma_stream_buffer_decode(uint64_t* memlimit, uint32_t flags, const void* allocator, const uint8_t* in, size_t* in_pos, size_t in_size, uint8_t* out, size_t* out_pos, size_t out_size);

// libarchive.2.dylib
struct archive;
struct archive_entry;
extern struct archive* archive_write_new(void);
extern int archive_write_set_format_pax_restricted(struct archive* a);
extern int archive_write_open_memory(struct archive* a, void* buffer, size_t buffSize, size_t* used);
extern struct archive_entry* archive_entry_new(void);
extern void archive_entry_set_pathname(struct archive_entry* e, const char* name);
extern void archive_entry_set_size(struct archive_entry* e, int64_t size);
extern void archive_entry_set_filetype(struct archive_entry* e, unsigned int type);
extern void archive_entry_set_perm(struct archive_entry* e, unsigned int perm);
extern int archive_write_header(struct archive* a, struct archive_entry* e);
extern long archive_write_data(struct archive* a, const void* data, size_t len);
extern void archive_entry_free(struct archive_entry* e);
extern int archive_write_close(struct archive* a);
extern int archive_write_free(struct archive* a);
extern struct archive* archive_read_new(void);
extern int archive_read_support_format_tar(struct archive* a);
extern int archive_read_open_memory(struct archive* a, const void* buff, size_t size);
extern int archive_read_next_header(struct archive* a, struct archive_entry** entry);
extern const char* archive_entry_pathname(struct archive_entry* e);
extern long archive_read_data(struct archive* a, void* buff, size_t len);
extern int archive_read_free(struct archive* a);

// libncurses.5.4.dylib & libcups.2.dylib
extern const char* curses_version(void);
extern int httpAssembleURI(int encoding, char* uri, int urilen, const char* scheme, const char* username, const char* host, int port, const char* resource);

// Headerless ObjC declarations for Foundation, CoreBluetooth, AuthenticationServices, Vision
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface CBUUID : NSObject
+ (instancetype)UUIDWithString:(NSString*)theString;
@property (nonatomic, readonly) NSString* UUIDString;
@end

@interface ASPasswordCredential : NSObject
+ (instancetype)credentialWithUser:(NSString*)user password:(NSString*)password;
@property (nonatomic, readonly) NSString* user;
@property (nonatomic, readonly) NSString* password;
@end

@interface VNDetectRectanglesRequest : NSObject
@property (nonatomic) float minimumConfidence;
@property (nonatomic) unsigned long maximumObservations;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. Mach traps: -13 task_dyld_process_info_notify_get, -44/-46, -48 macx_swapon, -88 _exclaves_ctl_trap
        {
            uint32_t names[4];
            uint32_t cnt = 4;
            if (task_dyld_process_info_notify_get(names, &cnt) != 0 || cnt != 0) return 10;
            uint32_t tn = 0;
            if (task_name_for_pid(mach_task_self_, pid, &tn) != 0 || tn != mach_task_self_) return 11;
            int out_pid = 0;
            if (pid_for_task(mach_task_self_, &out_pid) != 0 || out_pid != pid) return 12;
            if (macx_swapon(0, 0, 0, 0) != 45 /* ENOTSUP */) return 13;
            if (raw_mach_trap(-88, 0, 0) != 46 /* KERN_NOT_SUPPORTED */) return 14;
        }

        // 2. Unmodified stock libbz2.1.0.dylib round-trip
        {
            char src[] = "macos-arm64-bzip2-compression-payload-repeated-repeated-repeated!";
            unsigned int slen = (unsigned int)strlen(src);
            char comp[512];
            unsigned int clen = sizeof(comp);
            if (BZ2_bzBuffToBuffCompress(comp, &clen, src, slen, 1, 0, 30) != 0 || clen == 0) return 20;
            char dec[256];
            unsigned int dlen = sizeof(dec);
            if (BZ2_bzBuffToBuffDecompress(dec, &dlen, comp, clen, 0, 0) != 0 ||
                dlen != slen || memcmp(dec, src, slen) != 0) return 21;
        }

        // 3. Unmodified stock liblzma.5.dylib round-trip
        {
            const uint8_t src[] = "macos-arm64-xz-lzma-compression-payload-repeated-repeated-repeated!";
            size_t slen = sizeof(src) - 1;
            uint8_t comp[512];
            size_t cpos = 0;
            if (lzma_easy_buffer_encode(1, 4 /* LZMA_CHECK_CRC64 */, NULL, src, slen, comp, &cpos, sizeof(comp)) != 0 || cpos == 0) {
                return 30;
            }
            uint64_t memlimit = 32ULL * 1024ULL * 1024ULL;
            size_t in_pos = 0, out_pos = 0;
            uint8_t dec[256];
            if (lzma_stream_buffer_decode(&memlimit, 0, NULL, comp, &in_pos, cpos, dec, &out_pos, sizeof(dec)) != 0 ||
                out_pos != slen || memcmp(dec, src, slen) != 0) {
                return 31;
            }
        }

        // 4. Unmodified stock libarchive.2.dylib in-memory .tar write + read round-trip
        {
            uint8_t tarbuf[8192];
            memset(tarbuf, 0, sizeof(tarbuf));
            size_t used = 0;
            const char* payload = "hello-stock-libarchive-m65";
            struct archive* aw = archive_write_new();
            if (!aw) return 40;
            if (archive_write_set_format_pax_restricted(aw) != 0) return 41;
            if (archive_write_open_memory(aw, tarbuf, sizeof(tarbuf), &used) != 0) return 42;
            struct archive_entry* e = archive_entry_new();
            archive_entry_set_pathname(e, "note.txt");
            archive_entry_set_size(e, (int64_t)strlen(payload));
            archive_entry_set_filetype(e, 0100000U /* AE_IFREG */);
            archive_entry_set_perm(e, 0644U);
            if (archive_write_header(aw, e) != 0) return 43;
            if (archive_write_data(aw, payload, strlen(payload)) != (long)strlen(payload)) return 44;
            archive_entry_free(e);
            archive_write_close(aw);
            archive_write_free(aw);
            if (used < 512) return 45;

            struct archive* ar = archive_read_new();
            archive_read_support_format_tar(ar);
            if (archive_read_open_memory(ar, tarbuf, used) != 0) return 46;
            struct archive_entry* re = NULL;
            if (archive_read_next_header(ar, &re) != 0 || !re || strcmp(archive_entry_pathname(re), "note.txt") != 0) return 47;
            char rbuf[64];
            memset(rbuf, 0, sizeof(rbuf));
            if (archive_read_data(ar, rbuf, sizeof(rbuf) - 1) != (long)strlen(payload) || strcmp(rbuf, payload) != 0) return 48;
            archive_read_free(ar);
        }

        // 5. Unmodified stock libncurses.5.4.dylib & libcups.2.dylib
        {
            const char* cv = curses_version();
            if (!cv || strlen(cv) < 5) return 50;
            char uri[128];
            memset(uri, 0, sizeof(uri));
            if (httpAssembleURI(0, uri, (int)sizeof(uri), "ipp", NULL, "printer.local", 631, "/ipp/print") != 0 ||
                strcmp(uri, "ipp://printer.local:631/ipp/print") != 0) {
                return 51;
            }
        }

        // 6. Unmodified stock CoreBluetooth + AuthenticationServices + Vision
        {
            CBUUID* u = [CBUUID UUIDWithString:[NSString stringWithUTF8String:"180D"]];
            if (!u || strcmp([[u UUIDString] UTF8String], "180D") != 0) return 60;

            ASPasswordCredential* cred =
                [ASPasswordCredential credentialWithUser:[NSString stringWithUTF8String:"kovak"]
                                                password:[NSString stringWithUTF8String:"mac27"]];
            if (!cred || strcmp([cred.user UTF8String], "kovak") != 0 || strcmp([cred.password UTF8String], "mac27") != 0) {
                return 61;
            }

            VNDetectRectanglesRequest* vreq = [[VNDetectRectanglesRequest alloc] init];
            if (!vreq) return 62;
            vreq.minimumConfidence = 0.75f;
            vreq.maximumObservations = 5;
            if (vreq.minimumConfidence < 0.74f || vreq.maximumObservations != 5) return 63;
        }

        puts("stock mach traps archive bz2 lzma vision ok");
    }
    return 43;
}
