#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern void* memset(void* dst, int c, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);
extern int getpid(void);
extern int* __error(void);
extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);

struct accessx_descriptor_t {
    uint32_t ad_name_offset;
    int32_t ad_flags;
    int32_t ad_pad[2];
};
extern int accessx_np(const struct accessx_descriptor_t* descs, size_t size, int* results, uint32_t uid);
extern int __proc_info_extended_id(int callnum, int pid, uint32_t flavor, uint32_t flags,
                                   uint64_t ext_id, uint64_t arg, void* buf, int bufsize);
extern int pid_shutdown_sockets(int pid, int level);
extern uint64_t __mach_bridge_remote_time(uint64_t local_ts);
extern int getsgroups_np(int* setlen, uint8_t* guidset);
extern int proc_trace_log(int pid, uint64_t uniqueid);

// Accelerate/vecLib libBLAS.dylib + libLAPACK.dylib
extern void cblas_dgemm(int order, int transA, int transB, int M, int N, int K,
                        double alpha, const double* A, int lda, const double* B, int ldb,
                        double beta, double* C, int ldc);
extern void dgesv_(const int* n, const int* nrhs, double* a, const int* lda,
                   int* ipiv, double* b, const int* ldb, int* info);

// Headerless Objective-C declarations for Foundation, Contacts, CoreSpotlight
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface CNContact : NSObject
@end

@interface CNMutableContact : CNContact
- (void)setGivenName:(NSString*)s;
- (void)setFamilyName:(NSString*)s;
@end

@interface CNContactFormatter : NSObject
+ (NSString*)stringFromContact:(CNContact*)contact style:(long)style;
@end

@interface CSSearchableItemAttributeSet : NSObject
- (instancetype)initWithItemContentType:(NSString*)contentType;
- (void)setTitle:(NSString*)title;
- (NSString*)title;
@end

@interface CSSearchableItem : NSObject
- (instancetype)initWithUniqueIdentifier:(NSString*)uid domainIdentifier:(NSString*)did attributeSet:(CSSearchableItemAttributeSet*)attrs;
- (NSString*)uniqueIdentifier;
- (CSSearchableItemAttributeSet*)attributeSet;
@end

int main(void) {
    @autoreleasepool {
        (void)mkdir("/tmp", 0755);
        (void)mkdir("/tmp/m60dir", 0755);
        int fd = open("/tmp/m60dir/exist.txt", 0x0602, 0644);
        if (fd < 0) return 10;
        close(fd);

        // 1. accessx_np (#284), __proc_info_extended_id (#545), pid_shutdown_sockets (#436), __mach_bridge_remote_time (#531)
        {
            uint8_t tbl[128];
            memset(tbl, 0, sizeof(tbl));
            struct accessx_descriptor_t* d = (struct accessx_descriptor_t*)tbl;
            d[0].ad_name_offset = 32;
            d[0].ad_flags = 4 /* R_OK */;
            d[1].ad_name_offset = 64;
            d[1].ad_flags = 4 /* R_OK */;
            memcpy(tbl + 32, "/tmp/m60dir/exist.txt", 22);
            memcpy(tbl + 64, "/tmp/m60dir/nope.txt", 21);
            int res[2] = {-1, -1};
            if (accessx_np(d, 96, res, 501U) != 0) return 11;
            if (res[0] != 0 || res[1] != 2 /* ENOENT */) return 12;

            uint8_t bsdinfo[136];
            memset(bsdinfo, 0, sizeof(bsdinfo));
            int pid = getpid();
            if (__proc_info_extended_id(2, pid, 3, 0, 0, 0, bsdinfo, sizeof(bsdinfo)) != 136) return 13;
            uint32_t got_pid = (uint32_t)bsdinfo[12] | ((uint32_t)bsdinfo[13] << 8) |
                               ((uint32_t)bsdinfo[14] << 16) | ((uint32_t)bsdinfo[15] << 24);
            if ((int)got_pid != pid) return 14;

            if (pid_shutdown_sockets(pid, 2) != 0) return 15;
            if (__mach_bridge_remote_time(0x60123456ULL) != 0x60123456ULL) return 16;
            int slen = 0;
            if (getsgroups_np(&slen, 0) != -1 || *__error() != 45 /* ENOTSUP */) return 17;
            if (proc_trace_log(pid, 0) != -1 || *__error() != 1 /* EPERM */) return 18;
        }

        // 2. Unmodified stock Contacts.framework: CNMutableContact + CNContactFormatter
        {
            CNMutableContact* c = [[CNMutableContact alloc] init];
            if (!c) return 20;
            [c setGivenName:[NSString stringWithUTF8String:"Ada"]];
            [c setFamilyName:[NSString stringWithUTF8String:"Lovelace"]];
            NSString* formatted = [CNContactFormatter stringFromContact:c style:0 /* CNContactFormatterStyleFullName */];
            if (!formatted || strcmp([formatted UTF8String], "Ada Lovelace") != 0) return 21;
        }

        // 3. Unmodified stock CoreSpotlight.framework: CSSearchableItemAttributeSet + CSSearchableItem
        {
            CSSearchableItemAttributeSet* attrs =
                [[CSSearchableItemAttributeSet alloc] initWithItemContentType:[NSString stringWithUTF8String:"public.text"]];
            if (!attrs) return 30;
            [attrs setTitle:[NSString stringWithUTF8String:"Milestone 60"]];
            CSSearchableItem* item =
                [[CSSearchableItem alloc] initWithUniqueIdentifier:[NSString stringWithUTF8String:"m60-item"]
                                                  domainIdentifier:[NSString stringWithUTF8String:"com.macosarm.m60"]
                                                      attributeSet:attrs];
            if (!item) return 31;
            if (strcmp([[item uniqueIdentifier] UTF8String], "m60-item") != 0) return 32;
            if (strcmp([[[item attributeSet] title] UTF8String], "Milestone 60") != 0) return 33;
        }

        // 4. Unmodified stock Accelerate/vecLib libBLAS.dylib (cblas_dgemm) + libLAPACK.dylib (dgesv_)
        {
            // 2x2 matrix multiply: [[1,2],[3,4]] * [[5,6],[7,8]] = [[19,22],[43,50]]
            const double A[4] = {1.0, 2.0, 3.0, 4.0};
            const double B[4] = {5.0, 6.0, 7.0, 8.0};
            double C[4] = {0.0, 0.0, 0.0, 0.0};
            // CblasRowMajor=101, CblasNoTrans=111
            cblas_dgemm(101, 111, 111, 2, 2, 2, 1.0, A, 2, B, 2, 0.0, C, 2);
            if (C[0] < 18.99 || C[0] > 19.01 || C[3] < 49.99 || C[3] > 50.01) return 40;

            // Solve 2x2 linear system (column-major): [2 1; 1 3] * [x; y] = [5; 10] => x=1, y=3
            int n = 2, nrhs = 1, lda = 2, ldb = 2, info = -1;
            double M[4] = {2.0, 1.0, 1.0, 3.0};
            double rhs[2] = {5.0, 10.0};
            int ipiv[2] = {0, 0};
            dgesv_(&n, &nrhs, M, &lda, ipiv, rhs, &ldb, &info);
            if (info != 0 || rhs[0] < 0.99 || rhs[0] > 1.01 || rhs[1] < 2.99 || rhs[1] > 3.01) return 41;
        }

        puts("stock accessx contacts blas ok");
    }
    return 43;
}
