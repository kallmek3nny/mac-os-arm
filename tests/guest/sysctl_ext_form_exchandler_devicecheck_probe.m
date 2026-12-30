#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);
extern int sysctlbyname(const char* name, void* oldp, size_t* oldlenp, void* newp, size_t newlen);
extern size_t confstr(int name, char* buf, size_t len);
extern int getloadavg(double loadavg[], int nelem);

// libform.5.4.dylib
extern void* new_field(int height, int width, int toprow, int leftcol, int offscreen, int nbuffers);
extern int field_info(const void* field, int* rows, int* cols, int* frow, int* fcol, int* nrow, int* nbuf);
extern int free_field(void* field);

// Headerless ObjC declarations for Foundation, ExceptionHandling, OpenDirectory, ServiceManagement, DeviceCheck, BackgroundAssets
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface NSExceptionHandler : NSObject
+ (instancetype)defaultExceptionHandler;
@property (nonatomic) unsigned long exceptionHandlingMask;
@end

@interface ODSession : NSObject
+ (instancetype)defaultSession;
@end

@interface SMAppService : NSObject
+ (instancetype)mainAppService;
@property (nonatomic, readonly) long status;
@end

@interface DCDevice : NSObject
+ (instancetype)currentDevice;
@property (nonatomic, readonly, getter=isSupported) bool supported;
@end

int main(void) {
    @autoreleasepool {
        // 1. Extended sysctl MIBs + POSIX confstr(_CS_PATH) + getloadavg()
        {
            int translated = 99;
            size_t sz = sizeof(translated);
            if (sysctlbyname("sysctl.proc_translated", &translated, &sz, NULL, 0) != 0 || translated != 0) return 10;

            int ci[5];
            sz = sizeof(ci);
            if (sysctlbyname("kern.clockrate", ci, &sz, NULL, 0) != 0 || sz != 20 || ci[0] != 100) return 11;

            char uuid[64];
            sz = sizeof(uuid);
            if (sysctlbyname("kern.bootsessionuuid", uuid, &sz, NULL, 0) != 0 ||
                strcmp(uuid, "00000000-0000-4000-8000-000000000027") != 0) return 12;

            int maxsock = 0;
            sz = sizeof(maxsock);
            if (sysctlbyname("kern.ipc.maxsockbuf", &maxsock, &sz, NULL, 0) != 0 || maxsock != 8388608) return 13;

            uint8_t sw[32];
            sz = sizeof(sw);
            if (sysctlbyname("vm.swapusage", sw, &sz, NULL, 0) != 0 || sz != 32) return 14;

            char pname[32];
            sz = sizeof(pname);
            if (sysctlbyname("hw.perflevel0.name", pname, &sz, NULL, 0) != 0 || strcmp(pname, "Performance") != 0) return 15;

            int pauth = 0;
            sz = sizeof(pauth);
            if (sysctlbyname("hw.optional.arm.FEAT_PAuth", &pauth, &sz, NULL, 0) != 0 || pauth != 1) return 16;

            char cspath[64];
            memset(cspath, 0, sizeof(cspath));
            if (confstr(1 /* _CS_PATH */, cspath, sizeof(cspath)) == 0 ||
                strcmp(cspath, "/usr/bin:/bin:/usr/sbin:/sbin") != 0) return 17;

            double avg[3] = {1.0, 1.0, 1.0};
            if (getloadavg(avg, 3) != 3 || avg[0] != 0.0) return 18;
        }

        // 2. Unmodified stock libform.5.4.dylib
        {
            void* fld = new_field(2, 20, 1, 5, 0, 0);
            if (!fld) return 20;
            int rows = 0, cols = 0, frow = 0, fcol = 0, nrow = 0, nbuf = 0;
            if (field_info(fld, &rows, &cols, &frow, &fcol, &nrow, &nbuf) != 0 ||
                rows != 2 || cols != 20 || frow != 1 || fcol != 5) return 21;
            if (free_field(fld) != 0) return 22;
        }

        // 3. Unmodified stock ExceptionHandling + OpenDirectory + ServiceManagement + DeviceCheck
        {
            NSExceptionHandler* eh = [NSExceptionHandler defaultExceptionHandler];
            if (!eh) return 30;
            unsigned long orig = eh.exceptionHandlingMask;
            eh.exceptionHandlingMask = orig;

            ODSession* od = [ODSession defaultSession];
            if (!od) return 40;

            SMAppService* sm = [SMAppService mainAppService];
            if (!sm) return 50;
            (void)sm.status;

            DCDevice* dc = [DCDevice currentDevice];
            if (!dc) return 60;
            (void)dc.supported;
        }

        puts("stock sysctl ext form exchandler devicecheck ok");
    }
    return 43;
}
