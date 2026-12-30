#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);
extern const char* strstr(const char* hay, const char* needle);
extern int getpid(void);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void* buffer, int buffersize);
extern int pthread_setname_np(const char* name);
extern int pthread_threadid_np(void* thread, uint64_t* tid_out);
extern void free(void* p);

// Kerberos.framework (Heimdal krb5)
typedef void* krb5_context;
typedef void* krb5_principal;
extern int krb5_init_context(krb5_context* ctx);
extern int krb5_parse_name(krb5_context ctx, const char* name, krb5_principal* princ);
extern int krb5_unparse_name(krb5_context ctx, krb5_principal princ, char** name);
extern void krb5_free_principal(krb5_context ctx, krb5_principal princ);
extern void krb5_free_context(krb5_context ctx);

// GSS.framework
struct gss_buffer_desc { size_t length; void* value; };
extern uint32_t gss_display_status(uint32_t* minor, uint32_t status_val, int status_type, void* mech, uint32_t* msg_ctx, struct gss_buffer_desc* buf);
extern uint32_t gss_release_buffer(uint32_t* minor, struct gss_buffer_desc* buf);

// LDAP.framework
extern char* ldap_err2string(int err);

// Headerless ObjC declarations for Foundation, IOBluetooth, CoreWLAN
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface IOBluetoothSDPUUID : NSObject
+ (instancetype)uuid16:(uint16_t)uuid16;
- (unsigned int)length;
@end

@interface CWWiFiClient : NSObject
+ (instancetype)sharedWiFiClient;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. Extended proc_pidinfo flavors (5/8/10/12/15/18/20/22/28/30/31/32)
        {
            if (pthread_setname_np("m70-thread") != 0) return 10;
            uint64_t tid = 0;
            if (pthread_threadid_np(NULL, &tid) != 0 || tid == 0) return 11;

            uint8_t ti[112];
            memset(ti, 0, sizeof(ti));
            if (proc_pidinfo(pid, 15 /* PROC_PIDTHREADID64INFO */, tid, ti, (int)sizeof(ti)) != 112 ||
                strcmp((const char*)(ti + 48), "m70-thread") != 0) return 12;

            uint32_t wq[4];
            if (proc_pidinfo(pid, 12 /* PROC_PIDWORKQUEUEINFO */, 0, wq, (int)sizeof(wq)) != 16 || wq[0] < 1) return 13;

            uint8_t bi[192];
            if (proc_pidinfo(pid, 18 /* PROC_PIDT_BSDINFOWITHUNIQID */, 0, bi, (int)sizeof(bi)) != 192) return 14;

            uint64_t ci[5];
            if (proc_pidinfo(pid, 20 /* PROC_PIDCOALITIONINFO */, 0, ci, (int)sizeof(ci)) != 40 || ci[0] != 1 || ci[1] != 2) return 15;

            uint32_t plat = 0;
            if (proc_pidinfo(pid, 30 /* PROC_PIDPLATFORMINFO */, 0, &plat, 4) != 4 || plat != 1) return 16;

            uint32_t ipc[2];
            if (proc_pidinfo(pid, 32 /* PROC_PIDIPCTABLEINFO */, 0, ipc, 8) != 8 || ipc[0] == 0) return 17;

            uint8_t rpi[1272];
            if (proc_pidinfo(pid, 8 /* PROC_PIDREGIONPATHINFO */, (uint64_t)(uintptr_t)&main, rpi, (int)sizeof(rpi)) != 1272) return 18;

            uint8_t srp[1040];
            if (proc_pidinfo(pid, 31 /* PROC_PIDREGIONPATH */, (uint64_t)(uintptr_t)&main, srp, (int)sizeof(srp)) != 1040) return 19;
        }

        // 2. Unmodified stock Kerberos.framework: parse & unparse Kerberos principal
        {
            krb5_context kctx = NULL;
            krb5_principal princ = NULL;
            char* unparsed = NULL;
            if (krb5_init_context(&kctx) != 0 || !kctx) return 20;
            if (krb5_parse_name(kctx, "alice/admin@EXAMPLE.TEST", &princ) != 0 || !princ) return 21;
            if (krb5_unparse_name(kctx, princ, &unparsed) != 0 || !unparsed ||
                strcmp(unparsed, "alice/admin@EXAMPLE.TEST") != 0) return 22;
            free(unparsed);
            krb5_free_principal(kctx, princ);
            krb5_free_context(kctx);
        }

        // 3. Unmodified stock GSS.framework & LDAP.framework
        {
            uint32_t minor = 0, msg_ctx = 0;
            struct gss_buffer_desc buf = {0, NULL};
            uint32_t maj = gss_display_status(&minor, 0 /* GSS_S_COMPLETE */, 1 /* GSS_C_GSS_CODE */, NULL, &msg_ctx, &buf);
            if (maj != 0 || buf.length == 0 || !buf.value) return 30;
            gss_release_buffer(&minor, &buf);

            char* lstr = ldap_err2string(0 /* LDAP_SUCCESS */);
            if (!lstr || strstr(lstr, "uccess") == NULL) return 31;
        }

        // 4. Unmodified stock IOBluetooth.framework & CoreWLAN.framework
        {
            IOBluetoothSDPUUID* u16 = [IOBluetoothSDPUUID uuid16:0x1101];
            if (!u16 || [u16 length] != 2) return 40;
            CWWiFiClient* wifi = [CWWiFiClient sharedWiFiClient];
            if (!wifi) return 41;
        }

        puts("stock procinfo kerberos gss ldap bt wlan ok");
    }
    return 43;
}
