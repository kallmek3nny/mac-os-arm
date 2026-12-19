#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char *s);
extern int strcmp(const char *a, const char *b);
extern int memcmp(const void *a, const void *b, size_t n);
extern void *memset(void *dst, int c, size_t n);

typedef unsigned char uuid_t[16];

struct darwin_passwd {
    char *pw_name;
    char *pw_passwd;
    uint32_t pw_uid;
    uint32_t pw_gid;
    int64_t pw_change;
    char *pw_class;
    char *pw_gecos;
    char *pw_dir;
    char *pw_shell;
    int64_t pw_expire;
};

struct darwin_group {
    char *gr_name;
    char *gr_passwd;
    uint32_t gr_gid;
    char **gr_mem;
};

struct darwin_servent {
    char *s_name;
    char **s_aliases;
    int32_t s_port;
    char *s_proto;
};

extern int mbr_uid_to_uuid(uint32_t uid, uuid_t uu);
extern int mbr_gid_to_uuid(uint32_t gid, uuid_t uu);
extern int mbr_user_name_to_uuid(const char *name, uuid_t uu);
extern int mbr_group_name_to_uuid(const char *name, uuid_t uu);
extern int mbr_uuid_to_id(const uuid_t uu, uint32_t *id, int *id_type);
extern int mbr_check_membership(const uuid_t user, const uuid_t group, int *ismember);
extern int mbr_check_service_membership(const uuid_t user, const char *servicename, int *ismember);

extern struct darwin_passwd *getpwuid(uint32_t uid);
extern struct darwin_passwd *getpwnam(const char *name);
extern struct darwin_passwd *getpwuuid(const uuid_t uuid);
extern void setpwent(void);
extern struct darwin_passwd *getpwent(void);
extern void endpwent(void);

extern struct darwin_group *getgrgid(uint32_t gid);
extern struct darwin_group *getgrnam(const char *name);
extern struct darwin_group *getgruuid(const uuid_t uuid);
extern void setgrent(void);
extern struct darwin_group *getgrent(void);
extern void endgrent(void);
extern int getgrouplist(const char *user, int basegid, int *groups, int *ngroups);

extern struct darwin_servent *getservbyname(const char *name, const char *proto);
extern struct darwin_servent *getservbyport(int port, const char *proto);

typedef void *os_log_t;
typedef void *os_activity_t;
typedef uint64_t os_signpost_id_t;

struct os_activity_scope_state_s {
    uint64_t opaque[2];
};

extern unsigned char __dso_handle[];
extern char _os_log_default[];
extern char _os_activity_current[];

extern os_log_t os_log_create(const char *subsystem, const char *category);
extern bool os_log_type_enabled(os_log_t oslog, uint8_t type);
extern void _os_log_impl(void *dso, os_log_t log, uint8_t type, const char *format, uint8_t *buf, uint32_t size);
extern void _os_log_error_impl(void *dso, os_log_t log, uint8_t type, const char *format, uint8_t *buf, uint32_t size);
extern void _os_log_fault_impl(void *dso, os_log_t log, uint8_t type, const char *format, uint8_t *buf, uint32_t size);
extern os_activity_t _os_activity_create(void *dso, const char *description, void *activity, uint32_t flags);
extern void os_activity_scope_enter(os_activity_t activity, struct os_activity_scope_state_s *state);
extern void os_activity_scope_leave(struct os_activity_scope_state_s *state);
extern os_signpost_id_t os_signpost_id_generate(os_log_t log);
extern void _os_signpost_emit_with_name_impl(
    void *dso, os_log_t log, uint8_t type, os_signpost_id_t spid,
    const char *name, const char *format, uint8_t *buf, uint32_t size);
extern void os_release(void *object);

static uint16_t swap16(uint16_t v) {
    return (uint16_t)((v << 8U) | (v >> 8U));
}

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

int main(void) {
    // 1. OpenDirectory membership APIs (com.apple.system.opendirectoryd.membership).
    uuid_t u501, uname_uuid, staff_uuid, wheel_uuid, admin_uuid;
    memset(u501, 0, sizeof(u501));
    memset(uname_uuid, 0, sizeof(uname_uuid));
    memset(staff_uuid, 0, sizeof(staff_uuid));
    memset(wheel_uuid, 0, sizeof(wheel_uuid));
    memset(admin_uuid, 0, sizeof(admin_uuid));

    if (mbr_uid_to_uuid(501U, u501) != 0) return fail("mbr_uid_to_uuid(501) failed");
    if (mbr_user_name_to_uuid("macosarm", uname_uuid) != 0) return fail("mbr_user_name_to_uuid failed");
    if (memcmp(u501, uname_uuid, 16) != 0) return fail("uid/username UUID mismatch");

    uint32_t back_id = 0;
    int back_type = -1;
    if (mbr_uuid_to_id(u501, &back_id, &back_type) != 0 || back_id != 501U || back_type != 0) {
        return fail("mbr_uuid_to_id(user) mismatch");
    }

    if (mbr_gid_to_uuid(20U, staff_uuid) != 0) return fail("mbr_gid_to_uuid(20) failed");
    uuid_t staff_by_name;
    if (mbr_group_name_to_uuid("staff", staff_by_name) != 0) return fail("mbr_group_name_to_uuid(staff) failed");
    if (memcmp(staff_uuid, staff_by_name, 16) != 0) return fail("gid/groupname UUID mismatch");

    uint32_t g_id = 0;
    int g_type = -1;
    if (mbr_uuid_to_id(staff_uuid, &g_id, &g_type) != 0 || g_id != 20U || g_type != 1) {
        return fail("mbr_uuid_to_id(group) mismatch");
    }

    if (mbr_gid_to_uuid(0U, wheel_uuid) != 0) return fail("mbr_gid_to_uuid(0) failed");
    if (mbr_group_name_to_uuid("admin", admin_uuid) != 0) return fail("mbr_group_name_to_uuid(admin) failed");

    int is_member = -1;
    if (mbr_check_membership(u501, staff_uuid, &is_member) != 0 || is_member != 1) {
        return fail("mbr_check_membership(macosarm, staff) != 1");
    }
    if (mbr_check_membership(u501, admin_uuid, &is_member) != 0 || is_member != 1) {
        return fail("mbr_check_membership(macosarm, admin) != 1");
    }
    if (mbr_check_membership(u501, wheel_uuid, &is_member) != 0 || is_member != 0) {
        return fail("mbr_check_membership(macosarm, wheel) != 0");
    }
    if (mbr_check_service_membership(u501, "ssh", &is_member) != 0 || is_member != 1) {
        return fail("mbr_check_service_membership(macosarm, ssh) != 1");
    }

    // 2. OpenDirectory libinfo APIs (com.apple.system.opendirectoryd.libinfo).
    struct darwin_passwd *pw_u = getpwuuid(u501);
    if (!pw_u || !pw_u->pw_name || strcmp(pw_u->pw_name, "macosarm") != 0 || pw_u->pw_uid != 501U) {
        return fail("getpwuuid(macosarm) failed");
    }
    struct darwin_group *gr_u = getgruuid(staff_uuid);
    if (!gr_u || !gr_u->gr_name || strcmp(gr_u->gr_name, "staff") != 0 || gr_u->gr_gid != 20U) {
        return fail("getgruuid(staff) failed");
    }

    int gids[16];
    int ngroups = 16;
    if (getgrouplist("macosarm", 20, gids, &ngroups) != 0 || ngroups < 3) {
        return fail("getgrouplist(macosarm) failed");
    }
    bool saw_staff = false, saw_admin = false;
    for (int i = 0; i < ngroups; ++i) {
        if (gids[i] == 20) saw_staff = true;
        if (gids[i] == 80) saw_admin = true;
    }
    if (!saw_staff || !saw_admin) return fail("getgrouplist missing staff/admin");

    setpwent();
    bool saw_macosarm_pwent = false;
    for (struct darwin_passwd *p = getpwent(); p != NULL; p = getpwent()) {
        if (p->pw_name && strcmp(p->pw_name, "macosarm") == 0) saw_macosarm_pwent = true;
    }
    endpwent();
    if (!saw_macosarm_pwent) return fail("getpwent missing macosarm");

    setgrent();
    bool saw_admin_grent = false;
    for (struct darwin_group *g = getgrent(); g != NULL; g = getgrent()) {
        if (g->gr_name && strcmp(g->gr_name, "admin") == 0) saw_admin_grent = true;
    }
    endgrent();
    if (!saw_admin_grent) return fail("getgrent missing admin");

    struct darwin_servent *svc_https = getservbyname("https", "tcp");
    if (!svc_https || !svc_https->s_name || strcmp(svc_https->s_name, "https") != 0 ||
        (uint16_t)svc_https->s_port != swap16(443U)) {
        return fail("getservbyname(https, tcp) failed");
    }
    struct darwin_servent *svc_ssh = getservbyport((int)swap16(22U), "tcp");
    if (!svc_ssh || !svc_ssh->s_name || strcmp(svc_ssh->s_name, "ssh") != 0) {
        return fail("getservbyport(22, tcp) failed");
    }

    // 3. Apple Unified Logging (libsystem_trace + libdispatch firehose -> com.apple.logd & com.apple.logd.events).
    os_log_t custom = os_log_create("com.macosarm.probe", "unified");
    if (!custom) return fail("os_log_create failed");
    if (!os_log_type_enabled(custom, 0x00 /* DEFAULT */)) return fail("os_log_type_enabled(DEFAULT) false");
    if (!os_log_type_enabled(custom, 0x10 /* ERROR */)) return fail("os_log_type_enabled(ERROR) false");
    if (!os_log_type_enabled(custom, 0x11 /* FAULT */)) return fail("os_log_type_enabled(FAULT) false");

    os_activity_t act = _os_activity_create(__dso_handle, "macosarm-od-logd-probe", _os_activity_current, 0U);
    if (!act) return fail("_os_activity_create failed");
    struct os_activity_scope_state_s scope = {{0, 0}};
    os_activity_scope_enter(act, &scope);

    // Emit enough structured log records to fill and flush firehose chunks via com.apple.logd.
    for (int i = 0; i < 120; ++i) {
        uint8_t buf[__builtin_os_log_format_buffer_size("iter=%{public}d tag=%{public}s", i, "macosarm-firehose-chunk-fill-record")];
        __builtin_os_log_format(buf, "iter=%{public}d tag=%{public}s", i, "macosarm-firehose-chunk-fill-record");
        _os_log_impl(__dso_handle, custom, 0x00, "iter=%{public}d tag=%{public}s", buf, (uint32_t)sizeof(buf));
    }

    // Emit error + fault log records (fault triggers synchronous firehose push).
    {
        uint8_t err_buf[__builtin_os_log_format_buffer_size("error code=%{public}d", 42)];
        __builtin_os_log_format(err_buf, "error code=%{public}d", 42);
        _os_log_error_impl(__dso_handle, custom, 0x10, "error code=%{public}d", err_buf, (uint32_t)sizeof(err_buf));

        uint8_t flt_buf[__builtin_os_log_format_buffer_size("fault marker=%{public}s", "ok")];
        __builtin_os_log_format(flt_buf, "fault marker=%{public}s", "ok");
        _os_log_fault_impl(__dso_handle, custom, 0x11, "fault marker=%{public}s", flt_buf, (uint32_t)sizeof(flt_buf));
    }

    // Emit an oversize log message (> 1024 bytes -> com.apple.logd.events operation=3).
    {
        char big[1400];
        memset(big, 'M', sizeof(big) - 1U);
        big[sizeof(big) - 1U] = '\0';
        uint8_t ov_buf[__builtin_os_log_format_buffer_size("oversize=%{public}s", big)];
        __builtin_os_log_format(ov_buf, "oversize=%{public}s", big);
        _os_log_impl(__dso_handle, custom, 0x00, "oversize=%{public}s", ov_buf, (uint32_t)sizeof(ov_buf));
    }

    // Emit a signpost event.
    os_signpost_id_t spid = os_signpost_id_generate(custom);
    if (spid == 0ULL) return fail("os_signpost_id_generate returned 0");
    {
        uint8_t sp_buf[__builtin_os_log_format_buffer_size("step=%{public}d", 1)];
        __builtin_os_log_format(sp_buf, "step=%{public}d", 1);
        _os_signpost_emit_with_name_impl(
            __dso_handle, custom, 0x00 /* OS_SIGNPOST_EVENT */, spid,
            "probe_event", "step=%{public}d", sp_buf, (uint32_t)sizeof(sp_buf));
    }

    os_activity_scope_leave(&scope);
    os_release(act);
    os_release(custom);

    puts("stock opendirectory logd ok");
    return 43;
}
