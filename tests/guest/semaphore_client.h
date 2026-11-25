#pragma once

typedef unsigned int u32;
typedef unsigned long u64;
struct mach_time { u32 seconds; int nanoseconds; };
struct mach_header { u32 bits, size, remote, local, voucher; int id; };
struct semaphore_create_request { struct mach_header head; unsigned char ndr[8]; int policy, value; };
struct port_descriptor { u32 name, padding; unsigned short reserved; unsigned char disposition, type; };
struct port_message { struct mach_header head; u32 count; struct port_descriptor port; };
struct scalar_reply { struct mach_header head; unsigned char ndr[8]; int code; struct mach_time time; };
union semaphore_message { struct semaphore_create_request create; struct port_message port; struct scalar_reply scalar; unsigned char bytes[64]; };
_Static_assert(sizeof(struct semaphore_create_request) == 40 && sizeof(struct port_message) == 40 && sizeof(struct mach_time) == 8,
               "Mach semaphore wire sizes");
_Static_assert(__builtin_offsetof(struct port_message, port) == 28 && __builtin_offsetof(struct scalar_reply, code) == 32,
               "Mach descriptor and result offsets");

extern u32 mach_task_self(void);
extern u32 mach_host_self(void);
extern u32 mach_reply_port(void);
extern u32 mach_port_deallocate(u32, u32);
extern u32 mach_message(void*, u32, u32, u32, u32, u32, u32);
extern u64 absolute_time_kernel(void);
extern u32 semaphore_signal(u64);
extern u32 semaphore_signal_all(u64);
extern u32 semaphore_wait(u64);
extern u32 semaphore_wait_signal(u64, u64);
extern u32 semaphore_timedwait(u64, u64, u64);
extern u32 semaphore_timedwait_signal(u64, u64, u64, u64);
extern long semwait_signal(u64, u64, u64, u64, long, u64);
extern long semwait_signal_nocancel(u64, u64, u64, u64, long, u64);
extern long file_write(int, const void*, u64);

static u32 client_reply_port;
static inline void client_prepare(union semaphore_message* msg, u32 destination, int id, u32 size) {
    if (!client_reply_port) client_reply_port = mach_reply_port();
    for (unsigned i = 0; i < sizeof(*msg); ++i) msg->bytes[i] = 0;
    msg->create.head = (struct mach_header){19U | (21U << 8), size, destination, client_reply_port, 0, id};
    msg->create.ndr[4] = 1;
}
static inline u32 client_call(union semaphore_message* msg) {
    return mach_message(msg, 3, msg->create.head.size, sizeof(*msg), client_reply_port, 0, 0);
}
static inline u32 client_port_result(const union semaphore_message* msg, int id, u32* port) {
    if (!(msg->port.head.bits & 0x80000000U)) {
        return msg->scalar.head.size == 36 && msg->scalar.head.id == id + 100 ? (u32)msg->scalar.code : (u32)-301;
    }
    if (msg->port.head.size != 40 || msg->port.head.id != id + 100 || msg->port.head.local != client_reply_port ||
        msg->port.count != 1 || msg->port.port.disposition != 17 || msg->port.port.type || msg->port.port.padding ||
        msg->port.port.reserved || !msg->port.port.name) return (u32)-301;
    *port = msg->port.port.name;
    return 0;
}
static inline u32 client_create(int count, int policy, u32* port) {
    union semaphore_message msg;
    client_prepare(&msg, mach_task_self(), 3418, 40);
    msg.create.policy = policy; msg.create.value = count;
    const u32 status = client_call(&msg);
    return status ? status : client_port_result(&msg, 3418, port);
}
static inline u32 client_destroy(u32 port) {
    union semaphore_message msg;
    client_prepare(&msg, mach_task_self(), 3419, 40);
    msg.port.head.bits |= 0x80000000U; msg.port.count = 1;
    msg.port.port = (struct port_descriptor){port, 0, 0, 17, 0};
    const u32 status = client_call(&msg);
    if (status) return status;
    return msg.scalar.head.size == 36 && msg.scalar.head.id == 3519 ? (u32)msg.scalar.code : (u32)-301;
}
static inline u32 client_clock_service(u32* port) {
    union semaphore_message msg;
    const u32 host = mach_host_self();
    client_prepare(&msg, host, 206, 36); msg.create.policy = 0;
    const u32 status = client_call(&msg);
    const u32 result = status ? status : client_port_result(&msg, 206, port);
    if (mach_port_deallocate(mach_task_self(), host)) return (u32)-301;
    return result;
}
static inline u32 client_clock_time(u32 port, struct mach_time* time) {
    union semaphore_message msg;
    client_prepare(&msg, port, 1000, 24);
    const u32 status = client_call(&msg);
    if (status) return status;
    if (msg.scalar.head.id != 1100) return (u32)-301;
    if (msg.scalar.code) return (u32)msg.scalar.code;
    if (msg.scalar.head.size != 44 || msg.scalar.time.nanoseconds < 0 || msg.scalar.time.nanoseconds >= 1000000000) return (u32)-301;
    *time = msg.scalar.time;
    return 0;
}

struct semaphore_report { u64 before, after, duration; u32 api, reserved; };
_Static_assert(sizeof(struct semaphore_report) == 32, "semaphore probe report");
