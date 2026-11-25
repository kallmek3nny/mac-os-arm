typedef unsigned int u32;
typedef unsigned long u64;
extern u32 mach_task_self(void);
extern u32 mach_reply_port(void);
extern u32 mach_port_deallocate(u64, u64);
extern u32 port_allocate(u64, u64, u32*);
extern u32 port_type(u64, u64, u32*);
extern u32 port_mod_refs(u64, u64, u64, int);
extern u32 port_insert_right(u64, u64, u64, u64);
extern u32 port_construct(u64, const void*, u64, u32*);
extern u32 mach_message(void*, u64, u64, u64, u64, u64, u64);
extern long file_write(int, const void*, u64);
extern __attribute__((noreturn)) void thread_done(void);

struct message { u32 bits, size, remote, local, voucher, id; u64 payload; };
struct options { u32 flags, limit; u64 reserved[2]; };
struct shared { volatile u32 channel, client_done, server_done, failures[2]; };
_Static_assert(sizeof(struct message) == 32 && sizeof(struct options) == 24 && sizeof(struct shared) == 20, "Mach port probe ABI");

static struct message packet(u32 destination, u32 disposition, u32 reply, u32 reply_type, u64 payload) {
    struct message m = {disposition | (reply_type << 8), 32, destination, reply, 0, 0x1234, payload};
    return m;
}
static u32 send(struct message* m) { return mach_message(m, 0x11, sizeof(*m), 0, 0, 0, 0); }
static u32 receive(struct message* m, u32 port) { return mach_message(m, 0x102, 0, sizeof(*m), port, 0, 0); }
static u32 poll_receive(struct message* m, u32 port) {
    u32 result;
    while ((result = receive(m, port)) == 0x10004003) __asm__ volatile("yield");
    return result;
}
static u32 rpc(u32 task, u32 reply, u32 id, u32 name, u32 right, u32* output) {
    u32 words[10] = {19 | (21U << 8), id == 3207 ? 40 : 36, task, reply, 0, id, 0, 1, name, right};
    const u32 result = mach_message(words, 3, words[1], sizeof(words), reply, 0, 0);
    if (result) return result;
    if (words[5] != id + 100 || words[3] != reply || words[0] != (18U << 8)) return 99;
    if (words[8]) return words[8];
    if (output) {
        if (words[1] != 40) return 98;
        *output = words[9];
    }
    return 0;
}
static int same_type(u32 task, u32 name, u32 expected) {
    u32 type = 0;
    return port_type(task, name, &type) == 0 && type == expected;
}

static int lifecycle(void) {
    const u32 task = mach_task_self(), service_reply = mach_reply_port();
    u32 channel = 0, reply = 0, refs = 0, unused = 0;
    if (!task || !service_reply || port_allocate(task, 1, &channel) || !same_type(task, channel, 0x20000)) return 100;
    if (mach_port_deallocate(task, channel) != 17 || port_insert_right(task, channel, channel, 20) ||
        port_insert_right(task, channel, channel, 19) || !same_type(task, channel, 0x30000)) return 101;
    if (rpc(task, service_reply, 3207, channel, 0, &refs) || refs != 2 || port_mod_refs(task, channel, 0, -1)) return 102;
    if (port_allocate(task, 1, &reply)) return 103;
    struct message m = packet(channel, 19, reply, 21, 0x1122334455667788UL);
    if (send(&m) || receive(&m, channel) || m.bits != (18U | (17U << 8)) || m.local != channel ||
        m.payload != 0x1122334455667788UL || m.remote == reply || !same_type(task, m.remote, 0x40000)) return 104;
    const u32 once = m.remote;
    m = packet(once, 18, 0, 0, 0xaabbccddeeff0011UL);
    if (send(&m) || port_type(task, once, &unused) != 15 || receive(&m, reply) || m.bits != (18U << 8) ||
        m.local != reply || m.payload != 0xaabbccddeeff0011UL) return 105;
    m = packet(channel, 17, reply, 20, 77);
    if (send(&m) || rpc(task, service_reply, 3207, channel, 0, &refs) || refs != 0 || receive(&m, channel) ||
        m.remote != reply || m.bits != (17U | (17U << 8)) || rpc(task, service_reply, 3207, reply, 0, &refs) || refs != 1) return 106;
    if (mach_port_deallocate(task, reply)) return 107;

    const struct options options = {0x12, 1, {0, 0}};
    u32 limited = 0;
    if (port_construct(task, &options, 0, &limited) || !same_type(task, limited, 0x30000)) return 108;
    m = packet(limited, 19, 0, 0, 88);
    if (send(&m) || send(&m) != 0x10000004 || receive(&m, limited) ||
        port_mod_refs(task, limited, 1, -1) || !same_type(task, limited, 0x100000) || mach_port_deallocate(task, limited)) return 109;
    u32 set = 0, dead = 0;
    if (port_allocate(task, 3, &set) || !same_type(task, set, 0x80000) ||
        rpc(task, service_reply, 3207, set, 3, &refs) || refs != 1 || mach_port_deallocate(task, set)) return 110;
    if (port_allocate(task, 4, &dead) || port_mod_refs(task, dead, 4, 65535) || mach_port_deallocate(task, dead) ||
        rpc(task, service_reply, 3207, dead, 4, &refs) || refs != 65535 || port_mod_refs(task, dead, 4, -65535) ||
        port_type(task, dead, &unused) != 15) return 111;
    if (rpc(task, service_reply, 3205, channel, 0, 0) || rpc(task, service_reply, 3205, reply, 0, 0) ||
        port_type(task, channel, &unused) != 15 || port_mod_refs(task, service_reply, 1, -1)) return 112;
    return file_write(1, "mach ports ok\n", 14) == 14 ? 0 : 113;
}

static __attribute__((noreturn)) void cooperate(u32 role, struct shared* shared) {
    const u32 task = mach_task_self();
    if (role == 0) {
        const u32 service_reply = mach_reply_port();
        u32 channel = 0, reply = 0;
        if (port_allocate(task, 1, &channel) || port_allocate(task, 1, &reply) || port_insert_right(task, channel, channel, 20)) shared->failures[0] += 1;
        shared->channel = channel;
        struct message m = packet(channel, 19, reply, 21, 0x1122334455667788UL);
        if (send(&m) || poll_receive(&m, reply) || m.bits != (18U << 8) || m.payload != 0xaabbccddeeff0011UL) shared->failures[0] += 1;
        if (rpc(task, service_reply, 3205, channel, 0, 0) || rpc(task, service_reply, 3205, reply, 0, 0) ||
            port_mod_refs(task, service_reply, 1, -1)) shared->failures[0] += 1;
        shared->client_done = 1;
    } else {
        while (!shared->channel) __asm__ volatile("yield");
        struct message m = {0};
        if (poll_receive(&m, shared->channel) || m.bits != (18U | (17U << 8)) || m.payload != 0x1122334455667788UL ||
            !same_type(task, m.remote, 0x40000)) shared->failures[1] += 1;
        const u32 once = m.remote;
        m = packet(once, 18, 0, 0, 0xaabbccddeeff0011UL);
        u32 type = 0;
        if (send(&m) || port_type(task, once, &type) != 15) shared->failures[1] += 1;
        shared->server_done = 1;
    }
    thread_done();
}

int main(int argc, char** argv) {
    if (argc < 0) cooperate(argc == -1 ? 0 : 1, (struct shared*)argv);
    return lifecycle();
}
