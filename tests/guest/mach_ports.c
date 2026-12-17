typedef unsigned int u32;
typedef unsigned long u64;
extern u32 mach_task_self(void);
extern u32 mach_reply_port(void);
extern u32 mach_port_deallocate(u64, u64);
extern u32 vm_deallocate(u64, u64, u64);
extern u32 guest_pid(void);
extern u32 guest_euid(void);
extern u32 guest_egid(void);
extern u32 port_allocate(u64, u64, u32*);
extern u32 port_type(u64, u64, u32*);
extern u32 port_mod_refs(u64, u64, u64, int);
extern u32 port_move_member(u64, u64, u64);
extern u32 port_insert_right(u64, u64, u64, u64);
extern u32 port_insert_member(u64, u64, u64);
extern u32 port_extract_member(u64, u64, u64);
extern u32 port_construct(u64, const void*, u64, u32*);
extern u32 port_destruct(u64, u64, int, u64);
extern u32 mach_message(void*, u64, u64, u64, u64, u64, u64);
extern u32 mach_message_overwrite(const void*, u64, u64, u64, u64, u64, u64, void*);
extern u32 mach_message2(void*, u64, u64, u64, u64, u64, u64, u64);
extern long file_write(int, const void*, u64);
extern __attribute__((noreturn)) void thread_done(void);

struct message { u32 bits, size, remote, local, voucher, id; u64 payload; };
struct message_vector { void* data; void* output; u32 send_size, receive_size; };
struct auxiliary { u32 size, reserved; u64 payload; };
struct options { u32 flags, limit; u64 reserved[2]; };
struct shared { volatile u32 channel, client_done, server_done, failures[2]; };
_Static_assert(sizeof(struct message) == 32 && sizeof(struct options) == 24 && sizeof(struct shared) == 20, "Mach port probe ABI");
_Static_assert(sizeof(struct message_vector) == 24 && sizeof(struct auxiliary) == 16, "Mach message vector ABI");

static struct message packet(u32 destination, u32 disposition, u32 reply, u32 reply_type, u64 payload) {
    struct message m = {disposition | (reply_type << 8), 32, destination, reply, 0, 0x1234, payload};
    return m;
}
static u32 send(struct message* m) { return mach_message(m, 0x11, sizeof(*m), 0, 0, 0, 0); }
static u32 receive(struct message* m, u32 port) { return mach_message(m, 0x102, 0, sizeof(*m), port, 0, 0); }
static u32 rpc(u32 task, u32 reply, u32 id, u32 name, u32 argument, u32* output) {
    const u32 size = id == 3201 || id == 3204 || id == 3205 || id == 3206 ? 36 : 40;
    u32 words[10] = {19 | (21U << 8), size, task, reply, 0, id, 0, 1, name, argument};
    const u32 result = mach_message(words, 3, words[1], sizeof(words), reply, 0, 0);
    if (result) return result;
    if (words[5] != id + 100 || words[3] != reply || words[0] != (18U << 8)) return 99;
    if (words[1] != (output && !words[8] ? 40 : 36)) return 98;
    if (words[8]) return words[8];
    if (output) *output = words[9];
    return 0;
}
static int same_type(u32 task, u32 name, u32 expected) {
    u32 type = 0;
    return port_type(task, name, &type) == 0 && type == expected;
}

static u64 pack(u32 low, u32 high) { return ((u64)high << 32) | low; }

static int port_names(u32 task, u32 reply, u32 channel) {
    u32 words[19] = {19 | (21U << 8), 24, task, reply, 0, 3200};
    if (mach_message(words, 3, 24, sizeof(words), reply, 0, 0) ||
        words[0] != 0x80001200U || words[1] != 76 || words[3] != reply || words[5] != 3300 || words[6] != 2 ||
        words[9] != 0x01000101U || words[13] != 0x01000101U || words[15] || words[16] != 1 ||
        !words[17] || words[17] != words[18] || words[10] != words[17] * 4 || words[14] != words[10]) return 1;

    const u32* names = (const u32*)pack(words[7], words[8]);
    const u32* types = (const u32*)pack(words[11], words[12]);
    if (!names || !types || names == types) return 1;
    u32 found = 0;
    for (u32 i = 0; i < words[17]; ++i) {
        if (names[i] == task && types[i] == 0x10000) found |= 1;
        if (names[i] == reply && types[i] == 0x20000) found |= 2;
        if (names[i] == channel && types[i] == 0x30000) found |= 4;
    }
    return found != 7 || vm_deallocate(task, (u64)names, words[10]) || vm_deallocate(task, (u64)types, words[14]);
}

static int set_status(u32 task, u32 reply, u32 set, u32 count, u32 first, u32 second) {
    u32 words[14] = {19 | (21U << 8), 36, task, reply, 0, 3211, 0, 1, set};
    if (mach_message(words, 3, 36, sizeof(words), reply, 0, 0) ||
        words[0] != (0x80000000U | (18U << 8)) || words[1] != 56 || words[3] != reply || words[5] != 3311 ||
        words[6] != 1 || words[9] != 0x01000101U || words[10] != count * 4 ||
        words[11] != 0 || words[12] != 1 || words[13] != count) return 1;
    const u64 address = ((u64)words[8] << 32) | words[7];
    if (!count) return address != 0;
    const u32* members = (const u32*)address;
    return !members || members[0] != first || (count == 2 && members[1] != second) ||
           vm_deallocate(task, address, count * 4);
}

static int port_sets(u32 task, u32 service_reply) {
    u32 one = 0, two = 0, first = 0, second = 0, reply = 0;
    if (port_allocate(task, 1, &one) || port_allocate(task, 1, &two) || port_allocate(task, 1, &reply) ||
        port_allocate(task, 3, &first) || port_allocate(task, 3, &second) ||
        port_insert_right(task, one, one, 20) || port_insert_right(task, two, two, 20)) return 120;
    if (set_status(task, service_reply, first, 0, 0, 0)) return 131;
    if (port_move_member(task, one, 0) != 12 || port_insert_member(task, one, 0) != 17 ||
        port_insert_member(task, first, second) != 17 || port_insert_member(task, one, first) ||
        port_insert_member(task, one, first) != 11 || port_insert_member(task, one, second)) return 121;
    if (rpc(task, service_reply, 3216, one, 0xffffffffU, 0)) return 133;
    struct message m = packet(one, 19, reply, 21, 123);
    struct { struct message message; u32 trailer[15]; } received;
    const u32 report = 0x10e, audit = 0x03000000, context = 0x04000000;
    const u32 uid = guest_euid(), gid = guest_egid(), pid = guest_pid();
    received.message = packet(77, 19, 88, 21, 456);
    u32 peek[26] = {19 | (21U << 8), 48, task, service_reply, 0, 3209, 0, 1, one, audit, 0, 52};
    if (send(&m) || mach_message(peek, 3, 48, sizeof(peek), service_reply, 0, 0) || peek[1] != 104 || peek[5] != 3309 ||
        peek[8] || peek[9] != 0xffffffffU || peek[10] != 40 || peek[11] != 0x1234 ||
        peek[12] != 52 || peek[13] || peek[14] != 8 || peek[15] != 0xffffffffU ||
        peek[16] != uid || peek[17] != gid || peek[23] != pid) return 135;
    u32 context_rpc[11] = {19 | (21U << 8), 44, task, service_reply, 0, 3229, 0, 1, one, 0x11223344, 0x55667788};
    if (mach_message(context_rpc, 3, 44, sizeof(context_rpc), service_reply, 0, 0) || context_rpc[5] != 3329 || context_rpc[8]) return 136;
    u32 query[11] = {19 | (21U << 8), 36, task, service_reply, 0, 3228, 0, 1, one};
    if (mach_message(query, 3, 36, sizeof(query), service_reply, 0, 0) || query[5] != 3328 || query[8] ||
        query[9] != 0x11223344 || query[10] != 0x55667788) return 137;
    if (mach_message(&received, report | context, 0, 32, first, 0, 0) != 0x10004004 ||
        received.message.local != one || received.message.size != 32 || received.message.remote != 77 ||
        received.message.payload != 456 || mach_message(&received, report | context, 0, 92, first, 0, 0) ||
        received.trailer[0] || received.trailer[1] != 60 || received.trailer[2] != 0xffffffffU ||
        received.trailer[3] != uid || received.trailer[4] != gid || received.trailer[10] != pid ||
        received.trailer[13] != query[9] || received.trailer[14] != query[10]) return 134;
    m = received.message;
    if (m.local != one || m.payload != 123 || !same_type(task, m.remote, 0x40000) ||
        port_insert_member(task, m.remote, second) != 17) return 122;
    m = packet(m.remote, 18, 0, 0, 321);
    if (send(&m) || receive(&m, reply) || m.payload != 321 || receive(&m, second) != 0x10004003) return 123;
    if (port_extract_member(task, one, first) || port_extract_member(task, one, first) != 12) return 124;
    m = packet(one, 19, 0, 0, 456);
    if (send(&m) || receive(&m, first) != 0x10004003 || receive(&m, second) || m.local != one || m.payload != 456) return 125;
    if (rpc(task, service_reply, 3226, one, first, 0) || rpc(task, service_reply, 3212, one, first, 0) ||
        rpc(task, service_reply, 3227, one, second, 0) != 12 || port_insert_member(task, two, first)) return 126;
    if (set_status(task, service_reply, first, 2, one, two) || set_status(task, service_reply, second, 0, 0, 0)) return 132;
    m = packet(one, 19, 0, 0, 1);
    if (send(&m)) return 127;
    m = packet(two, 19, 0, 0, 2);
    if (send(&m) || receive(&m, first) || m.local != two || m.payload != 2 ||
        receive(&m, first) || m.local != one || m.payload != 1) return 128;
    m = packet(two, 19, 0, 0, 3);
    if (send(&m) || rpc(task, service_reply, 3227, two, first, 0) || rpc(task, service_reply, 3205, first, 0, 0) ||
        receive(&m, first) != 0x10004002 || receive(&m, two) || m.payload != 3 ||
        port_move_member(task, two, 0) != 12) return 129;
    if (port_insert_member(task, one, second) || port_mod_refs(task, one, 1, -1) ||
        !same_type(task, one, 0x100000) || receive(&m, second) != 0x10004003 ||
        mach_port_deallocate(task, one) || mach_port_deallocate(task, second) ||
        rpc(task, service_reply, 3205, two, 0, 0) || rpc(task, service_reply, 3205, reply, 0, 0)) return 130;
    return 0;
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
    if (send(&m) || send(&m) != 0x10000004) return 109;
    u32 change_limit[12] = {19 | (21U << 8), 48, task, service_reply, 0, 3218, 0, 1, limited, 1, 1, 2};
    u32 get_limit[11] = {19 | (21U << 8), 44, task, service_reply, 0, 3217, 0, 1, limited, 1, 1};
    if (mach_message(change_limit, 3, 48, sizeof(change_limit), service_reply, 0, 0) || change_limit[5] != 3318 || change_limit[8] ||
        mach_message(get_limit, 3, 44, sizeof(get_limit), service_reply, 0, 0) || get_limit[5] != 3317 ||
        get_limit[8] || get_limit[9] != 1 || get_limit[10] != 2 || send(&m) || send(&m) != 0x10000004) return 138;
    u32 status[20] = {19 | (21U << 8), 44, task, service_reply, 0, 3217, 0, 1, limited, 2, 10};
    if (rpc(task, service_reply, 3210, limited, 42, 0) ||
        mach_message(status, 3, 44, sizeof(status), service_reply, 0, 0) || status[1] != 80 || status[5] != 3317 ||
        status[8] || status[9] != 10 || status[10] || status[11] || status[12] != 42 || status[13] != 2 ||
        status[14] != 2 || status[15] || status[16] != 1 || status[17] || status[18] || status[19]) return 139;
    u32 extended[27] = {19 | (21U << 8), 44, task, service_reply, 0, 3217, 0, 1, limited, 7, 17};
    if (mach_message(extended, 3, 44, sizeof(extended), service_reply, 0, 0) ||
        extended[1] != 108 || extended[5] != 3317 || extended[8] || extended[9] != 17) return 150;
    for (u32 i = 10; i < 20; ++i) if (extended[i] != status[i]) return 150;
    for (u32 i = 20; i < 27; ++i) if (extended[i]) return 150;
    if (receive(&m, limited) || receive(&m, limited) ||
        port_destruct(task, limited, 0, 0x1122334455667788UL) || !same_type(task, limited, 0x100000) || mach_port_deallocate(task, limited)) return 109;
    u32 set = 0, dead = 0;
    if (port_allocate(task, 3, &set) || !same_type(task, set, 0x80000) ||
        rpc(task, service_reply, 3207, set, 3, &refs) || refs != 1 || mach_port_deallocate(task, set)) return 110;
    if (port_allocate(task, 4, &dead) || port_mod_refs(task, dead, 4, 65535) || mach_port_deallocate(task, dead) ||
        rpc(task, service_reply, 3207, dead, 4, &refs) || refs != 65535 || port_mod_refs(task, dead, 4, -65535) ||
        port_type(task, dead, &unused) != 15) return 111;
    const int set_result = port_sets(task, service_reply);
    if (set_result) return set_result;
    if (rpc(task, service_reply, 3204, 4, 0, &dead) || !same_type(task, dead, 0x100000)) return 140;
    u32 mod_refs[11] = {19 | (21U << 8), 44, task, service_reply, 0, 3208, 0, 1, dead, 4, 1};
    if (mach_message(mod_refs, 3, 44, sizeof(mod_refs), service_reply, 0, 0) ||
        mod_refs[1] != 36 || mod_refs[5] != 3308 || mod_refs[8] || rpc(task, service_reply, 3206, dead, 0, 0) ||
        rpc(task, service_reply, 3207, dead, 4, &refs) || refs != 1 || mach_port_deallocate(task, dead)) return 141;
    if (port_allocate(task, 1, &limited) || port_insert_right(task, limited, limited, 20)) return 142;
    u32 destruct[12] = {19 | (21U << 8), 48, task, service_reply, 0, 3232, 0, 1, limited, 0xffffffffU, 0, 0};
    if (mach_message(destruct, 3, 48, sizeof(destruct), service_reply, 0, 0) || destruct[1] != 36 ||
        destruct[5] != 3332 || destruct[8] || port_type(task, limited, &unused) != 15) return 143;
    u32 packed_query[12] = {0, 0, 0, 0, 0, 0, 0, 1, reply};
    if (mach_message2(packed_query, 0x200000003UL, pack(19 | (21U << 8), 36), pack(task, service_reply),
        pack(0, 3201), pack(0, service_reply), sizeof(packed_query), 0) || packed_query[5] != 3301 ||
        packed_query[8] || packed_query[9] != 0x20000 || packed_query[10] || packed_query[11] != 8) return 144;
    if (port_insert_right(task, channel, channel, 20)) return 145;
    if (port_names(task, service_reply, channel)) return 149;
    struct { struct message msg; u32 trailer[2]; } vector_reply;
    m = packet(channel, 19, 0, 0, 0x7766554433221100UL);
    struct message_vector vector = {&m, &vector_reply, sizeof(m), sizeof(vector_reply)};
    if (mach_message2(&vector, 0x500000003UL, pack(m.bits, 1), pack(channel, 0), pack(0, m.id), pack(0, channel), 1, 0) ||
        vector_reply.msg.local != channel || vector_reply.msg.payload != m.payload || vector_reply.trailer[0] ||
        vector_reply.trailer[1] != 8 || m.remote != channel || m.local) return 146;
    u32 extract[10] = {19 | (21U << 8), 40, task, service_reply, 0, 3215, 0, 1, channel, 21};
    if (mach_message(extract, 3, 40, sizeof(extract), service_reply, 0, 0) || extract[0] != 0x80001200U || extract[1] != 40 ||
        extract[5] != 3315 || extract[6] != 1 || extract[9] != (18U << 16) || !same_type(task, extract[7], 0x40000)) return 147;
    m = packet(extract[7], 18, 0, 0, 0xdeadbeefUL);
    if (send(&m) || receive(&m, channel) || m.payload != 0xdeadbeefUL || port_type(task, extract[7], &unused) != 15) return 148;
    if (rpc(task, service_reply, 3205, channel, 0, 0) || rpc(task, service_reply, 3205, reply, 0, 0) ||
        port_type(task, channel, &unused) != 15 || port_mod_refs(task, service_reply, 1, -1)) return 112;
    return file_write(1, "mach ports ok\n", 14) == 14 ? 0 : 113;
}

static __attribute__((noreturn)) void cooperate(u32 role, struct shared* shared) {
    const u32 task = mach_task_self();
    if ((role & 1) == 0) {
        const u32 service_reply = mach_reply_port();
        u32 channel = 0, reply = 0, set = 0;
        const struct options options = {0x12, 1, {0, 0}};
        if (port_construct(task, &options, 0, &channel) || port_allocate(task, 1, &reply) || port_allocate(task, 3, &set) ||
            port_insert_member(task, reply, set)) shared->failures[0] += 1;
        struct message filler = packet(channel, 19, 0, 0, 0x12345678);
        if (send(&filler)) shared->failures[0] += 1;
        shared->channel = channel;
        struct message request = packet(channel, 19, reply, 21, 0x1122334455667788UL);
        struct { struct message msg; u32 trailer[2]; } response;
        u32 status;
        if (role == 0) {
            status = mach_message_overwrite(&request, 3, sizeof(request), sizeof(response.msg), set, 0, 0, &response.msg);
        } else {
            struct auxiliary outgoing = {0, 0, 0x123456789abcdef0UL}, incoming;
            struct message_vector vectors[2] = {
                {&request, &response, sizeof(request), sizeof(response)},
                {&outgoing, &incoming, sizeof(outgoing), sizeof(incoming)},
            };
            status = mach_message2(vectors, 0x500000803UL, pack(request.bits, 2), pack(channel, reply),
                pack(0, request.id), pack(0, set), 2, 0);
            if (!status && (response.msg.voucher || response.trailer[0] || response.trailer[1] != 8 || incoming.size != sizeof(incoming) ||
                incoming.reserved || incoming.payload != 0xfedcba9876543210UL)) shared->failures[0] += 1;
        }
        if (status || response.msg.local != reply || response.msg.bits != (18U << 8) ||
            response.msg.payload != 0xaabbccddeeff0011UL || request.remote != channel ||
            request.local != reply || request.payload != 0x1122334455667788UL) shared->failures[0] += 1;
        if (mach_message2(&response, 0x102, 0, 0, 0, pack(0, set), sizeof(response), 5) != 0x10004003) shared->failures[0] += 1;
        if (rpc(task, service_reply, 3205, channel, 0, 0) || rpc(task, service_reply, 3205, reply, 0, 0) ||
            port_mod_refs(task, service_reply, 1, -1) || mach_port_deallocate(task, set)) shared->failures[0] += 1;
        shared->client_done = 1;
    } else {
        while (!shared->channel) __asm__ volatile("yield");
        struct message m = {0};
        if (receive(&m, shared->channel) || m.payload != 0x12345678) shared->failures[1] += 1;
        __asm__ volatile("yield");
        struct { struct message msg; u32 trailer[2]; } packed_reply;
        struct auxiliary auxiliary;
        u32 status;
        if (role == 1) {
            status = mach_message2(&packed_reply, 2, 0, 0, 0, pack(0, shared->channel), sizeof(packed_reply), 0);
        } else {
            struct message_vector vectors[2] = {
                {&packed_reply, 0, 0, sizeof(packed_reply)}, {&auxiliary, 0, 0, sizeof(auxiliary)},
            };
            status = mach_message2(vectors, 0x100000802UL, 0, 0, 0, pack(0, shared->channel), 2, 0);
            if (!status && (auxiliary.size != sizeof(auxiliary) || auxiliary.reserved ||
                auxiliary.payload != 0x123456789abcdef0UL)) shared->failures[1] += 1;
        }
        if (status || packed_reply.msg.bits != (18U | (17U << 8)) || packed_reply.msg.payload != 0x1122334455667788UL ||
            packed_reply.trailer[0] || packed_reply.trailer[1] != 8 || !same_type(task, packed_reply.msg.remote, 0x40000)) shared->failures[1] += 1;
        const u32 once = packed_reply.msg.remote;
        m = packet(once, 18, 0, 0, 0xaabbccddeeff0011UL);
        u32 type = 0;
        if (role == 1) {
            status = mach_message2(&m, 0x400000011UL, pack(m.bits, sizeof(m)), pack(once, 0), pack(0, m.id), 0, 0, 0);
        } else {
            auxiliary = (struct auxiliary){0, 0, 0xfedcba9876543210UL};
            struct message_vector vectors[2] = {
                {&m, 0, sizeof(m), 0}, {&auxiliary, 0, sizeof(auxiliary), 0},
            };
            status = mach_message2(vectors, 0x500000011UL, pack(m.bits, 2), pack(once, 0), pack(0, m.id), 0, 0, 0);
        }
        if (status || port_type(task, once, &type) != 15) shared->failures[1] += 1;
        shared->server_done = 1;
    }
    thread_done();
}

int main(int argc, char** argv) {
    if (argc < 0) cooperate(~(u32)argc, (struct shared*)argv);
    return lifecycle();
}
