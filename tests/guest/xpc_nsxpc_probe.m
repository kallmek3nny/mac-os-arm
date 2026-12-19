#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef bool BOOL;
#define YES true
#define NO false

extern int puts(const char *s);
extern int strcmp(const char *a, const char *b);
extern void *memset(void *dst, int c, size_t n);

typedef uint32_t mach_port_t;
typedef int32_t kern_return_t;

extern mach_port_t mach_task_self_;
extern mach_port_t bootstrap_port;

extern kern_return_t mach_port_allocate(mach_port_t task, uint32_t right, mach_port_t *name);
extern kern_return_t mach_port_deallocate(mach_port_t task, mach_port_t name);

struct mach_msg_header_s {
    uint32_t msgh_bits;
    uint32_t msgh_size;
    mach_port_t msgh_remote_port;
    mach_port_t msgh_local_port;
    uint32_t msgh_voucher_port;
    int32_t msgh_id;
};

struct raw_ping_msg {
    struct mach_msg_header_s hdr;
    uint32_t value;
    uint8_t trailer[64];
};

extern int32_t mach_msg(
    struct mach_msg_header_s *msg, uint32_t option, uint32_t send_size,
    uint32_t rcv_size, mach_port_t rcv_name, uint32_t timeout, mach_port_t notify);

extern kern_return_t bootstrap_register2(mach_port_t bp, const char *name, mach_port_t sp, uint64_t flags);
extern kern_return_t bootstrap_check_in(mach_port_t bp, const char *name, mach_port_t *sp);
extern kern_return_t bootstrap_look_up(mach_port_t bp, const char *name, mach_port_t *sp);

typedef void *dispatch_queue_t;
typedef void *dispatch_semaphore_t;
extern dispatch_queue_t dispatch_queue_create(const char *label, void *attr);
extern dispatch_semaphore_t dispatch_semaphore_create(long value);
extern long dispatch_semaphore_signal(dispatch_semaphore_t dsema);
extern long dispatch_semaphore_wait(dispatch_semaphore_t dsema, uint64_t timeout);
extern uint64_t dispatch_time(uint64_t when, int64_t delta);
extern void dispatch_release(void *object);

typedef void *xpc_object_t;
typedef void *xpc_connection_t;
typedef const void *xpc_type_t;
typedef void (^xpc_handler_t)(xpc_object_t object);

extern const struct _xpc_type_s _xpc_type_connection;
extern const struct _xpc_type_s _xpc_type_dictionary;
extern xpc_type_t xpc_get_type(xpc_object_t object);
extern xpc_connection_t xpc_connection_create_mach_service(const char *name, dispatch_queue_t targetq, uint64_t flags);
extern void xpc_connection_set_event_handler(xpc_connection_t connection, xpc_handler_t handler);
extern void xpc_connection_resume(xpc_connection_t connection);
extern void xpc_connection_cancel(xpc_connection_t connection);
extern void xpc_connection_send_message(xpc_connection_t connection, xpc_object_t message);
extern xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_connection_t connection, xpc_object_t message);
extern xpc_object_t xpc_dictionary_create(const char *const *keys, const xpc_object_t *values, size_t count);
extern xpc_object_t xpc_dictionary_create_reply(xpc_object_t original);
extern void xpc_dictionary_set_string(xpc_object_t xdict, const char *key, const char *string);
extern void xpc_dictionary_set_int64(xpc_object_t xdict, const char *key, int64_t value);
extern const char *xpc_dictionary_get_string(xpc_object_t xdict, const char *key);
extern int64_t xpc_dictionary_get_int64(xpc_object_t xdict, const char *key);
extern void xpc_release(xpc_object_t object);

// Minimal Objective-C declarations for Foundation NSXPCListener / NSXPCConnection / NSXPCInterface.
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

@interface NSObject {
    Class isa;
}
+ (id)alloc;
- (id)init;
- (id)retain;
- (oneway void)release;
@end

@interface NSString : NSObject
- (NSString *)uppercaseString;
- (const char *)UTF8String;
@end

@interface NSXPCInterface : NSObject
+ (NSXPCInterface *)interfaceWithProtocol:(Protocol *)protocol;
@end

@interface NSXPCListenerEndpoint : NSObject
@end

@interface NSXPCConnection : NSObject
- (id)initWithListenerEndpoint:(NSXPCListenerEndpoint *)endpoint;
- (id)initWithMachServiceName:(NSString *)name options:(uint64_t)options;
- (void)setRemoteObjectInterface:(NSXPCInterface *)iface;
- (void)setExportedInterface:(NSXPCInterface *)iface;
- (void)setExportedObject:(id)obj;
- (id)remoteObjectProxyWithErrorHandler:(void (^)(id error))handler;
- (void)resume;
- (void)invalidate;
@end

@interface NSXPCListener : NSObject
+ (NSXPCListener *)anonymousListener;
- (id)initWithMachServiceName:(NSString *)name;
- (NSXPCListenerEndpoint *)endpoint;
- (void)setDelegate:(id)delegate;
- (void)resume;
- (void)invalidate;
@end

@protocol GuestMathService
- (void)uppercase:(NSString *)text addA:(int64_t)a b:(int64_t)b withReply:(void (^)(NSString *upper, int64_t sum))reply;
@end

@interface GuestMathDelegate : NSObject <GuestMathService>
@end

@implementation GuestMathDelegate
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    (void)listener;
    [newConnection setExportedInterface:[NSXPCInterface interfaceWithProtocol:@protocol(GuestMathService)]];
    [newConnection setExportedObject:self];
    [newConnection resume];
    return YES;
}

- (void)uppercase:(NSString *)text addA:(int64_t)a b:(int64_t)b withReply:(void (^)(NSString *upper, int64_t sum))reply {
    NSString *up = [text uppercaseString];
    reply(up, a + b);
}
@end

static int fail(const char *msg) {
    puts(msg);
    return 1;
}

static int run_nsxpc_roundtrip(NSXPCListener *listener, NSXPCConnection *client, const char *label) {
    GuestMathDelegate *delegate = [[GuestMathDelegate alloc] init];
    [listener setDelegate:delegate];
    [listener resume];

    [client setRemoteObjectInterface:[NSXPCInterface interfaceWithProtocol:@protocol(GuestMathService)]];
    [client resume];

    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block bool ok = false;
    __block bool got_err = false;
    id<GuestMathService> proxy = [client remoteObjectProxyWithErrorHandler:^(id error) {
        (void)error;
        got_err = true;
        dispatch_semaphore_signal(done);
    }];

    [proxy uppercase:@"macosarm" addA:19 b:24 withReply:^(NSString *upper, int64_t sum) {
        if (upper && strcmp([upper UTF8String], "MACOSARM") == 0 && sum == 43) {
            ok = true;
        }
        dispatch_semaphore_signal(done);
    }];

    long waited = dispatch_semaphore_wait(done, dispatch_time(0, 3000000000LL));
    [client invalidate];
    [listener invalidate];
    [delegate release];
    dispatch_release(done);

    if (waited != 0 || got_err || !ok) {
        return fail(label);
    }
    return 0;
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. bootstrap_register2 + bootstrap_look_up + raw Mach message round-trip.
    {
        mach_port_t srv = 0, cli = 0;
        if (mach_port_allocate(mach_task_self_, 1U /* MACH_PORT_RIGHT_RECEIVE */, &srv) != 0) {
            return fail("mach_port_allocate failed");
        }
        if (bootstrap_register2(bootstrap_port, "com.macosarm.guest.rawmach", srv, 0ULL) != 0) {
            return fail("bootstrap_register2 failed");
        }
        if (bootstrap_look_up(bootstrap_port, "com.macosarm.guest.rawmach", &cli) != 0 || cli == 0) {
            return fail("bootstrap_look_up(rawmach) failed");
        }
        struct raw_ping_msg tx, rx;
        memset(&tx, 0, sizeof(tx));
        memset(&rx, 0, sizeof(rx));
        tx.hdr.msgh_bits = 19U; /* MACH_MSG_TYPE_COPY_SEND */
        tx.hdr.msgh_size = 28U;
        tx.hdr.msgh_remote_port = cli;
        tx.hdr.msgh_id = 0x5150;
        tx.value = 0x4343U;
        if (mach_msg(&tx.hdr, 1U /* MACH_SEND_MSG */, 28U, 0U, 0U, 0U, 0U) != 0) {
            return fail("raw mach_msg send failed");
        }
        if (mach_msg(&rx.hdr, 2U /* MACH_RCV_MSG */, 0U, (uint32_t)sizeof(rx), srv, 0U, 0U) != 0 ||
            rx.hdr.msgh_id != 0x5150 || rx.value != 0x4343U) {
            return fail("raw mach_msg recv mismatch");
        }
        (void)mach_port_deallocate(mach_task_self_, cli);
    }

    // 2. bootstrap_check_in + bootstrap_look_up round-trip.
    {
        mach_port_t srv = 0, cli = 0;
        if (bootstrap_check_in(bootstrap_port, "com.macosarm.guest.checkin", &srv) != 0 || srv == 0) {
            return fail("bootstrap_check_in failed");
        }
        if (bootstrap_look_up(bootstrap_port, "com.macosarm.guest.checkin", &cli) != 0 || cli == 0) {
            return fail("bootstrap_look_up(checkin) failed");
        }
        struct raw_ping_msg tx, rx;
        memset(&tx, 0, sizeof(tx));
        memset(&rx, 0, sizeof(rx));
        tx.hdr.msgh_bits = 19U;
        tx.hdr.msgh_size = 28U;
        tx.hdr.msgh_remote_port = cli;
        tx.hdr.msgh_id = 0x5250;
        tx.value = 0x7777U;
        if (mach_msg(&tx.hdr, 1U, 28U, 0U, 0U, 0U, 0U) != 0 ||
            mach_msg(&rx.hdr, 2U, 0U, (uint32_t)sizeof(rx), srv, 0U, 0U) != 0 ||
            rx.value != 0x7777U) {
            return fail("bootstrap_check_in mach_msg round-trip failed");
        }
        (void)mach_port_deallocate(mach_task_self_, cli);
    }

    // 3. Raw libxpc named Mach service listener + client sync reply.
    {
        dispatch_queue_t srv_q = dispatch_queue_create("com.macosarm.xpc.srvq", NULL);
        dispatch_queue_t cli_q = dispatch_queue_create("com.macosarm.xpc.cliq", NULL);
        xpc_connection_t listener = xpc_connection_create_mach_service(
            "com.macosarm.guest.xpcsrv", srv_q, 1ULL /* XPC_CONNECTION_MACH_SERVICE_LISTENER */);
        if (!listener) return fail("xpc listener create failed");

        xpc_connection_set_event_handler(listener, ^(xpc_object_t peer_obj) {
            if (xpc_get_type(peer_obj) != &_xpc_type_connection) {
                return;
            }
            xpc_connection_t peer = (xpc_connection_t)peer_obj;
            xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
                if (xpc_get_type(msg) != &_xpc_type_dictionary) return;
                int64_t a = xpc_dictionary_get_int64(msg, "a");
                int64_t b = xpc_dictionary_get_int64(msg, "b");
                xpc_object_t rep = xpc_dictionary_create_reply(msg);
                if (rep) {
                    xpc_dictionary_set_int64(rep, "sum", a + b);
                    xpc_dictionary_set_string(rep, "status", "ok");
                    xpc_connection_send_message(peer, rep);
                    xpc_release(rep);
                }
            });
            xpc_connection_resume(peer);
        });
        xpc_connection_resume(listener);

        // Wait briefly for the listener's async Mach check-in on srv_q to complete.
        mach_port_t probe_port = 0;
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (bootstrap_look_up(bootstrap_port, "com.macosarm.guest.xpcsrv", &probe_port) == 0 && probe_port != 0) {
                (void)mach_port_deallocate(mach_task_self_, probe_port);
                break;
            }
            dispatch_semaphore_t pause = dispatch_semaphore_create(0);
            dispatch_semaphore_wait(pause, dispatch_time(0, 5000000LL));
            dispatch_release(pause);
        }
        if (probe_port == 0) {
            return fail("listener never checked in com.macosarm.guest.xpcsrv");
        }

        xpc_connection_t client = xpc_connection_create_mach_service("com.macosarm.guest.xpcsrv", cli_q, 0ULL);
        if (!client) return fail("xpc client create failed");
        xpc_connection_set_event_handler(client, ^(xpc_object_t ev) { (void)ev; });
        xpc_connection_resume(client);

        xpc_object_t req = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_int64(req, "a", 19);
        xpc_dictionary_set_int64(req, "b", 24);
        xpc_object_t rep = xpc_connection_send_message_with_reply_sync(client, req);
        xpc_release(req);
        if (!rep || xpc_get_type(rep) != &_xpc_type_dictionary) {
            if (rep) {
                const char *desc = xpc_dictionary_get_string(rep, "XPCErrorDescription");
                if (desc) puts(desc);
                xpc_release(rep);
            }
            return fail("libxpc named service sync reply failed");
        }
        int64_t sum = xpc_dictionary_get_int64(rep, "sum");
        const char *st = xpc_dictionary_get_string(rep, "status");
        if (sum != 43 || !st || strcmp(st, "ok") != 0) {
            xpc_release(rep);
            return fail("libxpc named service reply values mismatch");
        }
        xpc_release(rep);
        xpc_connection_cancel(client);
        xpc_connection_cancel(listener);
        xpc_release(client);
        xpc_release(listener);
        dispatch_release(cli_q);
        dispatch_release(srv_q);
    }

    // 4. Foundation NSXPCListener (anonymousListener) + NSXPCConnection + NSXPCInterface ObjC proxy RPC.
    {
        NSXPCListener *anon = [NSXPCListener anonymousListener];
        NSXPCConnection *client = [[NSXPCConnection alloc] initWithListenerEndpoint:[anon endpoint]];
        if (run_nsxpc_roundtrip(anon, client, "NSXPC anonymousListener RPC failed") != 0) {
            return 1;
        }
        [client release];
    }

    // 5. Foundation NSXPCListener (initWithMachServiceName:) + NSXPCConnection named Mach service RPC.
    {
        NSXPCListener *named = [[NSXPCListener alloc] initWithMachServiceName:@"com.macosarm.guest.nsxpc"];
        NSXPCConnection *client = [[NSXPCConnection alloc] initWithMachServiceName:@"com.macosarm.guest.nsxpc" options:0];
        if (run_nsxpc_roundtrip(named, client, "NSXPC named Mach service RPC failed") != 0) {
            return 1;
        }
        [client release];
        [named release];
    }

    objc_autoreleasePoolPop(pool);
    puts("stock xpc nsxpc ok");
    return 43;
}
