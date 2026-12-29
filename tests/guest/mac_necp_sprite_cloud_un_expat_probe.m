#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int strcmp(const char* a, const char* b);
extern size_t strlen(const char* s);
extern int getpid(void);
extern int* __error(void);

struct mac_user { size_t m_buflen; char* m_string; };
extern int __mac_get_proc(struct mac_user* m);
extern int __mac_set_proc(struct mac_user* m);
extern int __mac_get_pid(int pid, struct mac_user* m);
extern int __mac_get_file(const char* path, struct mac_user* m);
extern int mremap_encrypted(void* addr, size_t len, uint32_t cryptid, uint32_t cputype, uint32_t cpusubtype);
extern int netagent_trigger(const uint8_t* uuid, size_t uuidlen);
extern int necp_session_open(uint32_t flags);
extern int necp_session_action(int fd, uint32_t action, void* inb, size_t inl, void* outb, size_t outl);

static int raw_sys2(uint64_t num, uint64_t a0, uint64_t a1, uint64_t* err_out) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x16 __asm__("x16") = num;
    uint32_t cflag = 0;
    __asm__ volatile(
        "svc #0x80\n"
        "cset %w[c], cs\n"
        : "+r"(x0), [c] "=r"(cflag)
        : "r"(x1), "r"(x16)
        : "memory", "cc");
    if (err_out) *err_out = cflag ? x0 : 0;
    return cflag ? -1 : (int)x0;
}

// libexpat.1.dylib
typedef void* XML_Parser;
typedef void (*XML_StartElementHandler)(void* userData, const char* name, const char** atts);
typedef void (*XML_EndElementHandler)(void* userData, const char* name);
extern XML_Parser XML_ParserCreate(const char* encoding);
extern void XML_SetUserData(XML_Parser parser, void* userData);
extern void XML_SetElementHandler(XML_Parser parser, XML_StartElementHandler start, XML_EndElementHandler end);
extern int XML_Parse(XML_Parser parser, const char* s, int len, int isFinal);
extern void XML_ParserFree(XML_Parser parser);

struct ExpatCounts { int starts; int ends; int saw_item; };
static void on_start(void* ud, const char* name, const char** atts) {
    (void)atts;
    struct ExpatCounts* c = (struct ExpatCounts*)ud;
    c->starts++;
    if (strcmp(name, "item") == 0) c->saw_item++;
}
static void on_end(void* ud, const char* name) {
    (void)name;
    ((struct ExpatCounts*)ud)->ends++;
}

// Headerless ObjC declarations for Foundation, SpriteKit, CloudKit, UserNotifications, NetworkExtension
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface NSArray : NSObject
+ (instancetype)arrayWithObject:(id)obj;
- (unsigned long)count;
@end

struct CGSize { double width; double height; };

@interface SKAction : NSObject
+ (instancetype)waitForDuration:(double)sec;
+ (instancetype)sequence:(NSArray*)actions;
@property (nonatomic) double duration;
@end

@interface SKNode : NSObject
+ (instancetype)node;
- (void)addChild:(SKNode*)node;
@property (nonatomic, readonly) NSArray* children;
@end

@interface SKScene : SKNode
+ (instancetype)sceneWithSize:(struct CGSize)size;
@end

@interface CKRecordID : NSObject
- (instancetype)initWithRecordName:(NSString*)recordName;
@property (nonatomic, readonly) NSString* recordName;
@end

@interface CKRecord : NSObject
- (instancetype)initWithRecordType:(NSString*)recordType recordID:(CKRecordID*)recordID;
- (void)setObject:(id)obj forKey:(NSString*)key;
- (id)objectForKey:(NSString*)key;
@end

@interface UNMutableNotificationContent : NSObject
@property (nonatomic, copy) NSString* title;
@property (nonatomic, copy) NSString* body;
@end

@interface UNTimeIntervalNotificationTrigger : NSObject
+ (instancetype)triggerWithTimeInterval:(double)timeInterval repeats:(bool)repeats;
@property (nonatomic, readonly) double timeInterval;
@end

@interface UNNotificationRequest : NSObject
+ (instancetype)requestWithIdentifier:(NSString*)identifier content:(id)content trigger:(id)trigger;
@property (nonatomic, readonly) NSString* identifier;
@end

@interface NEIPv4Settings : NSObject
- (instancetype)initWithAddresses:(NSArray*)addresses subnetMasks:(NSArray*)subnetMasks;
@property (nonatomic, readonly) NSArray* addresses;
@end

@interface NEDNSSettings : NSObject
- (instancetype)initWithServers:(NSArray*)servers;
@property (nonatomic, readonly) NSArray* servers;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. MAC framework, kdebug_typefilter, mremap_encrypted, netagent_trigger, necp_session_open/action
        {
            char lbuf[64];
            memset(lbuf, 0, sizeof(lbuf));
            lbuf[0] = '?'; lbuf[1] = 's'; lbuf[2] = '\0';
            struct mac_user m = { sizeof(lbuf), lbuf };
            if (__mac_get_proc(&m) != 0 || lbuf[0] != '\0') return 10;
            lbuf[0] = 'x'; lbuf[1] = '\0';
            if (__mac_get_proc(&m) != -1 || *__error() != 2 /* ENOENT */) return 11;
            lbuf[0] = '*'; lbuf[1] = '\0';
            if (__mac_get_pid(pid, &m) != 0) return 12;
            lbuf[0] = '*'; lbuf[1] = '\0';
            if (__mac_get_file("/tmp", &m) != 0) return 13;
            lbuf[0] = '*'; lbuf[1] = '\0';
            if (__mac_set_proc(&m) != -1 || *__error() != 1 /* EPERM */) return 14;

            void* tf_addr = NULL;
            size_t tf_sz = 0;
            uint64_t err = 0;
            if (raw_sys2(177 /* kdebug_typefilter */, (uint64_t)(uintptr_t)&tf_addr, (uint64_t)(uintptr_t)&tf_sz, &err) != 0 ||
                tf_addr == NULL || tf_sz != 8192 || ((const uint8_t*)tf_addr)[0] != 0) {
                return 15;
            }

            if (mremap_encrypted(tf_addr, 4096, 0, 0x0100000cU, 0) != 0) return 16;
            if (mremap_encrypted(tf_addr, 4096, 1, 0x0100000cU, 0) != -1 || *__error() != 45 /* ENOTSUP */) return 17;

            uint8_t uuid[16];
            memset(uuid, 0x33, sizeof(uuid));
            if (netagent_trigger(uuid, 8) != -1 || *__error() != 34 /* ERANGE */) return 18;
            if (netagent_trigger(uuid, 16) != -1 || *__error() != 2 /* ENOENT */) return 19;
            if (necp_session_open(0) != -1 || *__error() != 13 /* EACCES */) return 20;
            if (necp_session_action(9, 1, NULL, 0, NULL, 0) != -1 || *__error() != 9 /* EBADF */) return 21;
        }

        // 2. Unmodified stock SpriteKit.framework
        {
            struct CGSize sz = {640.0, 480.0};
            SKScene* scene = [SKScene sceneWithSize:sz];
            SKNode* child = [SKNode node];
            SKAction* wait = [SKAction waitForDuration:0.5];
            SKAction* seq = [SKAction sequence:[NSArray arrayWithObject:wait]];
            if (!scene || !child || !seq) return 30;
            [scene addChild:child];
            if ([scene.children count] != 1 || seq.duration < 0.49 || seq.duration > 0.51) return 31;
        }

        // 3. Unmodified stock CloudKit.framework
        {
            NSString* rname = [NSString stringWithUTF8String:"rec-64"];
            NSString* rtype = [NSString stringWithUTF8String:"Note"];
            NSString* k = [NSString stringWithUTF8String:"title"];
            NSString* v = [NSString stringWithUTF8String:"mac27-ck"];
            CKRecordID* rid = [[CKRecordID alloc] initWithRecordName:rname];
            CKRecord* rec = [[CKRecord alloc] initWithRecordType:rtype recordID:rid];
            if (!rid || !rec) return 40;
            [rec setObject:v forKey:k];
            NSString* got = [rec objectForKey:k];
            if (!got || strcmp([got UTF8String], "mac27-ck") != 0) return 41;
        }

        // 4. Unmodified stock UserNotifications.framework
        {
            UNMutableNotificationContent* c = [[UNMutableNotificationContent alloc] init];
            c.title = [NSString stringWithUTF8String:"mac-os-arm"];
            c.body = [NSString stringWithUTF8String:"m64-ready"];
            UNTimeIntervalNotificationTrigger* trig =
                [UNTimeIntervalNotificationTrigger triggerWithTimeInterval:60.0 repeats:false];
            UNNotificationRequest* req =
                [UNNotificationRequest requestWithIdentifier:[NSString stringWithUTF8String:"notif-1"]
                                                     content:c
                                                     trigger:trig];
            if (!req || trig.timeInterval < 59.9 || strcmp([req.identifier UTF8String], "notif-1") != 0) return 50;
        }

        // 5. Unmodified stock NetworkExtension.framework
        {
            NSArray* addrs = [NSArray arrayWithObject:[NSString stringWithUTF8String:"10.0.0.2"]];
            NSArray* masks = [NSArray arrayWithObject:[NSString stringWithUTF8String:"255.255.255.0"]];
            NEIPv4Settings* v4 = [[NEIPv4Settings alloc] initWithAddresses:addrs subnetMasks:masks];
            NEDNSSettings* dns = [[NEDNSSettings alloc] initWithServers:[NSArray arrayWithObject:[NSString stringWithUTF8String:"1.1.1.1"]]];
            if (!v4 || !dns || [v4.addresses count] != 1 || [dns.servers count] != 1) return 60;
        }

        // 6. Unmodified stock libexpat.1.dylib SAX XML parser
        {
            const char* xml = "<root><item id='1'/><item id='2'/></root>";
            struct ExpatCounts counts = {0, 0, 0};
            XML_Parser p = XML_ParserCreate(NULL);
            if (!p) return 70;
            XML_SetUserData(p, &counts);
            XML_SetElementHandler(p, on_start, on_end);
            int ok = XML_Parse(p, xml, (int)strlen(xml), 1);
            XML_ParserFree(p);
            if (ok == 0 || counts.starts != 3 || counts.ends != 3 || counts.saw_item != 2) return 71;
        }

        puts("stock mac necp sprite cloud un expat ok");
    }
    return 43;
}
