#include <stdint.h>
#include <stddef.h>

typedef uint32_t MIDIObjectRef;
typedef MIDIObjectRef MIDIClientRef;
typedef MIDIObjectRef MIDIPortRef;
typedef MIDIObjectRef MIDIDeviceRef;
typedef MIDIObjectRef MIDIEntityRef;
typedef MIDIObjectRef MIDIEndpointRef;
typedef uint64_t MIDITimeStamp;
typedef int32_t OSStatus;
typedef int32_t MIDIProtocolID;
typedef int32_t MIDIObjectType;
typedef const void *CFStringRef;
typedef const void *CFDataRef;
typedef const void *CFPropertyListRef;

#pragma pack(push, 4)
typedef struct MIDIPacket {
    MIDITimeStamp timeStamp;
    uint16_t length;
    uint8_t data[256];
} MIDIPacket;

typedef struct MIDIPacketList {
    uint32_t numPackets;
    MIDIPacket packet[1];
} MIDIPacketList;
#pragma pack(pop)

typedef struct MIDIEventPacket {
    MIDITimeStamp timeStamp;
    uint32_t wordCount;
    uint32_t words[64];
} MIDIEventPacket;

typedef struct MIDIEventList {
    MIDIProtocolID protocol;
    uint32_t numPackets;
    MIDIEventPacket packet[1];
} MIDIEventList;

typedef void (*MIDIReadProc)(const MIDIPacketList *pktlist, void *readProcRefCon, void *srcConnRefCon);
typedef void (^MIDIReceiveBlock)(const MIDIEventList *evtlist, void *srcConnRefCon);

extern int puts(const char *);
extern int usleep(uint32_t);
extern uint64_t mach_absolute_time(void);
extern int strcmp(const char *, const char *);
extern int memcmp(const void *, const void *, size_t);
extern int *__error(void);

extern int shm_open(const char *, int, ...);
extern int shm_unlink(const char *);
extern int ftruncate(int, int64_t);
extern int close(int);
extern void *mmap(void *, size_t, int, int, int, int64_t);
extern int munmap(void *, size_t);

extern CFStringRef CFStringCreateWithCString(const void *, const char *, uint32_t);
extern int CFStringGetCString(CFStringRef, char *, long, uint32_t);
extern CFDataRef CFDataCreate(const void *, const uint8_t *, long);
extern long CFDataGetLength(CFDataRef);
extern const uint8_t *CFDataGetBytePtr(CFDataRef);
extern long CFDictionaryGetCount(const void *);
extern void CFRelease(const void *);

extern OSStatus MIDIClientCreate(CFStringRef name, void *notifyProc, void *notifyRefCon, MIDIClientRef *outClient);
extern OSStatus MIDIClientDispose(MIDIClientRef client);
extern size_t MIDIGetNumberOfDevices(void);
extern MIDIDeviceRef MIDIGetDevice(size_t index);
extern size_t MIDIDeviceGetNumberOfEntities(MIDIDeviceRef device);
extern MIDIEntityRef MIDIDeviceGetEntity(MIDIDeviceRef device, size_t index);
extern size_t MIDIGetNumberOfSources(void);
extern MIDIEndpointRef MIDIGetSource(size_t index);
extern size_t MIDIGetNumberOfDestinations(void);
extern MIDIEndpointRef MIDIGetDestination(size_t index);
extern OSStatus MIDIObjectGetStringProperty(MIDIObjectRef obj, CFStringRef propertyID, CFStringRef *str);
extern OSStatus MIDIObjectSetStringProperty(MIDIObjectRef obj, CFStringRef propertyID, CFStringRef str);
extern OSStatus MIDIObjectGetIntegerProperty(MIDIObjectRef obj, CFStringRef propertyID, int32_t *outValue);
extern OSStatus MIDIObjectSetIntegerProperty(MIDIObjectRef obj, CFStringRef propertyID, int32_t value);
extern OSStatus MIDIObjectGetDataProperty(MIDIObjectRef obj, CFStringRef propertyID, CFDataRef *outData);
extern OSStatus MIDIObjectSetDataProperty(MIDIObjectRef obj, CFStringRef propertyID, CFDataRef data);
extern OSStatus MIDIObjectRemoveProperty(MIDIObjectRef obj, CFStringRef propertyID);
extern OSStatus MIDIObjectGetProperties(MIDIObjectRef obj, CFPropertyListRef *outProperties, uint8_t deep);
extern OSStatus MIDIObjectFindByUniqueID(int32_t inUniqueID, MIDIObjectRef *outObject, MIDIObjectType *outObjectType);
extern OSStatus MIDIInputPortCreate(MIDIClientRef client, CFStringRef portName, MIDIReadProc readProc, void *refCon, MIDIPortRef *outPort);
extern OSStatus MIDIOutputPortCreate(MIDIClientRef client, CFStringRef portName, MIDIPortRef *outPort);
extern OSStatus MIDIPortConnectSource(MIDIPortRef port, MIDIEndpointRef source, void *connRefCon);
extern OSStatus MIDIPortDisconnectSource(MIDIPortRef port, MIDIEndpointRef source);
extern OSStatus MIDIDestinationCreate(MIDIClientRef client, CFStringRef name, MIDIReadProc readProc, void *refCon, MIDIEndpointRef *outDest);
extern OSStatus MIDIDestinationCreateWithProtocol(MIDIClientRef client, CFStringRef name, MIDIProtocolID protocol, MIDIEndpointRef *outDest, MIDIReceiveBlock readBlock);
extern OSStatus MIDISourceCreate(MIDIClientRef client, CFStringRef name, MIDIEndpointRef *outSrc);
extern OSStatus MIDISend(MIDIPortRef port, MIDIEndpointRef dest, const MIDIPacketList *pktlist);
extern OSStatus MIDIReceived(MIDIEndpointRef src, const MIDIPacketList *pktlist);
extern OSStatus MIDISendEventList(MIDIPortRef port, MIDIEndpointRef dest, const MIDIEventList *evtlist);
extern OSStatus MIDIPortDispose(MIDIPortRef port);
extern OSStatus MIDIEndpointDispose(MIDIEndpointRef endpt);
extern MIDIPacket *MIDIPacketListInit(MIDIPacketList *pktlist);
extern MIDIPacket *MIDIPacketListAdd(MIDIPacketList *pktlist, size_t listSize, MIDIPacket *curPacket, MIDITimeStamp time, size_t nData, const uint8_t *data);
extern MIDIEventPacket *MIDIEventListInit(MIDIEventList *evtlist, MIDIProtocolID protocol);
extern MIDIEventPacket *MIDIEventListAdd(MIDIEventList *evtlist, size_t listSize, MIDIEventPacket *curPacket, MIDITimeStamp time, size_t wordCount, const uint32_t *words);

static volatile int g_loopback_hits = 0;
static volatile uint8_t g_loopback_bytes[4] = {0};
static volatile uintptr_t g_loopback_conn = 0;

static volatile int g_vsrc_hits = 0;
static volatile uint8_t g_vsrc_bytes[4] = {0};

static volatile int g_vdest_hits = 0;
static volatile uint8_t g_vdest_bytes[4] = {0};

static volatile int g_ump_hits = 0;
static volatile uint32_t g_ump_w0 = 0;
static volatile uint32_t g_ump_w1 = 0;

static void input_read_proc(const MIDIPacketList *pktlist, void *readProcRefCon, void *srcConnRefCon) {
    (void)readProcRefCon;
    uintptr_t tag = (uintptr_t)srcConnRefCon;
    const MIDIPacket *p = &pktlist->packet[0];
    for (uint32_t i = 0; i < pktlist->numPackets; i++) {
        if (tag == 0x1111U) {
            g_loopback_conn = tag;
            for (uint16_t k = 0; k < p->length && k < 4; k++) g_loopback_bytes[k] = p->data[k];
            __atomic_fetch_add(&g_loopback_hits, 1, __ATOMIC_SEQ_CST);
        } else if (tag == 0x2222U) {
            for (uint16_t k = 0; k < p->length && k < 4; k++) g_vsrc_bytes[k] = p->data[k];
            __atomic_fetch_add(&g_vsrc_hits, 1, __ATOMIC_SEQ_CST);
        }
        p = (const MIDIPacket *)(((uintptr_t)&p->data[p->length] + 3U) & ~((uintptr_t)3U));
    }
}

static void vdest_read_proc(const MIDIPacketList *pktlist, void *readProcRefCon, void *srcConnRefCon) {
    (void)readProcRefCon;
    (void)srcConnRefCon;
    if (pktlist->numPackets > 0) {
        const MIDIPacket *p = &pktlist->packet[0];
        for (uint16_t k = 0; k < p->length && k < 4; k++) g_vdest_bytes[k] = p->data[k];
        __atomic_fetch_add(&g_vdest_hits, 1, __ATOMIC_SEQ_CST);
    }
}

static CFStringRef cfstr(const char *s) {
    return CFStringCreateWithCString(0, s, 0x08000100U);
}

static int verify_posix_shm(void) {
    const char *name = "/macosarm_stock_shm_probe";
    int fd1 = shm_open(name, 0x0a02 /* O_RDWR | O_CREAT | O_EXCL */, 0600);
    if (fd1 < 0) return 1;
    if (ftruncate(fd1, 16384) != 0) return 2;

    // Duplicate exclusive create must fail with EEXIST (17).
    int fd_dup = shm_open(name, 0x0a02, 0600);
    if (fd_dup >= 0 || *__error() != 17) return 3;

    int fd2 = shm_open(name, 0x0002 /* O_RDWR */, 0600);
    if (fd2 < 0) return 4;

    volatile uint32_t *m1 = (volatile uint32_t *)mmap(0, 16384, 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, fd1, 0);
    volatile uint32_t *m2 = (volatile uint32_t *)mmap(0, 16384, 3, 1, fd2, 0);
    close(fd1);
    close(fd2);
    if (m1 == (void *)-1 || m2 == (void *)-1) return 5;

    m1[0] = 0x53484d31U;
    m1[127] = 0xCAFEBABEU;
    if (m2[0] != 0x53484d31U || m2[127] != 0xCAFEBABEU) return 6;

    if (shm_unlink(name) != 0) return 7;
    // Unlinked shm remains live in existing mappings, while new opens return ENOENT (2).
    m2[1] = 0x12345678U;
    if (m1[1] != 0x12345678U) return 8;
    int fd3 = shm_open(name, 0x0002, 0600);
    if (fd3 >= 0 || *__error() != 2) return 9;

    munmap((void *)m1, 16384);
    munmap((void *)m2, 16384);
    return 0;
}

int main(void) {
    if (verify_posix_shm() != 0) return 10;

    MIDIClientRef client = 0;
    if (MIDIClientCreate(cfstr("macosarm-midi-probe"), 0, 0, &client) != 0 || client == 0) return 11;

    size_t nDev = MIDIGetNumberOfDevices();
    size_t nSrc = MIDIGetNumberOfSources();
    size_t nDst = MIDIGetNumberOfDestinations();
    if (nDev < 1 || nSrc < 1 || nDst < 1) return 12;

    MIDIDeviceRef dev0 = MIDIGetDevice(0);
    if (dev0 == 0 || MIDIDeviceGetNumberOfEntities(dev0) < 1 || MIDIDeviceGetEntity(dev0, 0) == 0) return 13;
    MIDIEndpointRef src0 = MIDIGetSource(0);
    MIDIEndpointRef dst0 = MIDIGetDestination(0);
    if (src0 == 0 || dst0 == 0) return 14;

    // Built-in virtual device properties + uniqueID lookup + full XML property list.
    CFStringRef devName = 0;
    char nameBuf[128] = {0};
    if (MIDIObjectGetStringProperty(dev0, cfstr("name"), &devName) != 0 || !devName) return 15;
    CFStringGetCString(devName, nameBuf, sizeof(nameBuf), 0x08000100U);
    CFRelease(devName);
    if (strcmp(nameBuf, "mac-os-arm Virtual MIDI") != 0) return 16;

    int32_t devUid = 0;
    if (MIDIObjectGetIntegerProperty(dev0, cfstr("uniqueID"), &devUid) != 0 || devUid != 10001) return 17;

    MIDIObjectRef foundObj = 0;
    MIDIObjectType foundType = -1;
    if (MIDIObjectFindByUniqueID(devUid, &foundObj, &foundType) != 0 || foundObj != dev0 || foundType != 0) return 18;

    CFPropertyListRef allProps = 0;
    if (MIDIObjectGetProperties(dev0, &allProps, 0) != 0 || !allProps || CFDictionaryGetCount(allProps) < 9) return 19;
    CFRelease(allProps);

    // Custom string, integer, data property set/get/remove round-trip.
    if (MIDIObjectSetStringProperty(client, cfstr("customTag"), cfstr("macos27-coremidi-ok")) != 0) return 20;
    if (MIDIObjectSetIntegerProperty(client, cfstr("customVal"), 4242) != 0) return 21;
    const uint8_t blobIn[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    CFDataRef blobRef = CFDataCreate(0, blobIn, 4);
    if (MIDIObjectSetDataProperty(client, cfstr("customBlob"), blobRef) != 0) return 22;
    CFRelease(blobRef);

    CFStringRef customOut = 0;
    char customBuf[64] = {0};
    if (MIDIObjectGetStringProperty(client, cfstr("customTag"), &customOut) != 0 || !customOut) return 23;
    CFStringGetCString(customOut, customBuf, sizeof(customBuf), 0x08000100U);
    CFRelease(customOut);
    if (strcmp(customBuf, "macos27-coremidi-ok") != 0) return 24;

    int32_t customInt = 0;
    if (MIDIObjectGetIntegerProperty(client, cfstr("customVal"), &customInt) != 0 || customInt != 4242) return 25;

    CFDataRef blobOut = 0;
    if (MIDIObjectGetDataProperty(client, cfstr("customBlob"), &blobOut) != 0 || !blobOut ||
        CFDataGetLength(blobOut) != 4 || memcmp(CFDataGetBytePtr(blobOut), blobIn, 4) != 0) return 26;
    CFRelease(blobOut);

    if (MIDIObjectRemoveProperty(client, cfstr("customVal")) != 0) return 27;
    if (MIDIObjectGetIntegerProperty(client, cfstr("customVal"), &customInt) == 0) return 28;

    // Real-time MIDI 1.0 + MIDI 2.0 UMP ports and virtual endpoints.
    MIDIPortRef inPort = 0, outPort = 0;
    MIDIEndpointRef vDest = 0, vSrc = 0, vDest2 = 0;
    if (MIDIInputPortCreate(client, cfstr("InPort"), input_read_proc, 0, &inPort) != 0 || inPort == 0) return 29;
    if (MIDIOutputPortCreate(client, cfstr("OutPort"), &outPort) != 0 || outPort == 0) return 30;
    if (MIDIPortConnectSource(inPort, src0, (void *)0x1111U) != 0) return 31;
    if (MIDIDestinationCreate(client, cfstr("VirtDest1"), vdest_read_proc, 0, &vDest) != 0 || vDest == 0) return 32;
    if (MIDISourceCreate(client, cfstr("VirtSrc1"), &vSrc) != 0 || vSrc == 0) return 33;
    if (MIDIPortConnectSource(inPort, vSrc, (void *)0x2222U) != 0) return 34;
    if (MIDIDestinationCreateWithProtocol(client, cfstr("VirtDestUMP2"), 2, &vDest2,
        ^(const MIDIEventList *evtlist, void *srcConnRefCon) {
            (void)srcConnRefCon;
            if (evtlist && evtlist->numPackets > 0 && evtlist->packet[0].wordCount >= 2) {
                g_ump_w0 = evtlist->packet[0].words[0];
                g_ump_w1 = evtlist->packet[0].words[1];
                __atomic_fetch_add(&g_ump_hits, 1, __ATOMIC_SEQ_CST);
            }
        }) != 0 || vDest2 == 0) return 35;

    // A failed reassignment must preserve both the old property and lookup.
    CFStringRef unique = cfstr("uniqueID");
    const int32_t chosen = 0x13570001;
    int32_t oldDest = 0, observed = 0;
    if (MIDIObjectGetIntegerProperty(vDest, unique, &oldDest) || !oldDest ||
        MIDIObjectSetIntegerProperty(vSrc, unique, chosen)) return 45;
    if (MIDIObjectSetIntegerProperty(vDest, unique, chosen) != -10843 /* kMIDIIDNotUnique */) return 46;
    if (MIDIObjectGetIntegerProperty(vDest, unique, &observed) || observed != oldDest ||
        MIDIObjectFindByUniqueID(chosen, &foundObj, &foundType) || foundObj != vSrc || foundType != 2) return 47;

    // 1. MIDI 1.0 Note-On via built-in virtual loopback -> InPort.
    uint8_t pktBuf[256] = {0};
    MIDIPacketList *pl = (MIDIPacketList *)pktBuf;
    MIDIPacket *cur = MIDIPacketListInit(pl);
    const uint8_t noteOn[3] = {0x90, 0x3C, 0x64};
    cur = MIDIPacketListAdd(pl, sizeof(pktBuf), cur, mach_absolute_time(), 3, noteOn);
    if (!cur || MIDISend(outPort, dst0, pl) != 0) return 36;

    // 2. MIDI 1.0 Control Change directly to virtual destination.
    cur = MIDIPacketListInit(pl);
    const uint8_t cc[3] = {0xB0, 0x07, 0x7F};
    cur = MIDIPacketListAdd(pl, sizeof(pktBuf), cur, mach_absolute_time(), 3, cc);
    if (!cur || MIDISend(outPort, vDest, pl) != 0) return 37;

    // 3. MIDI 1.0 Program Change emitted by virtual source -> InPort.
    cur = MIDIPacketListInit(pl);
    const uint8_t pc[2] = {0xC0, 0x2A};
    cur = MIDIPacketListAdd(pl, sizeof(pktBuf), cur, mach_absolute_time(), 2, pc);
    if (!cur || MIDIReceived(vSrc, pl) != 0) return 38;

    // 4. MIDI 2.0 64-bit UMP Note-On -> MIDI 2.0 virtual destination block.
    uint32_t evtBuf[64] = {0};
    MIDIEventList *el = (MIDIEventList *)evtBuf;
    MIDIEventPacket *ecur = MIDIEventListInit(el, 2);
    const uint32_t umpNoteOn[2] = {0x40903C00U, 0x80000000U};
    ecur = MIDIEventListAdd(el, sizeof(evtBuf), ecur, mach_absolute_time(), 2, umpNoteOn);
    if (!ecur || MIDISendEventList(outPort, vDest2, el) != 0) return 39;

    for (int i = 0; i < 200; i++) {
        if (g_loopback_hits >= 1 && g_vdest_hits >= 1 && g_vsrc_hits >= 1 && g_ump_hits >= 1) break;
        usleep(5000);
    }

    if (g_loopback_hits < 1 || g_loopback_conn != 0x1111U ||
        g_loopback_bytes[0] != 0x90 || g_loopback_bytes[1] != 0x3C || g_loopback_bytes[2] != 0x64) return 40;
    if (g_vdest_hits < 1 ||
        g_vdest_bytes[0] != 0xB0 || g_vdest_bytes[1] != 0x07 || g_vdest_bytes[2] != 0x7F) return 41;
    if (g_vsrc_hits < 1 || g_vsrc_bytes[0] != 0xC0 || g_vsrc_bytes[1] != 0x2A) return 42;
    if (g_ump_hits < 1 || g_ump_w0 != 0x40903C00U || g_ump_w1 != 0x80000000U) return 44;

    if (MIDIPortDisconnectSource(inPort, src0) || MIDIPortDisconnectSource(inPort, vSrc)) return 48;
    if (MIDIEndpointDispose(vSrc) || MIDIObjectFindByUniqueID(chosen, &foundObj, &foundType) != -10842) return 49;
    if (MIDIObjectSetIntegerProperty(vDest, unique, chosen) || MIDIObjectFindByUniqueID(chosen, &foundObj, &foundType) ||
        foundObj != vDest || foundType != 3) return 50;
    CFRelease(unique);
    if (MIDIEndpointDispose(vDest) || MIDIEndpointDispose(vDest2) || MIDIPortDispose(inPort) ||
        MIDIPortDispose(outPort) || MIDIClientDispose(client)) return 51;

    puts("stock coremidi ok");
    return 43;
}
