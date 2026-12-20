#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern void* memset(void* dst, int c, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);
extern size_t strlen(const char* s);

extern int mkdir(const char* path, uint16_t mode);
extern int pipe(int fds[2]);
extern int close(int fd);
extern long write(int fd, const void* buf, size_t count);
extern long read(int fd, void* buf, size_t count);
extern int socket(int domain, int type, int protocol);
extern int socketpair(int domain, int type, int protocol, int sv[2]);
extern int bind(int sockfd, const void* addr, uint32_t addrlen);
extern int getsockname(int sockfd, void* addr, uint32_t* addrlen);

struct iovec_t {
    void* iov_base;
    size_t iov_len;
};

struct msghdr_x_t {
    void* msg_name;
    uint32_t msg_namelen;
    struct iovec_t* msg_iov;
    int32_t msg_iovlen;
    void* msg_control;
    uint32_t msg_controllen;
    int32_t msg_flags;
    size_t msg_datalen;
};

struct sockaddr_in_t {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t sin_zero[8];
};

extern long sendmsg_x(int s, const struct msghdr_x_t* msgp, uint32_t cnt, int flags);
extern long recvmsg_x(int s, struct msghdr_x_t* msgp, uint32_t cnt, int flags);

// Mach port introspection & guards
extern uint32_t mach_task_self_;
extern int mach_port_allocate(uint32_t task, uint32_t right, uint32_t* name);
extern int mach_port_insert_right(uint32_t task, uint32_t name, uint32_t poly, uint32_t polyPoly);
extern int mach_port_deallocate(uint32_t task, uint32_t name);
extern int mach_port_destroy(uint32_t task, uint32_t name);
extern int mach_port_request_notification(uint32_t task, uint32_t name, int32_t msgid, uint32_t sync,
                                          uint32_t notify, uint32_t notifyPoly, uint32_t* previous);
extern int task_set_port_space(uint32_t task, int table_entries);
extern int mach_port_get_srights(uint32_t task, uint32_t name, uint32_t* srights);
extern int mach_port_dnrequest_info(uint32_t task, uint32_t name, uint32_t* total, uint32_t* used);
extern int mach_port_guard_with_flags(uint32_t task, uint32_t name, uint64_t guard, uint64_t flags);
extern int mach_port_swap_guard(uint32_t task, uint32_t name, uint64_t old_guard, uint64_t new_guard);
extern int mach_port_unguard(uint32_t task, uint32_t name, uint64_t guard);

struct ipc_info_space_basic_t {
    uint32_t iisb_genno_mask;
    uint32_t iisb_table_size;
    uint32_t iisb_table_next;
    uint32_t iisb_table_inuse;
    uint32_t iisb_reserved[2];
};
extern int mach_port_space_basic_info(uint32_t task, struct ipc_info_space_basic_t* info);

// libpcap.A.dylib
struct bpf_program_t {
    uint32_t bf_len;
    void* bf_insns;
};
struct pcap_pkthdr_t {
    int64_t tv_sec;
    int32_t tv_usec;
    uint32_t _pad;
    uint32_t caplen;
    uint32_t len;
};
extern void* pcap_open_dead(int linktype, int snaplen);
extern int pcap_compile(void* p, struct bpf_program_t* fp, const char* str, int optimize, uint32_t netmask);
extern int pcap_offline_filter(const struct bpf_program_t* fp, const struct pcap_pkthdr_t* h, const uint8_t* pkt);
extern void pcap_freecode(struct bpf_program_t* fp);
extern void pcap_close(void* p);

// liblzma.5.dylib
extern int lzma_easy_buffer_encode(uint32_t preset, int check, const void* allocator,
                                   const uint8_t* in, size_t in_size,
                                   uint8_t* out, size_t* out_pos, size_t out_size);
extern int lzma_stream_buffer_decode(uint64_t* memlimit, uint32_t flags, const void* allocator,
                                     const uint8_t* in, size_t* in_pos, size_t in_size,
                                     uint8_t* out, size_t* out_pos, size_t out_size);

// CoreFoundation
extern void* CFURLCreateFromFileSystemRepresentation(void* alloc, const uint8_t* buf, long bufLen, uint8_t isDir);
extern void* CFDictionaryCreate(void* alloc, const void** keys, const void** values, long numValues,
                                const void* keyCallbacks, const void* valueCallbacks);
extern void* CFNumberCreate(void* alloc, long theType, const void* valuePtr);
extern void* CFDataCreate(void* alloc, const uint8_t* bytes, long length);
extern void CFRelease(void* cf);
extern const void* kCFTypeDictionaryKeyCallBacks;
extern const void* kCFTypeDictionaryValueCallBacks;
extern void* kCFBooleanTrue;
extern void* kCFBooleanFalse;

// Security.framework
extern void* kSecAttrKeyType;
extern void* kSecAttrKeyTypeECSECPrimeRandom;
extern void* kSecAttrKeySizeInBits;
extern void* kSecAttrIsPermanent;
extern void* kSecUseDataProtectionKeychain;
extern void* kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
extern void* SecKeyCreateRandomKey(void* parameters, void** error);
extern void* SecKeyCopyPublicKey(void* key);
extern void* SecKeyCreateSignature(void* key, void* algorithm, void* dataToSign, void** error);
extern uint8_t SecKeyVerifySignature(void* key, void* algorithm, void* signedData, void* signature, void** error);

// CoreGraphics.framework
struct CGRect_t {
    double x;
    double y;
    double w;
    double h;
};
extern void* CGPDFContextCreateWithURL(void* url, const struct CGRect_t* mediaBox, void* auxInfo);
extern void CGPDFContextBeginPage(void* ctx, void* pageInfo);
extern void CGPDFContextEndPage(void* ctx);
extern void CGPDFContextClose(void* ctx);
extern void CGContextSetRGBFillColor(void* ctx, double r, double g, double b, double a);
extern void CGContextFillRect(void* ctx, struct CGRect_t rect);
extern void CGContextRelease(void* ctx);
extern void* CGPDFDocumentCreateWithURL(void* url);
extern size_t CGPDFDocumentGetNumberOfPages(void* doc);
extern void* CGPDFDocumentGetPage(void* doc, size_t pageNumber);
extern struct CGRect_t CGPDFPageGetBoxRect(void* page, int box);
extern void CGPDFDocumentRelease(void* doc);

int main(void) {
    // 1. Batch sendmsg_x / recvmsg_x over AF_UNIX SOCK_DGRAM (multi-iov + SCM_RIGHTS)
    {
        int sv[2] = {-1, -1};
        if (socketpair(1 /* AF_UNIX */, 2 /* SOCK_DGRAM */, 0, sv) != 0) return 10;
        int pfd[2] = {-1, -1};
        if (pipe(pfd) != 0) return 11;
        if (write(pfd[1], "OK42", 4) != 4) return 12;

        char p0a[] = "macOS", p0b[] = "27", p1[] = "fd", p2[] = "xbatch";
        struct iovec_t siov0[2] = {{p0a, 5}, {p0b, 2}};
        struct iovec_t siov1 = {p1, 2};
        struct iovec_t siov2 = {p2, 6};

        uint32_t scmsg[4];
        scmsg[0] = 16; // cmsg_len
        scmsg[1] = 0xffff; // SOL_SOCKET
        scmsg[2] = 1; // SCM_RIGHTS
        scmsg[3] = (uint32_t)pfd[0];

        struct msghdr_x_t sm[3];
        memset(sm, 0, sizeof(sm));
        sm[0].msg_iov = siov0; sm[0].msg_iovlen = 2;
        sm[1].msg_iov = &siov1; sm[1].msg_iovlen = 1; sm[1].msg_control = scmsg; sm[1].msg_controllen = 16;
        sm[2].msg_iov = &siov2; sm[2].msg_iovlen = 1;
        if (sendmsg_x(sv[0], sm, 3, 0) != 3) return 13;

        char rb[4][32];
        memset(rb, 0, sizeof(rb));
        struct iovec_t riov[4];
        uint32_t rcmsg[4][8];
        struct msghdr_x_t rm[4];
        memset(rm, 0, sizeof(rm));
        for (int i = 0; i < 4; ++i) {
            riov[i].iov_base = rb[i];
            riov[i].iov_len = 32;
            rm[i].msg_iov = &riov[i];
            rm[i].msg_iovlen = 1;
            rm[i].msg_control = rcmsg[i];
            rm[i].msg_controllen = sizeof(rcmsg[i]);
        }
        if (recvmsg_x(sv[1], rm, 4, 0) != 3) return 14;
        if (rm[0].msg_datalen != 7 || memcmp(rb[0], "macOS27", 7) != 0) return 15;
        if (rm[1].msg_datalen != 2 || memcmp(rb[1], "fd", 2) != 0 || rm[1].msg_controllen < 16) return 16;
        if (rm[2].msg_datalen != 6 || memcmp(rb[2], "xbatch", 6) != 0) return 17;

        int got_fd = (int)rcmsg[1][3];
        char pbuf[8];
        memset(pbuf, 0, sizeof(pbuf));
        if (read(got_fd, pbuf, 4) != 4 || memcmp(pbuf, "OK42", 4) != 0) return 18;
        close(got_fd);
        close(pfd[0]); close(pfd[1]);
        close(sv[0]); close(sv[1]);
    }

    // 2. Batch sendmsg_x / recvmsg_x over loopback AF_INET UDP with msg_name address copyout
    {
        int rx = socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0);
        int tx = socket(2, 2, 0);
        if (rx < 0 || tx < 0) return 20;
        struct sockaddr_in_t addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_len = sizeof(addr);
        addr.sin_family = 2;
        addr.sin_addr = 0x0100007fU; // 127.0.0.1
        if (bind(rx, &addr, sizeof(addr)) != 0) return 21;
        uint32_t alen = sizeof(addr);
        if (getsockname(rx, &addr, &alen) != 0 || addr.sin_port == 0) return 22;

        char u0[] = "pktA", u1[] = "pktBB";
        struct iovec_t siov[2] = {{u0, 4}, {u1, 5}};
        struct msghdr_x_t sm[2];
        memset(sm, 0, sizeof(sm));
        for (int i = 0; i < 2; ++i) {
            sm[i].msg_name = &addr;
            sm[i].msg_namelen = sizeof(addr);
            sm[i].msg_iov = &siov[i];
            sm[i].msg_iovlen = 1;
        }
        if (sendmsg_x(tx, sm, 2, 0) != 2) return 23;

        char ub[2][16];
        struct iovec_t riov[2] = {{ub[0], 16}, {ub[1], 16}};
        struct sockaddr_in_t from[2];
        memset(from, 0, sizeof(from));
        struct msghdr_x_t rm[2];
        memset(rm, 0, sizeof(rm));
        for (int i = 0; i < 2; ++i) {
            rm[i].msg_name = &from[i];
            rm[i].msg_namelen = sizeof(from[i]);
            rm[i].msg_iov = &riov[i];
            rm[i].msg_iovlen = 1;
        }
        long got = recvmsg_x(rx, rm, 2, 0);
        if (got < 1 || got > 2) return 24;
        if (rm[0].msg_datalen != 4 || memcmp(ub[0], "pktA", 4) != 0 || from[0].sin_family != 2) return 25;
        if (got == 1) {
            if (recvmsg_x(rx, &rm[1], 1, 0) != 1) return 26;
        }
        if (rm[1].msg_datalen != 5 || memcmp(ub[1], "pktBB", 5) != 0) return 27;
        close(rx); close(tx);
    }

    // 3. Mach port introspection & guard MIGs (3221, 3222, 3224, 3234, 3235, 3237, 3238)
    {
        if (task_set_port_space(mach_task_self_, 128) != 0) return 30;
        struct ipc_info_space_basic_t sp0, sp1;
        memset(&sp0, 0, sizeof(sp0));
        memset(&sp1, 0, sizeof(sp1));
        if (mach_port_space_basic_info(mach_task_self_, &sp0) != 0 || sp0.iisb_table_inuse == 0) return 31;

        uint32_t port = 0, notify = 0, prev = 0;
        if (mach_port_allocate(mach_task_self_, 1 /* RECEIVE */, &port) != 0) return 32;
        if (mach_port_allocate(mach_task_self_, 1, &notify) != 0) return 33;
        if (mach_port_space_basic_info(mach_task_self_, &sp1) != 0 || sp1.iisb_table_inuse < sp0.iisb_table_inuse + 2) return 34;

        uint32_t srights = 99;
        if (mach_port_get_srights(mach_task_self_, port, &srights) != 0 || srights != 0) return 35;
        if (mach_port_insert_right(mach_task_self_, port, port, 20 /* MAKE_SEND */) != 0) return 36;
        if (mach_port_get_srights(mach_task_self_, port, &srights) != 0 || srights != 1) return 37;

        uint32_t dnr_total = 99, dnr_used = 99;
        if (mach_port_dnrequest_info(mach_task_self_, port, &dnr_total, &dnr_used) != 0 || dnr_used != 0) return 38;
        if (mach_port_request_notification(mach_task_self_, port, 72 /* DEAD_NAME */, 0, notify, 21, &prev) != 0) return 39;
        if (mach_port_dnrequest_info(mach_task_self_, port, &dnr_total, &dnr_used) != 0 || dnr_used != 1 || dnr_total < 1) return 40;
        if (mach_port_request_notification(mach_task_self_, port, 72, 0, 0, 21, &prev) != 0) return 41;

        uint64_t g1 = 0xaabbccddeeff0011ULL, g2 = 0x1100ffeeddccbbaaULL;
        if (mach_port_guard_with_flags(mach_task_self_, port, g1, 0) != 0) return 42;
        if (mach_port_swap_guard(mach_task_self_, port, g1, g2) != 0) return 43;
        if (mach_port_unguard(mach_task_self_, port, g2) != 0) return 44;
        if (mach_port_guard_with_flags(mach_task_self_, port, g1, 1 /* MPG_STRICT */) != 0) return 45;
        if (mach_port_swap_guard(mach_task_self_, port, g1, g2) == 0) return 46;
        if (mach_port_unguard(mach_task_self_, port, g1) != 0) return 47;
        mach_port_destroy(mach_task_self_, port);
        mach_port_destroy(mach_task_self_, notify);
    }

    // 4. Unmodified stock libpcap.A.dylib (BPF compiler + offline packet filter)
    {
        void* pc = pcap_open_dead(1 /* DLT_EN10MB */, 65535);
        if (!pc) return 50;
        struct bpf_program_t prog;
        memset(&prog, 0, sizeof(prog));
        if (pcap_compile(pc, &prog, "tcp dst port 443", 1, 0xffffffffU) != 0) return 51;

        // Minimal 54-byte Ethernet + IPv4 + TCP frame (dst port 443)
        uint8_t pkt443[54];
        memset(pkt443, 0, sizeof(pkt443));
        pkt443[12] = 0x08; pkt443[13] = 0x00; // EtherType IPv4
        pkt443[14] = 0x45; // IPv4 IHL=5
        pkt443[16] = 0x00; pkt443[17] = 40; // Total length 40
        pkt443[23] = 6; // IPPROTO_TCP
        pkt443[34] = 0x30; pkt443[35] = 0x39; // src port 12345
        pkt443[36] = 0x01; pkt443[37] = 0xbb; // dst port 443
        pkt443[46] = 0x50; // TCP data offset 5

        struct pcap_pkthdr_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.caplen = sizeof(pkt443);
        hdr.len = sizeof(pkt443);
        if (pcap_offline_filter(&prog, &hdr, pkt443) == 0) return 52;

        // Change dst port to 80 -> must NOT match!
        pkt443[36] = 0x00; pkt443[37] = 0x50;
        if (pcap_offline_filter(&prog, &hdr, pkt443) != 0) return 53;

        pcap_freecode(&prog);
        pcap_close(pc);
    }

    // 5. Unmodified stock liblzma.5.dylib (XZ/LZMA2 encode + decode roundtrip)
    {
        const char* src = "mac-os-arm Milestone 54 stock liblzma XZ/LZMA2 compression roundtrip test payload 1234567890!";
        size_t src_len = strlen(src);
        uint8_t comp[512];
        size_t comp_pos = 0;
        if (lzma_easy_buffer_encode(1, 1 /* LZMA_CHECK_CRC32 */, 0,
                                    (const uint8_t*)src, src_len, comp, &comp_pos, sizeof(comp)) != 0 || comp_pos < 32) {
            return 60;
        }
        uint8_t decomp[256];
        memset(decomp, 0, sizeof(decomp));
        uint64_t memlimit = 64ULL * 1024ULL * 1024ULL;
        size_t in_pos = 0, out_pos = 0;
        if (lzma_stream_buffer_decode(&memlimit, 0, 0, comp, &in_pos, comp_pos, decomp, &out_pos, sizeof(decomp)) != 0) {
            return 61;
        }
        if (out_pos != src_len || memcmp(decomp, src, src_len) != 0) return 62;
    }

    // 6. Unmodified stock Security.framework ECDSA P-256 sign + verify
    {
        int32_t bits = 256;
        void* num_bits = CFNumberCreate(0, 3 /* kCFNumberSInt32Type */, &bits);
        const void* keys[4] = {
            kSecAttrKeyType, kSecAttrKeySizeInBits,
            kSecAttrIsPermanent, kSecUseDataProtectionKeychain
        };
        const void* vals[4] = {
            kSecAttrKeyTypeECSECPrimeRandom, num_bits,
            kCFBooleanFalse, kCFBooleanTrue
        };
        void* attrs = CFDictionaryCreate(0, keys, vals, 4, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        void* err = 0;
        void* priv = SecKeyCreateRandomKey(attrs, &err);
        if (!priv) return 70;
        void* pub = SecKeyCopyPublicKey(priv);
        if (!pub) return 71;
        const uint8_t msg[] = "Milestone 54 ECDSA P-256 verification";
        void* msg_data = CFDataCreate(0, msg, sizeof(msg) - 1);
        void* sig = SecKeyCreateSignature(priv, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msg_data, &err);
        if (!sig) return 72;
        if (!SecKeyVerifySignature(pub, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, msg_data, sig, &err)) return 73;
        CFRelease(sig); CFRelease(msg_data); CFRelease(pub); CFRelease(priv); CFRelease(attrs); CFRelease(num_bits);
    }

    // 7. Unmodified stock CoreGraphics PDF write + read roundtrip
    {
        (void)mkdir("/tmp", 0755);
        const char* pdf_path = "/tmp/m54_roundtrip.pdf";
        void* url = CFURLCreateFromFileSystemRepresentation(0, (const uint8_t*)pdf_path, (long)strlen(pdf_path), 0);
        if (!url) return 80;
        struct CGRect_t box = {0.0, 0.0, 200.0, 100.0};
        void* ctx = CGPDFContextCreateWithURL(url, &box, 0);
        if (!ctx) return 81;
        CGPDFContextBeginPage(ctx, 0);
        CGContextSetRGBFillColor(ctx, 0.2, 0.5, 0.8, 1.0);
        struct CGRect_t fill = {10.0, 10.0, 80.0, 40.0};
        CGContextFillRect(ctx, fill);
        CGPDFContextEndPage(ctx);
        CGPDFContextClose(ctx);
        CGContextRelease(ctx);

        void* doc = CGPDFDocumentCreateWithURL(url);
        if (!doc) return 82;
        if (CGPDFDocumentGetNumberOfPages(doc) != 1) return 83;
        void* page = CGPDFDocumentGetPage(doc, 1);
        if (!page) return 84;
        struct CGRect_t read_box = CGPDFPageGetBoxRect(page, 0 /* kCGPDFMediaBox */);
        if (read_box.w < 199.0 || read_box.w > 201.0 || read_box.h < 99.0 || read_box.h > 101.0) return 85;
        CGPDFDocumentRelease(doc);
        CFRelease(url);
    }

    puts("stock sendmsgx portinfo pcap ok");
    return 43;
}
