#include <stddef.h>
#include <stdint.h>

extern size_t strlen(const char* s);
extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);
extern int memcmp(const void* a, const void* b, size_t n);
extern const char* strstr(const char* hay, const char* needle);
extern void* memset(void* dst, int c, size_t n);
extern void* memcpy(void* dst, const void* src, size_t n);

extern int mkdir(const char* path, uint16_t mode);
extern int open(const char* path, int flags, ...);
extern int close(int fd);
extern long write(int fd, const void* buf, size_t count);
extern long pread(int fd, void* buf, size_t count, int64_t offset);
extern int fcntl(int fd, int cmd, ...);

extern uint32_t mach_task_self_;
extern int mach_port_allocate(uint32_t task, uint32_t right, uint32_t* name);
extern int mach_port_insert_right(uint32_t task, uint32_t name, uint32_t poly, uint32_t polyPoly);
extern int mach_port_mod_refs(uint32_t task, uint32_t name, uint32_t right, int32_t delta);
extern int mach_port_type(uint32_t task, uint32_t name, uint32_t* ptype);
extern int mach_port_deallocate(uint32_t task, uint32_t name);
extern int mach_port_request_notification(uint32_t task, uint32_t name, int32_t msgid, uint32_t sync,
                                          uint32_t notify, uint32_t notifyPoly, uint32_t* previous);
extern int mach_msg(void* msg, uint32_t option, uint32_t send_size, uint32_t rcv_size,
                    uint32_t rcv_name, uint32_t timeout, uint32_t notify);

extern int mach_vm_allocate(uint32_t task, uint64_t* addr, uint64_t size, int flags);
extern int mach_vm_deallocate(uint32_t task, uint64_t addr, uint64_t size);
extern int mach_vm_remap_new(uint32_t target_task, uint64_t* target_addr, uint64_t size,
                             uint64_t mask, int flags, uint32_t src_task, uint64_t src_addr,
                             int copy, int* cur_prot, int* max_prot, uint32_t inheritance);
extern int mach_vm_page_query(uint32_t target_map, uint64_t offset, int* disposition, int* ref_count);
extern int mach_vm_page_info(uint32_t target_task, uint64_t addr, int flavor, void* info, uint32_t* info_cnt);
extern int mach_vm_machine_attribute(uint32_t target_task, uint64_t addr, uint64_t size,
                                     uint32_t attr, int* value);

// libicucore.A.dylib (ICU character encoding conversion)
extern int32_t ucnv_convert(const char* toConverterName, const char* fromConverterName,
                            char* target, int32_t targetCapacity,
                            const char* source, int32_t sourceLength, int32_t* pErrorCode);

// libexpat.1.dylib (SAX streaming XML parser)
extern void* XML_ParserCreate(const char* encoding);
extern void XML_SetUserData(void* parser, void* userData);
extern void XML_SetElementHandler(void* parser,
                                  void (*start)(void*, const char*, const char**),
                                  void (*end)(void*, const char*));
extern int XML_Parse(void* parser, const char* s, int len, int isFinal);
extern void XML_ParserFree(void* parser);

// libxml2.2.dylib & libxslt.1.dylib
extern void* xmlReadMemory(const char* buf, int size, const char* url, const char* enc, int opts);
extern void xmlFreeDoc(void* doc);
extern void* xsltParseStylesheetDoc(void* doc);
extern void* xsltApplyStylesheet(void* style, void* doc, const char** params);
extern int xsltSaveResultToString(uint8_t** doc_txt_ptr, int* doc_txt_len, void* result, void* style);
extern void xsltFreeStylesheet(void* style);
extern void (*xmlFree)(void*);

#pragma pack(4)
struct log2phys_t {
    uint32_t l2p_flags;
    int64_t l2p_contigbytes;
    int64_t l2p_devoffset;
};
#pragma pack()

struct fpunchhole_t {
    uint32_t fp_flags;
    uint32_t reserved;
    int64_t fp_offset;
    int64_t fp_length;
};

static void on_xml_start(void* ud, const char* name, const char** atts) {
    (void)atts;
    int* count = (int*)ud;
    if (strcmp(name, "item") == 0) (*count)++;
}

static void on_xml_end(void* ud, const char* name) {
    (void)ud;
    (void)name;
}

int main(void) {
    // 1. Live MACH_NOTIFY_DEAD_NAME (72) & MACH_NOTIFY_SEND_POSSIBLE (66)
    {
        uint32_t notify = 0, target = 0, prev = 0xdeadbeefU;
        if (mach_port_allocate(mach_task_self_, 1 /* RECEIVE */, &notify) != 0) return 10;
        if (mach_port_allocate(mach_task_self_, 1 /* RECEIVE */, &target) != 0) return 11;
        if (mach_port_insert_right(mach_task_self_, target, target, 20 /* MAKE_SEND */) != 0) return 12;

        if (mach_port_request_notification(mach_task_self_, target, 72 /* MACH_NOTIFY_DEAD_NAME */,
                                           0, notify, 21 /* MAKE_SEND_ONCE */, &prev) != 0 || prev != 0) {
            return 13;
        }
        uint32_t ptype = 0;
        if (mach_port_type(mach_task_self_, target, &ptype) != 0 || (ptype & 0x80000000U) == 0U) return 14;

        // Drop receive right -> triggers live MACH_NOTIFY_DEAD_NAME on notify!
        if (mach_port_mod_refs(mach_task_self_, target, 1 /* RECEIVE */, -1) != 0) return 15;
        uint32_t msg[16];
        memset(msg, 0, sizeof(msg));
        if (mach_msg(msg, 2 /* MACH_RCV_MSG */, 0, (uint32_t)sizeof(msg), notify, 0, 0) != 0) return 16;
        if (msg[5] != 72U /* MACH_NOTIFY_DEAD_NAME */ || msg[8] != target) return 17;

        if (mach_port_type(mach_task_self_, target, &ptype) != 0 || (ptype & (1U << 20)) == 0U) return 18;
        mach_port_deallocate(mach_task_self_, target);
        mach_port_deallocate(mach_task_self_, target);

        // Immediate MACH_NOTIFY_SEND_POSSIBLE (66, sync=1)
        uint32_t sp = 0;
        if (mach_port_allocate(mach_task_self_, 1, &sp) != 0) return 19;
        if (mach_port_insert_right(mach_task_self_, sp, sp, 20) != 0) return 20;
        if (mach_port_request_notification(mach_task_self_, sp, 66 /* SEND_POSSIBLE */, 1, notify, 21, &prev) != 0) return 21;
        memset(msg, 0, sizeof(msg));
        if (mach_msg(msg, 2, 0, (uint32_t)sizeof(msg), notify, 0, 0) != 0) return 22;
        if (msg[5] != 66U || msg[8] != sp) return 23;
        mach_port_mod_refs(mach_task_self_, sp, 1, -1);
        mach_port_deallocate(mach_task_self_, sp);
        mach_port_mod_refs(mach_task_self_, notify, 1, -1);
    }

    // 2. Modern Mach VM MIGs: mach_vm_remap_new, mach_vm_page_query, mach_vm_page_info, mach_vm_machine_attribute
    {
        uint64_t src = 0, alias = 0;
        if (mach_vm_allocate(mach_task_self_, &src, 16384ULL, 1 /* ANYWHERE */) != 0 || src == 0) return 30;
        volatile uint32_t* sp = (volatile uint32_t*)src;
        *sp = 0x11223344U;

        int cur_p = 1 /* READ */, max_p = 3 /* READ|WRITE */;
        if (mach_vm_remap_new(mach_task_self_, &alias, 16384ULL, 0ULL, 1 /* ANYWHERE */,
                              mach_task_self_, src, 0 /* shared */, &cur_p, &max_p, 1) != 0) return 31;
        if (alias == 0 || cur_p != 1 || max_p != 3) return 32;
        volatile uint32_t* ap = (volatile uint32_t*)alias;
        if (*ap != 0x11223344U) return 33;
        *sp = 0x55667788U;
        if (*ap != 0x55667788U) return 34;

        int disp = 0, refs = 0;
        if (mach_vm_page_query(mach_task_self_, src, &disp, &refs) != 0 || (disp & 1) == 0 || refs < 1) return 35;

        uint32_t pinfo[8];
        uint32_t pinfo_cnt = 8U;
        memset(pinfo, 0, sizeof(pinfo));
        if (mach_vm_page_info(mach_task_self_, src, 1 /* VM_PAGE_INFO_BASIC */, pinfo, &pinfo_cnt) != 0 ||
            pinfo_cnt != 8U || (pinfo[0] & 1U) == 0U || pinfo[1] < 1U) return 36;

        int aval = 8 /* MATTR_VAL_CACHE_SYNC */;
        if (mach_vm_machine_attribute(mach_task_self_, src, 16384ULL, 1 /* MATTR_CACHE */, &aval) != 0) return 37;

        mach_vm_deallocate(mach_task_self_, alias, 16384ULL);
        mach_vm_deallocate(mach_task_self_, src, 16384ULL);
    }

    // 3. Darwin fcntl APFS/path extensions: F_GETPATH_NOFIRMLINK, F_RDAHEAD, F_LOG2PHYS_EXT, F_PUNCHHOLE
    {
        (void)mkdir("/tmp", 0755);
        int fd = open("/tmp/m53_apfs.bin", 0x0602 /* O_RDWR|O_CREAT|O_TRUNC */, 0644);
        if (fd < 0) return 40;
        uint8_t fill[64];
        memset(fill, 0x41, sizeof(fill));
        if (write(fd, fill, sizeof(fill)) != 64) return 41;

        char pathbuf[1024];
        memset(pathbuf, 0, sizeof(pathbuf));
        if (fcntl(fd, 102 /* F_GETPATH_NOFIRMLINK */, pathbuf) != 0 ||
            strcmp(pathbuf, "/tmp/m53_apfs.bin") != 0) return 42;
        if (fcntl(fd, 45 /* F_RDAHEAD */, 1) != 0) return 43;

        struct log2phys_t l2p;
        memset(&l2p, 0, sizeof(l2p));
        l2p.l2p_contigbytes = 64;
        l2p.l2p_devoffset = 0;
        if (fcntl(fd, 65 /* F_LOG2PHYS_EXT */, &l2p) != 0 || l2p.l2p_contigbytes <= 0 || l2p.l2p_devoffset <= 0) {
            return 44;
        }

        struct fpunchhole_t ph = { 0, 0, 16, 16 };
        if (fcntl(fd, 99 /* F_PUNCHHOLE */, &ph) != 0) return 45;
        uint8_t check[64];
        if (pread(fd, check, 64, 0) != 64) return 46;
        if (check[15] != 0x41 || check[16] != 0 || check[31] != 0 || check[32] != 0x41) return 47;
        close(fd);
    }

    // 4. Unmodified stock libicucore.A.dylib (ucnv_convert UTF-8 <-> UTF-16LE) & libexpat.1.dylib SAX XML
    {
        int32_t err = 0;
        char u16_buf[32];
        memset(u16_buf, 0, sizeof(u16_buf));
        int32_t u16_len = ucnv_convert("UTF-16LE", "UTF-8", u16_buf, (int32_t)sizeof(u16_buf), "macOS27", 7, &err);
        if (err > 0 || u16_len != 14 || u16_buf[0] != 'm' || u16_buf[1] != 0 || u16_buf[12] != '7' || u16_buf[13] != 0) {
            return 50;
        }
        char u8_buf[32];
        memset(u8_buf, 0, sizeof(u8_buf));
        err = 0;
        int32_t u8_len = ucnv_convert("UTF-8", "UTF-16LE", u8_buf, (int32_t)sizeof(u8_buf) - 1, u16_buf, u16_len, &err);
        if (err > 0 || u8_len != 7 || strcmp(u8_buf, "macOS27") != 0) return 51;

        void* xp = XML_ParserCreate("UTF-8");
        if (!xp) return 52;
        int item_count = 0;
        XML_SetUserData(xp, &item_count);
        XML_SetElementHandler(xp, on_xml_start, on_xml_end);
        const char* sax_xml = "<list><item/><item/><item/></list>";
        if (XML_Parse(xp, sax_xml, 34, 1) == 0 || item_count != 3) return 53;
        XML_ParserFree(xp);
    }

    // 5. Unmodified stock libxslt.1.dylib + libxml2.2.dylib XSLT transform
    {
        const char* xsl_src =
            "<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
            "<xsl:output method='text'/>"
            "<xsl:template match='/os'>RUN:<xsl:value-of select='@name'/>-<xsl:value-of select='.'/></xsl:template>"
            "</xsl:stylesheet>";
        const char* xml_src = "<os name='Darwin'>27</os>";
        void* xsl_doc = xmlReadMemory(xsl_src, (int)strlen(xsl_src), "style.xsl", 0, 0);
        void* xml_doc = xmlReadMemory(xml_src, (int)strlen(xml_src), "data.xml", 0, 0);
        if (!xsl_doc || !xml_doc) return 60;
        void* style = xsltParseStylesheetDoc(xsl_doc);
        if (!style) return 61;
        void* res = xsltApplyStylesheet(style, xml_doc, 0);
        if (!res) return 62;
        uint8_t* txt = 0;
        int txt_len = 0;
        if (xsltSaveResultToString(&txt, &txt_len, res, style) != 0 || !txt || txt_len < 13) return 63;
        int ok = (strstr((const char*)txt, "RUN:Darwin-27") != 0);
        if (xmlFree) xmlFree(txt);
        xmlFreeDoc(res);
        xmlFreeDoc(xml_doc);
        xsltFreeStylesheet(style);
        if (!ok) return 64;
    }

    puts("stock mach notify vm iconv ok");
    return 43;
}
