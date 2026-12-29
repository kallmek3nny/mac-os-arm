#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern void* memset(void* dst, int c, size_t n);
extern int memcmp(const void* a, const void* b, size_t n);
extern const char* strstr(const char* hay, const char* needle);
extern size_t strlen(const char* s);
extern int getpid(void);
extern int* __error(void);

extern int ptrace(int req, int pid, void* addr, int data);
extern int setprivexec(int flag);
extern int audit_session_port(int asid, uint32_t* port);
extern int audit_session_join(uint32_t port);
extern int net_qos_guideline(const void* param, uint32_t param_len);
extern int kas_info(int selector, void* val, size_t* sz);
extern int usrctl(uint32_t flags);
extern int system_override(uint64_t timeout, uint64_t flags);
extern int objc_bp_assist_cfg_np(uint64_t adr, uint64_t ctl);

static int raw_sys4(uint64_t num, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t* err_out) {
    register uint64_t x0 __asm__("x0") = a0;
    register uint64_t x1 __asm__("x1") = a1;
    register uint64_t x2 __asm__("x2") = a2;
    register uint64_t x3 __asm__("x3") = a3;
    register uint64_t x16 __asm__("x16") = num;
    uint32_t cflag = 0;
    __asm__ volatile(
        "svc #0x80\n"
        "cset %w[c], cs\n"
        : "+r"(x0), [c] "=r"(cflag)
        : "r"(x1), "r"(x2), "r"(x3), "r"(x16)
        : "memory", "cc");
    if (err_out) *err_out = cflag ? x0 : 0;
    return cflag ? -1 : (int)x0;
}

// MapKit.framework
struct CLLocationCoordinate2D { double latitude; double longitude; };
struct MKMapPoint { double x; double y; };
extern struct MKMapPoint MKMapPointForCoordinate(struct CLLocationCoordinate2D coord);
extern double MKMetersBetweenMapPoints(struct MKMapPoint a, struct MKMapPoint b);

// SceneKit.framework
struct SCNMatrix4 {
    double m11, m12, m13, m14;
    double m21, m22, m23, m24;
    double m31, m32, m33, m34;
    double m41, m42, m43, m44;
};
extern struct SCNMatrix4 SCNMatrix4MakeRotation(double angle, double x, double y, double z);

// libxml2 + libxslt
typedef void* xmlDocPtr;
typedef void* xsltStylesheetPtr;
extern xmlDocPtr xmlReadMemory(const char* buffer, int size, const char* url, const char* encoding, int options);
extern void xmlFreeDoc(xmlDocPtr cur);
extern void (*xmlFree)(void* mem);
extern xsltStylesheetPtr xsltParseStylesheetDoc(xmlDocPtr doc);
extern xmlDocPtr xsltApplyStylesheet(xsltStylesheetPtr style, xmlDocPtr doc, const char** params);
extern int xsltSaveResultToString(uint8_t** doc_txt_ptr, int* doc_txt_len, xmlDocPtr result, xsltStylesheetPtr style);
extern void xsltFreeStylesheet(xsltStylesheetPtr style);

// Headerless ObjC declarations for SceneKit + PDFKit + Foundation
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSData : NSObject
- (unsigned long)length;
- (const void*)bytes;
@end

@interface NSArray : NSObject
- (unsigned long)count;
@end

@interface SCNGeometry : NSObject
@end

@interface SCNBox : SCNGeometry
+ (instancetype)boxWithWidth:(double)w height:(double)h length:(double)l chamferRadius:(double)r;
@property (nonatomic) double width;
@end

@interface SCNNode : NSObject
+ (instancetype)nodeWithGeometry:(SCNGeometry*)geom;
- (void)addChildNode:(SCNNode*)child;
@property (nonatomic, readonly) NSArray* childNodes;
@end

@interface PDFPage : NSObject
@end

@interface PDFDocument : NSObject
- (void)insertPage:(PDFPage*)page atIndex:(unsigned long)idx;
- (unsigned long)pageCount;
- (NSData*)dataRepresentation;
@end

int main(void) {
    @autoreleasepool {
        int pid = getpid();

        // 1. ptrace, setprivexec, audit_session_port/join, net_qos_guideline, sfi_ctl, sfi_pidctl, priv EPERM
        {
            if (ptrace(31 /* PT_DENY_ATTACH */, 0, NULL, 0) != 0) return 10;
            if (setprivexec(1) != 0) return 11;
            if (setprivexec(0) != 1) return 12;

            uint32_t asport = 0;
            if (audit_session_port(-1, &asport) != 0 || asport == 0) return 13;
            if (audit_session_join(asport) != 100000) return 14;

            uint64_t qos[2] = {65536ULL, 1ULL};
            if (net_qos_guideline(qos, 16) != 0) return 15;

            size_t ksz = 8;
            uint64_t kval = 0;
            if (kas_info(0, &kval, &ksz) != -1 || *__error() != 1) return 16;
            if (usrctl(0) != -1 || *__error() != 1) return 17;
            if (system_override(1000, 1) != -1 || *__error() != 1) return 18;
            if (objc_bp_assist_cfg_np(0, 0) != -1) return 19;

            uint64_t err = 0;
            uint64_t win = 12345ULL;
            if (raw_sys4(456 /* sfi_ctl */, 2 /* GET_WINDOW */, 0, 0, (uint64_t)(uintptr_t)&win, &err) != 0 || win != 0) {
                return 20;
            }
            uint32_t sfi_flags = 0;
            if (raw_sys4(457 /* sfi_pidctl */, 2 /* GET_FLAGS */, (uint64_t)pid, 0, (uint64_t)(uintptr_t)&sfi_flags, &err) != 0 ||
                sfi_flags != 2 /* SFI_PROCESS_SET_UNMANAGED */) {
                return 21;
            }
        }

        // 2. Unmodified stock MapKit.framework: SF to NYC geodesic/mercator distance
        {
            struct CLLocationCoordinate2D sf = {37.7749, -122.4194};
            struct CLLocationCoordinate2D nyc = {40.7128, -74.0060};
            struct MKMapPoint psf = MKMapPointForCoordinate(sf);
            struct MKMapPoint pnyc = MKMapPointForCoordinate(nyc);
            double meters = MKMetersBetweenMapPoints(psf, pnyc);
            if (meters < 4000000.0 || meters > 4300000.0) return 30;
        }

        // 3. Unmodified stock SceneKit.framework: SCNMatrix4 + SCNBox + SCNNode tree
        {
            struct SCNMatrix4 rot = SCNMatrix4MakeRotation(3.141592653589793, 0.0, 0.0, 1.0);
            if (rot.m11 < -1.01 || rot.m11 > -0.99 || rot.m33 < 0.99 || rot.m33 > 1.01) return 40;
            SCNBox* box = [SCNBox boxWithWidth:2.0 height:3.0 length:4.0 chamferRadius:0.1];
            SCNNode* root = [SCNNode nodeWithGeometry:NULL];
            SCNNode* child = [SCNNode nodeWithGeometry:box];
            if (!box || !root || !child) return 41;
            [root addChildNode:child];
            if ([root.childNodes count] != 1) return 42;
        }

        // 4. Unmodified stock PDFKit.framework: build a 1-page PDFDocument and serialize %PDF-
        {
            PDFDocument* doc = [[PDFDocument alloc] init];
            PDFPage* page = [[PDFPage alloc] init];
            if (!doc || !page) return 50;
            [doc insertPage:page atIndex:0];
            if ([doc pageCount] != 1) return 51;
            NSData* pdf = [doc dataRepresentation];
            if (!pdf || [pdf length] < 100 || memcmp([pdf bytes], "%PDF-", 5) != 0) return 52;
        }

        // 5. Unmodified stock libxslt.1.dylib + libxml2.2.dylib: XSLT transform
        {
            const char* xsl =
                "<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'>"
                "<xsl:output method='text'/>"
                "<xsl:template match='/msg'>XSLT:<xsl:value-of select='.'/></xsl:template>"
                "</xsl:stylesheet>";
            const char* xml = "<msg>arm64-mac27</msg>";
            xmlDocPtr xsl_doc = xmlReadMemory(xsl, (int)strlen(xsl), "s.xsl", NULL, 0);
            xmlDocPtr xml_doc = xmlReadMemory(xml, (int)strlen(xml), "d.xml", NULL, 0);
            if (!xsl_doc || !xml_doc) return 60;
            xsltStylesheetPtr sheet = xsltParseStylesheetDoc(xsl_doc);
            if (!sheet) return 61;
            xmlDocPtr res = xsltApplyStylesheet(sheet, xml_doc, NULL);
            if (!res) return 62;
            uint8_t* out = NULL;
            int out_len = 0;
            if (xsltSaveResultToString(&out, &out_len, res, sheet) != 0 || !out || out_len < 16 ||
                strstr((const char*)out, "XSLT:arm64-mac27") == NULL) {
                return 63;
            }
            xmlFree(out);
            xmlFreeDoc(res);
            xsltFreeStylesheet(sheet);
            xmlFreeDoc(xml_doc);
        }

        puts("stock ptrace sfi mapkit scenekit pdf xslt ok");
    }
    return 43;
}
