#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;
typedef void *Class;
typedef void *IMP;
typedef struct { double x, y; } CGPoint;
typedef struct { double width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;

struct sockaddr_in {
    uint8_t sin_len;
    uint8_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    char sin_zero[8];
};

extern Class objc_getClass(const char *);
extern Class objc_allocateClassPair(Class, const char *, unsigned long);
extern void objc_registerClassPair(Class);
extern signed char class_addMethod(Class, SEL, IMP, const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);

extern int puts(const char *);
extern int snprintf(char *, size_t, const char *, ...);
extern int fflush(void *);
extern size_t strlen(const char *);
extern char *strstr(const char *, const char *);
extern int socket(int, int, int);
extern int setsockopt(int, int, int, const void *, uint32_t);
extern int bind(int, const void *, uint32_t);
extern int listen(int, int);
extern int getsockname(int, void *, uint32_t *);
extern int accept(int, void *, uint32_t *);
extern long read(int, void *, size_t);
extern long write(int, const void *, size_t);
extern int close(int);
extern int pthread_create(void **, const void *, void *(*)(void *), void *);

static id g_app = 0;
static id g_win = 0;
static id g_wv = 0;
static int g_listen_fd = -1;
static int g_http_index_hits = 0;
static int g_http_api_hits = 0;
static volatile int g_server_stop = 0;

static uint16_t bswap16(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }
static uint32_t bswap32(uint32_t v) {
    return ((v & 0xffU) << 24) | ((v & 0xff00U) << 8) | ((v & 0xff0000U) >> 8) | ((v >> 24) & 0xffU);
}

static id make_str(const char *s) {
    return ((id (*)(id, SEL, const char *))objc_msgSend)(
        (id)objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static const char kHtmlPage[] =
    "<!doctype html><html><head><meta charset='utf-8'><style>"
    "html,body{margin:0;padding:0;height:100%;font-family:-apple-system,Helvetica,sans-serif;"
    "background:linear-gradient(135deg,#0f172a 0%,#1e3a8a 100%);color:#f8fafc;}"
    ".wrap{padding:20px 24px;display:flex;flex-direction:column;gap:14px;}"
    ".top{display:flex;align-items:center;justify-content:space-between;}"
    "h1{margin:0;font-size:24px;color:#38bdf8;}"
    ".row{display:flex;gap:16px;align-items:center;}"
    "#btn{padding:12px 24px;font-size:16px;font-weight:bold;border:none;border-radius:10px;"
    "background:#f97316;color:#fff;cursor:pointer;}"
    "#status{flex:1;padding:12px 16px;border-radius:10px;background:#334155;font-weight:bold;font-size:15px;}"
    "canvas{border-radius:10px;border:1px solid rgba(255,255,255,0.2);}"
    "</style></head><body><div class='wrap'>"
    "<div class='top'><h1>macOS 27 Stock WebKit</h1>"
    "<svg width='40' height='40' viewBox='0 0 40 40'>"
    "<circle cx='20' cy='20' r='18' fill='#38bdf8'/><polygon points='16,12 29,20 16,28' fill='#0f172a'/>"
    "</svg></div>"
    "<div class='row'>"
    "<button id='btn' onclick='onTap()'>Click WebKit</button>"
    "<div id='status'>Loaded via HTTP</div>"
    "</div>"
    "<canvas id='cv' width='550' height='160'></canvas>"
    "</div><script>"
    "var clicks=0;"
    "var tzList=(Intl&&Intl.supportedValuesOf)?Intl.supportedValuesOf('timeZone'):[];"
    "var tzOk=tzList.indexOf('UTC')>=0&&new Date(0).toISOString().indexOf('1970')===0;"
    "function drawCanvas(ok){"
    "  var c=document.getElementById('cv').getContext('2d');"
    "  c.fillStyle='#0b1120'; c.fillRect(0,0,550,160);"
    "  var cols=ok?['#22c55e','#10b981','#34d399','#4ade80']:['#38bdf8','#818cf8','#f472b6','#fbbf24'];"
    "  for(var i=0;i<4;i++){c.fillStyle=cols[i];c.fillRect(24+i*128,24,104,80);}"
    "  c.fillStyle='#f8fafc'; c.font='bold 16px Helvetica,sans-serif';"
    "  c.fillText(ok?'Canvas 2D + Click + XHR OK':'Canvas 2D Ready',24,136);"
    "}"
    "drawCanvas(false);"
    "function onTap(){"
    "  clicks++;"
    "  var x=new XMLHttpRequest();"
    "  x.open('GET','/api/ping',false);"
    "  x.send(null);"
    "  var st=document.getElementById('status');"
    "  st.style.background='#16a34a';"
    "  st.textContent='Clicks='+clicks+' XHR='+x.responseText+' TZ='+(tzOk?'UTC':'ERR');"
    "  document.getElementById('btn').style.background='#22c55e';"
    "  drawCanvas(true);"
    "}"
    "</script></body></html>";

static void *http_server_thread(void *arg) {
    (void)arg;
    for (int served = 0; served < 8 && !g_server_stop; ++served) {
        int cfd = accept(g_listen_fd, 0, 0);
        if (cfd < 0) break;
        char req[1024];
        long n = read(cfd, req, sizeof(req) - 1);
        if (n > 0) {
            req[n] = '\0';
            char hdr[256];
            if (strstr(req, "GET /api/ping") != 0) {
                ++g_http_api_hits;
                const char *body = "pong-27";
                int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                    strlen(body));
                write(cfd, hdr, (size_t)hl);
                write(cfd, body, strlen(body));
            } else {
                ++g_http_index_hits;
                int hl = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                    strlen(kHtmlPage));
                write(cfd, hdr, (size_t)hl);
                write(cfd, kHtmlPage, strlen(kHtmlPage));
            }
        }
        close(cfd);
    }
    return 0;
}

static void on_quit_menu(id self, SEL _cmd, id sender) {
    (void)self; (void)_cmd; (void)sender;
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("stop:"), 0);
}

int main(void) {
    void *pool = objc_autoreleasePoolPush();

    // 1. Start local loopback HTTP/1.1 server on an ephemeral port.
    g_listen_fd = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0);
    if (g_listen_fd < 0) return 1;
    int one = 1;
    setsockopt(g_listen_fd, 0xffff, 0x0004, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_len = sizeof(addr);
    addr.sin_family = 2;
    addr.sin_addr = bswap32(0x7f000001U);
    addr.sin_port = 0;
    if (bind(g_listen_fd, &addr, sizeof(addr)) != 0) return 2;
    if (listen(g_listen_fd, 8) != 0) return 3;
    uint32_t alen = sizeof(addr);
    if (getsockname(g_listen_fd, &addr, &alen) != 0) return 4;
    uint16_t port = bswap16(addr.sin_port);

    void *tid = 0;
    if (pthread_create(&tid, 0, http_server_thread, 0) != 0) return 5;

    // 2. Boot unmodified AppKit + NSMenu with Cmd+Q quit handler.
    g_app = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSApplication"), sel_registerName("sharedApplication"));
    if (!g_app) return 6;
    ((signed char (*)(id, SEL, long))objc_msgSend)(g_app, sel_registerName("setActivationPolicy:"), 0L);

    Class targetCls = objc_allocateClassPair(objc_getClass("NSObject"), "WebKitQuitTarget", 0);
    class_addMethod(targetCls, sel_registerName("onQuit:"), (IMP)on_quit_menu, "v@:@");
    objc_registerClassPair(targetCls);
    id target = ((id (*)(id, SEL))objc_msgSend)((id)targetCls, sel_registerName("alloc"));
    target = ((id (*)(id, SEL))objc_msgSend)(target, sel_registerName("init"));

    id mainMenu = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("alloc"));
    mainMenu = ((id (*)(id, SEL, id))objc_msgSend)(mainMenu, sel_registerName("initWithTitle:"), make_str("Main"));
    id appItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("alloc"));
    appItem = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(appItem, sel_registerName("initWithTitle:action:keyEquivalent:"), make_str("App"), 0, make_str(""));
    id appMenu = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenu"), sel_registerName("alloc"));
    appMenu = ((id (*)(id, SEL, id))objc_msgSend)(appMenu, sel_registerName("initWithTitle:"), make_str("App"));
    id quitItem = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSMenuItem"), sel_registerName("alloc"));
    quitItem = ((id (*)(id, SEL, id, SEL, id))objc_msgSend)(quitItem, sel_registerName("initWithTitle:action:keyEquivalent:"), make_str("Quit"), sel_registerName("onQuit:"), make_str("q"));
    ((void (*)(id, SEL, id))objc_msgSend)(quitItem, sel_registerName("setTarget:"), target);
    ((void (*)(id, SEL, id))objc_msgSend)(appMenu, sel_registerName("addItem:"), quitItem);
    ((void (*)(id, SEL, id))objc_msgSend)(appItem, sel_registerName("setSubmenu:"), appMenu);
    ((void (*)(id, SEL, id))objc_msgSend)(mainMenu, sel_registerName("addItem:"), appItem);
    ((void (*)(id, SEL, id))objc_msgSend)(g_app, sel_registerName("setMainMenu:"), mainMenu);

    // 3. Create unmodified NSWindow + stock WebView and load http://localhost:<port>/.
    g_win = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSWindow"), sel_registerName("alloc"));
    CGRect fr = {{40.0, 40.0}, {600.0, 340.0}};
    g_win = ((id (*)(id, SEL, CGRect, unsigned long, unsigned long, signed char))objc_msgSend)(
        g_win, sel_registerName("initWithContentRect:styleMask:backing:defer:"), fr, 15UL, 2UL, 0);
    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("setTitle:"), make_str("WebKit Browser - macOS 27"));

    g_wv = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("WebView"), sel_registerName("alloc"));
    CGRect wfr = {{0.0, 0.0}, {600.0, 340.0}};
    g_wv = ((id (*)(id, SEL, CGRect, id, id))objc_msgSend)(
        g_wv, sel_registerName("initWithFrame:frameName:groupName:"), wfr, 0, 0);
    if (!g_wv) return 7;
    id cv = ((id (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("contentView"));
    ((void (*)(id, SEL, id))objc_msgSend)(cv, sel_registerName("addSubview:"), g_wv);

    char urlBuf[128];
    snprintf(urlBuf, sizeof(urlBuf), "http://localhost:%u/", (unsigned)port);
    id url = ((id (*)(id, SEL, id))objc_msgSend)((id)objc_getClass("NSURL"), sel_registerName("URLWithString:"), make_str(urlBuf));
    id req = ((id (*)(id, SEL, id))objc_msgSend)((id)objc_getClass("NSURLRequest"), sel_registerName("requestWithURL:"), url);
    id mainFrame = ((id (*)(id, SEL))objc_msgSend)(g_wv, sel_registerName("mainFrame"));
    ((void (*)(id, SEL, id))objc_msgSend)(mainFrame, sel_registerName("loadRequest:"), req);

    ((void (*)(id, SEL, id))objc_msgSend)(g_win, sel_registerName("makeKeyAndOrderFront:"), 0);
    ((void (*)(id, SEL, signed char))objc_msgSend)(g_app, sel_registerName("activateIgnoringOtherApps:"), 1);

    // Wait for initial HTTP fetch, HTML/CSS layout, and JS boot before entering [NSApp run].
    id rl = ((id (*)(id, SEL))objc_msgSend)((id)objc_getClass("NSRunLoop"), sel_registerName("currentRunLoop"));
    id mode = make_str("kCFRunLoopDefaultMode");
    int page_ready = 0;
    for (int i = 0; i < 16; ++i) {
        id dt = ((id (*)(id, SEL, double))objc_msgSend)((id)objc_getClass("NSDate"), sel_registerName("dateWithTimeIntervalSinceNow:"), 0.03);
        ((void (*)(id, SEL, id, id))objc_msgSend)(rl, sel_registerName("runMode:beforeDate:"), mode, dt);
        id chk = ((id (*)(id, SEL, id))objc_msgSend)(g_wv, sel_registerName("stringByEvaluatingJavaScriptFromString:"),
            make_str("document.getElementById('btn') && tzOk ? 'READY' : ''"));
        const char *cs = chk ? ((const char *(*)(id, SEL))objc_msgSend)(chk, sel_registerName("UTF8String")) : 0;
        if (cs && strstr(cs, "READY")) {
            page_ready = 1;
            break;
        }
    }
    if (!page_ready) return 8;

    // 4. Enter unmodified [NSApp run] event loop to receive injected clicks on #btn + Cmd+Q.
    ((void (*)(id, SEL))objc_msgSend)(g_app, sel_registerName("run"));

    // Copy DOM status into a stack buffer before flushing/popping the autorelease pool.
    char st_copy[128] = {0};
    id stStr = ((id (*)(id, SEL, id))objc_msgSend)(g_wv, sel_registerName("stringByEvaluatingJavaScriptFromString:"),
        make_str("document.getElementById('status').textContent"));
    const char *st = stStr ? ((const char *(*)(id, SEL))objc_msgSend)(stStr, sel_registerName("UTF8String")) : 0;
    if (st) snprintf(st_copy, sizeof(st_copy), "%s", st);

    ((void (*)(id, SEL))objc_msgSend)(g_win, sel_registerName("display"));
    ((void (*)(id, SEL))objc_msgSend)((id)objc_getClass("CATransaction"), sel_registerName("flush"));

    g_server_stop = 1;
    close(g_listen_fd);
    objc_autoreleasePoolPop(pool);

    if (g_http_index_hits < 1 || g_http_api_hits < 1) return 9;
    if (!strstr(st_copy, "Clicks=1 XHR=pong-27 TZ=UTC")) return 10;
    puts("stock webkit ok");
    fflush(0);
    return 43;
}
