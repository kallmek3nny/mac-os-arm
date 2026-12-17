extern void *JSGlobalContextCreate(void *);
extern void JSGlobalContextRelease(void *);
extern void *JSStringCreateWithUTF8CString(const char *);
extern void JSStringRelease(void *);
extern void *JSEvaluateScript(void *, void *, void *, void *, int, void **);
extern double JSValueToNumber(void *, void *, void **);
extern int puts(const char *);

int main(void) {
    void *ctx = JSGlobalContextCreate(0);
    if (!ctx) return 1;
    void *src = JSStringCreateWithUTF8CString(
        "(function(a, b) { return [1, 2, 3, 4, 5, 6].reduce((x, y) => x + y, a * b); })(2, 11)");
    void *exc = 0;
    void *val = JSEvaluateScript(ctx, src, 0, 0, 1, &exc);
    JSStringRelease(src);
    if (exc || !val) return 2;
    double n = JSValueToNumber(ctx, val, &exc);
    JSGlobalContextRelease(ctx);
    if (exc || (int)n != 43) return 3;
    return puts("stock JavaScriptCore") < 0 ? 4 : 43;
}
