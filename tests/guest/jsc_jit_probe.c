// Exercises real ARM64 JIT (Baseline + DFG) and WebAssembly compilation inside
// stock macOS 27 JavaScriptCore.framework (double-JIT: JS/Wasm -> ARM64 -> x64).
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

    // 1. Hot JS loop triggering Baseline + DFG JIT compilation into MAP_JIT.
    void *js_src = JSStringCreateWithUTF8CString(
        "function sum(n) { let s = 0; for (let i = 1; i <= n; i++) s += i; return s; }\n"
        "let total = 0;\n"
        "for (let k = 0; k < 200; k++) total = sum(100);\n"
        "total - 5007;");
    void *exc = 0;
    void *js_val = JSEvaluateScript(ctx, js_src, 0, 0, 1, &exc);
    JSStringRelease(js_src);
    if (exc || !js_val) return 2;
    if ((int)JSValueToNumber(ctx, js_val, &exc) != 43 || exc) return 3;

    // 2. WebAssembly module compiling add(i32, i32) -> i32 through JSC Wasm JIT.
    void *wasm_src = JSStringCreateWithUTF8CString(
        "const bytes = new Uint8Array([\n"
        "  0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,\n"
        "  0x01,0x07,0x01,0x60,0x02,0x7f,0x7f,0x01,0x7f,\n"
        "  0x03,0x02,0x01,0x00,\n"
        "  0x07,0x07,0x01,0x03,0x61,0x64,0x64,0x00,0x00,\n"
        "  0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x6a,0x0b\n"
        "]);\n"
        "const inst = new WebAssembly.Instance(new WebAssembly.Module(bytes));\n"
        "inst.exports.add(19, 24);");
    void *wasm_val = JSEvaluateScript(ctx, wasm_src, 0, 0, 1, &exc);
    JSStringRelease(wasm_src);
    if (exc || !wasm_val) return 4;
    if ((int)JSValueToNumber(ctx, wasm_val, &exc) != 43 || exc) return 5;

    // Grow a Wasm memory, check the old buffer was detached, and verify
    // zero-fill, retained bytes and little-endian typed views at the boundary.
    void *memory_src = JSStringCreateWithUTF8CString(
        "(() => {\n"
        "  const mem = new WebAssembly.Memory({initial:1, maximum:2});\n"
        "  const old = new Uint8Array(mem.buffer); old[65535] = 19;\n"
        "  if (mem.grow(1) !== 1 || old.byteLength !== 0 || mem.buffer.byteLength !== 131072) return -1;\n"
        "  const data = new DataView(mem.buffer);\n"
        "  if (data.getUint8(65535) !== 19 || data.getUint32(65536, true) !== 0) return -2;\n"
        "  data.setUint16(65536, 24, true);\n"
        "  try { mem.grow(1); return -3; } catch (e) { if (!(e instanceof RangeError)) return -4; }\n"
        "  const words = new Uint16Array(mem.buffer, 65536, 1);\n"
        "  return inst.exports.add(data.getUint8(65535), words[0]);\n"
        "})()");
    if (!memory_src) return 7;
    void *memory_val = JSEvaluateScript(ctx, memory_src, 0, 0, 1, &exc);
    JSStringRelease(memory_src);
    if (exc || !memory_val) return 8;
    if (JSValueToNumber(ctx, memory_val, &exc) != 43.0 || exc) return 9;

    JSGlobalContextRelease(ctx);
    return puts("stock JavaScriptCore ARM64 JIT + Wasm") < 0 ? 6 : 43;
}
