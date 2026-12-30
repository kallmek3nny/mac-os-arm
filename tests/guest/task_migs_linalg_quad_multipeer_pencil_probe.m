#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

extern int puts(const char* s);
extern int strcmp(const char* a, const char* b);

// Stock libsystem_kernel Mach task/thread MIGs
extern uint32_t mach_task_self_;
extern uint32_t mach_thread_self(void);
extern int mach_port_deallocate(uint32_t task, uint32_t name);
extern int mach_task_is_self(uint32_t task);
extern int task_inspect(uint32_t task, uint32_t flavor, uint32_t* info, uint32_t* count);
extern int task_get_exc_guard_behavior(uint32_t task, uint32_t* behavior);
extern int task_set_exc_guard_behavior(uint32_t task, uint32_t behavior);
extern int task_set_phys_footprint_limit(uint32_t task, int new_limit, int* old_limit);
extern int task_suspend2(uint32_t task, uint32_t* suspend_token);
extern int task_resume2(uint32_t suspend_token);
struct vm_purgeable_stat { uint64_t count; uint64_t size; };
struct vm_purgeable_info {
    struct vm_purgeable_stat fifo_data[8];
    struct vm_purgeable_stat obsolete_data;
    struct vm_purgeable_stat lifo_data[8];
};
extern int task_purgable_info(uint32_t task, struct vm_purgeable_info* stats);
extern int task_create_identity_token(uint32_t task, uint32_t* token);
extern int task_identity_token_get_task_port(uint32_t token, uint32_t flavor, uint32_t* task_port);
extern int task_get_mach_voucher(uint32_t task, uint32_t which, uint32_t* voucher);
extern int task_set_mach_voucher(uint32_t task, uint32_t voucher);
extern int task_swap_mach_voucher(uint32_t task, uint32_t new_voucher, uint32_t* in_out_old);
extern int thread_get_mach_voucher(uint32_t thread, uint32_t which, uint32_t* voucher);
extern int thread_set_mach_voucher(uint32_t thread, uint32_t voucher);
extern int thread_swap_mach_voucher(uint32_t thread, uint32_t new_voucher, uint32_t* in_out_old);

// Accelerate / libLinearAlgebra.dylib
typedef void* la_object_t;
extern la_object_t la_matrix_from_double_buffer(const double* buf, unsigned long rows, unsigned long cols,
                                                unsigned long stride, unsigned long hint, unsigned long attr);
extern la_object_t la_matrix_product(la_object_t left, la_object_t right);
extern long la_matrix_to_double_buffer(double* buf, unsigned long stride, la_object_t matrix);
extern void la_release(void* obj);

// Accelerate / libQuadrature.dylib
typedef void (*quadrature_function_array)(void* arg, size_t n, const double* x, double* y);
struct quadrature_integrate_function { quadrature_function_array fun; void* fun_arg; };
struct quadrature_integrate_options {
    int integrator;
    size_t qag_points_per_interval;
    double abs_tolerance;
    double rel_tolerance;
    size_t max_intervals;
};
extern double quadrature_integrate(const struct quadrature_integrate_function* f,
                                   double a, double b,
                                   const struct quadrature_integrate_options* options,
                                   int* status, double* abs_error,
                                   size_t workspace_size, void* workspace);

static void square_fn(void* arg, size_t n, const double* x, double* y) {
    (void)arg;
    for (size_t i = 0; i < n; ++i) y[i] = x[i] * x[i];
}

// Headerless ObjC declarations for Foundation, MultipeerConnectivity, PencilKit, Symbols
__attribute__((objc_root_class))
@interface NSObject
+ (instancetype)alloc;
- (instancetype)init;
@end

@interface NSString : NSObject
+ (instancetype)stringWithUTF8String:(const char*)s;
- (const char*)UTF8String;
@end

@interface NSData : NSObject
- (unsigned long)length;
@end

@interface MCPeerID : NSObject
- (instancetype)initWithDisplayName:(NSString*)myDisplayName;
@property (nonatomic, readonly) NSString* displayName;
@end

@interface PKDrawing : NSObject
- (NSData*)dataRepresentation;
@end

@interface NSSymbolPulseEffect : NSObject
+ (instancetype)effect;
@end

int main(void) {
    @autoreleasepool {
        uint32_t self_task = mach_task_self_;
        uint32_t self_thread = mach_thread_self();

        // 1. Stock Mach task identity, inspect, exc_guard, footprint, suspend2/resume2, purgable_info, vouchers
        if (!mach_task_is_self(self_task)) return 10;

        uint32_t insp[4] = {0, 0, 0, 0};
        uint32_t cnt = 4;
        if (task_inspect(self_task, 1 /* TASK_INSPECT_BASIC_COUNTS */, insp, &cnt) != 0 || cnt != 4) return 11;
        uint64_t insns = (uint64_t)insp[0] | ((uint64_t)insp[1] << 32);
        if (insns == 0) return 12;

        uint32_t guard = 0xdeadbeefU;
        if (task_get_exc_guard_behavior(self_task, &guard) != 0) return 13;
        if (task_set_exc_guard_behavior(self_task, 0x11U) != 0) return 14;
        if (task_get_exc_guard_behavior(self_task, &guard) != 0 || guard != 0x11U) return 15;
        if (task_set_exc_guard_behavior(self_task, 0x200U) == 0) return 16; // must reject invalid bits

        int old_lim = 0;
        if (task_set_phys_footprint_limit(self_task, 1024, &old_lim) != 0 || old_lim != -1) return 17;
        if (task_set_phys_footprint_limit(self_task, -1, &old_lim) != 0 || old_lim != 1024) return 18;

        uint32_t susp_tok = 0;
        if (task_suspend2(self_task, &susp_tok) != 0 || susp_tok == 0) return 19;
        if (task_resume2(susp_tok) != 0) return 20;

        struct vm_purgeable_info pinfo;
        if (task_purgable_info(self_task, &pinfo) != 0) return 21;

        uint32_t id_tok = 0, out_task = 0;
        if (task_create_identity_token(self_task, &id_tok) != 0 || id_tok == 0) return 22;
        if (task_identity_token_get_task_port(id_tok, 0 /* TASK_FLAVOR_CONTROL */, &out_task) != 0 || out_task != self_task) return 23;
        if (task_identity_token_get_task_port(id_tok, 9 /* invalid */, &out_task) == 0) return 24;
        if (mach_port_deallocate(self_task, id_tok) != 0) return 25;

        uint32_t v = 123;
        if (task_get_mach_voucher(self_task, 0, &v) != 0 || v != 0) return 26;
        if (task_set_mach_voucher(self_task, 0) != 0) return 27;
        if (task_swap_mach_voucher(self_task, 0, &v) != 0 || v != 0) return 28;
        if (thread_get_mach_voucher(self_thread, 0, &v) != 0 || v != 0) return 29;
        if (thread_set_mach_voucher(self_thread, 0) != 0) return 30;
        if (thread_swap_mach_voucher(self_thread, 0, &v) != 0 || v != 0) return 31;

        // 2. Stock Accelerate / libLinearAlgebra.dylib: [1 2; 3 4] * [5 6; 7 8] = [19 22; 43 50]
        {
            double a[4] = { 1.0, 2.0, 3.0, 4.0 };
            double b[4] = { 5.0, 6.0, 7.0, 8.0 };
            double c[4] = { 0.0, 0.0, 0.0, 0.0 };
            la_object_t ma = la_matrix_from_double_buffer(a, 2, 2, 2, 0, 0);
            la_object_t mb = la_matrix_from_double_buffer(b, 2, 2, 2, 0, 0);
            la_object_t mc = la_matrix_product(ma, mb);
            long st = la_matrix_to_double_buffer(c, 2, mc);
            la_release(mc); la_release(mb); la_release(ma);
            if (st != 0 || c[0] != 19.0 || c[1] != 22.0 || c[2] != 43.0 || c[3] != 50.0) return 40;
        }

        // 3. Stock Accelerate / libQuadrature.dylib: integral_0^3 x^2 dx == 9.0
        {
            struct quadrature_integrate_function fn = { square_fn, NULL };
            struct quadrature_integrate_options opt = { 0 /* QNG */, 0, 1e-10, 1e-10, 0 };
            int qst = -1;
            double qerr = 1.0;
            double val = quadrature_integrate(&fn, 0.0, 3.0, &opt, &qst, &qerr, 0, NULL);
            double diff = val - 9.0;
            if (diff < 0.0) diff = -diff;
            if (qst != 0 || diff > 1e-9) return 41;
        }

        // 4. Stock MultipeerConnectivity.framework
        {
            MCPeerID* peer = [[MCPeerID alloc] initWithDisplayName:[NSString stringWithUTF8String:"mac-os-arm"]];
            if (!peer || !peer.displayName || strcmp([peer.displayName UTF8String], "mac-os-arm") != 0) return 42;
        }

        // 5. Stock PencilKit.framework
        {
            PKDrawing* drawing = [[PKDrawing alloc] init];
            NSData* data = [drawing dataRepresentation];
            if (!drawing || !data) return 44;
        }

        // 6. Stock Symbols.framework
        {
            NSSymbolPulseEffect* fx = [NSSymbolPulseEffect effect];
            if (!fx) return 45;
        }

        puts("stock task migs linalg quad multipeer pencil symbols ok");
    }
    return 43;
}
