#include <stddef.h>
#include <stdint.h>

typedef void *id;
typedef void *SEL;

extern id objc_getClass(const char *);
extern SEL sel_registerName(const char *);
extern id objc_msgSend(id, SEL, ...);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *);
extern int puts(const char *);
extern int strcmp(const char *, const char *);

extern void cblas_sgemm(
    int order, int transA, int transB, int M, int N, int K,
    float alpha, const float *A, int lda, const float *B, int ldb,
    float beta, float *C, int ldc);
extern int sgesv_(int *n, int *nrhs, float *a, int *lda, int *ipiv, float *b, int *ldb, int *info);

typedef struct {
    void *data;
    unsigned long height;
    unsigned long width;
    unsigned long rowBytes;
} vImage_Buffer;
extern long vImageScale_ARGB8888(
    const vImage_Buffer *src, const vImage_Buffer *dest, void *tempBuffer, uint32_t flags);

typedef struct {
    size_t size;
    uint32_t data_type;
    float data_scale;
    float data_bias;
} BNNSVectorDescriptor;

typedef struct {
    const void *data;
    uint32_t data_type;
    float data_scale;
    float data_bias;
    const float *data_table;
} BNNSLayerData;

typedef struct {
    uint32_t function;
    float alpha;
    float beta;
    int32_t iscale;
    int32_t ioffset;
    int32_t ishift;
    const int32_t *iscale_per_channel;
    const int32_t *ioffset_per_channel;
    const int32_t *ishift_per_channel;
} BNNSActivation;

typedef struct {
    size_t in_size;
    size_t out_size;
    BNNSLayerData weights;
    BNNSLayerData bias;
    BNNSActivation activation;
} BNNSFullyConnectedLayerParameters;

extern void *BNNSFilterCreateFullyConnectedLayer(
    const BNNSVectorDescriptor *in_desc,
    const BNNSVectorDescriptor *out_desc,
    const BNNSFullyConnectedLayerParameters *layer_params,
    const void *filter_params);
extern int BNNSFilterApply(void *filter, const void *in, void *out);
extern void BNNSFilterDestroy(void *filter);

static id nsstr(const char *s) {
    return ((id(*)(id, SEL, const char *))objc_msgSend)(
        objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), s);
}

static int check_accelerate(void) {
    // 1. BLAS 64x64 SGEMM
    static float A64[64 * 64];
    static float B64[64 * 64];
    static float C64[64 * 64];
    for (int i = 0; i < 64 * 64; ++i) {
        A64[i] = 1.0f;
        B64[i] = 0.5f;
        C64[i] = 0.0f;
    }
    cblas_sgemm(101, 111, 111, 64, 64, 64, 1.0f, A64, 64, B64, 64, 0.0f, C64, 64);
    if (C64[0] < 31.9f || C64[0] > 32.1f || C64[4095] < 31.9f || C64[4095] > 32.1f) return 10;

    // 2. LAPACK sgesv_: solve [2 1; 1 3] * [x; y] = [5; 10] -> x=1, y=3
    int n = 2, nrhs = 1, lda = 2, ldb = 2, info = -1;
    int ipiv[2] = {0, 0};
    float mat[4] = {2.0f, 1.0f, 1.0f, 3.0f};
    float rhs[2] = {5.0f, 10.0f};
    sgesv_(&n, &nrhs, mat, &lda, ipiv, rhs, &ldb, &info);
    if (info != 0 || rhs[0] < 0.99f || rhs[0] > 1.01f || rhs[1] < 2.99f || rhs[1] > 3.01f) return 11;

    // 3. vImage Lanczos downscale 32x32 -> 16x16 ARGB8888
    static uint8_t src_img[32 * 32 * 4];
    static uint8_t dst_img[16 * 16 * 4];
    for (int y = 0; y < 32; ++y) {
        for (int x = 0; x < 32; ++x) {
            int p = (y * 32 + x) * 4;
            src_img[p + 0] = 255U;
            src_img[p + 1] = (x < 16) ? 200U : 40U;
            src_img[p + 2] = 100U;
            src_img[p + 3] = 50U;
        }
    }
    vImage_Buffer sb = {src_img, 32UL, 32UL, 32UL * 4UL};
    vImage_Buffer db = {dst_img, 16UL, 16UL, 16UL * 4UL};
    if (vImageScale_ARGB8888(&sb, &db, 0, 0U) != 0) return 12;
    int q7 = (8 * 16 + 7) * 4;
    int q8 = (8 * 16 + 8) * 4;
    if (!(dst_img[q7 + 0] == 255U && dst_img[q7 + 1] >= 180U && dst_img[q7 + 1] <= 205U &&
          dst_img[q7 + 2] == 100U && dst_img[q7 + 3] == 50U &&
          dst_img[q8 + 0] == 255U && dst_img[q8 + 1] >= 35U && dst_img[q8 + 1] <= 60U &&
          dst_img[q8 + 2] == 100U && dst_img[q8 + 3] == 50U)) {
        return 13;
    }

    // 4. BNNS FullyConnected + ReLU: y0 = ReLU(1+2+3+4+0.5) = 10.5, y1 = ReLU(-10+1) = 0.0
    BNNSVectorDescriptor in_d = {4U, 0x10020U, 1.0f, 0.0f};
    BNNSVectorDescriptor out_d = {2U, 0x10020U, 1.0f, 0.0f};
    float weights[8] = {1.0f, 2.0f, 3.0f, 4.0f, -1.0f, -2.0f, -3.0f, -4.0f};
    float bias[2] = {0.5f, 1.0f};
    BNNSFullyConnectedLayerParameters lp = {0};
    lp.in_size = 4U;
    lp.out_size = 2U;
    lp.weights.data = weights;
    lp.weights.data_type = 0x10020U;
    lp.bias.data = bias;
    lp.bias.data_type = 0x10020U;
    lp.activation.function = 1U; /* ReLU */
    void *flt = BNNSFilterCreateFullyConnectedLayer(&in_d, &out_d, &lp, 0);
    if (!flt) return 14;
    float x[4] = {1.0f, 1.0f, 1.0f, 1.0f};
    float y[2] = {-99.0f, -99.0f};
    int bst = BNNSFilterApply(flt, x, y);
    BNNSFilterDestroy(flt);
    if (bst != 0 || y[0] < 10.49f || y[0] > 10.51f || y[1] < -0.01f || y[1] > 0.01f) return 15;
    return 0;
}

int main(void) {
    int rc = check_accelerate();
    if (rc != 0) return rc;

    void *pool = objc_autoreleasePoolPush();

    // 5. CoreData: NSManagedObjectModel + default on-disk SQLite (WAL) NSPersistentStoreCoordinator + insert/save/fetch
    id entity = ((id(*)(id, SEL))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("NSEntityDescription"), sel_registerName("alloc")),
        sel_registerName("init"));
    ((void(*)(id, SEL, id))objc_msgSend)(entity, sel_registerName("setName:"), nsstr("Item"));
    ((void(*)(id, SEL, id))objc_msgSend)(entity, sel_registerName("setManagedObjectClassName:"), nsstr("NSManagedObject"));
    id attr = ((id(*)(id, SEL))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("NSAttributeDescription"), sel_registerName("alloc")),
        sel_registerName("init"));
    ((void(*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("setName:"), nsstr("title"));
    ((void(*)(id, SEL, unsigned long))objc_msgSend)(attr, sel_registerName("setAttributeType:"), 700UL);
    id props = ((id(*)(id, SEL, id))objc_msgSend)(objc_getClass("NSArray"), sel_registerName("arrayWithObject:"), attr);
    ((void(*)(id, SEL, id))objc_msgSend)(entity, sel_registerName("setProperties:"), props);
    id model = ((id(*)(id, SEL))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("NSManagedObjectModel"), sel_registerName("alloc")),
        sel_registerName("init"));
    ((void(*)(id, SEL, id))objc_msgSend)(
        model, sel_registerName("setEntities:"),
        ((id(*)(id, SEL, id))objc_msgSend)(objc_getClass("NSArray"), sel_registerName("arrayWithObject:"), entity));
    id psc = ((id(*)(id, SEL, id))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("NSPersistentStoreCoordinator"), sel_registerName("alloc")),
        sel_registerName("initWithManagedObjectModel:"), model);
    id db_url = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("NSURL"), sel_registerName("fileURLWithPath:"), nsstr("/cd_wal_test.sqlite"));
    id err = 0;
    id store = ((id(*)(id, SEL, id, id, id, id, id *))objc_msgSend)(
        psc, sel_registerName("addPersistentStoreWithType:configuration:URL:options:error:"),
        nsstr("SQLite"), 0, db_url, 0, &err);
    if (!store || err) return 20;

    id ctx = ((id(*)(id, SEL, unsigned long))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("NSManagedObjectContext"), sel_registerName("alloc")),
        sel_registerName("initWithConcurrencyType:"), 2UL);
    ((void(*)(id, SEL, id))objc_msgSend)(ctx, sel_registerName("setPersistentStoreCoordinator:"), psc);
    id obj = ((id(*)(id, SEL, id, id))objc_msgSend)(
        objc_getClass("NSEntityDescription"),
        sel_registerName("insertNewObjectForEntityForName:inManagedObjectContext:"),
        nsstr("Item"), ctx);
    ((void(*)(id, SEL, id, id))objc_msgSend)(obj, sel_registerName("setValue:forKey:"), nsstr("mac-os-arm-cd"), nsstr("title"));
    uint8_t saved = ((uint8_t(*)(id, SEL, id *))objc_msgSend)(ctx, sel_registerName("save:"), &err);
    if (!saved || err) return 21;

    id freq = ((id(*)(id, SEL, id))objc_msgSend)(
        objc_getClass("NSFetchRequest"), sel_registerName("fetchRequestWithEntityName:"), nsstr("Item"));
    id res = ((id(*)(id, SEL, id, id *))objc_msgSend)(ctx, sel_registerName("executeFetchRequest:error:"), freq, &err);
    unsigned long cnt = ((unsigned long(*)(id, SEL))objc_msgSend)(res, sel_registerName("count"));
    id first = cnt > 0UL ? ((id(*)(id, SEL, unsigned long))objc_msgSend)(res, sel_registerName("objectAtIndex:"), 0UL) : 0;
    id title = first ? ((id(*)(id, SEL, id))objc_msgSend)(first, sel_registerName("valueForKey:"), nsstr("title")) : 0;
    const char *tstr = title ? ((const char *(*)(id, SEL))objc_msgSend)(title, sel_registerName("UTF8String")) : "";
    if (cnt != 1UL || strcmp(tstr, "mac-os-arm-cd") != 0) return 22;

    // 6. CoreML: MLMultiArray 2x3 Float32 tensor
    id dims[2] = {
        ((id(*)(id, SEL, long))objc_msgSend)(objc_getClass("NSNumber"), sel_registerName("numberWithInteger:"), 2L),
        ((id(*)(id, SEL, long))objc_msgSend)(objc_getClass("NSNumber"), sel_registerName("numberWithInteger:"), 3L),
    };
    id shape = ((id(*)(id, SEL, id *, unsigned long))objc_msgSend)(
        objc_getClass("NSArray"), sel_registerName("arrayWithObjects:count:"), dims, 2UL);
    id mlerr = 0;
    id arr = ((id(*)(id, SEL, id, long, id *))objc_msgSend)(
        ((id(*)(id, SEL))objc_msgSend)(objc_getClass("MLMultiArray"), sel_registerName("alloc")),
        sel_registerName("initWithShape:dataType:error:"), shape, 65568L /* Float32 */, &mlerr);
    float *dp = arr ? ((float *(*)(id, SEL))objc_msgSend)(arr, sel_registerName("dataPointer")) : 0;
    long mcnt = arr ? ((long(*)(id, SEL))objc_msgSend)(arr, sel_registerName("count")) : 0L;
    if (!arr || !dp || mcnt != 6L || mlerr) return 23;
    for (int i = 0; i < 6; ++i) dp[i] = (float)(i + 1) * 1.5f;
    if (dp[5] < 8.99f || dp[5] > 9.01f) return 24;

    // 7. SceneKit: SCNScene + SCNBox + SCNNode graph
    id scn = ((id(*)(id, SEL))objc_msgSend)(objc_getClass("SCNScene"), sel_registerName("scene"));
    id box = ((id(*)(id, SEL, double, double, double, double))objc_msgSend)(
        objc_getClass("SCNBox"), sel_registerName("boxWithWidth:height:length:chamferRadius:"), 2.0, 2.0, 2.0, 0.1);
    id node = ((id(*)(id, SEL, id))objc_msgSend)(objc_getClass("SCNNode"), sel_registerName("nodeWithGeometry:"), box);
    id root_node = ((id(*)(id, SEL))objc_msgSend)(scn, sel_registerName("rootNode"));
    ((void(*)(id, SEL, id))objc_msgSend)(root_node, sel_registerName("addChildNode:"), node);
    id children = ((id(*)(id, SEL))objc_msgSend)(root_node, sel_registerName("childNodes"));
    unsigned long nchild = ((unsigned long(*)(id, SEL))objc_msgSend)(children, sel_registerName("count"));
    if (!scn || nchild != 1UL) return 25;

    objc_autoreleasePoolPop(pool);
    puts("stock ml frameworks ok");
    return 43;
}
