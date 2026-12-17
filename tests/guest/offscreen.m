// SDK-free declarations. The guest frameworks supply every drawing operation.
typedef struct { double x, y, width, height; } Rect;
extern void *CGColorSpaceCreateDeviceRGB(void);
extern void CGColorSpaceRelease(void *space);
extern void *CGBitmapContextCreate(void *data, unsigned long width, unsigned long height,
                                   unsigned long bits, unsigned long stride, void *space, unsigned info);
extern void CGContextSetRGBFillColor(void *context, double r, double g, double b, double a);
extern void CGContextFillRect(void *context, Rect bounds);
extern void CGContextFillEllipseInRect(void *context, Rect bounds);
extern void CGContextFlush(void *context);
extern void CGContextRelease(void *context);
extern long write(int fd, const void *bytes, unsigned long size);

#ifdef USE_APPKIT
@interface NSGraphicsContext
+ (instancetype)graphicsContextWithCGContext:(void *)context flipped:(signed char)flipped;
+ (instancetype)currentContext;
+ (void)setCurrentContext:(NSGraphicsContext *)context;
@end

@interface NSColor
+ (instancetype)colorWithDeviceRed:(double)red green:(double)green blue:(double)blue alpha:(double)alpha;
- (void)setFill;
@end

@interface NSBezierPath
+ (instancetype)bezierPathWithOvalInRect:(Rect)bounds;
- (void)fill;
@end

static void fill_oval(void) {
    [[NSColor colorWithDeviceRed:0 green:0 blue:1 alpha:1] setFill];
    [[NSBezierPath bezierPathWithOvalInRect:(Rect){4, 4, 24, 24}] fill];
}

#ifdef USE_VIEW
@interface NSView
+ (instancetype)alloc;
- (instancetype)initWithFrame:(Rect)frame;
- (void)release;
- (void)drawRect:(Rect)rect;
- (void)displayRectIgnoringOpacity:(Rect)rect inContext:(NSGraphicsContext *)context;
@end

@interface ProbeView : NSView
@end
@implementation ProbeView
- (void)drawRect:(Rect)rect {
    (void)rect;
    fill_oval();
}
@end
#endif
#endif

static unsigned char pixels[32 * 32 * 4];

static int write_image(const unsigned char *bytes, unsigned long size) {
    if (!bytes || !size) return 4;
    while (size) {
        const long count = write(1, bytes, size);
        if (count <= 0) return 4;
        bytes += count;
        size -= (unsigned long)count;
    }
    return 43;
}

#ifdef EXPORT_PNG
@interface NSData
- (unsigned long)length;
- (const void *)bytes;
@end

extern id NSDeviceRGBColorSpace;
@interface NSBitmapImageRep
+ (instancetype)alloc;
- (instancetype)initWithBitmapDataPlanes:(unsigned char **)planes pixelsWide:(long)width pixelsHigh:(long)height
                           bitsPerSample:(long)depth samplesPerPixel:(long)samples hasAlpha:(signed char)alpha
                                isPlanar:(signed char)planar colorSpaceName:(id)space
                             bytesPerRow:(long)stride bitsPerPixel:(long)bits;
- (NSData *)representationUsingType:(unsigned long)type properties:(id)properties;
- (void)release;
@end

static int export_png(void) {
    @autoreleasepool {
        unsigned char *planes[5] = {pixels};
        NSBitmapImageRep *rep = [[NSBitmapImageRep alloc] initWithBitmapDataPlanes:planes
            pixelsWide:32 pixelsHigh:32 bitsPerSample:8 samplesPerPixel:4 hasAlpha:1 isPlanar:0
            colorSpaceName:NSDeviceRGBColorSpace bytesPerRow:128 bitsPerPixel:32];
        if (!rep) return 10;
        const unsigned long png_type = 4; // NSBitmapImageFileTypePNG
        NSData *encoded = [rep representationUsingType:png_type properties:0];
        const int result = encoded ? write_image([encoded bytes], [encoded length]) : 11;
        [rep release];
        return result;
    }
}
#endif

static int draw(void) {
    void *space = CGColorSpaceCreateDeviceRGB();
    if (!space) return 1;
    // 32-bit big-endian, premultiplied alpha last (RGBA in memory).
    void *context = CGBitmapContextCreate(pixels, 32, 32, 8, 128, space, 0x4001);
    CGColorSpaceRelease(space);
    if (!context) return 2;
    CGContextSetRGBFillColor(context, 1, 0, 0, 1);
    CGContextFillRect(context, (Rect){1, 1, 30, 30});
#ifdef USE_APPKIT
    @autoreleasepool {
        NSGraphicsContext *previous = [NSGraphicsContext currentContext];
        NSGraphicsContext *graphics = [NSGraphicsContext graphicsContextWithCGContext:context flipped:0];
        if (!graphics) return 3;
        [NSGraphicsContext setCurrentContext:graphics];
#ifdef USE_VIEW
        const Rect frame = {0, 0, 32, 32};
        ProbeView *view = [[ProbeView alloc] initWithFrame:frame];
        if (!view) return 12;
        [view displayRectIgnoringOpacity:frame inContext:graphics];
        [view release];
#else
        fill_oval();
#endif
        [NSGraphicsContext setCurrentContext:previous];
    }
#else
    CGContextSetRGBFillColor(context, 0, 0, 1, 1);
    CGContextFillEllipseInRect(context, (Rect){4, 4, 24, 24});
#endif
    CGContextFlush(context);
    CGContextRelease(context);
#ifdef EXPORT_PNG
    return export_png();
#else
    return write_image(pixels, sizeof(pixels));
#endif
}

#ifdef USE_DISPATCH
extern void *pthread_self(void);
extern void *dispatch_get_global_queue(long priority, unsigned long flags);
extern void dispatch_async_f(void *queue, void *context, void (*function)(void *));
extern void *dispatch_semaphore_create(long initial);
extern long dispatch_semaphore_wait(void *semaphore, unsigned long long deadline);
extern long dispatch_semaphore_signal(void *semaphore);
extern void dispatch_release(void *object);

struct draw_job {
    void *semaphore;
    void *main_thread;
    int result;
};

static void draw_on_worker(void *context) {
    struct draw_job *job = context;
    void *worker = pthread_self();
    job->result = worker && worker != job->main_thread ? draw() : 6;
    dispatch_semaphore_signal(job->semaphore);
}

int main(void) {
    struct draw_job job = {dispatch_semaphore_create(0), pthread_self(), 5};
    void *queue = dispatch_get_global_queue(0, 0);
    if (!job.semaphore || !job.main_thread || !queue) return 7;
    dispatch_async_f(queue, &job, draw_on_worker);
    if (dispatch_semaphore_wait(job.semaphore, ~0ULL)) return 8;
    dispatch_release(job.semaphore);
    return job.result;
}
#else
int main(void) {
    return draw();
}
#endif
