// Minimal declarations for an SDK-free build. All implementations come from
// the guest's libobjc, Foundation and CoreFoundation shared-cache images.
extern int puts(const char *);

@interface NSString
- (const char *)UTF8String;
- (unsigned long)length;
@end

@interface NSData
+ (instancetype)dataWithContentsOfFile:(NSString *)path;
- (unsigned long)length;
@end

@interface NSJSONSerialization
+ (id)JSONObjectWithData:(NSData *)data options:(unsigned long)options error:(id *)error;
@end

@interface NSArray
- (unsigned long)count;
- (NSString *)componentsJoinedByString:(NSString *)separator;
@end

@interface NSProcessInfo
+ (instancetype)processInfo;
- (NSString *)processName;
@end

int main(void) {
    @autoreleasepool {
        NSData *data = [NSData dataWithContentsOfFile:@"/fixture.json"];
        if (![data length]) return 1;
        NSArray *parts = [NSJSONSerialization JSONObjectWithData:data options:0 error:0];
        if ([parts count] != 3) return 2;
        NSString *line = [parts componentsJoinedByString:@" "];
        NSString *name = [[NSProcessInfo processInfo] processName];
        if (![line length] || ![name length]) return 3;
        const char *text = [line UTF8String];
        const char *process = [name UTF8String];
        if (!text || !process || puts(text) < 0 || puts(process) < 0) return 4;
    }
    return 43;
}
