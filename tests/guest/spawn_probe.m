typedef void *posix_spawn_file_actions_t;
extern int posix_spawn_file_actions_init(posix_spawn_file_actions_t *);
extern int posix_spawn_file_actions_destroy(posix_spawn_file_actions_t *);
extern int posix_spawn_file_actions_adddup2(posix_spawn_file_actions_t *, int, int);
extern int posix_spawn_file_actions_addclose(posix_spawn_file_actions_t *, int);
extern int posix_spawn(int *, const char *, const posix_spawn_file_actions_t *, const void *, char *const[], char *const[]);
extern int waitpid(int, int *, int);
extern int pipe(int[2]);
extern long read(int, void *, unsigned long);
extern long write(int, const void *, unsigned long);
extern int close(int);
extern int fcntl(int, int, ...);
extern int memcmp(const void *, const void *, unsigned long);
extern int puts(const char *);

@interface NSObject
+ (instancetype)new;
@end
@interface NSString : NSObject
- (const char *)UTF8String;
@end
@interface NSArray : NSObject
+ (instancetype)arrayWithObject:(id)obj;
@end
@interface NSData : NSObject
- (const void *)bytes;
- (unsigned long)length;
@end
@interface NSFileHandle : NSObject
- (NSData *)readDataToEndOfFile;
@end
@interface NSPipe : NSObject
+ (instancetype)pipe;
- (NSFileHandle *)fileHandleForReading;
@end
@interface NSTask : NSObject
- (void)setLaunchPath:(NSString *)path;
- (void)setArguments:(NSArray *)args;
- (void)setStandardOutput:(id)output;
- (void)launch;
- (void)waitUntilExit;
- (int)terminationStatus;
@end

int main(void) {
    // 1) Direct posix_spawn("/usr/bin/sort") over stdin/stdout pipes.
    int in_p[2], out_p[2];
    if (pipe(in_p) != 0 || pipe(out_p) != 0) return 1;
    if (write(in_p[1], "pear\napple\nbanana\n", 18) != 18) return 2;
    close(in_p[1]);
    // Both sources must still be available to the ordered dup2 actions.
    if (fcntl(in_p[0], 2 /* F_SETFD */, 1) || fcntl(out_p[1], 2, 1)) return 10;

    posix_spawn_file_actions_t fa = 0;
    if (posix_spawn_file_actions_init(&fa) != 0) return 3;
    posix_spawn_file_actions_adddup2(&fa, in_p[0], 0);
    posix_spawn_file_actions_adddup2(&fa, out_p[1], 1);
    posix_spawn_file_actions_addclose(&fa, in_p[0]);
    posix_spawn_file_actions_addclose(&fa, out_p[0]);
    posix_spawn_file_actions_addclose(&fa, out_p[1]);

    char *argv[] = {"/usr/bin/sort", 0};
    char *envp[] = {0};
    int pid = -1;
    int rc = posix_spawn(&pid, "/usr/bin/sort", &fa, 0, argv, envp);
    posix_spawn_file_actions_destroy(&fa);
    if (fcntl(in_p[0], 1 /* F_GETFD */) != 1 || fcntl(out_p[1], 1) != 1) return 11;
    close(in_p[0]);
    close(out_p[1]);
    if (rc != 0 || pid <= 0) return 4;

    int status = -1;
    if (waitpid(pid, &status, 0) != pid || status != 0) return 5;
    char buf[32] = {0};
    long n = read(out_p[0], buf, sizeof(buf));
    close(out_p[0]);
    if (n != 18 || memcmp(buf, "apple\nbanana\npear\n", 18) != 0) return 6;

    // 2) Foundation NSTask + NSPipe spawning /usr/bin/uname -m!
    @autoreleasepool {
        NSPipe *p = [NSPipe pipe];
        NSTask *t = [NSTask new];
        [t setLaunchPath:@"/usr/bin/uname"];
        [t setArguments:[NSArray arrayWithObject:@"-m"]];
        [t setStandardOutput:p];
        [t launch];
        [t waitUntilExit];
        if ([t terminationStatus] != 0) return 7;
        NSData *d = [[p fileHandleForReading] readDataToEndOfFile];
        if ([d length] != 6 || memcmp([d bytes], "arm64\n", 6) != 0) return 8;
    }

    return puts("stock spawn nstask") < 0 ? 9 : 43;
}
