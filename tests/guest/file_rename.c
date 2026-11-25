extern long file_open(const char*, unsigned, unsigned);
extern long file_write(int, const void*, unsigned long);
extern long file_read(int, void*, unsigned long);
extern long file_pread(int, void*, unsigned long, long);
extern long file_pwrite(int, const void*, unsigned long, long);
extern long file_close(int);
extern long file_dup(int);
extern long file_seek(int, long, int);
extern long file_stat(int, void*);
extern long file_fcntl(int, int, long);
extern long dir_chdir(const char*);
extern long dir_fchdir(int);
extern long dir_stat(const char*, void*);
extern long dir_entries(int, void*, unsigned long, long*);
extern long path_rename(const char*, const char*);
extern long path_unlink(const char*);

static unsigned long word(const unsigned char* p, unsigned n) {
    unsigned long value = 0;
    for (unsigned i = 0; i < n; ++i) value |= (unsigned long)p[i] << (8 * i);
    return value;
}
static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static unsigned long inode(int fd) {
    unsigned char stat[144];
    return file_stat(fd, stat) == 0 ? word(stat + 8, 8) : 0;
}
static unsigned long path_inode(const char* path) {
    unsigned char stat[144];
    return dir_stat(path, stat) == 0 ? word(stat + 8, 8) : 0;
}
static long links(int fd) {
    unsigned char stat[144];
    return file_stat(fd, stat) == 0 ? (long)word(stat + 6, 2) : -1;
}
static int path_is(int fd, const char* expected) {
    char path[1024];
    return file_fcntl(fd, 50, (long)path) == 0 && equal(path, expected);
}
static int data_is(int fd, const char* expected, unsigned long length) {
    char bytes[32];
    if (length >= sizeof(bytes) || file_pread(fd, bytes, length, 0) != (long)length) return 0;
    bytes[length] = 0;
    return equal(bytes, expected);
}
static unsigned long listed_inode(int fd, const char* name) {
    unsigned char entries[1024];
    if (file_seek(fd, 0, 0) != 0) return ~0UL;
    for (;;) {
        long position;
        const long count = dir_entries(fd, entries, sizeof(entries), &position);
        if (count < 0) return ~0UL;
        if (count == 0) return 0;
        for (unsigned long at = 0; at < (unsigned long)count;) {
            if ((unsigned long)count - at < 22) return ~0UL;
            const unsigned long length = word(entries + at + 16, 2);
            const unsigned long size = word(entries + at + 18, 2);
            if (length < 22 + size || length > (unsigned long)count - at || entries[at + 21 + size] != 0) return ~0UL;
            if (equal((const char*)entries + at + 21, name)) return word(entries + at, 8);
            at += length;
        }
    }
}

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 64;
    if (dir_chdir(argv[1]) != 0) return 100;
    if (argc == 3 && argv[2][0] == 'r') {
        if (path_rename("source", "target") != -30 || path_rename("tree", "container/moved") != -30) return 101;
        return file_write(1, "rename ok\n", 10) == 10 ? 0 : 102;
    }
    if (path_rename("", "new") != -2 || path_rename("source", "") != -2 ||
        path_rename("missing", "new") != -2 || path_rename("source", "missing/new") != -2 ||
        path_rename("source/", "new") != -20 || path_rename("source", "new/") != -2) return 103;
    if (path_rename("source", "tree") != -21 || path_rename("tree", "source") != -20 ||
        path_rename("tree", "nonempty") != -66 || path_rename("tree", "tree/sub/child") != -22 ||
        path_rename("tree/.", "new") != -22 || path_rename("/", "/new-root") != -16) return 104;

    const int work = (int)file_open(".", 0x00100000, 0);
    const int source = (int)file_open("source", 2, 0);
    const int copy = (int)file_dup(source);
    const int old_target = (int)file_open("target", 0, 0);
    const unsigned long source_id = inode(source), target_id = inode(old_target);
    if (work < 0 || source < 0 || copy < 0 || old_target < 0 || !source_id || !target_id || source_id == target_id) return 105;
    if (path_rename("source", "source") != 0 || path_inode("source") != source_id || links(source) != 1) return 106;
    if (path_rename("source", "target") != 0 || path_inode("source") != 0 || path_inode("target") != source_id ||
        listed_inode(work, "source") != 0 || listed_inode(work, "target") != source_id) return 107;
    char path[1024];
    if (!path_is(source, "/work/target") || !path_is(copy, "/work/target") || inode(old_target) != target_id ||
        links(old_target) != 0 || file_fcntl(old_target, 50, (long)path) != -2 || !data_is(old_target, "target", 6)) return 108;
    if (file_pwrite(copy, "NEW", 3, 0) != 3 || !data_is(source, "NEWrce", 6) || !data_is(old_target, "target", 6)) return 109;
    const int fresh = (int)file_open("source", 0x0a02, 0600);
    if (fresh < 0 || file_write(fresh, "fresh", 5) != 5 || inode(fresh) == source_id || file_close(fresh) != 0) return 110;
    if (file_close(source) != 0 || file_close(copy) != 0 || file_close(old_target) != 0) return 111;

    const int tree = (int)file_open("tree", 0x00100000, 0);
    const int child = (int)file_open("tree/sub", 0x00100000, 0);
    const int nested = (int)file_open("tree/sub/item", 0, 0);
    const int nested_copy = (int)file_dup(nested);
    const int removable = (int)file_open("tree/sub/remove", 0, 0);
    const unsigned long tree_id = inode(tree), child_id = inode(child), nested_id = inode(nested);
    char letter;
    if (!tree_id || !child_id || !nested_id || nested_copy < 0 || removable < 0 ||
        file_read(nested, &letter, 1) != 1 || letter != 'n' || dir_chdir("tree/sub") != 0) return 112;
    if (path_rename("/work/tree", "/work/container/moved") != 0 || path_inode(".") != child_id ||
        path_inode("item") != nested_id || !path_is(tree, "/work/container/moved") ||
        !path_is(child, "/work/container/moved/sub") || !path_is(nested, "/work/container/moved/sub/item")) return 113;
    if (dir_chdir("..") != 0 || path_inode(".") != tree_id || dir_fchdir(child) != 0 ||
        path_inode(".") != child_id || !data_is(nested, "nested", 6) || dir_fchdir(work) != 0) return 114;
    if (file_seek(nested, 0, 1) != 1 || file_read(nested_copy, &letter, 1) != 1 || letter != 'e') return 127;
    const int container = (int)file_open("container", 0x00100000, 0);
    if (container < 0 || listed_inode(work, "tree") != 0 || listed_inode(container, "moved") != tree_id) return 115;
    const int new_leaf = (int)file_open("container/moved/sub/replacement", 0x0a02, 0600);
    if (new_leaf < 0 || file_write(new_leaf, "newleaf", 7) != 7 ||
        path_rename("container/moved/sub/replacement", "container/moved/sub/item") != 0 ||
        path_inode("container/moved/sub/item") != inode(new_leaf) || links(nested) != 0 ||
        !data_is(nested, "nested", 6) || file_seek(nested_copy, 0, 1) != 2 ||
        file_fcntl(nested, 50, (long)path) != -2) return 128;
    if (path_unlink("container/moved/sub/remove") != 0 || links(removable) != 0 ||
        !data_is(removable, "orphan", 6)) return 129;
    if (file_close(tree) != 0 || file_close(child) != 0 || file_close(nested) != 0 ||
        file_close(nested_copy) != 0 || file_close(removable) != 0 || file_close(new_leaf) != 0 ||
        file_close(container) != 0) return 116;

    const unsigned long empty_source_id = path_inode("empty-source");
    const int replaced_dir = (int)file_open("empty-target", 0x00100000, 0);
    const unsigned long replaced_id = inode(replaced_dir);
    if (!empty_source_id || !replaced_id || dir_chdir("empty-target") != 0) return 117;
    if (path_rename("/work/empty-source", "/work/empty-target") != 0) return 118;
    if (path_inode(".") != 0 || links(replaced_dir) != 0 || inode(replaced_dir) != replaced_id ||
        file_fcntl(replaced_dir, 50, (long)path) != -2 || dir_fchdir(replaced_dir) != -2 || dir_fchdir(work) != 0 ||
        path_inode("empty-target") != empty_source_id || file_close(replaced_dir) != 0) return 119;

    const int cased = (int)file_open("Case", 0, 0);
    const unsigned long case_id = inode(cased);
    if (!case_id || path_rename("Case", "case") != 0 || !path_is(cased, "/work/case") ||
        path_inode("case") != case_id || file_close(cased) != 0) return 120;
    const int hard = (int)file_open("hard-a", 0, 0);
    if (hard < 0 || path_rename("hard-a", "hard-b") != 0 || !path_inode("hard-a") || !path_inode("hard-b") ||
        !path_is(hard, "/work/hard-a") || !data_is(hard, "hard", 4) || file_close(hard) != 0) return 121;

    if (argc == 3 && argv[2][0] == 'l') {
        const int through_link = (int)file_open("link-source", 0, 0);
        if (through_link < 0 || path_rename("source", "outside/new") != -13 ||
            path_rename("outside/keep", "escaped") != -13) return 122;
        if (path_rename("link-source", "link-target") != 0 || path_rename("dangling", "moved-link") != 0 ||
            path_rename("outside", "outside-moved") != 0 || path_rename("source", "replace-link") != 0) return 123;
        if (!path_is(through_link, "/work/symlink-target") || links(through_link) != 1 ||
            !data_is(through_link, "linked", 6) || file_close(through_link) != 0) return 124;
    }
    if (file_close(work) != 0) return 125;
    return file_write(1, "rename ok\n", 10) == 10 ? 0 : 126;
}
