extern long file_open(const char*, unsigned, unsigned);
extern long file_close(int);
extern long file_write(int, const void*, unsigned long);
extern long file_stat(int, void*);
extern long path_rename(const char*, const char*);
extern long path_unlink(const char*);
extern long path_statfs(const char*, void*);
extern long fd_statfs(int, void*);
extern long mount_list(void*, int, int);
extern long path_attrs(const char*, const void*, void*, unsigned long, unsigned long);
extern long fd_attrs(int, const void*, void*, unsigned long, unsigned long);

typedef unsigned int u32;
typedef unsigned long u64;
struct statfs64 {
    u32 block_size; int io_size;
    u64 blocks, free, available, files, files_free;
    int fsid[2]; u32 owner, type, flags, subtype;
    char type_name[16], mount_path[1024], source[1024];
    u32 flags_ext, reserved[7];
};
struct attrlist { unsigned short count, reserved; u32 common, volume, directory, file, fork; };
struct attrref { int offset; u32 length; };
struct timestamp { long seconds, nanos; };
#pragma pack(push, 4)
struct file_attributes {
    u32 length, masks[5], error;
    struct attrref name;
    u32 device; int fsid[2]; u32 type;
    struct timestamp modification;
    u32 owner, mode; u64 id;
    u32 links; u64 size, allocated; u32 io_size; u64 data_size, data_allocated;
};
struct volume_attributes {
    u32 length, masks[5]; struct attrref common_name; u32 device; int fsid[2];
    u32 type; u64 total, free, available, used, minimum, clump; u32 io_size;
    struct attrref mount_path, name; u32 flags; struct attrref source, type_name;
    u32 subtype, owner;
};
struct directory_attributes {
    u32 length, masks[5]; struct attrref name; u32 type; u64 id; u32 links, io_size;
};
#pragma pack(pop)
_Static_assert(sizeof(struct statfs64) == 2168, "Darwin statfs64");
_Static_assert(__builtin_offsetof(struct statfs64, type_name) == 72, "Darwin mount name offset");
_Static_assert(sizeof(struct attrlist) == 24, "Darwin attrlist");
_Static_assert(sizeof(struct file_attributes) == 124, "four-byte attribute packing");
_Static_assert(__builtin_offsetof(struct file_attributes, modification) == 52, "unaligned 64-bit timestamp");
_Static_assert(sizeof(struct volume_attributes) == 144, "Darwin volume field order");
_Static_assert(sizeof(struct directory_attributes) == 52, "Darwin directory field order");

static int equal(const char* a, const char* b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
static u64 word(const unsigned char* p, unsigned size) {
    u64 value = 0;
    for (unsigned i = 0; i < size; ++i) value |= (u64)p[i] << (8 * i);
    return value;
}
static int reference(const unsigned char* buffer, const struct attrref* ref, u32 length, const char* expected) {
    const unsigned char* data = (const unsigned char*)ref + ref->offset;
    if (ref->offset < 0 || data < buffer || data > buffer + length || ref->length > (u64)(buffer + length - data) ||
        ref->length == 0 || data[ref->length - 1] != 0) return 0;
    return equal((const char*)data, expected);
}

int main(int argc, char** argv) {
    if (argc < 2) return 64;
    if (equal(argv[1], "no-root")) {
        struct statfs64 s;
        return mount_list(0, 0, 0) == 0 && path_statfs("/", &s) == -78 && fd_statfs(0, &s) == -22 ? 0 : 100;
    }
    if (argc != 5) return 64;
    const char* path = argv[1];
    const int writable = equal(argv[2], "write"), links = equal(argv[3], "links");
    const int fd = (int)file_open(path, 0, 0), dir = (int)file_open("/work", 0x100000, 0);
    if (fd < 0 || dir < 0) return 101;
    struct statfs64 filesystem, other;
    if (path_statfs(path, &filesystem) != 0 || fd_statfs(fd, &other) != 0 || filesystem.block_size == 0 ||
        filesystem.io_size <= 0 || filesystem.blocks == 0 || filesystem.blocks != other.blocks ||
        filesystem.fsid[0] != other.fsid[0] || filesystem.fsid[1] != other.fsid[1] ||
        !equal(filesystem.type_name, "macosarm") || !equal(filesystem.mount_path, "/") || !equal(filesystem.source, "sysroot") ||
        (filesystem.flags & 1) != (unsigned)!writable) return 102;
    for (unsigned i = 0; i < 7; ++i) if (filesystem.reserved[i] != 0) return 103;
    if (path_statfs("/missing", (void*)1) != -2 || fd_statfs(-1, (void*)1) != -9 || fd_statfs(fd, (void*)1) != -14 ||
        mount_list(0, 0, 2) != 1 || mount_list((void*)1, 2167, 0) != 0 || mount_list(&other, sizeof(other), 1) != 1 ||
        mount_list(&other, -1, 0) != -22) return 104;

    _Alignas(8) unsigned char file_buffer[2048], volume_buffer[2048], dir_buffer[2048], short_buffer[32];
    struct file_attributes* f = (struct file_attributes*)file_buffer;
    struct volume_attributes* v = (struct volume_attributes*)volume_buffer;
    struct directory_attributes* d = (struct directory_attributes*)dir_buffer;
    const struct attrlist file_request = {5, 0xfefe, 0xa202840fU, 0, 0x11, 0x60f, 0};
    const struct attrlist volume_request = {5, 0, 0x80000007U, 0x80f0f0fdU, 0, 0, 0};
    const struct attrlist directory_request = {5, 0, 0x82000009U, 0, 0x11, 0x60f, 0};
    unsigned char stat[144];
    if (file_stat(fd, stat) != 0 || path_attrs(path, &file_request, file_buffer, sizeof(file_buffer), 1UL << 40) != 0 ||
        f->length > sizeof(file_buffer) || f->masks[0] != file_request.common || f->masks[1] != 0 || f->masks[2] != 0 ||
        f->masks[3] != file_request.file || f->masks[4] != 0 || f->error != 0 || f->type != 1 ||
        !reference(file_buffer, &f->name, f->length, argv[4]) || f->id != word(stat + 8, 8) ||
        f->mode != word(stat + 4, 2) || f->owner != word(stat + 16, 4) || f->links != word(stat + 6, 2) ||
        f->size != word(stat + 96, 8) || f->data_size != f->size || f->allocated != word(stat + 104, 8) * 512 ||
        f->data_allocated != f->allocated || f->modification.seconds != (long)word(stat + 48, 8) ||
        f->modification.nanos != (long)word(stat + 56, 8)) return 105;
    const u64 original_id = f->id;
    for (unsigned i = 0; i < sizeof(short_buffer); ++i) short_buffer[i] = 0xa5;
    if (path_attrs(path, &file_request, short_buffer, 4, 0) != 0 || word(short_buffer, 4) != f->length || short_buffer[4] != 0xa5 ||
        fd_attrs(fd, &file_request, short_buffer, 4, 4) != 0 || word(short_buffer, 4) != f->length ||
        fd_attrs(-1, (void*)1, short_buffer, 4, 0) != -9 || path_attrs(path, (void*)1, short_buffer, 4, 0) != -14 ||
        path_attrs(path, &file_request, (void*)1, 3, 0) != -34 || path_attrs(path, &file_request, (void*)1, 4, 0) != -14) return 106;
    struct attrlist invalid = file_request;
    invalid.count = 4;
    if (path_attrs("/missing", &invalid, (void*)1, 0, 0) != -2 || path_attrs(path, &invalid, short_buffer, 32, 0) != -22) return 107;
    invalid.count = 5; invalid.common = 0x00800000;
    if (path_attrs(path, &invalid, file_buffer, sizeof(file_buffer), 0) != -45) return 108;
    invalid.common = 0; invalid.directory = invalid.file = 0;
    if (path_attrs(path, &invalid, short_buffer, 32, 8) != -22) return 109;

    if (path_attrs(path, &volume_request, volume_buffer, sizeof(volume_buffer), 0) != 0 || v->length > sizeof(volume_buffer) ||
        v->masks[0] != volume_request.common || v->masks[1] != (volume_request.volume & 0x7fffffffU) ||
        v->total != filesystem.blocks * filesystem.block_size || v->total != v->free + v->used ||
        v->minimum != filesystem.block_size || v->clump != v->minimum || v->io_size != (u32)filesystem.io_size ||
        v->owner != filesystem.owner || v->flags != filesystem.flags || !reference(volume_buffer, &v->common_name, v->length, "sysroot") ||
        !reference(volume_buffer, &v->mount_path, v->length, "/") || !reference(volume_buffer, &v->name, v->length, "sysroot") ||
        !reference(volume_buffer, &v->source, v->length, "sysroot") || !reference(volume_buffer, &v->type_name, v->length, "macosarm")) return 110;
    if (path_attrs(path, &volume_request, short_buffer, 4, 0) != 0 || word(short_buffer, 4) != 4 ||
        path_attrs(path, &volume_request, short_buffer, 4, 4) != 0 || word(short_buffer, 4) != v->length ||
        fd_attrs(dir, &directory_request, dir_buffer, sizeof(dir_buffer), 0) != 0 || d->type != 2 ||
        d->masks[2] != 0x11 || d->masks[3] != 0 || !reference(dir_buffer, &d->name, d->length, "work")) return 111;
    if (links) {
        if (path_attrs("/work/link", &file_request, file_buffer, sizeof(file_buffer), 0) != 0 || f->id != original_id ||
            path_attrs("/work/link", &file_request, file_buffer, sizeof(file_buffer), 1) != 0 || f->type != 5 ||
            !reference(file_buffer, &f->name, f->length, "link") ||
            path_attrs("/work/link", &file_request, file_buffer, sizeof(file_buffer), 0x800) != -62 ||
            path_attrs("/work/dangling", &file_request, file_buffer, sizeof(file_buffer), 0) != -2 ||
            path_attrs("/work/dangling", &file_request, file_buffer, sizeof(file_buffer), 1) != 0 || f->type != 5) return 112;
    }
    if (writable) {
        if (path_rename(path, "/work/renamed") != 0 || path_unlink("/work/renamed") != 0 || path_unlink("/work/alias") != 0 ||
            fd_statfs(fd, &other) != 0 || other.blocks != filesystem.blocks ||
            fd_attrs(fd, &file_request, file_buffer, sizeof(file_buffer), 0) != 0 || f->links != 0 || f->id != original_id ||
            !reference(file_buffer, &f->name, f->length, "renamed")) return 113;
        const int fresh = (int)file_open("/work/renamed", 0x0a02, 0600);
        _Alignas(8) unsigned char fresh_buffer[2048];
        const struct file_attributes* new_file = (const struct file_attributes*)fresh_buffer;
        if (fresh < 0 || file_write(fresh, "new object", 10) != 10 ||
            fd_attrs(fresh, &file_request, fresh_buffer, sizeof(fresh_buffer), 0) != 0 ||
            new_file->id == original_id || new_file->size != 10 ||
            fd_attrs(fd, &file_request, file_buffer, sizeof(file_buffer), 0) != 0 ||
            f->id != original_id || f->size != word(stat + 96, 8) || f->links != 0 ||
            path_statfs("/work/renamed", &other) != 0 || file_close(fresh) != 0) return 114;
    } else if (fd_attrs(fd, &file_request, file_buffer, sizeof(file_buffer), 0) != 0 || f->id != original_id) return 115;
    if (file_write(1, &filesystem, sizeof(filesystem)) != sizeof(filesystem) || file_write(1, file_buffer, f->length) != f->length ||
        file_write(1, volume_buffer, v->length) != v->length || file_write(1, dir_buffer, d->length) != d->length ||
        file_close(fd) != 0 || fd_attrs(fd, (void*)1, short_buffer, 4, 0) != -9 || file_close(dir) != 0) return 116;
    return 0;
}
