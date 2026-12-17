extern "C" int puts(const char *);

namespace {
struct CustomError {
    int code;
};

__attribute__((noinline)) void inner_throw(int v) {
    throw CustomError{v};
}

__attribute__((noinline)) void middle_frame(int v) {
    inner_throw(v);
}
} // namespace

extern "C" int main() {
    try {
        middle_frame(43);
    } catch (const CustomError& e) {
        if (e.code != 43) return 1;
        return puts("stock C++ exceptions") < 0 ? 2 : 43;
    }
    return 3;
}
