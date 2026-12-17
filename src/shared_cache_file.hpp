#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <span>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace macosarm {

// Cache files can span gigabytes. Read-only views let callers inspect the
// index and bound guest mapping work before copying any mapping contents.
class SharedCacheFile {
public:
    explicit SharedCacheFile(const std::filesystem::path& path) {
#ifdef _WIN32
        const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return;
        }
        LARGE_INTEGER size{};
        if (GetFileSizeEx(file, &size) && size_fits(size.QuadPart)) {
            const HANDLE mapping = CreateFileMappingW(file, nullptr, PAGE_READONLY, 0, 0, nullptr);
            if (mapping != nullptr) {
                const void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
                if (view != nullptr) {
                    bytes_ = {static_cast<const std::byte*>(view), static_cast<std::size_t>(size.QuadPart)};
                }
                CloseHandle(mapping);
            }
        }
        CloseHandle(file);
#else
        const int file = open(path.c_str(), O_RDONLY);
        if (file < 0) {
            return;
        }
        struct stat info {};
        if (fstat(file, &info) == 0 && S_ISREG(info.st_mode) && size_fits(info.st_size)) {
            const auto size = static_cast<std::size_t>(info.st_size);
            void* view = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, file, 0);
            if (view != MAP_FAILED) {
                bytes_ = {static_cast<const std::byte*>(view), size};
            }
        }
        close(file);
#endif
    }

    SharedCacheFile(const SharedCacheFile&) = delete;
    SharedCacheFile& operator=(const SharedCacheFile&) = delete;

    ~SharedCacheFile() {
        if (bytes_.empty()) {
            return;
        }
#ifdef _WIN32
        UnmapViewOfFile(bytes_.data());
#else
        munmap(const_cast<std::byte*>(bytes_.data()), bytes_.size());
#endif
    }

    [[nodiscard]] std::span<const std::byte> bytes() const noexcept { return bytes_; }

private:
    [[nodiscard]] static bool size_fits(std::int64_t size) noexcept {
        return size > 0 && static_cast<std::uint64_t>(size) <= std::numeric_limits<std::size_t>::max();
    }

    std::span<const std::byte> bytes_;
};

} // namespace macosarm
