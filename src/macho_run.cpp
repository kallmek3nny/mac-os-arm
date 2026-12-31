#include "macosarm/darwin_io.hpp"
#include "macosarm/dynarmic_backend.hpp"
#include "macosarm/guest_threads.hpp"
#include "macosarm/darwin_iokit.hpp"
#include "macosarm/host_audio.hpp"
#include "macosarm/host_cfprefsd.hpp"
#include "macosarm/host_configd.hpp"
#include "macosarm/host_diskarbitration.hpp"
#include "macosarm/host_display.hpp"
#include "macosarm/host_distnoted.hpp"
#include "macosarm/host_dns.hpp"
#include "macosarm/host_file_meta.hpp"
#include "macosarm/host_fonts.hpp"
#include "macosarm/host_fsevents.hpp"
#include "macosarm/host_keychain.hpp"
#include "macosarm/host_logd.hpp"
#include "macosarm/host_midi.hpp"
#include "macosarm/host_notifyd.hpp"
#include "macosarm/host_opendirectoryd.hpp"
#include "macosarm/host_powerd.hpp"
#include "macosarm/mach_bootstrap.hpp"
#include "macosarm/macho_container.hpp"
#include "macosarm/posix_shm.hpp"
#include "macosarm/sysv_ipc.hpp"
#include "macosarm/session.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <system_error>
#include <utility>
#include <vector>

// Host services: getentropy(2) reads only the host operating system's CSPRNG,
// fstat64(2) asks the host only for a standard stream's file type, ioctl(2)
// asks only whether a standard stream is a terminal and its size, lseek(2)
// asks only for a redirected standard stream's offset and file size, and
// pread(2) and pwrite(2) reach only the regular file behind a redirected
// standard stream.
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#include <bcrypt.h>
#include <fcntl.h>
#include <io.h>
#include <direct.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/time.h>
#include <sys/statvfs.h>
#include <time.h>
#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif
#endif

#include "shared_cache_file.hpp"

namespace {

// XNU bsd/sys/errno.h values reported to the guest, never host errno values.
constexpr std::uint32_t kGuestErrnoEio = 5;
constexpr std::uint32_t kGuestErrnoEnxio = 6;
constexpr std::uint32_t kGuestErrnoEbadf = 9;
constexpr std::uint32_t kGuestErrnoEmfile = 24;
constexpr std::uint32_t kGuestErrnoEnotty = 25;
constexpr std::uint32_t kGuestErrnoEspipe = 29;
constexpr std::uint32_t kGuestErrnoEnotsup = 45;
constexpr std::uint32_t kGuestErrnoEnosys = 78;

// st_blksize reported for every guest standard descriptor. Darwin libc sizes
// stdio buffers from it, so it must be positive; it describes no host file.
constexpr std::int32_t kGuestBlockSize = 4096;

// The Darwin S_IF* file type of host standard stream fd (0, 1 or 2), or 0
// when the host cannot classify it. Only the type comes from the host: a
// terminal is a character device, a pipe a FIFO and a redirected file a
// regular file, which is what Darwin libc checks to choose stdio buffering.
std::uint16_t host_stream_type(std::int32_t fd) noexcept {
    if (fd < 0 || fd > 2) {
        return 0;
    }
#if defined(_WIN32)
    constexpr DWORD kStandardHandles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    const HANDLE handle = ::GetStdHandle(kStandardHandles[static_cast<std::size_t>(fd)]);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        return 0;
    }
    switch (::GetFileType(handle)) {
    case FILE_TYPE_CHAR:
        return macosarm::kDarwinModeCharDevice;
    case FILE_TYPE_PIPE:
        return macosarm::kDarwinModeFifo;
    case FILE_TYPE_DISK:
        return macosarm::kDarwinModeRegular;
    default:
        return 0;
    }
#else
    struct stat host_status {};
    if (::fstat(fd, &host_status) != 0) {
        return 0;
    }
    const auto mode = host_status.st_mode;
    if (S_ISCHR(mode)) {
        return macosarm::kDarwinModeCharDevice;
    }
    if (S_ISFIFO(mode)) {
        return macosarm::kDarwinModeFifo;
    }
    if (S_ISREG(mode)) {
        return macosarm::kDarwinModeRegular;
    }
    if (S_ISDIR(mode)) {
        return macosarm::kDarwinModeDirectory;
    }
    if (S_ISBLK(mode)) {
        return macosarm::kDarwinModeBlockDevice;
    }
    if (S_ISSOCK(mode)) {
        return macosarm::kDarwinModeSocket;
    }
    return 0;
#endif
}

// What the host reveals about standard stream fd (0, 1 or 2) for ioctl(2):
// only whether it is an interactive terminal and that terminal's window size.
// No host terminal settings reach the guest. A dimension the host cannot
// report stays zero, as XNU reports for a never-sized terminal.
struct HostStreamTerminal {
    bool is_terminal{};
    std::uint16_t rows{};
    std::uint16_t columns{};
    std::uint16_t x_pixels{};
    std::uint16_t y_pixels{};
};

HostStreamTerminal host_stream_terminal(std::int32_t fd) noexcept {
    HostStreamTerminal terminal{};
    if (fd < 0 || fd > 2) {
        return terminal;
    }
#if defined(_WIN32)
    constexpr DWORD kStandardHandles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    const HANDLE handle = ::GetStdHandle(kStandardHandles[static_cast<std::size_t>(fd)]);
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        return terminal;
    }
    // NUL is also a character device, so only a handle with a console mode
    // counts as a terminal. A console input handle has no screen buffer, so
    // stdin reports an unknown size.
    DWORD mode = 0;
    if (::GetFileType(handle) != FILE_TYPE_CHAR || ::GetConsoleMode(handle, &mode) == 0) {
        return terminal;
    }
    terminal.is_terminal = true;
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (::GetConsoleScreenBufferInfo(handle, &info) != 0) {
        const int columns = static_cast<int>(info.srWindow.Right) - info.srWindow.Left + 1;
        const int rows = static_cast<int>(info.srWindow.Bottom) - info.srWindow.Top + 1;
        if (columns > 0 && rows > 0 && columns <= 0xffff && rows <= 0xffff) {
            terminal.columns = static_cast<std::uint16_t>(columns);
            terminal.rows = static_cast<std::uint16_t>(rows);
        }
    }
#else
    if (::isatty(fd) != 1) {
        return terminal;
    }
    terminal.is_terminal = true;
    struct winsize window {};
    if (::ioctl(fd, TIOCGWINSZ, &window) == 0) {
        terminal.rows = static_cast<std::uint16_t>(window.ws_row);
        terminal.columns = static_cast<std::uint16_t>(window.ws_col);
        terminal.x_pixels = static_cast<std::uint16_t>(window.ws_xpixel);
        terminal.y_pixels = static_cast<std::uint16_t>(window.ws_ypixel);
    }
#endif
    return terminal;
}

// The host C stream behind standard descriptor fd (0, 1 or 2), or nullptr.
std::FILE* host_stream(std::int32_t fd) noexcept {
    switch (fd) {
    case 0:
        return stdin;
    case 1:
        return stdout;
    case 2:
        return stderr;
    default:
        return nullptr;
    }
}

// What the host reveals about standard stream fd (0, 1 or 2) for lseek(2):
// only the logical offset of its host C stream and the size of the regular
// file behind it. The C stream's offset already excludes bytes stdio has
// buffered but not yet handed to the guest, so a seek after a short read
// starts exactly where the guest stopped reading. Both helpers report -1
// when the host cannot report the value, never a guessed one.
std::int64_t host_stream_offset(std::int32_t fd) noexcept {
    std::FILE* const stream = host_stream(fd);
    if (stream == nullptr) {
        return -1;
    }
#if defined(_WIN32)
    return static_cast<std::int64_t>(::_ftelli64(stream));
#else
    return static_cast<std::int64_t>(::ftello(stream));
#endif
}

std::int64_t host_stream_size(std::int32_t fd) noexcept {
    if (fd < 0 || fd > 2) {
        return -1;
    }
#if defined(_WIN32)
    constexpr DWORD kStandardHandles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    const HANDLE handle = ::GetStdHandle(kStandardHandles[static_cast<std::size_t>(fd)]);
    LARGE_INTEGER size{};
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE || ::GetFileSizeEx(handle, &size) == 0) {
        return -1;
    }
    return static_cast<std::int64_t>(size.QuadPart);
#else
    struct stat host_status {};
    if (::fstat(fd, &host_status) != 0 || !S_ISREG(host_status.st_mode)) {
        return -1;
    }
    return static_cast<std::int64_t>(host_status.st_size);
#endif
}

// Move host stream fd to byte offset from the start of its file, reporting
// whether the host accepted the new position. Only offsets the dispatcher
// has already validated reach here, so a negative one is refused outright.
bool seek_host_stream(std::int32_t fd, std::int64_t offset) noexcept {
    std::FILE* const stream = host_stream(fd);
    if (stream == nullptr || offset < 0) {
        return false;
    }
#if defined(_WIN32)
    return ::_fseeki64(stream, offset, SEEK_SET) == 0;
#else
    return ::fseeko(stream, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
}

#if defined(_WIN32)
// A positioned ReadFile or WriteFile on a synchronous handle starts at the
// OVERLAPPED offset but leaves the file pointer after the transfer, so the
// helpers below save the pointer first and restore it afterwards.
OVERLAPPED overlapped_at(std::int64_t offset) noexcept {
    OVERLAPPED at{};
    const auto position = static_cast<std::uint64_t>(offset);
    at.Offset = static_cast<DWORD>(position & 0xffffffffULL);
    at.OffsetHigh = static_cast<DWORD>(position >> 32U);
    return at;
}

DWORD clamp_transfer(std::size_t size) noexcept {
    return size < MAXDWORD ? static_cast<DWORD>(size) : MAXDWORD;
}
#endif

// pread(2) and pwrite(2) for standard stream fd. Each moves at most
// bytes.size() bytes at offset without moving the host descriptor's file
// offset, so the host C stream, and any stdin bytes stdio has buffered,
// resume exactly where the guest's read(2), write(2) and lseek(2) left
// them. Each reports the bytes transferred, or -1 when the host refused the
// transfer or could not restore its file pointer, never a guessed count.
// Only offsets the dispatcher has already validated reach here, so a
// negative one is refused outright.
std::int64_t read_host_stream_at(
    std::int32_t fd, std::span<std::byte> bytes, std::int64_t offset) noexcept {
    if (fd != 0 || offset < 0) {
        return -1;
    }
#if defined(_WIN32)
    const HANDLE handle = ::GetStdHandle(STD_INPUT_HANDLE);
    LARGE_INTEGER saved{};
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        ::SetFilePointerEx(handle, LARGE_INTEGER{}, &saved, FILE_CURRENT) == 0) {
        return -1;
    }
    OVERLAPPED at = overlapped_at(offset);
    DWORD received = 0;
    const bool succeeded =
        ::ReadFile(handle, bytes.data(), clamp_transfer(bytes.size()), &received, &at) != 0;
    // A read at or past end-of-file reports ERROR_HANDLE_EOF, which pread(2)
    // sees as end-of-file rather than an error.
    const bool at_end = !succeeded && ::GetLastError() == ERROR_HANDLE_EOF;
    const bool restored = ::SetFilePointerEx(handle, saved, nullptr, FILE_BEGIN) != 0;
    if ((!succeeded && !at_end) || !restored) {
        return -1;
    }
    return at_end ? 0 : static_cast<std::int64_t>(received);
#else
    const ssize_t received =
        ::pread(fd, bytes.data(), bytes.size(), static_cast<off_t>(offset));
    return received < 0 ? -1 : static_cast<std::int64_t>(received);
#endif
}

std::int64_t write_host_stream_at(
    std::int32_t fd, std::span<const std::byte> bytes, std::int64_t offset) noexcept {
    if ((fd != 1 && fd != 2) || offset < 0) {
        return -1;
    }
    // Flush first so anything the host C stream still holds reaches the
    // file ahead of this write, in the order the guest issued them.
    if (std::fflush(host_stream(fd)) != 0) {
        return -1;
    }
#if defined(_WIN32)
    const HANDLE handle = ::GetStdHandle(fd == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE);
    LARGE_INTEGER saved{};
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE ||
        ::SetFilePointerEx(handle, LARGE_INTEGER{}, &saved, FILE_CURRENT) == 0) {
        return -1;
    }
    OVERLAPPED at = overlapped_at(offset);
    DWORD written = 0;
    const bool succeeded =
        ::WriteFile(handle, bytes.data(), clamp_transfer(bytes.size()), &written, &at) != 0;
    const bool restored = ::SetFilePointerEx(handle, saved, nullptr, FILE_BEGIN) != 0;
    if (!succeeded || !restored) {
        return -1;
    }
    return static_cast<std::int64_t>(written);
#else
#if !defined(__APPLE__)
    // XNU's vn_write ignores O_APPEND for pwrite(2), but Linux appends to an
    // O_APPEND descriptor whatever the offset. Refuse rather than write
    // somewhere the guest did not ask.
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || (flags & O_APPEND) != 0) {
        return -1;
    }
#endif
    const ssize_t written =
        ::pwrite(fd, bytes.data(), bytes.size(), static_cast<off_t>(offset));
    return written < 0 ? -1 : static_cast<std::int64_t>(written);
#endif
}

// Move the file behind standard stream fd (0, 1 or 2) to stable storage for
// fsync(2), fsync_nocancel and fdatasync(2), reporting whether the host
// managed it. stdout and stderr flush their host C stream first, though
// write(2) already flushes after every guest write, so nothing the guest
// wrote can stay behind in stdio. stdin is never written through, and
// fflush on an input stream is undefined, so it goes straight to the host.
// data_only asks for fdatasync(2)'s data-only flush where the host has one;
// elsewhere the full flush, which covers it, runs instead.
bool sync_host_stream(std::int32_t fd, bool data_only) noexcept {
    if (fd < 0 || fd > 2) {
        return false;
    }
    if (fd != 0 && std::fflush(host_stream(fd)) != 0) {
        return false;
    }
#if defined(_WIN32)
    static_cast<void>(data_only);
    constexpr DWORD kStandardHandles[] = {STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE};
    const HANDLE handle = ::GetStdHandle(kStandardHandles[static_cast<std::size_t>(fd)]);
    // FlushFileBuffers needs write access, so a stdin handle opened only for
    // reading fails here rather than reporting a flush that never happened.
    return handle != nullptr && handle != INVALID_HANDLE_VALUE && ::FlushFileBuffers(handle) != 0;
#elif defined(__APPLE__)
    // The macOS SDK declares no fdatasync, so the full fsync, which covers
    // it, runs for both.
    static_cast<void>(data_only);
    return ::fsync(fd) == 0;
#else
    return (data_only ? ::fdatasync(fd) : ::fsync(fd)) == 0;
#endif
}

std::optional<std::string> guest_image_path(std::string_view path);

std::uint32_t guest_file_error(const std::error_code& error) {
    if (error == std::errc::no_such_file_or_directory) return macosarm::kDarwinErrnoEnoent;
    if (error == std::errc::not_a_directory) return macosarm::kDarwinErrnoEnotdir;
    if (error == std::errc::permission_denied) return macosarm::kDarwinErrnoEacces;
    if (error == std::errc::invalid_argument) return macosarm::kDarwinErrnoEinval;
    if (error == std::errc::file_exists) return 17; // Darwin EEXIST
    if (error == std::errc::too_many_links) return 31; // Darwin EMLINK
    if (error == std::errc::operation_not_permitted) return macosarm::kDarwinErrnoEperm;
    if (error == std::errc::illegal_byte_sequence) return 92; // Darwin EILSEQ
    if (error == std::errc::directory_not_empty) return 66; // Darwin ENOTEMPTY
    if (error == std::errc::device_or_resource_busy) return 16; // Darwin EBUSY
    if (error == std::errc::read_only_file_system) return macosarm::kDarwinErrnoErofs;
    if (error == std::errc::no_space_on_device) return 28; // Darwin ENOSPC
    if (error == std::errc::file_too_large) return 27; // Darwin EFBIG
    if (error == std::errc::cross_device_link) return 18; // Darwin EXDEV
    if (error == std::errc::filename_too_long) return macosarm::kDarwinErrnoEnametoolong;
    if (error == std::errc::too_many_files_open) return macosarm::kDarwinErrnoEmfile;
    if (error == std::errc::too_many_symbolic_link_levels) return 62; // Darwin ELOOP
    return macosarm::kDarwinErrnoEio;
}

std::filesystem::path host_canonical_path(
    const std::filesystem::path& path, std::error_code& error, bool follow_leaf = true) {
#if defined(_WIN32)
    // Some MinGW standard libraries do not resolve Windows symlinks in
    // filesystem::canonical. Ask the OS for the followed object's path.
    const HANDLE opened = ::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | (follow_leaf ? 0U : FILE_FLAG_OPEN_REPARSE_POINT), nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
        return {};
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    constexpr DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    const DWORD size = ::GetFinalPathNameByHandleW(handle.get(), nullptr, 0, flags);
    if (size == 0) {
        error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
        return {};
    }
    if (size > 32768) {
        error = std::make_error_code(std::errc::filename_too_long);
        return {};
    }
    std::wstring resolved(size, L'\0');
    const DWORD length = ::GetFinalPathNameByHandleW(handle.get(), resolved.data(), size, flags);
    if (length == 0 || length >= size) {
        error = std::error_code(static_cast<int>(length == 0 ? ::GetLastError() : ERROR_INSUFFICIENT_BUFFER),
                                std::system_category());
        return {};
    }
    resolved.resize(length);
    // Keep ordinary DOS/UNC spelling consistent with filesystem::path.
    if (resolved.starts_with(L"\\\\?\\UNC\\")) resolved = L"\\\\" + resolved.substr(8);
    else if (resolved.starts_with(L"\\\\?\\")) resolved.erase(0, 4);
    error.clear();
    return std::filesystem::path{resolved};
#else
    if (!follow_leaf) {
        const auto parent = std::filesystem::canonical(path.parent_path(), error);
        return error ? std::filesystem::path{} : parent / path.filename();
    }
    return std::filesystem::canonical(path, error);
#endif
}

std::filesystem::file_status host_symlink_status(const std::filesystem::path& path, std::error_code& error) {
#if defined(_WIN32)
    // MinGW can also report a directory symlink as an ordinary directory.
    // Name-surrogate reparse points include symlinks and directory junctions.
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
        return std::filesystem::file_status{std::filesystem::file_type::none};
    }
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        WIN32_FIND_DATAW data{};
        const HANDLE found = ::FindFirstFileW(path.c_str(), &data);
        if (found == INVALID_HANDLE_VALUE) {
            error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
            return std::filesystem::file_status{std::filesystem::file_type::none};
        }
        ::FindClose(found);
        if (IsReparseTagNameSurrogate(data.dwReserved0)) {
            error.clear();
            return std::filesystem::file_status{std::filesystem::file_type::symlink};
        }
    }
#endif
    return std::filesystem::symlink_status(path, error);
}

struct NativeLinkResult {
    std::filesystem::path target;
    std::uint32_t error{};
};

NativeLinkResult read_host_link(const std::filesystem::path& path) {
#if defined(_WIN32)
    const HANDLE opened = ::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        return {{}, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    std::array<std::byte, 16 * 1024> data{}; // MAXIMUM_REPARSE_DATA_BUFFER_SIZE
    DWORD returned{};
    if (::DeviceIoControl(handle.get(), FSCTL_GET_REPARSE_POINT, nullptr, 0, data.data(),
                          static_cast<DWORD>(data.size()), &returned, nullptr) == 0) {
        return {{}, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    const auto word = [&](std::size_t at) {
        return static_cast<std::uint16_t>(std::to_integer<unsigned>(data[at]) |
                                         (std::to_integer<unsigned>(data[at + 1]) << 8));
    };
    const auto dword = [&](std::size_t at) {
        return static_cast<std::uint32_t>(word(at)) | (static_cast<std::uint32_t>(word(at + 2)) << 16);
    };
    if (returned < 8 || returned > data.size()) return {{}, macosarm::kDarwinErrnoEio};
    const std::size_t available = 8U + word(4);
    if (available > returned) return {{}, macosarm::kDarwinErrnoEio};
    const auto tag = dword(0);
    const std::size_t start = tag == IO_REPARSE_TAG_SYMLINK ? 20U : tag == IO_REPARSE_TAG_MOUNT_POINT ? 16U : 0U;
    if (start == 0) return {{}, macosarm::kDarwinErrnoEnotsup};
    if (available < start) return {{}, macosarm::kDarwinErrnoEio};
    const auto offset = word(8), length = word(10); // SubstituteName, not the optional display name.
    if ((offset & 1U) != 0 || (length & 1U) != 0 || start + offset + length > available) {
        return {{}, macosarm::kDarwinErrnoEio};
    }
    const bool relative = tag == IO_REPARSE_TAG_SYMLINK && (dword(16) & 1U) != 0;
    std::wstring target;
    target.reserve(length / 2);
    for (std::size_t at = start + offset; at < start + offset + length; at += 2) {
        const auto value = word(at);
        if (value == 0) return {{}, macosarm::kDarwinErrnoEio};
        target.push_back(static_cast<wchar_t>(value));
    }
    if (!relative) {
        if (target.starts_with(L"\\??\\UNC\\")) target = L"\\\\" + target.substr(8);
        else if (target.starts_with(L"\\??\\")) target.erase(0, 4);
    }
    std::filesystem::path result{target};
    if (relative == result.is_absolute()) return {{}, macosarm::kDarwinErrnoEnotsup};
    return {std::move(result), 0};
#else
    std::error_code error;
    auto target = std::filesystem::read_symlink(path, error);
    return {std::move(target), error ? guest_file_error(error) : 0U};
#endif
}

std::string link_text(const std::filesystem::path& path) {
    const auto bytes = path.u8string();
    std::string result{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
#if defined(_WIN32)
    std::replace(result.begin(), result.end(), '\\', '/');
#endif
    return result;
}

#if defined(_WIN32)
bool same_windows_file_id(const FILE_ID_INFO& left, const FILE_ID_INFO& right) {
    return left.VolumeSerialNumber == right.VolumeSerialNumber &&
           std::equal(std::begin(left.FileId.Identifier), std::end(left.FileId.Identifier),
                      std::begin(right.FileId.Identifier));
}

HANDLE open_identity_handle(HANDLE named, DWORD access) {
    FILE_ID_INFO expected{};
    if (::GetFileInformationByHandleEx(named, FileIdInfo, &expected, sizeof(expected)) == 0) return INVALID_HANDLE_VALUE;
    FILE_ID_DESCRIPTOR id{};
    id.dwSize = sizeof(id);
    id.Type = ExtendedFileIdType;
    id.ExtendedFileId = expected.FileId;
    constexpr DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE independent = ::OpenFileById(named, &id, access, share, nullptr, 0);
    if (independent == INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION legacy{};
        if (::GetFileInformationByHandle(named, &legacy) == 0) return INVALID_HANDLE_VALUE;
        id.Type = FileIdType;
        id.FileId.LowPart = legacy.nFileIndexLow;
        id.FileId.HighPart = static_cast<LONG>(legacy.nFileIndexHigh);
        independent = ::OpenFileById(named, &id, access, share, nullptr, 0);
    }
    if (independent == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    FILE_ID_INFO actual{};
    if (::GetFileInformationByHandleEx(independent, FileIdInfo, &actual, sizeof(actual)) == 0) {
        const DWORD error = ::GetLastError();
        ::CloseHandle(independent);
        ::SetLastError(error);
        return INVALID_HANDLE_VALUE;
    }
    if (!same_windows_file_id(expected, actual)) {
        ::CloseHandle(independent);
        ::SetLastError(ERROR_INVALID_DATA);
        return INVALID_HANDLE_VALUE;
    }
    // A named descendant open prevents NTFS from renaming its parent even
    // with FILE_SHARE_DELETE. A by-ID open retains the object, not that link.
    return independent;
}
#endif

bool host_same_file(const std::filesystem::path& left, const std::filesystem::path& right, std::error_code& error) {
#if defined(_WIN32)
    const auto close = [](void* handle) { if (handle != INVALID_HANDLE_VALUE) ::CloseHandle(handle); };
    const auto open = [](const std::filesystem::path& path) {
        return ::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    };
    const std::unique_ptr<void, decltype(close)> first(open(left), close);
    if (first.get() == INVALID_HANDLE_VALUE) {
        error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
        return false;
    }
    const std::unique_ptr<void, decltype(close)> second(open(right), close);
    if (second.get() == INVALID_HANDLE_VALUE) {
        error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
        return false;
    }
    FILE_ID_INFO a{}, b{};
    if (::GetFileInformationByHandleEx(first.get(), FileIdInfo, &a, sizeof(a)) == 0 ||
        ::GetFileInformationByHandleEx(second.get(), FileIdInfo, &b, sizeof(b)) == 0) {
        error = std::error_code(static_cast<int>(::GetLastError()), std::system_category());
        return false;
    }
    error.clear();
    return same_windows_file_id(a, b);
#else
    return std::filesystem::equivalent(left, right, error);
#endif
}

std::uint32_t rename_host_path(const std::filesystem::path& from, const std::filesystem::path& to) {
#if defined(_WIN32)
    const HANDLE opened = ::CreateFileW(from.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        return guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()));
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    const auto& name = to.native();
    if (name.size() > 32767) return macosarm::kDarwinErrnoEnametoolong;
    const auto name_bytes = std::as_bytes(std::span{name.data(), name.size()});
    FILE_RENAME_INFO info{};
    // FILE_RENAME_IGNORE_READONLY_ATTRIBUTE is documented by Microsoft but
    // is absent from some user-mode SDK headers.
    constexpr DWORD ignore_readonly_attribute = 0x00000040;
    info.Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS | ignore_readonly_attribute;
    info.FileNameLength = static_cast<DWORD>(name_bytes.size());
    std::vector<std::byte> buffer(sizeof(info) + name_bytes.size());
    const auto header = std::as_bytes(std::span{&info, std::size_t{1}});
    std::copy(header.begin(), header.end(), buffer.begin());
    std::copy(name_bytes.begin(), name_bytes.end(), std::span{buffer}.subspan(offsetof(FILE_RENAME_INFO, FileName)).begin());
    if (::SetFileInformationByHandle(handle.get(), FileRenameInfoEx, buffer.data(), static_cast<DWORD>(buffer.size())) == 0) {
        const DWORD failure = ::GetLastError();
        if (failure == ERROR_INVALID_PARAMETER || failure == ERROR_NOT_SUPPORTED || failure == ERROR_INVALID_FUNCTION) {
            return macosarm::kDarwinErrnoEnotsup;
        }
        return guest_file_error(std::error_code(static_cast<int>(failure), std::system_category()));
    }
    return 0;
#else
    return ::rename(from.c_str(), to.c_str()) == 0 ? 0U
        : guest_file_error(std::error_code(errno, std::generic_category()));
#endif
}

struct NativeFileTimes {
    macosarm::DarwinTimespec access{}, modification{}, change{}, birth{};

    void copy_to(macosarm::HostFileStatus& status) const {
        status.access_time = access;
        status.modification_time = modification;
        status.change_time = change;
        status.birth_time = birth;
    }
};

struct NativeTimesResult {
    NativeFileTimes times{};
    std::uint32_t error{};
};

std::uint32_t file_time_error(const std::error_code& error, const macosarm::HostFileTimeUpdate& update) {
    const auto code = guest_file_error(error);
    // XNU setutimes converts authorization EACCES to EPERM for explicit times.
    return code == macosarm::kDarwinErrnoEacces && !update.use_current_time ? macosarm::kDarwinErrnoEperm : code;
}

#if defined(_WIN32)
macosarm::DarwinTimespec windows_time(LONGLONG ticks) {
    constexpr std::int64_t per_second = 10000000, epoch = 11644473600LL;
    auto seconds = ticks / per_second;
    auto remainder = ticks % per_second;
    if (remainder < 0) { --seconds; remainder += per_second; }
    return {seconds - epoch, remainder * 100};
}

NativeTimesResult native_times_handle(HANDLE handle) {
    FILE_BASIC_INFO basic{};
    if (::GetFileInformationByHandleEx(handle, FileBasicInfo, &basic, sizeof(basic)) == 0) {
        return {{}, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    return {{windows_time(basic.LastAccessTime.QuadPart), windows_time(basic.LastWriteTime.QuadPart),
             windows_time(basic.ChangeTime.QuadPart), windows_time(basic.CreationTime.QuadPart)}, 0};
}

bool make_windows_time(const macosarm::DarwinTimespec& time, FILETIME& result) {
    constexpr std::int64_t per_second = 10000000, epoch = 11644473600LL;
    if (time.nanoseconds < 0 || time.nanoseconds >= 1000000000 || time.seconds < -epoch ||
        time.seconds > std::numeric_limits<std::int64_t>::max() / per_second - epoch) return false;
    const auto seconds = time.seconds + epoch;
    if (seconds > (std::numeric_limits<std::int64_t>::max() - time.nanoseconds / 100) / per_second) return false;
    const auto ticks = static_cast<std::uint64_t>(seconds * per_second + time.nanoseconds / 100);
    // Zero means "leave unchanged" to SetFileTime, not the 1601 epoch.
    if (ticks == 0) return false;
    result.dwLowDateTime = static_cast<DWORD>(ticks);
    result.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    return true;
}

std::uint32_t set_native_times_handle(HANDLE handle, const macosarm::HostFileTimeUpdate& update) {
    FILETIME access{}, modification{};
    if (update.use_current_time) {
        ::GetSystemTimeAsFileTime(&access);
        modification = access;
    } else if (!make_windows_time(update.access_time, access) || !make_windows_time(update.modification_time, modification)) {
        return macosarm::kDarwinErrnoEinval;
    }
    return ::SetFileTime(handle, nullptr, &access, &modification) != 0 ? 0U
        : file_time_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()), update);
}
#else
NativeFileTimes native_times_stat(const struct stat& status) {
#if defined(__APPLE__)
    return {{status.st_atimespec.tv_sec, status.st_atimespec.tv_nsec},
            {status.st_mtimespec.tv_sec, status.st_mtimespec.tv_nsec},
            {status.st_ctimespec.tv_sec, status.st_ctimespec.tv_nsec},
            {status.st_birthtimespec.tv_sec, status.st_birthtimespec.tv_nsec}};
#else
    // Portable stat has no birth-time field; do not substitute ctime for it.
    return {{status.st_atim.tv_sec, status.st_atim.tv_nsec},
            {status.st_mtim.tv_sec, status.st_mtim.tv_nsec},
            {status.st_ctim.tv_sec, status.st_ctim.tv_nsec}, {}};
#endif
}

std::array<timeval, 2> native_timevals(const macosarm::HostFileTimeUpdate& update) {
    return {timeval{static_cast<time_t>(update.access_time.seconds), static_cast<suseconds_t>(update.access_time.nanoseconds / 1000)},
            timeval{static_cast<time_t>(update.modification_time.seconds), static_cast<suseconds_t>(update.modification_time.nanoseconds / 1000)}};
}
#endif

NativeTimesResult native_times_path(const std::filesystem::path& path) {
#if defined(_WIN32)
    const HANDLE opened = ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        return {{}, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    return native_times_handle(handle.get());
#else
    struct stat status {};
    if (::lstat(path.c_str(), &status) != 0) return {{}, guest_file_error(std::error_code(errno, std::generic_category()))};
    return {native_times_stat(status), 0};
#endif
}

std::uint32_t set_native_times_path(const std::filesystem::path& path, const macosarm::HostFileTimeUpdate& update) {
#if defined(_WIN32)
    const HANDLE opened = ::CreateFileW(path.c_str(), FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        return file_time_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()), update);
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    return set_native_times_handle(handle.get(), update);
#else
    const auto times = native_timevals(update);
    return ::utimes(path.c_str(), update.use_current_time ? nullptr : times.data()) == 0 ? 0U
        : file_time_error(std::error_code(errno, std::generic_category()), update);
#endif
}

std::uint32_t set_native_times_fd(int fd, const macosarm::HostFileTimeUpdate& update) {
#if defined(_WIN32)
    // ReOpenFile acquires attribute rights on the same object, including a
    // read-only description. It does not resolve a possibly reused pathname.
    const HANDLE opened = ::ReOpenFile(reinterpret_cast<HANDLE>(::_get_osfhandle(fd)), FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
    if (opened == INVALID_HANDLE_VALUE) {
        return file_time_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()), update);
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    return set_native_times_handle(handle.get(), update);
#else
    const auto times = native_timevals(update);
    return ::futimes(fd, update.use_current_time ? nullptr : times.data()) == 0 ? 0U
        : file_time_error(std::error_code(errno, std::generic_category()), update);
#endif
}

using NativeFileKey = std::array<std::uint64_t, 3>;
struct NativeRegularStatus {
    NativeFileKey key{};
    std::int64_t size{};
    std::uint16_t links{};
    std::uint32_t error{};
    NativeFileTimes times{};
    std::int64_t blocks{};
};

#if defined(_WIN32)
NativeRegularStatus regular_status_handle(HANDLE handle) {
    FILE_ID_INFO identity{};
    BY_HANDLE_FILE_INFORMATION info{};
    if (::GetFileInformationByHandleEx(handle, FileIdInfo, &identity, sizeof(identity)) == 0 ||
        ::GetFileInformationByHandle(handle, &info) == 0) {
        return {{}, 0, 0, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return {{}, 0, 0, macosarm::kDarwinErrnoEisdir};
    const auto size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (size > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        info.nNumberOfLinks > std::numeric_limits<std::uint16_t>::max()) {
        return {{}, 0, 0, macosarm::kDarwinErrnoEoverflow};
    }
    NativeRegularStatus result{{identity.VolumeSerialNumber, 0, 0}, static_cast<std::int64_t>(size),
                              static_cast<std::uint16_t>(info.nNumberOfLinks), 0};
    for (std::size_t i = 0; i < 16; ++i) {
        result.key[1 + i / 8] |= static_cast<std::uint64_t>(identity.FileId.Identifier[i]) << (8 * (i % 8));
    }
    const auto times = native_times_handle(handle);
    result.times = times.times;
    result.error = times.error;
    FILE_STANDARD_INFO standard{};
    if (::GetFileInformationByHandleEx(handle, FileStandardInfo, &standard, sizeof(standard)) == 0) {
        result.error = guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()));
    } else if (standard.AllocationSize.QuadPart < 0) {
        result.error = macosarm::kDarwinErrnoEoverflow;
    } else {
        const auto size = standard.AllocationSize.QuadPart;
        result.blocks = size / 512 + (size % 512 != 0);
    }
    return result;
}
#else
NativeRegularStatus regular_status_native(const struct stat& status) {
    if (!S_ISREG(status.st_mode)) return {{}, 0, 0, macosarm::kDarwinErrnoEnotsup};
    if (status.st_size < 0 || status.st_blocks < 0 ||
        static_cast<std::uintmax_t>(status.st_nlink) > std::numeric_limits<std::uint16_t>::max()) {
        return {{}, 0, 0, macosarm::kDarwinErrnoEoverflow};
    }
    return {{static_cast<std::uint64_t>(status.st_dev), static_cast<std::uint64_t>(status.st_ino), 0},
            static_cast<std::int64_t>(status.st_size), static_cast<std::uint16_t>(status.st_nlink), 0,
            native_times_stat(status), static_cast<std::int64_t>(status.st_blocks)};
}
#endif

NativeRegularStatus regular_status_fd(int fd) {
#if defined(_WIN32)
    return regular_status_handle(reinterpret_cast<HANDLE>(::_get_osfhandle(fd)));
#else
    struct stat status {};
    if (::fstat(fd, &status) != 0) return {{}, 0, 0, guest_file_error(std::error_code(errno, std::generic_category()))};
    return regular_status_native(status);
#endif
}

NativeRegularStatus regular_status_path(const std::filesystem::path& path) {
#if defined(_WIN32)
    const HANDLE opened = ::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (opened == INVALID_HANDLE_VALUE) {
        return {{}, 0, 0, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    const auto close = [](void* handle) { ::CloseHandle(handle); };
    const std::unique_ptr<void, decltype(close)> handle(opened, close);
    return regular_status_handle(handle.get());
#else
    struct stat status {};
    if (::stat(path.c_str(), &status) != 0) return {{}, 0, 0, guest_file_error(std::error_code(errno, std::generic_category()))};
    return regular_status_native(status);
#endif
}

macosarm::HostFilesystemResult native_filesystem_status(const std::filesystem::path& root, bool readonly) {
    macosarm::HostFilesystemStatus result;
    result.id = {1, 0};
    result.owner = macosarm::kDarwinSyntheticUserId;
    result.type_name = "macosarm";
    result.mount_path = "/";
    result.source = result.volume_name = "sysroot";
#if defined(_WIN32)
    std::vector<wchar_t> volume(32768);
    DWORD sectors{}, sector_bytes{}, free_clusters{}, total_clusters{}, flags{};
    ULARGE_INTEGER available{}, total{}, free{};
    if (::GetVolumePathNameW(root.c_str(), volume.data(), static_cast<DWORD>(volume.size())) == 0 ||
        ::GetDiskFreeSpaceW(volume.data(), &sectors, &sector_bytes, &free_clusters, &total_clusters) == 0 ||
        ::GetDiskFreeSpaceExW(volume.data(), &available, &total, &free) == 0 ||
        ::GetVolumeInformationW(volume.data(), nullptr, 0, nullptr, nullptr, &flags, nullptr, 0) == 0) {
        return {{}, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
    }
    const auto unit = static_cast<std::uint64_t>(sectors) * sector_bytes;
    if (unit == 0 || unit > std::numeric_limits<std::uint32_t>::max()) return {{}, macosarm::kDarwinErrnoEoverflow};
    result.block_size = static_cast<std::uint32_t>(unit);
    result.io_size = static_cast<std::int32_t>(std::min<std::uint64_t>(unit, std::numeric_limits<std::int32_t>::max()));
    result.blocks = total.QuadPart / unit;
    result.blocks_free = free.QuadPart / unit;
    result.blocks_available = available.QuadPart / unit;
    readonly |= (flags & FILE_READ_ONLY_VOLUME) != 0;
#else
    struct statvfs native {};
    if (::statvfs(root.c_str(), &native) != 0) return {{}, guest_file_error(std::error_code(errno, std::generic_category()))};
    const auto unit = native.f_frsize != 0 ? native.f_frsize : native.f_bsize;
    if (unit == 0 || unit > std::numeric_limits<std::uint32_t>::max() || native.f_bsize == 0) {
        return {{}, macosarm::kDarwinErrnoEoverflow};
    }
    result.block_size = static_cast<std::uint32_t>(unit);
    result.io_size = static_cast<std::int32_t>(std::min<std::uint64_t>(native.f_bsize, std::numeric_limits<std::int32_t>::max()));
    result.blocks = native.f_blocks;
    result.blocks_free = native.f_bfree;
    result.blocks_available = native.f_bavail;
    result.files = native.f_files;
    result.files_free = native.f_ffree;
    readonly |= (native.f_flag & ST_RDONLY) != 0;
#endif
    result.flags = macosarm::kDarwinMountLocal | (readonly ? macosarm::kDarwinMountReadonly : 0U);
    return {std::move(result), 0};
}

struct GuestFile {
    int native_fd{-1};
    std::optional<macosarm::macho::VerifiedDylib> dylib;
    bool no_sigpipe{};
    std::uint32_t status_flags{};
    bool directory{};
    bool symlink{};
    std::string symlink_target;
    bool virtual_dev_dir{};
    bool virtual_framework_dir{};
    std::shared_ptr<const std::vector<std::byte>> virtual_file_bytes;
    std::shared_ptr<macosarm::PosixShmBacking> shm_backing;
    std::uint64_t virtual_file_offset{};
    bool unlinked{};
#if defined(_WIN32)
    bool identity_handle{};
#endif
    std::string guest_path;
    std::uint64_t identity{};
    std::vector<macosarm::HostDirectoryEntry> directory_snapshot;
    std::size_t directory_position{};
    bool directory_loaded{};
    NativeFileTimes directory_times{};
    std::uint64_t ofd_id{};
    std::weak_ptr<macosarm::HostFileMetaStore> meta_store_owner{};

    ~GuestFile() {
        if (ofd_id != 0U) {
            if (auto store = meta_store_owner.lock()) {
                store->release_ofd(ofd_id);
            }
        }
        if (native_fd >= 0) {
#if defined(_WIN32)
            ::_close(native_fd);
#else
            ::close(native_fd);
#endif
        }
    }

    [[nodiscard]] bool readable() const {
        return (status_flags & macosarm::kDarwinOpenAccessMode) != macosarm::kDarwinOpenWriteOnly;
    }

    [[nodiscard]] bool writable() const {
        return (status_flags & macosarm::kDarwinOpenAccessMode) != macosarm::kDarwinOpenReadOnly;
    }

    [[nodiscard]] std::int64_t size() const {
        if (directory) return 0;
        if (symlink) return static_cast<std::int64_t>(symlink_target.size());
        if (shm_backing) return static_cast<std::int64_t>(shm_backing->size());
        if (virtual_file_bytes) return static_cast<std::int64_t>(virtual_file_bytes->size());
#if defined(_WIN32)
        struct _stat64 status {};
        if (::_fstat64(native_fd, &status) != 0 || (status.st_mode & _S_IFMT) != _S_IFREG) return -1;
#else
        struct stat status {};
        if (::fstat(native_fd, &status) != 0 || !S_ISREG(status.st_mode)) return -1;
#endif
        return static_cast<std::int64_t>(status.st_size);
    }

    [[nodiscard]] std::int64_t offset() const {
        if (directory) return static_cast<std::int64_t>(directory_position);
        if (symlink || shm_backing || virtual_file_bytes) return static_cast<std::int64_t>(virtual_file_offset);
#if defined(_WIN32)
        return ::_lseeki64(native_fd, 0, SEEK_CUR);
#else
        return ::lseek(native_fd, 0, SEEK_CUR);
#endif
    }

    [[nodiscard]] bool seek(std::int64_t position) {
        if (position < 0) return false;
        if (directory) {
            if (position == 0) {
                directory_snapshot.clear();
                directory_loaded = false;
            } else if (!directory_loaded || static_cast<std::uint64_t>(position) > directory_snapshot.size()) {
                return false;
            }
            directory_position = static_cast<std::size_t>(position);
            return true;
        }
        if (symlink || shm_backing || virtual_file_bytes) {
            virtual_file_offset = static_cast<std::uint64_t>(position);
            return true;
        }
#if defined(_WIN32)
        return ::_lseeki64(native_fd, position, SEEK_SET) >= 0;
#else
        return ::lseek(native_fd, static_cast<off_t>(position), SEEK_SET) >= 0;
#endif
    }

#if defined(_WIN32)
    std::uint32_t adopt_handle(HANDLE handle, bool by_identity) {
        const auto position = offset();
        if (position < 0) {
            ::CloseHandle(handle);
            return macosarm::kDarwinErrnoEio;
        }
        const int access = !writable() ? _O_RDONLY : !readable() ? _O_WRONLY : _O_RDWR;
        const int fd = ::_open_osfhandle(reinterpret_cast<std::intptr_t>(handle), access | _O_BINARY | _O_NOINHERIT);
        if (fd < 0) {
            const auto failure = guest_file_error(std::error_code(errno, std::generic_category()));
            ::CloseHandle(handle);
            return failure;
        }
        if (::_lseeki64(fd, position, SEEK_SET) < 0) {
            ::_close(fd);
            return macosarm::kDarwinErrnoEio;
        }
        const int previous = native_fd;
        native_fd = fd;
        identity_handle = by_identity;
        return ::_close(previous) == 0 ? 0U : macosarm::kDarwinErrnoEio;
    }
#endif

    macosarm::HostReadResult read(std::span<std::byte> bytes) {
        if (!readable()) return {0, macosarm::kDarwinErrnoEbadf};
        if (directory) return {0, macosarm::kDarwinErrnoEisdir};
        if (symlink) return {0, macosarm::kDarwinErrnoEinval};
        if (bytes.empty()) return {0, 0};
        if (shm_backing) {
            const std::size_t taken = shm_backing->read_file_slice(static_cast<std::size_t>(virtual_file_offset), bytes);
            virtual_file_offset += taken;
            return {taken, 0};
        }
        if (virtual_file_bytes) {
            if (virtual_file_offset >= virtual_file_bytes->size()) return {0, 0};
            const std::size_t avail = virtual_file_bytes->size() - static_cast<std::size_t>(virtual_file_offset);
            const std::size_t take = std::min<std::size_t>(bytes.size(), avail);
            std::copy_n(virtual_file_bytes->data() + virtual_file_offset, take, bytes.data());
            virtual_file_offset += take;
            return {take, 0};
        }
#if defined(_WIN32)
        const auto count = ::_read(native_fd, bytes.data(), static_cast<unsigned>(
            std::min<std::size_t>(bytes.size(), static_cast<std::size_t>(std::numeric_limits<int>::max()))));
#else
        const auto count = ::read(native_fd, bytes.data(), bytes.size());
#endif
        return count < 0 ? macosarm::HostReadResult{0, macosarm::kDarwinErrnoEio}
                         : macosarm::HostReadResult{static_cast<std::size_t>(count), 0};
    }

    macosarm::HostReadResult read_at(std::span<std::byte> bytes, std::int64_t position) {
        if (!readable()) return {0, macosarm::kDarwinErrnoEbadf};
        if (directory) return {0, macosarm::kDarwinErrnoEisdir};
        if (symlink) return {0, macosarm::kDarwinErrnoEinval};
        const auto saved = offset();
        if (saved < 0 || !seek(position)) return {0, macosarm::kDarwinErrnoEio};
        const auto result = read(bytes);
        if (!seek(saved)) return {0, macosarm::kDarwinErrnoEio};
        return result;
    }

    macosarm::HostWriteResult write(std::span<const std::byte> bytes, bool honor_append = true) {
        if (!writable()) return {0, macosarm::kDarwinErrnoEbadf};
        if (directory) return {0, macosarm::kDarwinErrnoEisdir};
        if (symlink) return {0, macosarm::kDarwinErrnoEinval};
        if (shm_backing) {
            if (honor_append && (status_flags & macosarm::kDarwinOpenAppend) != 0) {
                virtual_file_offset = shm_backing->size();
            }
            const std::size_t written = shm_backing->write_file_slice(static_cast<std::size_t>(virtual_file_offset), bytes);
            virtual_file_offset += written;
            return {written, 0};
        }
        if (virtual_file_bytes) return {0, macosarm::kDarwinErrnoEbadf};
        if (bytes.empty()) return {0, 0};
        // Append is implemented in the serialized guest operation, so pwrite
        // can ignore it consistently on Linux and Windows as Darwin does.
        if (honor_append && (status_flags & macosarm::kDarwinOpenAppend) != 0) {
#if defined(_WIN32)
            if (::_lseeki64(native_fd, 0, SEEK_END) < 0) return {0, macosarm::kDarwinErrnoEio};
#else
            if (::lseek(native_fd, 0, SEEK_END) < 0) return {0, macosarm::kDarwinErrnoEio};
#endif
        }
#if defined(_WIN32)
        const auto count = ::_write(native_fd, bytes.data(), static_cast<unsigned>(
            std::min<std::size_t>(bytes.size(), static_cast<std::size_t>(std::numeric_limits<int>::max()))));
#else
        const auto count = ::write(native_fd, bytes.data(), bytes.size());
#endif
        if (count <= 0) return {0, macosarm::kDarwinErrnoEio};
        return {static_cast<std::size_t>(count), 0};
    }

    macosarm::HostWriteResult write_at(std::span<const std::byte> bytes, std::int64_t position) {
        if (!writable()) return {0, macosarm::kDarwinErrnoEbadf};
        const auto saved = offset();
        if (saved < 0 || !seek(position)) return {0, macosarm::kDarwinErrnoEio};
        const auto result = write(bytes, false);
        if (!seek(saved)) return {0, macosarm::kDarwinErrnoEio};
        return result;
    }

    macosarm::HostPathOperationResult resize(std::int64_t length) {
        if (length < 0 || !writable()) return {macosarm::kDarwinErrnoEinval};
        if (directory) return {macosarm::kDarwinErrnoEisdir};
        if (symlink) return {macosarm::kDarwinErrnoEinval};
        if (shm_backing) {
            if (static_cast<std::uint64_t>(length) > 256ULL * 1024ULL * 1024ULL) {
                return {macosarm::kDarwinErrnoEnomem};
            }
            shm_backing->resize(static_cast<std::size_t>(length));
            return {0U};
        }
        const auto position = offset();
        if (position < 0) return {macosarm::kDarwinErrnoEio};
        std::uint32_t failure = 0;
#if defined(_WIN32)
        const auto error = ::_chsize_s(native_fd, length);
        if (error != 0) failure = guest_file_error(std::error_code(error, std::generic_category()));
#else
        if (::ftruncate(native_fd, static_cast<off_t>(length)) != 0) {
            failure = guest_file_error(std::error_code(errno, std::generic_category()));
        }
#endif
        return {seek(position) ? failure : macosarm::kDarwinErrnoEio};
    }

    macosarm::HostSyncResult sync(bool data_only) {
        if (directory) return {macosarm::kDarwinErrnoEnotsup};
        if (symlink || shm_backing) return {0U};
#if defined(_WIN32)
        static_cast<void>(data_only);
        const int result = ::_commit(native_fd);
#elif defined(__APPLE__)
        static_cast<void>(data_only);
        const int result = ::fsync(native_fd);
#else
        const int result = data_only ? ::fdatasync(native_fd) : ::fsync(native_fd);
#endif
        return {result == 0 ? 0U : macosarm::kDarwinErrnoEio};
    }
};

struct SharedFileState {
    using Tail = std::array<std::byte, macosarm::GuestAddressSpace::kPageSize>;
    std::int64_t observed_size{-1};
    std::unique_ptr<Tail> padding;
    // Windows cannot FlushFileBuffers on a read-only handle. Keep a writer
    // alive so msync through any alias can flush this file after close().
    std::shared_ptr<GuestFile> writer;

    void observe(std::int64_t size) noexcept {
        if (size != observed_size) {
            padding.reset();
            observed_size = size;
        }
    }
};

class SharedFileBacking final : public macosarm::MemoryBacking {
    std::shared_ptr<GuestFile> file_;
    std::shared_ptr<SharedFileState> state_;
    static constexpr auto page = macosarm::GuestAddressSpace::kPageSize;

    macosarm::VmResult check_range(
        std::uint64_t offset, std::uint64_t size, bool writing, std::int64_t length) const noexcept {
        if (size == 0) return {};
        if (writing && !file_->writable()) return {macosarm::VmError::protection};
        if (length < 0) return {macosarm::VmError::backing_unavailable};
        const auto end = (static_cast<std::uint64_t>(length) + page - 1) & ~(page - 1);
        if (offset >= end || size > end - offset) return {macosarm::VmError::backing_unavailable};
        return {};
    }

public:
    SharedFileBacking(std::shared_ptr<GuestFile> file, std::shared_ptr<SharedFileState> state)
        : file_(std::move(file)), state_(std::move(state)) {}

    macosarm::VmResult probe(std::uint64_t offset, std::uint64_t size, bool writing) const noexcept override {
        if (size == 0) return {};
        return check_range(offset, size, writing, file_->size());
    }

    macosarm::VmResult read(std::uint64_t offset, std::span<std::byte> out) const noexcept override {
        const auto observed = file_->size();
        const auto valid = check_range(offset, out.size(), false, observed);
        if (!valid || out.empty()) return valid;
        state_->observe(observed);
        const auto length = static_cast<std::uint64_t>(observed);
        const auto backed = offset >= length ? 0U : static_cast<std::size_t>(std::min<std::uint64_t>(out.size(), length - offset));
        std::size_t copied = 0;
        while (copied < backed) {
            const auto count = std::min<std::size_t>(page, backed - copied);
            const auto result = file_->read_at(out.subspan(copied, count), static_cast<std::int64_t>(offset + copied));
            if (!result || result.bytes_read == 0 || result.bytes_read > count) return {macosarm::VmError::backing_unavailable};
            copied += static_cast<std::size_t>(result.bytes_read);
        }
        if (backed < out.size()) {
            const auto at = static_cast<std::size_t>(offset + backed - (length & ~(page - 1)));
            if (state_->padding) std::copy_n(state_->padding->data() + at, out.size() - backed, out.data() + backed);
            else std::fill(out.begin() + static_cast<std::ptrdiff_t>(backed), out.end(), std::byte{0});
        }
        return {};
    }

    macosarm::VmResult write(std::uint64_t offset, std::span<const std::byte> bytes) noexcept override {
        const auto observed = file_->size();
        const auto valid = check_range(offset, bytes.size(), true, observed);
        if (!valid || bytes.empty()) return valid;
        state_->observe(observed);
        const auto length = static_cast<std::uint64_t>(observed);
        const auto backed = offset >= length ? 0U : static_cast<std::size_t>(std::min<std::uint64_t>(bytes.size(), length - offset));
        if (backed < bytes.size() && !state_->padding) {
            try { state_->padding = std::make_unique<SharedFileState::Tail>(); }
            catch (const std::bad_alloc&) { return {macosarm::VmError::resource_exhausted}; }
            state_->padding->fill(std::byte{0});
        }
        std::size_t copied = 0;
        while (copied < backed) {
            const auto count = std::min<std::size_t>(page, backed - copied);
            const auto result = file_->write_at(bytes.subspan(copied, count), static_cast<std::int64_t>(offset + copied));
            if (!result || result.bytes_written == 0 || result.bytes_written > count) return {macosarm::VmError::backing_unavailable};
            copied += static_cast<std::size_t>(result.bytes_written);
        }
        if (backed < bytes.size()) {
            const auto at = static_cast<std::size_t>(offset + backed - (length & ~(page - 1)));
            std::copy_n(bytes.data() + backed, bytes.size() - backed, state_->padding->data() + at);
        }
        state_->writer = file_;
        return {};
    }

    macosarm::VmResult sync(std::uint64_t offset, std::uint64_t size, bool synchronous, bool invalidate) noexcept override {
        const auto length = file_->size();
        if (length < 0) return {macosarm::VmError::backing_unavailable};
        state_->observe(length);
        if (synchronous && state_->writer && !state_->writer->sync(false)) return {macosarm::VmError::backing_unavailable};
        if (invalidate) {
            const auto tail = static_cast<std::uint64_t>(length) & ~(page - 1);
            if (offset < tail + page && tail < offset + size) state_->padding.reset();
        }
        return {};
    }
};

class ConsoleHost;

struct SpawnEnvironment {
    bool native_dyld{};
    bool arm64e_cache{};
    std::uint64_t instruction_budget{};
    const std::vector<macosarm::dyld::SharedCacheFileView>* cache_views{};
    macosarm::ProcessTraceSink* trace_sink{};
    std::uint32_t spawn_depth{};
    const macosarm::PointerAuthenticator* parent_auth{};
    std::uint32_t parent_pid{1U};
    std::function<void(macosarm::MachContext&, ConsoleHost&)> install_child_daemons{};
};

// Standard descriptors reach the host's standard streams as raw bytes.
// A sysroot supplies regular files, writable only when explicitly configured. Duplicates share an
// open file description, while each descriptor owns its close-on-exec flag.
class ConsoleHost final : public macosarm::DarwinHostServices {
    // One open guest descriptor. stream is the host standard stream (0, 1 or
    // 2), or -1 for a regular file. close_on_exec is
    // the descriptor's own FD_CLOEXEC flag, which a duplicate never shares.
    struct GuestDescriptor {
        std::int32_t stream;
        bool close_on_exec;
        std::shared_ptr<GuestFile> file{};
        std::shared_ptr<macosarm::GuestIoObject> io{};
        std::optional<std::uint64_t> guard{};
        std::uint32_t guard_flags{};
    };

    struct ChildExitRecord {
        std::uint32_t pid{};
        std::uint32_t pgid{};
        std::uint32_t sid{};
        std::int32_t wait_status{};
        std::optional<std::uint32_t> exit_code{};
    };

    // The guest descriptor table, keyed by descriptor and holding only the
    // open ones, none of them negative. macho-run enforces no RLIMIT_NOFILE
    // limit, so every descriptor an int can name is in range and dup2(2) may
    // name one far above the rest. Keeping the table sparse means that costs
    // a single entry, never a slot for every descriptor below it.
    std::shared_ptr<macosarm::GuestIoEngine> io_engine_;
    std::shared_ptr<macosarm::HostDnsConfig> dns_config_;
    std::shared_ptr<macosarm::PosixShmRegistry> shm_registry_;
    std::shared_ptr<macosarm::SysvIpcRegistry> sysv_ipc_registry_;
    std::shared_ptr<macosarm::HostFileMetaStore> file_meta_store_;
    std::shared_ptr<macosarm::HostFSEventsBus> fsevents_bus_;
    std::uint32_t process_id_{1U};
    std::map<std::int32_t, GuestDescriptor> descriptors_;
    struct OpenPosixSem {
        std::shared_ptr<macosarm::PosixSemState> state;
        std::uint32_t open_refs{1U};
    };
    std::unordered_map<std::uint64_t, OpenPosixSem> posix_sems_;
    std::uint64_t next_sem_handle_{0x1000ULL};
    std::optional<SpawnEnvironment> spawn_env_;
    std::vector<ChildExitRecord> children_;
    // Includes descriptions retained solely by a live shared mapping.
    std::vector<std::weak_ptr<GuestFile>> all_files_;
    std::map<std::uint64_t, std::weak_ptr<SharedFileState>> shared_files_;
    // Size in bytes of the main-thread stack the session maps for the guest.
    // That mapping never grows, so getrlimit(2) RLIMIT_STACK reports it as
    // both the soft and the hard limit.
    std::uint64_t stack_size_;
    std::uint64_t wait_budget_remaining_;
    std::optional<std::filesystem::path> file_root_;
    bool writable_files_{};
    std::string current_directory_{"/"};
    bool current_directory_unlinked_{};
    struct ThreadDirectoryState {
        std::string path;
        bool unlinked{};
    };
    std::unordered_map<std::uint64_t, ThreadDirectoryState> thread_directories_;
    std::uint64_t active_thread_id_{};

    [[nodiscard]] const std::string& effective_directory() const noexcept {
        if (const auto it = thread_directories_.find(active_thread_id_); it != thread_directories_.end()) {
            return it->second.path;
        }
        return current_directory_;
    }

    [[nodiscard]] bool effective_directory_unlinked() const noexcept {
        if (const auto it = thread_directories_.find(active_thread_id_); it != thread_directories_.end()) {
            return it->second.unlinked;
        }
        return current_directory_unlinked_;
    }
    // Directory/symlink identities and the current name index for regular
    // files. Regular-file identities additionally follow native objects, so
    // separate hard-link names agree in stat, fstat and directory records.
    std::map<std::string, std::uint64_t> file_identities_;
    std::map<NativeFileKey, std::uint64_t> regular_file_identities_;
    std::uint64_t next_file_identity_{1};
    struct FileMetaOverride {
        std::optional<std::uint16_t> perm_mode;
        std::optional<std::uint32_t> uid;
        std::optional<std::uint32_t> gid;
        std::optional<std::uint32_t> flags;
    };
    std::map<std::uint64_t, FileMetaOverride> file_meta_overrides_;
    std::uint64_t next_swap_seq_{1};
    // Virtual read-only .framework directories synthesized from the loaded dyld shared cache
    // Virtual read-only directories, symlinks, and canonical image paths synthesized from
    // dyld_shared_cache so Foundation NSSoftLinking, dyld dlopen, and realpath resolve
    // cache-resident un-versioned macOS .framework paths automatically.
    std::unordered_set<std::string> virtual_framework_dirs_;
    std::unordered_map<std::string, std::string> virtual_framework_symlinks_;
    std::unordered_map<std::string, std::shared_ptr<const std::vector<std::byte>>> virtual_files_;
    std::shared_ptr<macosarm::HostFontBridge> host_font_bridge_;

    [[nodiscard]] std::shared_ptr<const std::vector<std::byte>> find_virtual_file(std::string_view path) const {
        if (virtual_files_.empty() && !host_font_bridge_) return nullptr;
        const std::string norm = expand_virtual_framework_symlinks(path, true);
        if (const auto it = virtual_files_.find(norm); it != virtual_files_.end()) return it->second;
        if (host_font_bridge_ && host_font_bridge_->has_virtual_font(norm)) {
            return host_font_bridge_->get_virtual_font_bytes(norm);
        }
        return nullptr;
    }

    static std::shared_ptr<const std::vector<std::byte>> build_synthetic_us_keyboard_layouts_dat() {
        // Clean-room US-ANSI AppleKeyboardLayouts-L.dat container + Apple TN2056 UCKeyboardLayout (uchr).
        // Contains zero proprietary data; encodes standard US-ANSI QWERTY ADB keycodes (0..127).
        std::vector<std::byte> out;
        out.reserve(1024U);
        const auto put16 = [](std::vector<std::byte>& b, std::size_t off, std::uint16_t v) {
            b[off + 0U] = static_cast<std::byte>(v & 0xffU);
            b[off + 1U] = static_cast<std::byte>((v >> 8U) & 0xffU);
        };
        const auto put32 = [](std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
            for (std::size_t i = 0U; i < 4U; ++i) b[off + i] = static_cast<std::byte>((v >> (i * 8U)) & 0xffU);
        };
        const auto append_str = [&](std::string_view s) -> std::uint32_t {
            const auto off = static_cast<std::uint32_t>(out.size());
            for (char c : s) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
            out.push_back(std::byte{0});
            return off;
        };

        // Reserve 24B header + 64B layout record + 8B name index + 8B id index = 104B.
        out.resize(104U, std::byte{0});
        const std::uint32_t id_str_off = append_str("com.apple.keylayout.US");
        const std::uint32_t name_str_off = append_str("U.S.");
        const std::uint32_t lang_str_off = append_str("en");
        while ((out.size() & 3U) != 0U) out.push_back(std::byte{0});

        // Build standard Apple TN2056 UCKeyboardLayout (uchr):
        //   12B UCKeyboardLayout + 28B UCKeyboardTypeHeader[0]
        // + 16B UCKeyModifiersToTableNum (8 modifier combinations -> tables 0/1/2)
        // + 24B UCKeyToCharTableIndex (3 tables x 128 UTF-16 entries)
        // + 768B key-to-char tables = 848B total.
        const std::uint32_t uchr_off = static_cast<std::uint32_t>(out.size());
        constexpr std::uint32_t kUchrSize = 12U + 28U + 16U + 24U + 3U * 128U * 2U;
        out.resize(uchr_off + kUchrSize, std::byte{0});

        put16(out, uchr_off + 0U, 0x1002U); // kUCKeyLayoutHeaderFormat
        put16(out, uchr_off + 2U, 0U);      // keyLayoutDataVersion
        put32(out, uchr_off + 4U, 0U);      // keyLayoutFeatureInfoOffset
        put32(out, uchr_off + 8U, 1U);      // keyboardTypeCount

        // UCKeyboardTypeHeader[0] @ uchr + 12
        put32(out, uchr_off + 12U, 0U);     // keyboardTypeFirst
        put32(out, uchr_off + 16U, 255U);   // keyboardTypeLast
        put32(out, uchr_off + 20U, 40U);    // keyModifiersToTableNumOffset
        put32(out, uchr_off + 24U, 56U);    // keyToCharTableIndexOffset

        // UCKeyModifiersToTableNum @ uchr + 40
        put16(out, uchr_off + 40U, 0x3001U); // kUCKeyModifiersToTableNumFormat
        put16(out, uchr_off + 42U, 0U);      // defaultTableNum
        put32(out, uchr_off + 44U, 8U);      // modifiersCount (bits: 0=Cmd, 1=Shift, 2=Caps)
        constexpr std::array<std::uint8_t, 8> kModMap{0U, 0U, 1U, 1U, 2U, 2U, 1U, 1U};
        for (std::size_t i = 0U; i < 8U; ++i) out[uchr_off + 48U + i] = static_cast<std::byte>(kModMap[i]);

        // UCKeyToCharTableIndex @ uchr + 56
        put16(out, uchr_off + 56U, 0x4001U); // kUCKeyToCharTableIndexFormat
        put16(out, uchr_off + 58U, 128U);    // keyToCharTableSize
        put32(out, uchr_off + 60U, 3U);      // keyToCharTableCount
        put32(out, uchr_off + 64U, 80U);
        put32(out, uchr_off + 68U, 80U + 256U);
        put32(out, uchr_off + 72U, 80U + 512U);

        // Populate 3 tables (0=unshifted, 1=shifted, 2=capslock) for all 128 ADB keycodes.
        const std::size_t t0 = uchr_off + 80U;
        const std::size_t t1 = uchr_off + 80U + 256U;
        const std::size_t t2 = uchr_off + 80U + 512U;
        for (std::size_t kc = 0U; kc < 128U; ++kc) {
            put16(out, t0 + kc * 2U, 0xffffU);
            put16(out, t1 + kc * 2U, 0xffffU);
            put16(out, t2 + kc * 2U, 0xffffU);
        }
        const auto bind_key = [&](std::uint8_t kc, std::uint16_t lo, std::uint16_t hi, bool letter) {
            put16(out, t0 + static_cast<std::size_t>(kc) * 2U, lo);
            put16(out, t1 + static_cast<std::size_t>(kc) * 2U, hi);
            put16(out, t2 + static_cast<std::size_t>(kc) * 2U, letter ? hi : lo);
        };
        bind_key(0x00, 'a', 'A', true);  bind_key(0x01, 's', 'S', true);  bind_key(0x02, 'd', 'D', true);
        bind_key(0x03, 'f', 'F', true);  bind_key(0x04, 'h', 'H', true);  bind_key(0x05, 'g', 'G', true);
        bind_key(0x06, 'z', 'Z', true);  bind_key(0x07, 'x', 'X', true);  bind_key(0x08, 'c', 'C', true);
        bind_key(0x09, 'v', 'V', true);  bind_key(0x0b, 'b', 'B', true);  bind_key(0x0c, 'q', 'Q', true);
        bind_key(0x0d, 'w', 'W', true);  bind_key(0x0e, 'e', 'E', true);  bind_key(0x0f, 'r', 'R', true);
        bind_key(0x10, 'y', 'Y', true);  bind_key(0x11, 't', 'T', true);  bind_key(0x12, '1', '!', false);
        bind_key(0x13, '2', '@', false); bind_key(0x14, '3', '#', false); bind_key(0x15, '4', '$', false);
        bind_key(0x16, '6', '^', false); bind_key(0x17, '5', '%', false); bind_key(0x18, '=', '+', false);
        bind_key(0x19, '9', '(', false); bind_key(0x1a, '7', '&', false); bind_key(0x1b, '-', '_', false);
        bind_key(0x1c, '8', '*', false); bind_key(0x1d, '0', ')', false); bind_key(0x1e, ']', '}', false);
        bind_key(0x1f, 'o', 'O', true);  bind_key(0x20, 'u', 'U', true);  bind_key(0x21, '[', '{', false);
        bind_key(0x22, 'i', 'I', true);  bind_key(0x23, 'p', 'P', true);  bind_key(0x24, '\r', '\r', false);
        bind_key(0x25, 'l', 'L', true);  bind_key(0x26, 'j', 'J', true);  bind_key(0x27, '\'', '"', false);
        bind_key(0x28, 'k', 'K', true);  bind_key(0x29, ';', ':', false); bind_key(0x2a, '\\', '|', false);
        bind_key(0x2b, ',', '<', false); bind_key(0x2c, '/', '?', false); bind_key(0x2d, 'n', 'N', true);
        bind_key(0x2e, 'm', 'M', true);  bind_key(0x2f, '.', '>', false); bind_key(0x30, '\t', '\t', false);
        bind_key(0x31, ' ', ' ', false); bind_key(0x32, '`', '~', false); bind_key(0x33, '\b', '\b', false);
        bind_key(0x35, 0x1b, 0x1b, false);
        bind_key(0x7b, 0x1c, 0x1c, false); bind_key(0x7c, 0x1d, 0x1d, false);
        bind_key(0x7d, 0x1f, 0x1f, false); bind_key(0x7e, 0x1e, 0x1e, false);

        // Header @ 0
        put32(out, 0U, 0xabcdef02U);
        put32(out, 4U, 1U);   // count
        put32(out, 8U, 24U);  // entries_offset
        put32(out, 12U, 0U);
        put32(out, 16U, 88U); // name_index_offset
        put32(out, 20U, 96U); // id_index_offset

        // Layout record[0] @ 24 (64 bytes)
        put32(out, 24U + 0x00U, id_str_off);   // prop 26: InputSourceID
        put32(out, 24U + 0x04U, name_str_off); // prop 15: Name
        put32(out, 24U + 0x08U, 0U);           // prop 2:  Identifier (0 = US)
        put32(out, 24U + 0x0cU, 1U);           // prop 24: Flags (bit0 = ASCII-capable)
        put32(out, 24U + 0x10U, lang_str_off); // prop 22: Intended languages
        put16(out, 24U + 0x14U, 0U);           // prop 23: smRoman
        put16(out, 24U + 0x16U, 2U);           // prop 6:  kKLuchrKind (2 = uchr only)
        put32(out, 24U + 0x18U, kUchrSize);    // prop 12: kKLuchrData size (bytes)
        put32(out, 24U + 0x1cU, uchr_off);     // prop 1:  kKLuchrData offset
        put32(out, 24U + 0x20U, 0U);           // prop 27: optional localized/extra size

        // Name index @ 88 & ID index @ 96
        put32(out, 88U, name_str_off);
        put32(out, 92U, 0U);
        put32(out, 96U, 0U);
        put32(out, 100U, 0U);
        return std::make_shared<const std::vector<std::byte>>(std::move(out));
    }

    static std::shared_ptr<const std::vector<std::byte>> build_synthetic_keyboard_layouts_info_plist() {
        constexpr std::string_view kPlist =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            "<plist version=\"1.0\"><dict>\n"
            "<key>CFBundleIdentifier</key><string>com.apple.keyboardlayout.all</string>\n"
            "<key>CFBundleName</key><string>AppleKeyboardLayouts</string>\n"
            "<key>CFBundlePackageType</key><string>BNDL</string>\n"
            "<key>CFBundleVersion</key><string>1</string>\n"
            "</dict></plist>\n";
        std::vector<std::byte> out;
        out.reserve(kPlist.size());
        for (char c : kPlist) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
        return std::make_shared<const std::vector<std::byte>>(std::move(out));
    }

    // Minimal clean-room fallback for /usr/share/langid/langid.inv (version 1, 1 language "en",
    // empty "eirt" trie header) so liblangid.dylib does not abort on minimal sysroots when
    // AppKit NSTextField/NSTextView initializes spell/language identification.
    static std::shared_ptr<const std::vector<std::byte>> build_synthetic_langid_inv() {
        auto put32 = [](std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
            b[off] = static_cast<std::byte>(v & 0xffU);
            b[off + 1U] = static_cast<std::byte>((v >> 8) & 0xffU);
            b[off + 2U] = static_cast<std::byte>((v >> 16) & 0xffU);
            b[off + 3U] = static_cast<std::byte>((v >> 24) & 0xffU);
        };
        std::vector<std::byte> out(64U, std::byte{0});
        put32(out, 0x04U, 1U);           // fileVersion == 1
        put32(out, 0x10U, 0x28U);        // trieOffset
        put32(out, 0x14U, 0x10U);        // trieSize (16-byte header, 0 nodes)
        put32(out, 0x20U, 1U);           // numLanguages == 1 (< kMaxVectorWidth)
        out[0x24U] = static_cast<std::byte>('e');
        out[0x25U] = static_cast<std::byte>('n');
        put32(out, 0x28U, 0x74726965U);  // 'trie' big-endian / 0x74726965 LE magic
        return std::make_shared<const std::vector<std::byte>>(std::move(out));
    }

    // Minimal clean-room fallback for /usr/share/icu/icudt78l.dat (ICU CmnD archive
    // containing brkitr/root.res in ResB v1.0 and brkitr/{char,line,sent,title,word}.brk
    // in RBBI v6.0 + UCPTrie FAST/8-bit) so CoreNLP/AppKit break iterators work on
    // minimal sysroots without shipping ICU data files.
    static std::shared_ptr<const std::vector<std::byte>> build_synthetic_icudt78l_dat() {
        auto push16 = [](std::vector<std::byte>& b, std::uint16_t v) {
            b.push_back(static_cast<std::byte>(v & 0xffU));
            b.push_back(static_cast<std::byte>((v >> 8) & 0xffU));
        };
        auto push32 = [](std::vector<std::byte>& b, std::uint32_t v) {
            b.push_back(static_cast<std::byte>(v & 0xffU));
            b.push_back(static_cast<std::byte>((v >> 8) & 0xffU));
            b.push_back(static_cast<std::byte>((v >> 16) & 0xffU));
            b.push_back(static_cast<std::byte>((v >> 24) & 0xffU));
        };
        auto put32 = [](std::vector<std::byte>& b, std::size_t off, std::uint32_t v) {
            b[off] = static_cast<std::byte>(v & 0xffU);
            b[off + 1U] = static_cast<std::byte>((v >> 8) & 0xffU);
            b[off + 2U] = static_cast<std::byte>((v >> 16) & 0xffU);
            b[off + 3U] = static_cast<std::byte>((v >> 24) & 0xffU);
        };
        auto align_to = [](std::vector<std::byte>& b, std::size_t align) {
            while ((b.size() % align) != 0U) b.push_back(std::byte{0});
        };
        auto write_udata_hdr = [&](std::vector<std::byte>& b, const char fmt[4],
                                   std::array<std::uint8_t, 4> fver,
                                   std::array<std::uint8_t, 4> dver) {
            push16(b, 32U);                        // headerSize
            b.push_back(std::byte{0xda});          // magic1
            b.push_back(std::byte{0x27});          // magic2
            push16(b, 20U);                        // UDataInfo.size
            push16(b, 0U);                         // reservedWord
            b.push_back(std::byte{0});             // isBigEndian = 0 (LE)
            b.push_back(std::byte{0});             // charsetFamily = 0 (ASCII)
            b.push_back(std::byte{2});             // sizeofUChar = 2
            b.push_back(std::byte{0});             // reservedByte
            for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::byte>(fmt[i]));
            for (auto v : fver) b.push_back(static_cast<std::byte>(v));
            for (auto v : dver) b.push_back(static_cast<std::byte>(v));
            align_to(b, 32U);
        };

        auto build_root_res = [&]() {
            std::vector<std::byte> res;
            write_udata_hdr(res, "ResB", {1, 0, 0, 0}, {1, 4, 0, 0});
            const std::size_t body = res.size();
            push32(res, 0U); // root resource placeholder
            auto add_key = [&](std::string_view k) -> std::uint16_t {
                const auto off = static_cast<std::uint16_t>(res.size() - body);
                for (char c : k) res.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
                res.push_back(std::byte{0});
                return off;
            };
            const std::uint16_t k_boundaries = add_key("boundaries");
            const std::uint16_t k_grapheme = add_key("grapheme");
            const std::uint16_t k_line = add_key("line");
            const std::uint16_t k_sentence = add_key("sentence");
            const std::uint16_t k_title = add_key("title");
            const std::uint16_t k_word = add_key("word");
            align_to(res, 4U);
            auto add_str = [&](std::string_view s) -> std::uint32_t {
                align_to(res, 4U);
                const auto word_off = static_cast<std::uint32_t>((res.size() - body) / 4U);
                push32(res, static_cast<std::uint32_t>(s.size()));
                for (char c : s) push16(res, static_cast<std::uint16_t>(static_cast<unsigned char>(c)));
                push16(res, 0U);
                align_to(res, 4U);
                return word_off; // URES_STRING == 0
            };
            const std::uint32_t r_char = add_str("char.brk");
            const std::uint32_t r_line = add_str("line.brk");
            const std::uint32_t r_sent = add_str("sent.brk");
            const std::uint32_t r_title = add_str("title.brk");
            const std::uint32_t r_word = add_str("word.brk");
            // Sub-table: boundaries (keys strictly ASCII-sorted)
            align_to(res, 4U);
            const std::uint32_t r_boundaries = (2U << 28) | static_cast<std::uint32_t>((res.size() - body) / 4U);
            push16(res, 5U);
            push16(res, k_grapheme);
            push16(res, k_line);
            push16(res, k_sentence);
            push16(res, k_title);
            push16(res, k_word);
            align_to(res, 4U);
            push32(res, r_char);
            push32(res, r_line);
            push32(res, r_sent);
            push32(res, r_title);
            push32(res, r_word);
            // Root table
            align_to(res, 4U);
            const std::uint32_t r_root = (2U << 28) | static_cast<std::uint32_t>((res.size() - body) / 4U);
            push16(res, 1U);
            push16(res, k_boundaries);
            align_to(res, 4U);
            push32(res, r_boundaries);
            put32(res, body, r_root);
            return res;
        };

        auto build_brk = [&](bool word_mode) {
            std::vector<std::byte> brk;
            write_udata_hdr(brk, "Brk ", {6, 0, 0, 0}, {17, 0, 0, 0});
            const std::size_t body = brk.size();
            constexpr std::uint32_t kHdrLen = 0x50U;
            constexpr std::uint32_t kTableLen = 48U;
            constexpr std::uint32_t kTrieLen = 16U + 1024U * 2U + 256U; // 2320 (0x910)
            constexpr std::uint32_t kFTableOff = kHdrLen;
            constexpr std::uint32_t kRTableOff = kFTableOff + kTableLen;
            constexpr std::uint32_t kTrieOff = kRTableOff + kTableLen;
            constexpr std::uint32_t kRuleOff = kTrieOff + kTrieLen;
            constexpr std::uint32_t kStatusOff = kRuleOff + 8U;
            constexpr std::uint32_t kTotalBody = kStatusOff + 8U;
            // RBBIDataHeader (80 bytes)
            push32(brk, 0x0000b1a0U);      // fMagic
            brk.push_back(std::byte{6});   // fFormatVersion = {6, 0, 0, 0}
            brk.push_back(std::byte{0});
            brk.push_back(std::byte{0});
            brk.push_back(std::byte{0});
            push32(brk, kTotalBody);       // fLength
            push32(brk, 3U);               // fCatCount (0=EOF, 1=non-word, 2=word)
            push32(brk, kFTableOff);       // fFTable
            push32(brk, kTableLen);        // fFTableLen
            push32(brk, kRTableOff);       // fRTable
            push32(brk, kTableLen);        // fRTableLen
            push32(brk, kTrieOff);         // fTrie
            push32(brk, kTrieLen);         // fTrieLen
            push32(brk, kRuleOff);         // fRuleSource
            push32(brk, 0U);               // fRuleSourceLen
            push32(brk, kStatusOff);       // fStatusTable
            push32(brk, 8U);               // fStatusTableLen
            while (brk.size() - body < kHdrLen) brk.push_back(std::byte{0});
            auto emit_table = [&](bool is_forward) {
                push32(brk, 4U);                       // fNumStates
                push32(brk, 6U);                       // fRowLen (3 + 3 categories, 8-bit)
                push32(brk, is_forward ? 3U : 0U);     // fDictCategoriesStart
                push32(brk, 0U);                       // fLookAheadResultsSize
                push32(brk, 4U);                       // fFlags = RBBI_8BITS_ROWS
                const std::uint8_t acc = is_forward ? 1U : 0U;
                const std::uint8_t wnext = word_mode ? 3U : 0U;
                const std::array<std::uint8_t, 24> rows = {
                    0, 0, 0,   0, 0, 0,     // state 0: stop
                    0, 0, 0,   0, 2, 3,     // state 1: start
                    acc, 0, 0, 0, 0, 0,     // state 2: single non-word
                    acc, 0, 0, 0, 0, wnext, // state 3: word run (or single char)
                };
                for (auto b : rows) brk.push_back(static_cast<std::byte>(b));
                for (int i = 0; i < 4; ++i) brk.push_back(std::byte{0}); // pad to 48
            };
            emit_table(true);
            emit_table(false);
            // UCPTrie (FAST, VALUE_BITS_8)
            push32(brk, 0x54726933U);      // "Tri3"
            push16(brk, 0x0002U);          // FAST | VALUE_BITS_8
            push16(brk, 1024U);            // indexLength
            push16(brk, 256U);             // dataLength
            push16(brk, 0U);               // index3NullOffset
            push16(brk, 128U);             // dataNullOffset
            push16(brk, 0x0080U);          // shiftedHighStart (0x10000 >> 9)
            push16(brk, 0U);               // index[0] -> ASCII 0..63
            push16(brk, 64U);              // index[1] -> ASCII 64..127
            for (int i = 2; i < 1024; ++i) push16(brk, 128U);
            for (int cp = 0; cp < 128; ++cp) {
                const bool is_word = (cp >= '0' && cp <= '9') || (cp >= 'A' && cp <= 'Z') ||
                                     (cp >= 'a' && cp <= 'z') || cp == '_';
                brk.push_back(static_cast<std::byte>((word_mode && is_word) ? 2U : 1U));
            }
            for (int i = 128; i < 256; ++i) {
                brk.push_back(static_cast<std::byte>(word_mode ? 2U : 1U));
            }
            // Empty rule source (8 bytes) + empty status table (8 bytes)
            for (int i = 0; i < 16; ++i) brk.push_back(std::byte{0});
            return brk;
        };

        auto build_zoneinfo64_res = [&]() {
            // Minimal clean-room ICU zoneinfo64.res providing Etc/GMT, Etc/UTC, and UTC
            // so ucal_openTimeZoneIDEnumeration / JSC Intl timezone tables succeed without
            // proprietary ICU data files.
            std::vector<std::byte> res;
            write_udata_hdr(res, "ResB", {1, 0, 0, 0}, {1, 4, 0, 0});
            const std::size_t body = res.size();
            push32(res, 0U); // root resource placeholder
            auto add_key = [&](std::string_view k) -> std::uint16_t {
                const auto off = static_cast<std::uint16_t>(res.size() - body);
                for (char c : k) res.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
                res.push_back(std::byte{0});
                return off;
            };
            const std::uint16_t k_names = add_key("Names");
            const std::uint16_t k_regions = add_key("Regions");
            const std::uint16_t k_rules = add_key("Rules");
            const std::uint16_t k_tzversion = add_key("TZVersion");
            const std::uint16_t k_zones = add_key("Zones");
            const std::uint16_t k_type_offsets = add_key("typeOffsets");
            align_to(res, 4U);
            auto add_str = [&](std::string_view s) -> std::uint32_t {
                align_to(res, 4U);
                const auto word_off = static_cast<std::uint32_t>((res.size() - body) / 4U);
                push32(res, static_cast<std::uint32_t>(s.size()));
                for (char c : s) push16(res, static_cast<std::uint16_t>(static_cast<unsigned char>(c)));
                push16(res, 0U);
                align_to(res, 4U);
                return word_off; // URES_STRING == 0
            };
            auto add_array = [&](std::initializer_list<std::uint32_t> items) -> std::uint32_t {
                align_to(res, 4U);
                const auto word_off = static_cast<std::uint32_t>((res.size() - body) / 4U);
                push32(res, static_cast<std::uint32_t>(items.size()));
                for (std::uint32_t item : items) push32(res, item);
                return (8U << 28) | word_off; // URES_ARRAY == 8
            };
            const std::uint32_t s_etc_gmt = add_str("Etc/GMT");
            const std::uint32_t s_etc_utc = add_str("Etc/UTC");
            const std::uint32_t s_utc = add_str("UTC");
            const std::uint32_t s_world = add_str("001");
            const std::uint32_t s_ver = add_str("2026a");
            // URES_INT_VECTOR (type 14): {0, 0} (rawOffset=0, dstOffset=0)
            align_to(res, 4U);
            const std::uint32_t r_offsets = (14U << 28) | static_cast<std::uint32_t>((res.size() - body) / 4U);
            push32(res, 2U);
            push32(res, 0U);
            push32(res, 0U);
            // Zone table for canonical UTC/GMT zone
            align_to(res, 4U);
            const std::uint32_t r_zone_utc = (2U << 28) | static_cast<std::uint32_t>((res.size() - body) / 4U);
            push16(res, 1U);
            push16(res, k_type_offsets);
            align_to(res, 4U);
            push32(res, r_offsets);
            // Empty Rules table
            align_to(res, 4U);
            const std::uint32_t r_rules = (2U << 28) | static_cast<std::uint32_t>((res.size() - body) / 4U);
            push16(res, 0U);
            align_to(res, 4U);
            // Arrays parallel to Names (strictly ASCII-sorted: Etc/GMT, Etc/UTC, UTC)
            const std::uint32_t r_names = add_array({s_etc_gmt, s_etc_utc, s_utc});
            const std::uint32_t r_regions = add_array({s_world, s_world, s_world});
            // Zones[2] ("UTC") links to Zones[1] ("Etc/UTC") via URES_INT (type 7) = 1.
            const std::uint32_t r_zones = add_array({r_zone_utc, r_zone_utc, (7U << 28) | 1U});
            // Root table (keys strictly ASCII-sorted: Names, Regions, Rules, TZVersion, Zones)
            align_to(res, 4U);
            const std::uint32_t r_root = (2U << 28) | static_cast<std::uint32_t>((res.size() - body) / 4U);
            push16(res, 5U);
            push16(res, k_names);
            push16(res, k_regions);
            push16(res, k_rules);
            push16(res, k_tzversion);
            push16(res, k_zones);
            align_to(res, 4U);
            push32(res, r_names);
            push32(res, r_regions);
            push32(res, r_rules);
            push32(res, s_ver);
            push32(res, r_zones);
            put32(res, body, r_root);
            return res;
        };

        const auto char_brk = build_brk(false);
        const auto word_brk = build_brk(true);
        const auto root_res = build_root_res();
        const auto zoneinfo64_res = build_zoneinfo64_res();
        struct Entry {
            std::string_view name;
            const std::vector<std::byte>* bytes;
        };
        // Strictly ASCII-sorted with ICU's "icudt78l/" package prefix for binary-search TOC lookup!
        const std::array<Entry, 7> entries = {{
            {"icudt78l/brkitr/char.brk", &char_brk},
            {"icudt78l/brkitr/line.brk", &word_brk},
            {"icudt78l/brkitr/root.res", &root_res},
            {"icudt78l/brkitr/sent.brk", &word_brk},
            {"icudt78l/brkitr/title.brk", &word_brk},
            {"icudt78l/brkitr/word.brk", &word_brk},
            {"icudt78l/zoneinfo64.res", &zoneinfo64_res},
        }};

        std::vector<std::byte> out;
        write_udata_hdr(out, "CmnD", {1, 0, 0, 0}, {0, 0, 0, 0});
        const std::size_t toc_base = out.size();
        push32(out, static_cast<std::uint32_t>(entries.size()));
        const std::size_t toc_entries_off = out.size();
        for (std::size_t i = 0; i < entries.size(); ++i) {
            push32(out, 0U); // nameOffset placeholder
            push32(out, 0U); // dataOffset placeholder
        }
        std::array<std::uint32_t, 7> name_offs{};
        for (std::size_t i = 0; i < entries.size(); ++i) {
            name_offs[i] = static_cast<std::uint32_t>(out.size() - toc_base);
            for (char c : entries[i].name) {
                out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
            }
            out.push_back(std::byte{0});
        }
        align_to(out, 16U);
        for (std::size_t i = 0; i < entries.size(); ++i) {
            align_to(out, 16U);
            const auto data_off = static_cast<std::uint32_t>(out.size() - toc_base);
            put32(out, toc_entries_off + i * 8U, name_offs[i]);
            put32(out, toc_entries_off + i * 8U + 4U, data_off);
            out.insert(out.end(), entries[i].bytes->begin(), entries[i].bytes->end());
        }
        return std::make_shared<const std::vector<std::byte>>(std::move(out));
    }

    // Minimal clean-room bplist00 NSKeyedArchiver nib containing an empty NSIBObjectData
    // so AppKit's standard Edit menu / NSTextView context-menu nib lookup does not throw
    // NSInternalInconsistencyException on minimal sysroots without AppKit .nib resources.
    static std::shared_ptr<const std::vector<std::byte>> build_synthetic_empty_nib() {
        std::vector<std::byte> out;
        for (char c : std::string_view{"bplist00"}) out.push_back(static_cast<std::byte>(c));
        std::vector<std::uint16_t> offsets;
        auto begin_obj = [&]() -> std::uint8_t {
            offsets.push_back(static_cast<std::uint16_t>(out.size()));
            return static_cast<std::uint8_t>(offsets.size() - 1U);
        };
        auto emit_int_marker = [&](std::uint8_t marker, std::size_t count) {
            if (count < 15U) {
                out.push_back(static_cast<std::byte>(marker | static_cast<std::uint8_t>(count)));
            } else {
                out.push_back(static_cast<std::byte>(marker | 0x0fU));
                out.push_back(std::byte{0x10});
                out.push_back(static_cast<std::byte>(count & 0xffU));
            }
        };
        auto add_str = [&](std::string_view s) -> std::uint8_t {
            const auto idx = begin_obj();
            emit_int_marker(0x50U, s.size());
            for (char c : s) out.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
            return idx;
        };
        auto add_u32 = [&](std::uint32_t v) -> std::uint8_t {
            const auto idx = begin_obj();
            out.push_back(std::byte{0x12}); // 4-byte BE integer
            out.push_back(static_cast<std::byte>((v >> 24) & 0xffU));
            out.push_back(static_cast<std::byte>((v >> 16) & 0xffU));
            out.push_back(static_cast<std::byte>((v >> 8) & 0xffU));
            out.push_back(static_cast<std::byte>(v & 0xffU));
            return idx;
        };
        auto add_uid = [&](std::uint8_t uid) -> std::uint8_t {
            const auto idx = begin_obj();
            out.push_back(std::byte{0x80}); // 1-byte CF$UID
            out.push_back(static_cast<std::byte>(uid));
            return idx;
        };
        auto add_array = [&](std::initializer_list<std::uint8_t> items) -> std::uint8_t {
            const auto idx = begin_obj();
            emit_int_marker(0xa0U, items.size());
            for (auto it : items) out.push_back(static_cast<std::byte>(it));
            return idx;
        };
        auto add_dict = [&](std::initializer_list<std::pair<std::uint8_t, std::uint8_t>> kvs) -> std::uint8_t {
            const auto idx = begin_obj();
            emit_int_marker(0xd0U, kvs.size());
            for (const auto& [k, _] : kvs) out.push_back(static_cast<std::byte>(k));
            for (const auto& [_, v] : kvs) out.push_back(static_cast<std::byte>(v));
            return idx;
        };

        // Reserve object 0 as root dict (filled by pointing topObject to root_idx).
        const auto k_version = add_str("$version");
        const auto v_version = add_u32(100000U);
        const auto k_archiver = add_str("$archiver");
        const auto v_archiver = add_str("NSKeyedArchiver");
        const auto k_top = add_str("$top");
        const auto k_ib_data = add_str("IB.objectdata");
        const auto u_1 = add_uid(1U);
        const auto u_2 = add_uid(2U);
        const auto u_3 = add_uid(3U);
        const auto u_4 = add_uid(4U);
        const auto u_5 = add_uid(5U);
        const auto u_6 = add_uid(6U);
        const auto u_7 = add_uid(7U);
        const auto top_dict = add_dict({{k_ib_data, u_1}});

        const auto o_null = add_str("$null");
        const auto k_class = add_str("$class");
        const auto k_classname = add_str("$classname");
        const auto k_classes = add_str("$classes");
        const auto s_ibdata = add_str("NSIBObjectData");
        const auto s_nsobj = add_str("NSObject");
        const auto s_mutarr = add_str("NSMutableArray");
        const auto s_nsarr = add_str("NSArray");
        const auto s_mutset = add_str("NSMutableSet");
        const auto s_nsset = add_str("NSSet");
        const auto s_custobj = add_str("NSCustomObject");
        const auto k_nsobjects = add_str("NS.objects");
        const auto k_nsclassname = add_str("NSClassName");
        const auto a_empty = add_array({});
        const auto a_ibdata_cls = add_array({s_ibdata, s_nsobj});
        const auto a_mutarr_cls = add_array({s_mutarr, s_nsarr, s_nsobj});
        const auto a_mutset_cls = add_array({s_mutset, s_nsset, s_nsobj});
        const auto a_custobj_cls = add_array({s_custobj, s_nsobj});

        const auto cls_ibdata = add_dict({{k_classname, s_ibdata}, {k_classes, a_ibdata_cls}});
        const auto cls_mutarr = add_dict({{k_classname, s_mutarr}, {k_classes, a_mutarr_cls}});
        const auto cls_mutset = add_dict({{k_classname, s_mutset}, {k_classes, a_mutset_cls}});
        const auto cls_custobj = add_dict({{k_classname, s_custobj}, {k_classes, a_custobj_cls}});
        const auto obj_empty_arr = add_dict({{k_class, u_4}, {k_nsobjects, a_empty}});
        const auto obj_empty_set = add_dict({{k_class, u_7}, {k_nsobjects, a_empty}});
        const auto obj_root = add_dict({{k_class, add_uid(8U)}, {k_nsclassname, add_uid(10U)}});
        const auto s_cocoa = add_str("IBCocoaFramework");
        const auto v_next_oid = add_u32(1U);

        const auto obj_ibdata = add_dict({
            {k_class, u_2},
            {add_str("NSRoot"), u_6},
            {add_str("NSNextOid"), v_next_oid},
            {add_str("NSObjectsKeys"), u_3},
            {add_str("NSObjectsValues"), u_3},
            {add_str("NSNamesKeys"), u_3},
            {add_str("NSNamesValues"), u_3},
            {add_str("NSConnections"), u_3},
            {add_str("NSVisibleWindows"), add_uid(9U)},
            {add_str("NSOidsKeys"), u_3},
            {add_str("NSOidsValues"), u_3},
            {add_str("NSClassesKeys"), u_3},
            {add_str("NSClassesValues"), u_3},
            {add_str("NSFramework"), u_5},
        });
        const auto k_objects = add_str("$objects");
        const auto objects_arr = add_array({
            o_null,        // 0
            obj_ibdata,    // 1
            cls_ibdata,    // 2
            obj_empty_arr, // 3
            cls_mutarr,    // 4
            s_cocoa,       // 5
            obj_root,      // 6
            cls_mutset,    // 7
            cls_custobj,   // 8
            obj_empty_set, // 9
            s_nsobj,       // 10
        });
        const auto root_idx = add_dict({
            {k_version, v_version},
            {k_archiver, v_archiver},
            {k_top, top_dict},
            {k_objects, objects_arr},
        });

        const std::uint64_t off_table_offset = out.size();
        for (const auto off : offsets) {
            out.push_back(static_cast<std::byte>((off >> 8) & 0xffU));
            out.push_back(static_cast<std::byte>(off & 0xffU));
        }
        auto push64_be = [&](std::uint64_t v) {
            for (int shift = 56; shift >= 0; shift -= 8) {
                out.push_back(static_cast<std::byte>((v >> shift) & 0xffU));
            }
        };
        for (int i = 0; i < 6; ++i) out.push_back(std::byte{0});
        out.push_back(std::byte{2}); // offsetIntSize = 2
        out.push_back(std::byte{1}); // objectRefSize = 1
        push64_be(offsets.size());
        push64_be(root_idx);
        push64_be(off_table_offset);
        return std::make_shared<const std::vector<std::byte>>(std::move(out));
    }
    std::unordered_set<std::string> virtual_cache_images_;
    std::string controlling_tty_;

    [[nodiscard]] bool is_virtual_char_device(std::string_view path) const {
        if (path == "/dev/null" || path == "/dev/zero" || path == "/dev/urandom" ||
            path == "/dev/random" || path == "/dev/ptmx") {
            return true;
        }
        if (path == "/dev/tty") return !controlling_tty_.empty() && io_engine_->has_pty_slave(controlling_tty_);
        return path.starts_with("/dev/ttys") && io_engine_->has_pty_slave(path);
    }

    [[nodiscard]] std::string normalize_virtual_dir(std::string_view path) const {
        if (path.empty() || path.front() != '/') return {};
        std::vector<std::string_view> parts;
        std::size_t pos = 0U;
        while (pos < path.size()) {
            while (pos < path.size() && path[pos] == '/') ++pos;
            if (pos >= path.size()) break;
            std::size_t next = path.find('/', pos);
            if (next == std::string_view::npos) next = path.size();
            const std::string_view seg = path.substr(pos, next - pos);
            if (seg == "..") {
                if (!parts.empty()) parts.pop_back();
            } else if (seg != ".") {
                parts.push_back(seg);
            }
            pos = next;
        }
        if (parts.empty()) return "/";
        std::string out;
        for (const auto seg : parts) {
            out.push_back('/');
            out.append(seg);
        }
        return out;
    }

    [[nodiscard]] std::string expand_virtual_framework_symlinks(std::string_view path, bool follow_leaf) const {
        std::string cur = normalize_virtual_dir(path);
        if (cur.empty() || virtual_framework_symlinks_.empty()) return cur;
        for (int hops = 0; hops < 8; ++hops) {
            bool changed = false;
            std::size_t pos = 1U;
            while (pos <= cur.size()) {
                const std::size_t slash = cur.find('/', pos);
                const bool at_leaf = (slash == std::string::npos);
                if (at_leaf && !follow_leaf) break;
                const std::string prefix = at_leaf ? cur : cur.substr(0U, slash);
                if (const auto it = virtual_framework_symlinks_.find(prefix); it != virtual_framework_symlinks_.end()) {
                    const std::size_t parent_slash = prefix.rfind('/');
                    const std::string parent = (parent_slash == std::string::npos) ? "" : prefix.substr(0U, parent_slash);
                    std::string next = parent + "/" + it->second;
                    if (!at_leaf) next += cur.substr(slash);
                    cur = std::move(next);
                    changed = true;
                    break;
                }
                if (at_leaf) break;
                pos = slash + 1U;
            }
            if (!changed) break;
        }
        return cur;
    }

    [[nodiscard]] std::optional<std::string> virtual_framework_symlink_target(std::string_view path) const {
        if (virtual_framework_symlinks_.empty()) return std::nullopt;
        const std::string expanded = expand_virtual_framework_symlinks(path, false);
        if (const auto it = virtual_framework_symlinks_.find(expanded); it != virtual_framework_symlinks_.end()) {
            return it->second;
        }
        return std::nullopt;
    }

    [[nodiscard]] bool is_virtual_framework_dir(std::string_view path) const {
        if (virtual_framework_dirs_.empty()) return false;
        const std::string norm = expand_virtual_framework_symlinks(path, true);
        return !norm.empty() && virtual_framework_dirs_.contains(norm);
    }

    [[nodiscard]] std::optional<std::string> virtual_cache_image_path(std::string_view path) const {
        if (virtual_cache_images_.empty()) return std::nullopt;
        const std::string norm = expand_virtual_framework_symlinks(path, true);
        if (!norm.empty() && virtual_cache_images_.contains(norm)) return norm;
        return std::nullopt;
    }
    // FG_NOSIGPIPE of each host standard stream's open file description,
    // indexed by stream (0, 1 or 2). fcntl(2) F_SETNOSIGPIPE through any
    // descriptor naming a stream changes that stream's entry, so every dup(2)
    // copy reports the same flag. Each starts clear, as for a fresh open.
    std::array<bool, 3> no_sigpipe_{};

    // The host standard stream guest descriptor fd names, or -1 for a
    // regular-file descriptor or an unknown descriptor.
    [[nodiscard]] std::int32_t stream_of(std::int32_t fd) const noexcept {
        const auto found = descriptors_.find(fd);
        return found == descriptors_.end() ? -1 : found->second.stream;
    }

    [[nodiscard]] bool is_open(std::int32_t fd) const noexcept {
        return descriptors_.contains(fd);
    }

    [[nodiscard]] GuestFile* file_of(std::int32_t fd) const noexcept {
        const auto found = descriptors_.find(fd);
        return found == descriptors_.end() ? nullptr : found->second.file.get();
    }

    [[nodiscard]] macosarm::GuestIoObject* io_of(std::int32_t fd) const noexcept {
        const auto found = descriptors_.find(fd);
        return found == descriptors_.end() ? nullptr : found->second.io.get();
    }

    [[nodiscard]] std::int32_t allocate_descriptor(GuestDescriptor desc) {
        std::int32_t lowest = 0;
        for (const auto& entry : descriptors_) {
            if (entry.first != lowest) break;
            if (lowest == std::numeric_limits<std::int32_t>::max()) return -1;
            ++lowest;
        }
        descriptors_.emplace(lowest, std::move(desc));
        return lowest;
    }

    [[nodiscard]] macosarm::GuestIoDescriptorBridge io_bridge() {
        return {
            [this](std::int32_t fd) -> std::shared_ptr<void> {
                const auto found = descriptors_.find(fd);
                if (found == descriptors_.end()) return nullptr;
                auto copy = std::make_shared<GuestDescriptor>(found->second);
                copy->close_on_exec = false;
                copy->guard.reset();
                copy->guard_flags = 0U;
                return copy;
            },
            [this](std::shared_ptr<void> boxed) -> std::int32_t {
                auto desc = std::static_pointer_cast<GuestDescriptor>(std::move(boxed));
                if (!desc) return -1;
                if (desc->file) all_files_.push_back(desc->file);
                return allocate_descriptor(*desc);
            },
            [this](std::span<HostPollQuery> queries) -> std::uint32_t {
                return query_descriptor_readiness(queries);
            },
            [this](std::int32_t fd) -> std::shared_ptr<macosarm::GuestIoObject> {
                const auto found = descriptors_.find(fd);
                if (found == descriptors_.end()) return nullptr;
                return found->second.io;
            },
            [this](std::int32_t fd, std::uint64_t since_seq) -> HostVnodeEventResult {
                return query_vnode_events(fd, since_seq);
            },
            [this](std::uint32_t pid) -> HostChildWaitResult {
                return peek_child_exit(pid);
            },
        };
    }

    static bool within_root(const std::filesystem::path& root, const std::filesystem::path& path) {
        return std::mismatch(root.begin(), root.end(), path.begin(), path.end()).first == root.end();
    }

    static std::string virtual_path(const std::filesystem::path& root, const std::filesystem::path& path) {
        const auto relative = link_text(path.lexically_relative(root));
        return relative.empty() || relative == "." ? "/" : "/" + relative;
    }

    static std::filesystem::path from_guest_text(std::string_view text, std::error_code& error) {
        error.clear();
        try { return std::filesystem::path{std::u8string(text.begin(), text.end())}; }
        catch (const std::filesystem::filesystem_error& failure) { error = failure.code(); return {}; }
    }

    macosarm::HostDescriptorPathResult bind_directory(std::int32_t fd, std::string_view path) const {
        if (!file_root_) return {{}, macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {{}, macosarm::kDarwinErrnoEnoent};
        if (path.front() == '/' || fd == macosarm::kDarwinAtFdcwd) return {std::string(path), 0};
        if (!is_open(fd)) return {{}, macosarm::kDarwinErrnoEbadf};
        const auto* directory = file_of(fd);
        if (!directory || !directory->directory) return {{}, macosarm::kDarwinErrnoEnotdir};
        if (directory->unlinked) return {{}, macosarm::kDarwinErrnoEnoent};
        return {directory->guest_path + (directory->guest_path == "/" ? "" : "/") + std::string(path), 0};
    }

    macosarm::HostReadlinkResult virtual_link_text(const std::filesystem::path& target) const {
        std::string text;
        if (target.is_absolute()) {
            std::error_code error;
            const auto root = host_canonical_path(*file_root_, error);
            if (error) return {{}, guest_file_error(error)};
            if (!within_root(root, target)) return {{}, macosarm::kDarwinErrnoEacces};
            const auto relative = target.lexically_relative(root);
            std::size_t depth = 0;
            for (const auto& component : relative) {
                if (component == "..") {
                    if (depth == 0) return {{}, macosarm::kDarwinErrnoEacces};
                    --depth;
                } else if (component != "." && !component.empty()) ++depth;
            }
            const auto raw = link_text(target), prefix = link_text(root);
            if (raw == prefix) text = "/";
            else if (raw.starts_with(prefix) && raw.size() > prefix.size() && raw[prefix.size()] == '/') {
                text = raw.substr(prefix.size());
            } else text = relative.empty() || relative == "." ? "/" : "/" + link_text(relative);
        } else text = link_text(target);
        if (text.size() > macosarm::kDarwinSymlinkReadLimit) return {{}, macosarm::kDarwinErrnoEnametoolong};
        return {std::move(text), 0};
    }

    struct ExistingPath {
        std::filesystem::path host;
        std::string guest;
        std::uint32_t error{};
        bool creating{};
    };

    enum class LeafMode { follow, create_file, create_exclusive, create_directory, no_follow, rename_file, rename_directory };

    ExistingPath resolve_path(std::string_view path, LeafMode leaf = LeafMode::follow, bool reject_symlinks = false,
                              bool reject_final_symlink = false) const {
        if (!file_root_) return {{}, {}, macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {{}, {}, macosarm::kDarwinErrnoEnoent};
        if (path.find('\0') != std::string_view::npos || path.find_first_of("\\:") != std::string_view::npos) {
            return {{}, {}, macosarm::kDarwinErrnoEinval};
        }
        if (path.front() != '/' && effective_directory_unlinked()) return {{}, {}, macosarm::kDarwinErrnoEnoent};
        std::error_code error;
        const auto root = host_canonical_path(*file_root_, error);
        if (error) return {{}, {}, guest_file_error(error)};
        auto resolved = root;
        if (path.front() != '/') {
            const auto cwd = from_guest_text(effective_directory().substr(1), error);
            if (error) return {{}, {}, guest_file_error(error)};
            resolved = host_canonical_path(root / cwd, error);
            if (error) return {{}, {}, guest_file_error(error)};
        }
        if (!within_root(root, resolved)) return {{}, {}, macosarm::kDarwinErrnoEacces};
        struct Component { std::string name; bool from_link; };
        const auto split = [](std::string_view text, bool from_link) {
            std::vector<Component> result;
            for (std::size_t start = 0; start < text.size();) {
                const auto end = text.find('/', start);
                const auto part = text.substr(start, end == std::string_view::npos ? end : end - start);
                if (!part.empty()) result.push_back({std::string(part), from_link});
                if (end == std::string_view::npos) break;
                start = end + 1;
            }
            return result;
        };
        const auto initial = split(path, false);
        std::deque<Component> components(initial.begin(), initial.end());
        bool require_directory = path.back() == '/';
        unsigned traversed_links = 0;
        while (!components.empty()) {
            if (!std::filesystem::is_directory(resolved, error)) {
                return {{}, {}, error ? guest_file_error(error) : macosarm::kDarwinErrnoEnotdir};
            }
            const auto component = std::move(components.front());
            components.pop_front();
            if (component.name == ".") continue;
            if (component.name == "..") {
                if (resolved == root && component.from_link) return {{}, {}, macosarm::kDarwinErrnoEacces};
                if (resolved != root) resolved = resolved.parent_path();
                continue;
            }
            const auto native = from_guest_text(component.name, error);
            if (error) return {{}, {}, guest_file_error(error)};
            const auto candidate = resolved / native;
            const bool last = components.empty();
            const auto status = host_symlink_status(candidate, error);
            if (error && error != std::errc::no_such_file_or_directory) return {{}, {}, guest_file_error(error)};
            if (error == std::errc::no_such_file_or_directory || status.type() == std::filesystem::file_type::not_found) {
                if (last && (leaf == LeafMode::create_directory || leaf == LeafMode::rename_directory ||
                    (!require_directory && (leaf == LeafMode::create_file || leaf == LeafMode::create_exclusive ||
                                            leaf == LeafMode::rename_file)))) {
                    return {candidate, virtual_path(root, candidate), 0, true};
                }
                return {{}, {}, macosarm::kDarwinErrnoEnoent};
            }
            if (std::filesystem::is_symlink(status) && (reject_symlinks ||
                (reject_final_symlink && last && !require_directory && leaf != LeafMode::create_exclusive))) {
                return {{}, {}, 62}; // ELOOP
            }
            if (std::filesystem::is_symlink(status) && (!last || require_directory ||
                                                       leaf == LeafMode::follow || leaf == LeafMode::create_file)) {
                if (++traversed_links > 32) return {{}, {}, 62}; // XNU MAXSYMLINKS / ELOOP.
                const auto target = read_host_link(candidate);
                if (target.error != 0) return {{}, {}, target.error};
                const auto visible = virtual_link_text(target.target);
                if (!visible) return {{}, {}, visible.error};
                if (visible.target.empty()) return {{}, {}, macosarm::kDarwinErrnoEnoent};
                if (visible.target.find_first_of("\\:") != std::string::npos) return {{}, {}, macosarm::kDarwinErrnoEinval};
                std::size_t expanded_size = visible.target.size();
                for (const auto& rest : components) expanded_size += rest.name.size() + 1;
                if (expanded_size >= macosarm::kDarwinMaxPathLength) return {{}, {}, macosarm::kDarwinErrnoEnametoolong};
                if (last && visible.target.back() == '/') require_directory = true;
                if (visible.target.front() == '/') resolved = root;
                auto expanded = split(visible.target, true);
                for (auto it = expanded.rbegin(); it != expanded.rend(); ++it) components.push_front(std::move(*it));
                continue;
            }
            if (last && require_directory && !std::filesystem::is_directory(status)) return {{}, {}, macosarm::kDarwinErrnoEnotdir};
            if (last && leaf != LeafMode::follow && leaf != LeafMode::create_file && leaf != LeafMode::no_follow) {
                return {candidate, virtual_path(root, candidate), 0};
            }
            auto next = host_canonical_path(candidate, error, false);
            if (error) return {{}, {}, guest_file_error(error)};
            if (!within_root(root, next)) return {{}, {}, macosarm::kDarwinErrnoEacces};
            resolved = std::move(next);
        }
        if (require_directory && !std::filesystem::is_directory(resolved, error)) {
            return {{}, {}, error ? guest_file_error(error) : macosarm::kDarwinErrnoEnotdir};
        }
        return {resolved, virtual_path(root, resolved), 0};
    }

    static bool names_path(std::string_view candidate, std::string_view path, bool include_descendants) {
        return candidate == path || (include_descendants && candidate.starts_with(path) &&
                                    candidate.size() > path.size() && candidate[path.size()] == '/');
    }

    void retire_path_name(const std::string& path, bool include_descendants) {
        const auto belongs = [&](std::string_view candidate) {
            return names_path(candidate, path, include_descendants);
        };
        for (auto it = file_identities_.begin(); it != file_identities_.end();) {
            if (belongs(it->first)) it = file_identities_.erase(it);
            else ++it;
        }
        for (auto it = all_files_.begin(); it != all_files_.end();) {
            if (auto file = it->lock()) {
                if (belongs(file->guest_path)) {
                    if (!file->unlinked && file->ofd_id != 0U && file_meta_store_) {
                        file_meta_store_->detach_unlinked_xattrs(file->guest_path, file->ofd_id);
                    }
                    file->unlinked = true;
                    file->directory_snapshot.clear();
                    file->directory_loaded = false;
                }
                ++it;
            } else {
                it = all_files_.erase(it);
            }
        }
        if (file_meta_store_) {
            file_meta_store_->remove_xattrs(path, include_descendants);
        }
        if (belongs(current_directory_)) current_directory_unlinked_ = true;
        for (auto& [tid, td] : thread_directories_) {
            static_cast<void>(tid);
            if (belongs(td.path)) td.unlinked = true;
        }
    }

    void move_path_name(const std::string& from, const std::string& to, bool directory) {
        if (file_meta_store_) {
            file_meta_store_->move_path(from, to, directory);
        }
        std::map<std::string, std::uint64_t> moved;
        for (auto it = file_identities_.begin(); it != file_identities_.end();) {
            if (names_path(it->first, from, directory)) {
                moved.emplace(to + it->first.substr(from.size()), it->second);
                it = file_identities_.erase(it);
            } else ++it;
        }
        while (!moved.empty()) {
            auto entry = moved.extract(moved.begin());
            file_identities_.erase(entry.key());
            file_identities_.insert(std::move(entry));
        }
        for (auto it = all_files_.begin(); it != all_files_.end();) {
            if (auto file = it->lock()) {
                if (!file->unlinked && names_path(file->guest_path, from, directory)) {
                    file->guest_path = to + file->guest_path.substr(from.size());
                }
                ++it;
            } else it = all_files_.erase(it);
        }
        if (!current_directory_unlinked_ && names_path(current_directory_, from, directory)) {
            current_directory_ = to + current_directory_.substr(from.size());
        }
        for (auto& [tid, td] : thread_directories_) {
            static_cast<void>(tid);
            if (!td.unlinked && names_path(td.path, from, directory)) {
                td.path = to + td.path.substr(from.size());
            }
        }
    }

#if defined(_WIN32)
    std::uint32_t prepare_file_handles(const std::string& path, bool descendants, bool by_identity) {
        for (auto it = all_files_.begin(); it != all_files_.end();) {
            auto file = it->lock();
            if (!file) { it = all_files_.erase(it); continue; }
            ++it;
            if (file->directory || file->symlink || file->unlinked || file->identity_handle == by_identity ||
                !names_path(file->guest_path, path, descendants)) continue;
            const auto current = reinterpret_cast<HANDLE>(::_get_osfhandle(file->native_fd));
            const DWORD access = !file->writable() ? GENERIC_READ : !file->readable() ? GENERIC_WRITE
                                                                                  : GENERIC_READ | GENERIC_WRITE;
            HANDLE replacement = INVALID_HANDLE_VALUE;
            if (by_identity) replacement = open_identity_handle(current, access);
            else {
                const auto location = resolve_path(file->guest_path);
                if (location.error != 0) return location.error;
                replacement = ::CreateFileW(location.host.c_str(), access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
                if (replacement != INVALID_HANDLE_VALUE) {
                    FILE_ID_INFO before{}, after{};
                    if (::GetFileInformationByHandleEx(current, FileIdInfo, &before, sizeof(before)) == 0 ||
                        ::GetFileInformationByHandleEx(replacement, FileIdInfo, &after, sizeof(after)) == 0) {
                        const auto failure = ::GetLastError();
                        ::CloseHandle(replacement);
                        return guest_file_error(std::error_code(static_cast<int>(failure), std::system_category()));
                    }
                    if (!same_windows_file_id(before, after)) {
                        ::CloseHandle(replacement);
                        return macosarm::kDarwinErrnoEio;
                    }
                }
            }
            if (replacement == INVALID_HANDLE_VALUE) {
                const DWORD failure = ::GetLastError();
                if (failure == ERROR_INVALID_PARAMETER || failure == ERROR_NOT_SUPPORTED || failure == ERROR_INVALID_FUNCTION) {
                    return macosarm::kDarwinErrnoEnotsup;
                }
                return guest_file_error(std::error_code(static_cast<int>(failure), std::system_category()));
            }
            if (const auto failure = file->adopt_handle(replacement, by_identity); failure != 0) return failure;
        }
        return 0;
    }
#endif

    std::uint64_t identity_for(const std::string& path) {
        const auto [entry, inserted] = file_identities_.try_emplace(path, next_file_identity_);
        if (inserted) ++next_file_identity_;
        return entry->second;
    }

    std::uint64_t regular_identity_for(const std::string& path, const NativeFileKey& key) {
        const auto [entry, inserted] = regular_file_identities_.try_emplace(key, next_file_identity_);
        if (inserted) ++next_file_identity_;
        file_identities_.insert_or_assign(path, entry->second);
        return entry->second;
    }

    macosarm::HostFileStatus status_for(bool directory, std::int64_t size, std::uint64_t identity) const {
        macosarm::HostFileStatus status{};
        status.device = 1;
        status.inode = identity;
        status.mode = static_cast<std::uint16_t>(
            (directory ? macosarm::kDarwinModeDirectory : macosarm::kDarwinModeRegular) |
            (directory ? (writable_files_ ? 0700U : 0500U) : (writable_files_ ? 0600U : 0400U)));
        status.link_count = 1;
        status.user_id = macosarm::kDarwinSyntheticUserId;
        status.group_id = macosarm::kDarwinSyntheticGroupId;
        status.size = size;
        status.block_size = kGuestBlockSize;
        if (const auto ov = file_meta_overrides_.find(identity); ov != file_meta_overrides_.end()) {
            if (ov->second.perm_mode) {
                status.mode = static_cast<std::uint16_t>((status.mode & 0170000U) | (*ov->second.perm_mode & 07777U));
            }
            if (ov->second.uid) status.user_id = *ov->second.uid;
            if (ov->second.gid) status.group_id = *ov->second.gid;
            if (ov->second.flags) status.flags = *ov->second.flags;
        }
        return status;
    }

public:
    // stack_size must be the SessionConfig::stack_size the session maps, so
    // the limit the guest reads describes its real stack. A process inherits
    // its standard descriptors without FD_CLOEXEC.
    explicit ConsoleHost(std::uint64_t stack_size, std::optional<std::filesystem::path> file_root = std::nullopt,
                         bool writable_files = false, std::uint64_t wait_budget_nanoseconds = 5000000000ULL,
                         bool allow_external_network = false,
                         std::shared_ptr<macosarm::GuestIoEngine> shared_io = nullptr,
                         std::shared_ptr<macosarm::PosixShmRegistry> shared_shm = nullptr,
                         std::shared_ptr<macosarm::HostFileMetaStore> shared_file_meta = nullptr,
                         std::shared_ptr<macosarm::SysvIpcRegistry> shared_sysv_ipc = nullptr)
        : io_engine_(shared_io ? std::move(shared_io) : std::make_shared<macosarm::GuestIoEngine>(allow_external_network)),
          dns_config_(std::make_shared<macosarm::HostDnsConfig>()),
          shm_registry_(shared_shm ? std::move(shared_shm) : std::make_shared<macosarm::PosixShmRegistry>()),
          sysv_ipc_registry_(shared_sysv_ipc ? std::move(shared_sysv_ipc) : std::make_shared<macosarm::SysvIpcRegistry>()),
          file_meta_store_(shared_file_meta ? std::move(shared_file_meta) : std::make_shared<macosarm::HostFileMetaStore>()),
          descriptors_{{0, {0, false}}, {1, {1, false}}, {2, {2, false}}},
          stack_size_(stack_size), wait_budget_remaining_(wait_budget_nanoseconds),
          file_root_(std::move(file_root)), writable_files_(writable_files) {
        dns_config_->allow_external_network = io_engine_->allow_external_network();
        if (file_root_) {
            const std::filesystem::path root = *file_root_;
            dns_config_->read_etc_hosts = [root]() -> std::string {
                std::error_code ec;
                for (const char* rel : {"etc/hosts", "private/etc/hosts"}) {
                    const auto candidate = root / rel;
                    if (!std::filesystem::is_regular_file(candidate, ec) || ec) {
                        ec.clear();
                        continue;
                    }
                    std::ifstream in(candidate, std::ios::binary);
                    if (!in) continue;
                    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
                }
                return {};
            };
        }
        macosarm::install_host_mdns_unix_service(*io_engine_, dns_config_);

        // Clean-room virtual fallbacks for /etc/{hosts,services,protocols} when absent from sysroot.
        auto make_vbytes = [](std::string_view text) {
            auto buf = std::make_shared<std::vector<std::byte>>(text.size());
            if (!text.empty()) std::memcpy(buf->data(), text.data(), text.size());
            return buf;
        };
        virtual_framework_dirs_.insert("/etc");
        virtual_framework_dirs_.insert("/private");
        virtual_framework_dirs_.insert("/private/etc");
        auto vhosts = make_vbytes(macosarm::default_virtual_etc_hosts());
        auto vservices = make_vbytes(macosarm::default_virtual_etc_services());
        auto vprotocols = make_vbytes(macosarm::default_virtual_etc_protocols());
        virtual_files_.emplace("/etc/hosts", vhosts);
        virtual_files_.emplace("/private/etc/hosts", std::move(vhosts));
        virtual_files_.emplace("/etc/services", vservices);
        virtual_files_.emplace("/private/etc/services", std::move(vservices));
        virtual_files_.emplace("/etc/protocols", vprotocols);
        virtual_files_.emplace("/private/etc/protocols", std::move(vprotocols));
        auto vpasswd = make_vbytes(
            "nobody:*:-2:-2:Unprivileged User:/var/empty:/usr/bin/false\n"
            "root:*:0:0:System Administrator:/var/root:/bin/sh\n"
            "macosarm:*:501:20:mac-os-arm User:/Users/macosarm:/bin/zsh\n");
        auto vmaster_passwd = make_vbytes(
            "nobody:*:-2:-2::0:0:Unprivileged User:/var/empty:/usr/bin/false\n"
            "root:*:0:0::0:0:System Administrator:/var/root:/bin/sh\n"
            "macosarm:*:501:20::0:0:mac-os-arm User:/Users/macosarm:/bin/zsh\n");
        auto vgroup = make_vbytes(
            "wheel:*:0:root\n"
            "nogroup:*:-1:\n"
            "staff:*:20:root,macosarm\n"
            "admin:*:80:root,macosarm\n");
        virtual_files_.emplace("/etc/passwd", vpasswd);
        virtual_files_.emplace("/private/etc/passwd", std::move(vpasswd));
        virtual_files_.emplace("/etc/master.passwd", vmaster_passwd);
        virtual_files_.emplace("/private/etc/master.passwd", std::move(vmaster_passwd));
        virtual_files_.emplace("/etc/group", vgroup);
        virtual_files_.emplace("/private/etc/group", std::move(vgroup));
        virtual_framework_dirs_.insert("/Users");
        virtual_framework_dirs_.insert("/Users/macosarm");
        virtual_framework_dirs_.insert("/Users/macosarm/Library");
        virtual_framework_dirs_.insert("/Users/macosarm/Library/Preferences");
    }

    ~ConsoleHost() override {
        if (file_meta_store_) {
            file_meta_store_->release_all_posix_locks(process_id_);
        }
    }

    [[nodiscard]] std::shared_ptr<GuestFile> make_guest_file() {
        auto file = std::make_shared<GuestFile>();
        if (file_meta_store_) {
            file->ofd_id = file_meta_store_->allocate_ofd_id();
            file->meta_store_owner = file_meta_store_;
        }
        return file;
    }

    void set_process_id(std::uint32_t pid) noexcept { process_id_ = pid; }
    [[nodiscard]] const std::shared_ptr<macosarm::HostDnsConfig>& dns_config() const noexcept { return dns_config_; }
    [[nodiscard]] const std::shared_ptr<macosarm::PosixShmRegistry>& shm_registry() const noexcept { return shm_registry_; }
    [[nodiscard]] const std::shared_ptr<macosarm::HostFileMetaStore>& file_meta_store() const noexcept { return file_meta_store_; }
    void set_fsevents_bus(std::shared_ptr<macosarm::HostFSEventsBus> bus) noexcept { fsevents_bus_ = std::move(bus); }
    void notify_vnode_key(std::string_view key, std::uint32_t notes) {
        if (file_meta_store_ && !key.empty() && notes != 0U) {
            file_meta_store_->record_vnode_event(key, notes);
        }
    }
    void notify_vnode_file(const GuestFile& file, std::uint32_t notes) {
        const std::string key = file.unlinked
            ? macosarm::HostFileMetaStore::unlinked_ofd_key(file.ofd_id)
            : file.guest_path;
        notify_vnode_key(key, notes);
    }
    void notify_fs_event(std::string_view guest_path, std::uint32_t wire_flags) {
        if (fsevents_bus_ && !guest_path.empty()) {
            (void)fsevents_bus_->record_event(guest_path, wire_flags, true);
        }
        if (file_meta_store_ && !guest_path.empty()) {
            std::uint32_t notes = 0U;
            if ((wire_flags & macosarm::kFSEventWireItemModified) != 0U) notes |= macosarm::kDarwinNoteWrite;
            if ((wire_flags & (macosarm::kFSEventWireItemInodeMetaMod | macosarm::kFSEventWireItemChangeOwner)) != 0U) {
                notes |= macosarm::kDarwinNoteAttrib;
            }
            if (notes != 0U) {
                file_meta_store_->record_vnode_event(guest_path, notes);
            }
            if ((wire_flags & (macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemRemoved |
                               macosarm::kFSEventWireItemRenamed)) != 0U &&
                guest_path.size() > 1U && guest_path.front() == '/') {
                const auto slash = guest_path.find_last_of('/');
                const std::string_view parent = (slash == 0U || slash == std::string_view::npos)
                    ? std::string_view("/")
                    : guest_path.substr(0U, slash);
                file_meta_store_->record_vnode_event(parent, macosarm::kDarwinNoteWrite);
            }
        }
    }

    void set_spawn_environment(SpawnEnvironment env) noexcept { spawn_env_ = env; }

    void register_shared_cache_framework_dirs(const std::vector<macosarm::dyld::SharedCacheIndex>& indexes) {
        if (indexes.empty()) return;
        for (const auto& img : indexes.front().images) {
            virtual_cache_images_.insert(img.path);
            if (img.path.find(".framework/") == std::string::npos) continue;
            std::size_t pos = img.path.rfind('/');
            while (pos != std::string::npos && pos > 0U) {
                std::string dir = img.path.substr(0U, pos);
                if (dir == "/System" || dir == "/System/Library") break;
                virtual_framework_dirs_.insert(std::move(dir));
                pos = img.path.rfind('/', pos - 1U);
            }
            // Synthesize macOS bundle symlinks for every ".framework/Versions/<V>/<child>" segment:
            //   <fw>/Versions/Current -> <V>
            //   <fw>/<child>          -> Versions/<V>/<child>
            constexpr std::string_view kMarker = ".framework/Versions/";
            std::size_t search = 0U;
            while (true) {
                const std::size_t hit = img.path.find(kMarker, search);
                if (hit == std::string::npos) break;
                const std::string fw_root = img.path.substr(0U, hit + 10U); // includes ".framework"
                const std::size_t ver_start = hit + kMarker.size();
                const std::size_t ver_end = img.path.find('/', ver_start);
                if (ver_end == std::string::npos) break;
                const std::string ver = img.path.substr(ver_start, ver_end - ver_start);
                const std::size_t child_start = ver_end + 1U;
                const std::size_t child_end = img.path.find('/', child_start);
                const std::string child = child_end == std::string::npos
                    ? img.path.substr(child_start)
                    : img.path.substr(child_start, child_end - child_start);
                if (!ver.empty() && !child.empty()) {
                    virtual_framework_symlinks_.emplace(fw_root + "/Versions/Current", ver);
                    virtual_framework_symlinks_.emplace(fw_root + "/" + child, "Versions/" + ver + "/" + child);
                    virtual_framework_symlinks_.emplace(fw_root + "/Resources", "Versions/" + ver + "/Resources");
                    const std::string res_dir = fw_root + "/Versions/" + ver + "/Resources";
                    virtual_framework_dirs_.insert(res_dir);
                    const std::string info_plist_path = res_dir + "/Info.plist";
                    if (!virtual_files_.contains(info_plist_path)) {
                        const std::size_t fw_slash = fw_root.rfind('/');
                        const std::string fw_base = (fw_slash != std::string::npos && fw_root.size() > fw_slash + 11U)
                            ? fw_root.substr(fw_slash + 1U, fw_root.size() - fw_slash - 11U)
                            : child;
                        std::string plist =
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                            "<plist version=\"1.0\"><dict>\n"
                            "<key>CFBundleIdentifier</key><string>com.apple." + fw_base + "</string>\n"
                            "<key>CFBundleName</key><string>" + fw_base + "</string>\n"
                            "<key>CFBundleExecutable</key><string>" + fw_base + "</string>\n"
                            "<key>CFBundlePackageType</key><string>FMWK</string>\n"
                            "<key>CFBundleVersion</key><string>1</string>\n"
                            "</dict></plist>\n";
                        std::vector<std::byte> pbytes;
                        pbytes.reserve(plist.size());
                        for (char c : plist) pbytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(c)));
                        virtual_files_.emplace(info_plist_path, std::make_shared<const std::vector<std::byte>>(std::move(pbytes)));
                    }
                }
                search = ver_end + 1U;
            }
        }
        // Provide a clean-room fallback US-ANSI AppleKeyboardLayouts.bundle when the minimal
        // sysroot omits Apple's proprietary keyboard layout data, enabling HIToolbox/TSM
        // UCKeyTranslate, NSMenu Cmd+key shortcuts, and direct NSTextField typing.
        virtual_framework_dirs_.insert("/System/Library/Keyboard Layouts");
        virtual_framework_dirs_.insert("/System/Library/Keyboard Layouts/AppleKeyboardLayouts.bundle");
        virtual_framework_dirs_.insert("/System/Library/Keyboard Layouts/AppleKeyboardLayouts.bundle/Contents");
        virtual_framework_dirs_.insert("/System/Library/Keyboard Layouts/AppleKeyboardLayouts.bundle/Contents/Resources");
        virtual_files_.emplace(
            "/System/Library/Keyboard Layouts/AppleKeyboardLayouts.bundle/Contents/Info.plist",
            build_synthetic_keyboard_layouts_info_plist());
        virtual_files_.emplace(
            "/System/Library/Keyboard Layouts/AppleKeyboardLayouts.bundle/Contents/Resources/AppleKeyboardLayouts-L.dat",
            build_synthetic_us_keyboard_layouts_dat());
        virtual_framework_dirs_.insert("/usr/share");
        virtual_framework_dirs_.insert("/usr/share/langid");
        auto langid_inv = build_synthetic_langid_inv();
        virtual_files_.emplace("/usr/share/langid/langid.inv", langid_inv);
        virtual_files_.emplace("/usr/share/langid/langid_base.inv", std::move(langid_inv));
        virtual_framework_dirs_.insert("/usr/share/icu");
        virtual_files_.emplace("/usr/share/icu/icudt78l.dat", build_synthetic_icudt78l_dat());
        virtual_framework_dirs_.insert("/System/Library/Frameworks/AppKit.framework/Versions/C/Resources/Base.lproj");
        virtual_framework_dirs_.insert("/System/Library/Frameworks/AppKit.framework/Base.lproj");
        auto empty_nib = build_synthetic_empty_nib();
        virtual_files_.emplace(
            "/System/Library/Frameworks/AppKit.framework/Versions/C/Resources/Base.lproj/NSTextViewContextMenu.nib",
            empty_nib);
        virtual_files_.emplace(
            "/System/Library/Frameworks/AppKit.framework/Versions/C/Resources/NSTextViewContextMenu.nib",
            empty_nib);
        virtual_files_.emplace(
            "/System/Library/Frameworks/AppKit.framework/Base.lproj/NSTextViewContextMenu.nib",
            empty_nib);
        virtual_files_.emplace(
            "/System/Library/Frameworks/AppKit.framework/NSTextViewContextMenu.nib",
            std::move(empty_nib));
        if (!host_font_bridge_) {
            host_font_bridge_ = std::make_shared<macosarm::HostFontBridge>();
        }
        if (!host_font_bridge_->virtual_font_paths().empty()) {
            virtual_framework_dirs_.insert("/System/Library/Fonts");
            virtual_framework_dirs_.insert("/System/Library/Fonts/Supplemental");
        }
    }

    macosarm::HostFilesystemResult root_filesystem() const {
        if (!file_root_) return {{}, macosarm::kDarwinErrnoEnosys};
        std::error_code error;
        const auto root = host_canonical_path(*file_root_, error);
        if (error) return {{}, guest_file_error(error)};
        return native_filesystem_status(root, !writable_files_);
    }

    macosarm::HostFilesystemResult filesystem_status_path(std::string_view path) override {
        const auto location = resolve_path(path);
        if (location.error != 0) {
            if (location.error == macosarm::kDarwinErrnoEnoent &&
                (is_virtual_framework_dir(path) || find_virtual_file(path) != nullptr ||
                 virtual_framework_symlink_target(path).has_value())) {
                return root_filesystem();
            }
            return {{}, location.error};
        }
        return root_filesystem();
    }

    macosarm::HostFilesystemResult filesystem_status_fd(std::int32_t fd) override {
        if (!file_of(fd)) return {{}, is_open(fd) ? macosarm::kDarwinErrnoEinval : macosarm::kDarwinErrnoEbadf};
        return root_filesystem();
    }

    macosarm::HostFilesystemsResult filesystems(std::uint32_t flags) override {
        static_cast<void>(flags); // The virtual mount always reads fresh native capacity.
        if (!file_root_) return {{}, 0};
        auto result = root_filesystem();
        if (!result) return {{}, result.error};
        return {{std::move(result.status)}, 0};
    }

    static std::string attribute_name(std::string_view path) {
        if (path == "/") return "/";
        return std::string(path.substr(path.find_last_of('/') + 1));
    }

    macosarm::HostAttributesResult attributes_path(std::string_view path, bool nofollow, bool nofollow_any) override {
        const auto location = resolve_path(path, nofollow || nofollow_any ? LeafMode::no_follow : LeafMode::follow, nofollow_any);
        if (location.error != 0) {
            if (location.error == macosarm::kDarwinErrnoEnoent) {
                auto vres = (nofollow || nofollow_any) ? link_status(path) : path_status(path);
                if (vres) {
                    const std::string norm = expand_virtual_framework_symlinks(path, !(nofollow || nofollow_any));
                    const std::string full = norm.empty() ? std::string(path) : norm;
                    return {vres.status, attribute_name(full), {1, 0}, 0, full};
                }
            }
            return {{}, {}, {}, location.error};
        }
        auto result = nofollow || nofollow_any ? link_status(location.guest) : path_status(location.guest);
        if (!result) return {{}, {}, {}, result.error};
        return {result.status, attribute_name(location.guest), {1, 0}, 0, location.guest};
    }

    macosarm::HostAttributesResult attributes_fd(std::int32_t fd) override {
        const auto* file = file_of(fd);
        if (!file) return {{}, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEinval : macosarm::kDarwinErrnoEbadf};
        const auto result = file_status(fd);
        if (!result) return {{}, {}, {}, result.error};
        // A basename can outlive the removed namespace entry; only advertise full_path while still linked.
        std::optional<std::string> full;
        if (!file->unlinked && !file->guest_path.empty()) full = file->guest_path;
        return {result.status, attribute_name(file->guest_path), {1, 0}, 0, std::move(full)};
    }

    macosarm::HostPathOperationResult check_access(
        std::string_view path, std::uint32_t mode, std::uint32_t flags) override {
        if ((flags & macosarm::kDarwinAtResolveBeneath) != 0) return {macosarm::kDarwinErrnoEnotsup};
        const bool nofollow = (flags & (macosarm::kDarwinAtSymlinkNofollow | macosarm::kDarwinAtSymlinkNofollowAny)) != 0;
        const auto location = resolve_path(path, nofollow ? LeafMode::no_follow : LeafMode::follow,
                                           (flags & macosarm::kDarwinAtSymlinkNofollowAny) != 0);
        if (location.error != 0) {
            if (is_virtual_char_device(path)) {
                if ((mode & macosarm::kDarwinAccessExtendedMask) != 0) return {macosarm::kDarwinErrnoEnotsup};
                return {0};
            }
            if (location.error == macosarm::kDarwinErrnoEnoent && file_root_) {
                const auto floc = resolve_path(path, LeafMode::rename_file);
                if (floc.error == 0U && io_engine_->has_named_fifo(floc.guest)) {
                    if ((mode & macosarm::kDarwinAccessExtendedMask) != 0) return {macosarm::kDarwinErrnoEnotsup};
                    return {0};
                }
            }
            if (location.error == macosarm::kDarwinErrnoEnoent &&
                (is_virtual_framework_dir(path) || find_virtual_file(path) != nullptr)) {
                if ((mode & macosarm::kDarwinAccessExtendedMask) != 0) return {macosarm::kDarwinErrnoEnotsup};
                if ((mode & macosarm::kDarwinAccessWrite) != 0) return {macosarm::kDarwinErrnoEacces};
                return {0};
            }
            return {location.error};
        }
        // access1 ignores unused bits unless an extended authorization bit is
        // present. Those ACL-specific actions require a separate host contract.
        if ((mode & macosarm::kDarwinAccessExtendedMask) != 0) return {macosarm::kDarwinErrnoEnotsup};
        mode &= 7U;
        if (mode == 0) return {0};
        if ((mode & macosarm::kDarwinAccessWrite) != 0 && !writable_files_) return {macosarm::kDarwinErrnoErofs};
#if defined(_WIN32)
        const DWORD attributes = ::GetFileAttributesW(location.host.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            return {guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
        }
        const bool directory = (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (!directory && (attributes & FILE_ATTRIBUTE_READONLY) != 0 && (mode & macosarm::kDarwinAccessWrite) != 0) {
            return {macosarm::kDarwinErrnoEacces};
        }
        DWORD access = 0;
        if ((mode & macosarm::kDarwinAccessRead) != 0) access |= FILE_READ_DATA; // also FILE_LIST_DIRECTORY
        if ((mode & macosarm::kDarwinAccessWrite) != 0) access |= FILE_WRITE_DATA | (directory ? FILE_ADD_SUBDIRECTORY : 0U);
        if ((mode & macosarm::kDarwinAccessExecute) != 0) access |= FILE_EXECUTE; // also FILE_TRAVERSE
        const HANDLE handle = ::CreateFileW(location.host.c_str(), access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            return {guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
        }
        ::CloseHandle(handle);
        return {0};
#else
        const int native_flags = ((flags & macosarm::kDarwinAtEaccess) != 0 ? AT_EACCESS : 0) |
                                 (nofollow ? AT_SYMLINK_NOFOLLOW : 0);
        return {::faccessat(AT_FDCWD, location.host.c_str(), static_cast<int>(mode), native_flags) == 0 ? 0U
            : guest_file_error(std::error_code(errno, std::generic_category()))};
#endif
    }

    macosarm::HostPathOperationResult check_access_at(
        std::int32_t fd, std::string_view path, std::uint32_t mode, std::uint32_t flags) override {
        const auto bound = bind_directory(fd, path);
        return bound ? check_access(bound.path, mode, flags) : macosarm::HostPathOperationResult{bound.error};
    }

    macosarm::HostPathOperationResult set_path_times(std::string_view path, const macosarm::HostFileTimeUpdate& update) override {
        const auto location = resolve_path(path);
        if (location.error != 0) return {location.error};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto error = set_native_times_path(location.host, update);
        if (error == 0) {
            const auto observed = native_times_path(location.host);
            if (observed.error == 0) {
                for (const auto& weak : all_files_) {
                    if (auto file = weak.lock(); file && file->directory && !file->unlinked && file->guest_path == location.guest) {
                        file->directory_times = observed.times;
                    }
                }
            }
            notify_vnode_key(location.guest, macosarm::kDarwinNoteAttrib);
        }
        return {error};
    }

    macosarm::HostPathOperationResult set_file_times(std::int32_t fd, const macosarm::HostFileTimeUpdate& update) override {
        auto* file = file_of(fd);
        if (!file) return {is_open(fd) ? macosarm::kDarwinErrnoEinval : macosarm::kDarwinErrnoEbadf};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if (file->directory) {
            if (file->unlinked) return {macosarm::kDarwinErrnoEnoent};
            return set_path_times(file->guest_path, update);
        }
        if (file->symlink) return {macosarm::kDarwinErrnoEnotsup};
        const auto error = set_native_times_fd(file->native_fd, update);
        if (error == 0U) notify_vnode_file(*file, macosarm::kDarwinNoteAttrib);
        return {error};
    }

    macosarm::HostOpenResult shm_open_object(
        std::string_view name, std::uint32_t flags, std::uint32_t mode) override {
        static_cast<void>(mode);
        const auto opened = shm_registry_->open_object(name, flags);
        if (opened.error != 0U) return {0, opened.error};
        auto file = make_guest_file();
        file->shm_backing = opened.backing;
        file->status_flags = flags & macosarm::kDarwinOpenAccessMode;
        file->guest_path = std::string(name);
        file->identity = opened.identity;
        const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, true /* POSIX shm_open sets FD_CLOEXEC */, std::move(file)});
        if (fd < 0) return {0, kGuestErrnoEmfile};
        return {fd, 0U};
    }

    macosarm::HostPathOperationResult shm_unlink_object(std::string_view name) override {
        return {shm_registry_->unlink_object(name)};
    }

    HostPosixSemOpenResult open_posix_sem(
        std::string_view name, std::uint32_t flags, std::uint32_t mode, std::uint32_t value) override {
        static_cast<void>(mode);
        const auto opened = shm_registry_->semaphores().open_semaphore(name, flags, value);
        if (opened.error != 0U) return {0U, 0U, opened.error};
        // Per POSIX/XNU: repeated sem_open on the same named semaphore in one process returns the same handle.
        for (auto& [handle, entry] : posix_sems_) {
            if (entry.state && entry.state->id == opened.state->id) {
                ++entry.open_refs;
                return {handle, opened.state->id, 0U};
            }
        }
        const std::uint64_t handle = next_sem_handle_++;
        const std::uint64_t id = opened.state->id;
        posix_sems_.emplace(handle, OpenPosixSem{opened.state, 1U});
        return {handle, id, 0U};
    }

    macosarm::HostPathOperationResult close_posix_sem(std::uint64_t handle) override {
        const auto it = posix_sems_.find(handle);
        if (it == posix_sems_.end()) return {macosarm::kDarwinErrnoEinval};
        if (it->second.open_refs > 1U) {
            --it->second.open_refs;
        } else {
            posix_sems_.erase(it);
        }
        return {0U};
    }

    macosarm::HostPathOperationResult unlink_posix_sem(std::string_view name) override {
        return {shm_registry_->semaphores().unlink_semaphore(name)};
    }

    HostPosixSemOpResult trywait_posix_sem(std::uint64_t handle) override {
        const auto it = posix_sems_.find(handle);
        if (it == posix_sems_.end() || !it->second.state) return {0U, false, macosarm::kDarwinErrnoEinval};
        auto& st = *it->second.state;
        std::lock_guard<std::mutex> lock(st.mutex);
        if (st.value > 0U) {
            --st.value;
            return {st.id, true, 0U};
        }
        return {st.id, false, macosarm::kDarwinErrnoEagain};
    }

    std::optional<std::uint64_t> resolve_posix_sem_id(std::uint64_t handle) override {
        const auto it = posix_sems_.find(handle);
        if (it == posix_sems_.end() || !it->second.state) return std::nullopt;
        return it->second.state->id;
    }

    HostPosixSemOpResult post_posix_sem(std::uint64_t handle, bool consumed_by_waiter) override {
        const auto it = posix_sems_.find(handle);
        if (it == posix_sems_.end() || !it->second.state) return {0U, false, macosarm::kDarwinErrnoEinval};
        auto& st = *it->second.state;
        std::lock_guard<std::mutex> lock(st.mutex);
        if (!consumed_by_waiter) {
            if (st.value >= macosarm::PosixSemRegistry::kSemValueMax) {
                return {st.id, false, macosarm::kDarwinErrnoEoverflow};
            }
            ++st.value;
        }
        return {st.id, true, 0U};
    }

    HostFileportExportResult export_fileport_descriptor(std::int32_t fd) override {
        const auto it = descriptors_.find(fd);
        if (it == descriptors_.end()) return {{}, macosarm::kDarwinErrnoEbadf};
        // XNU rejects creating a fileport for a kqueue descriptor (ENOTSUP).
        if (it->second.io && it->second.io->kind() == macosarm::GuestIoKind::kqueue) {
            return {{}, macosarm::kDarwinErrnoEnotsup};
        }
        auto copy = std::make_shared<GuestDescriptor>(it->second);
        copy->close_on_exec = false;
        copy->guard.reset();
        copy->guard_flags = 0U;
        return {std::move(copy), 0U};
    }

    macosarm::HostOpenResult adopt_fileport_descriptor(std::shared_ptr<void> object) override {
        if (!object) return {0, macosarm::kDarwinErrnoEinval};
        const auto desc = std::static_pointer_cast<GuestDescriptor>(std::move(object));
        GuestDescriptor installed = *desc;
        installed.close_on_exec = false;
        installed.guard.reset();
        installed.guard_flags = 0U;
        const std::int32_t fd = allocate_descriptor(std::move(installed));
        if (fd < 0) return {0, kGuestErrnoEmfile};
        return {fd, 0U};
    }

    macosarm::SysvIpcRegistry* sysv_ipc_registry() override {
        return sysv_ipc_registry_.get();
    }

    std::string current_working_directory() override {
        return current_directory_.empty() ? std::string("/") : current_directory_;
    }

    std::vector<HostProcFdEntry> list_open_descriptors() override {
        std::vector<HostProcFdEntry> out;
        out.reserve(descriptors_.size());
        for (const auto& [fd, desc] : descriptors_) {
            std::uint32_t fdtype = 1U; // PROX_FDTYPE_VNODE
            if (desc.io) {
                switch (desc.io->kind()) {
                case macosarm::GuestIoKind::pipe_read:
                case macosarm::GuestIoKind::pipe_write:
                case macosarm::GuestIoKind::named_fifo:
                    fdtype = 6U; // PROX_FDTYPE_PIPE
                    break;
                case macosarm::GuestIoKind::unix_socket:
                case macosarm::GuestIoKind::inet_socket:
                    fdtype = 2U; // PROX_FDTYPE_SOCKET
                    break;
                case macosarm::GuestIoKind::kqueue:
                    fdtype = 5U; // PROX_FDTYPE_KQUEUE
                    break;
                default:
                    fdtype = 1U; // PROX_FDTYPE_VNODE (char device / pty)
                    break;
                }
            } else if (desc.file && desc.file->shm_backing) {
                fdtype = 3U; // PROX_FDTYPE_PSHM
            }
            out.push_back({fd, fdtype});
        }
        return out;
    }

    HostProcFdVnodeInfo describe_descriptor_vnode(std::int32_t fd) override {
        const auto it = descriptors_.find(fd);
        if (it == descriptors_.end()) return {0U, 0, 0U, {}, {}, macosarm::kDarwinErrnoEbadf};
        const auto st = file_status(fd);
        if (!st) return {0U, 0, 0U, {}, {}, st.error};
        HostProcFdVnodeInfo out{};
        out.status = st.status;
        out.guard_flags = it->second.guard_flags;
        if (it->second.file) {
            out.open_flags = it->second.file->status_flags;
            out.offset = it->second.file->offset();
            out.path = it->second.file->guest_path;
        } else if (it->second.io) {
            if (it->second.io->kind() == macosarm::GuestIoKind::unix_socket ||
                it->second.io->kind() == macosarm::GuestIoKind::inet_socket ||
                it->second.io->kind() == macosarm::GuestIoKind::kqueue ||
                it->second.io->kind() == macosarm::GuestIoKind::pipe_read ||
                it->second.io->kind() == macosarm::GuestIoKind::pipe_write) {
                return {0U, 0, 0U, {}, {}, macosarm::kDarwinErrnoEnotsup};
            }
            out.open_flags = it->second.io->status_flags();
            out.path = io_engine_->virtual_device_path(*it->second.io);
        } else {
            out.open_flags = (it->second.stream == 0) ? macosarm::kDarwinOpenReadOnly : macosarm::kDarwinOpenWriteOnly;
            out.path = "/dev/tty";
        }
        return out;
    }

    macosarm::HostOpenResult open_file(std::string_view path, std::uint32_t flags, std::uint32_t mode) override {
        const bool nb = (flags & macosarm::kDarwinOpenNonblock) != 0U;
        const bool cloexec = (flags & macosarm::kDarwinOpenCloseOnExec) != 0U;
        const auto finish_virtual_io = [&](macosarm::GuestIoEngine::SocketObjectResult res) -> macosarm::HostOpenResult {
            if (res.error != 0U) return {0, res.error};
            const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, cloexec, {}, std::move(res.object)});
            if (fd < 0) return {0, kGuestErrnoEmfile};
            return {fd, 0};
        };
        if (path == "/dev/null") return finish_virtual_io(io_engine_->open_char_device(macosarm::CharDeviceKind::dev_null, nb));
        if (path == "/dev/zero") return finish_virtual_io(io_engine_->open_char_device(macosarm::CharDeviceKind::dev_zero, nb));
        if (path == "/dev/urandom" || path == "/dev/random") {
            return finish_virtual_io(io_engine_->open_char_device(macosarm::CharDeviceKind::dev_random, nb));
        }
        if (path == "/dev/ptmx") return finish_virtual_io(io_engine_->open_pty_master(nb));
        if (path == "/dev/tty") {
            if (controlling_tty_.empty() || !io_engine_->has_pty_slave(controlling_tty_)) {
                return {0, 6U}; // ENXIO
            }
            return finish_virtual_io(io_engine_->open_pty_slave(controlling_tty_, nb));
        }
        if (path.starts_with("/dev/ttys") && io_engine_->has_pty_slave(path)) {
            return finish_virtual_io(io_engine_->open_pty_slave(path, nb));
        }
        if (path == "/dev" || path == "/dev/") {
            auto file = make_guest_file();
            file->status_flags = (flags & macosarm::kDarwinOpenAccessMode) | (nb ? macosarm::kDarwinOpenNonblock : 0U);
            file->directory = true;
            file->virtual_dev_dir = true;
            file->guest_path = "/dev";
            file->identity = identity_for("/dev");
            const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, cloexec, std::move(file)});
            if (fd < 0) return {0, kGuestErrnoEmfile};
            return {fd, 0};
        }
        if (!file_root_) return {0, macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {0, macosarm::kDarwinErrnoEnoent};
        if ((flags & macosarm::kDarwinOpenAccessMode) == macosarm::kDarwinOpenAccessMode) {
            return {0, macosarm::kDarwinErrnoEinval};
        }
        if (!writable_files_ && (flags & (macosarm::kDarwinOpenAccessMode | macosarm::kDarwinOpenCreate |
                      macosarm::kDarwinOpenTruncate)) != 0) {
            return {0, macosarm::kDarwinErrnoErofs};
        }
        const std::uint32_t allowed = macosarm::kDarwinOpenCloseOnExec | macosarm::kDarwinOpenDirectory |
            macosarm::kDarwinOpenSymlink |
            macosarm::kDarwinOpenNonblock | macosarm::kDarwinOpenNoFollow |
            macosarm::kDarwinOpenNoFollowAny | macosarm::kDarwinOpenNoctty | (writable_files_
            ? macosarm::kDarwinOpenAccessMode | macosarm::kDarwinOpenCreate | macosarm::kDarwinOpenTruncate |
                  macosarm::kDarwinOpenExclusive | macosarm::kDarwinOpenAppend : 0U);
        if ((flags & ~allowed) != 0 ||
            ((flags & macosarm::kDarwinOpenExclusive) != 0 && (flags & macosarm::kDarwinOpenCreate) == 0)) {
            return {0, macosarm::kDarwinErrnoEnotsup};
        }
        // O_SYMLINK: open the symlink node itself when the leaf is a symlink.
        if ((flags & macosarm::kDarwinOpenSymlink) != 0U && (flags & macosarm::kDarwinOpenCreate) == 0U) {
            const auto sloc = resolve_path(path, LeafMode::no_follow);
            if (sloc.error == 0U) {
                std::error_code ec;
                const auto st = host_symlink_status(sloc.host, ec);
                if (!ec && std::filesystem::is_symlink(st)) {
                    if ((flags & macosarm::kDarwinOpenDirectory) != 0U) return {0, macosarm::kDarwinErrnoEnotdir};
                    const auto link = read_host_link(sloc.host);
                    if (link.error != 0) return {0, link.error};
                    const auto vlink = virtual_link_text(link.target);
                    if (!vlink) return {0, vlink.error};
                    const auto times = native_times_path(sloc.host);
                    if (times.error != 0) return {0, times.error};
                    auto file = make_guest_file();
                    file->directory_times = times.times;
                    file->status_flags = (flags & macosarm::kDarwinOpenAccessMode) | (nb ? macosarm::kDarwinOpenNonblock : 0U);
                    file->symlink = true;
                    file->symlink_target = vlink.target;
                    file->guest_path = sloc.guest;
                    file->identity = identity_for(sloc.guest);
                    const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, cloexec, std::move(file)});
                    if (fd < 0) return {0, kGuestErrnoEmfile};
                    return {fd, 0};
                }
            } else if (sloc.error == macosarm::kDarwinErrnoEnoent) {
                if (const auto vtarget = virtual_framework_symlink_target(path)) {
                    if ((flags & macosarm::kDarwinOpenDirectory) != 0U) return {0, macosarm::kDarwinErrnoEnotdir};
                    auto file = make_guest_file();
                    file->status_flags = (flags & macosarm::kDarwinOpenAccessMode) | (nb ? macosarm::kDarwinOpenNonblock : 0U);
                    file->symlink = true;
                    file->symlink_target = *vtarget;
                    file->guest_path = expand_virtual_framework_symlinks(path, false);
                    file->identity = identity_for(file->guest_path);
                    const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, cloexec, std::move(file)});
                    if (fd < 0) return {0, kGuestErrnoEmfile};
                    return {fd, 0};
                }
            }
        }
        // Named FIFO lookup: check if canonical path is a virtual mkfifo node in io_engine_.
        if (const auto fifo_loc = resolve_path(path, LeafMode::rename_file);
            fifo_loc.error == 0U && io_engine_->has_named_fifo(fifo_loc.guest)) {
            if ((flags & macosarm::kDarwinOpenDirectory) != 0U) return {0, macosarm::kDarwinErrnoEnotdir};
            if ((flags & (macosarm::kDarwinOpenCreate | macosarm::kDarwinOpenExclusive)) ==
                (macosarm::kDarwinOpenCreate | macosarm::kDarwinOpenExclusive)) {
                return {0, macosarm::kDarwinErrnoEexist};
            }
            return finish_virtual_io(io_engine_->open_named_fifo(fifo_loc.guest, flags));
        }
        const auto location = resolve_path(path, (flags & macosarm::kDarwinOpenCreate) != 0
            ? ((flags & macosarm::kDarwinOpenExclusive) != 0 ? LeafMode::create_exclusive : LeafMode::create_file)
            : LeafMode::follow, (flags & macosarm::kDarwinOpenNoFollowAny) != 0,
            (flags & macosarm::kDarwinOpenNoFollow) != 0);
        if (location.error != 0) {
            if (location.error == macosarm::kDarwinErrnoEnoent &&
                (flags & (macosarm::kDarwinOpenCreate | macosarm::kDarwinOpenWriteOnly | macosarm::kDarwinOpenReadWrite)) == 0U) {
                if (is_virtual_framework_dir(path)) {
                    const std::string canonical = expand_virtual_framework_symlinks(path, true);
                    auto file = make_guest_file();
                    file->status_flags = macosarm::kDarwinOpenReadOnly | (nb ? macosarm::kDarwinOpenNonblock : 0U);
                    file->directory = true;
                    file->virtual_framework_dir = true;
                    file->guest_path = canonical;
                    file->identity = identity_for(canonical);
                    const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, cloexec, std::move(file)});
                    if (fd < 0) return {0, kGuestErrnoEmfile};
                    return {fd, 0};
                }
                if (auto vbytes = find_virtual_file(path)) {
                    if ((flags & macosarm::kDarwinOpenDirectory) != 0U) return {0, macosarm::kDarwinErrnoEnotdir};
                    const std::string canonical = expand_virtual_framework_symlinks(path, true);
                    auto file = make_guest_file();
                    file->status_flags = macosarm::kDarwinOpenReadOnly | (nb ? macosarm::kDarwinOpenNonblock : 0U);
                    file->virtual_file_bytes = std::move(vbytes);
                    file->guest_path = canonical;
                    file->identity = identity_for(canonical);
                    const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, cloexec, std::move(file)});
                    if (fd < 0) return {0, kGuestErrnoEmfile};
                    return {fd, 0};
                }
            }
            return {0, location.error};
        }
        if (!location.creating && (flags & (macosarm::kDarwinOpenCreate | macosarm::kDarwinOpenExclusive)) ==
            (macosarm::kDarwinOpenCreate | macosarm::kDarwinOpenExclusive)) return {0, 17};
        const auto& resolved = location.host;
        const bool creating = location.creating;
        std::error_code error;
        const bool directory = !creating && std::filesystem::is_directory(resolved, error);
        if (error) return {0, guest_file_error(error)};
        if (directory && (flags & (macosarm::kDarwinOpenAccessMode | macosarm::kDarwinOpenCreate |
                                  macosarm::kDarwinOpenTruncate | macosarm::kDarwinOpenAppend)) != 0) {
            return {0, macosarm::kDarwinErrnoEisdir};
        }
        if (!directory && (flags & macosarm::kDarwinOpenDirectory) != 0) return {0, macosarm::kDarwinErrnoEnotdir};
        if (!creating && !directory && !std::filesystem::is_regular_file(resolved, error)) {
            return {0, error ? guest_file_error(error) : macosarm::kDarwinErrnoEnotsup};
        }
#if !defined(_WIN32)
        if (directory && ::access(resolved.c_str(), R_OK) != 0) {
            return {0, guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        auto file = make_guest_file();
        file->directory = directory;
        file->guest_path = location.guest;
        file->identity = directory ? identity_for(file->guest_path) : 0;
        // Regular files and directories retain O_NONBLOCK in the shared
        // description. Their data operations do not wait for a peer.
        file->status_flags = flags & (macosarm::kDarwinOpenAccessMode | macosarm::kDarwinOpenAppend |
                                      macosarm::kDarwinOpenNonblock);
        if (directory) {
            const auto times = native_times_path(resolved);
            if (times.error != 0) return {0, times.error};
            file->directory_times = times.times;
        }
        if (!directory) {
            const auto access = flags & macosarm::kDarwinOpenAccessMode;
            const auto native_access = access == macosarm::kDarwinOpenReadOnly &&
                    (flags & macosarm::kDarwinOpenTruncate) != 0
                ? macosarm::kDarwinOpenReadWrite : access;
#if defined(_WIN32)
            const DWORD desired_access = native_access == macosarm::kDarwinOpenReadOnly ? GENERIC_READ
                                       : native_access == macosarm::kDarwinOpenWriteOnly ? GENERIC_WRITE
                                       : GENERIC_READ | GENERIC_WRITE;
            const bool create = (flags & macosarm::kDarwinOpenCreate) != 0;
            const bool truncate = (flags & macosarm::kDarwinOpenTruncate) != 0;
            const DWORD disposition = create
                ? ((flags & macosarm::kDarwinOpenExclusive) != 0 ? CREATE_NEW : truncate ? CREATE_ALWAYS : OPEN_ALWAYS)
                : (truncate ? TRUNCATE_EXISTING : OPEN_EXISTING);
            const DWORD attributes = create && (mode & 0222U) == 0 ? FILE_ATTRIBUTE_READONLY : FILE_ATTRIBUTE_NORMAL;
            // CRT open does not share deletion. Keep native handles usable after
            // guest unlink, then give the CRT descriptor ownership.
            HANDLE handle = ::CreateFileW(resolved.c_str(), desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, disposition, attributes, nullptr);
            if (handle == INVALID_HANDLE_VALUE) {
                return {0, guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
            }
            const int native_flags = (native_access == macosarm::kDarwinOpenReadOnly ? _O_RDONLY
                                    : native_access == macosarm::kDarwinOpenWriteOnly ? _O_WRONLY : _O_RDWR) |
                                     _O_BINARY | _O_NOINHERIT;
            const int native_fd = ::_open_osfhandle(reinterpret_cast<std::intptr_t>(handle), native_flags);
            if (native_fd < 0) {
                const auto failure = guest_file_error(std::error_code(errno, std::generic_category()));
                ::CloseHandle(handle);
                return {0, failure};
            }
#else
            int native_flags = native_access == macosarm::kDarwinOpenReadOnly ? O_RDONLY
                             : native_access == macosarm::kDarwinOpenWriteOnly ? O_WRONLY : O_RDWR;
            native_flags |= O_CLOEXEC;
            if ((flags & macosarm::kDarwinOpenNoFollow) != 0) native_flags |= O_NOFOLLOW;
            if ((flags & macosarm::kDarwinOpenCreate) != 0) native_flags |= O_CREAT;
            if ((flags & macosarm::kDarwinOpenExclusive) != 0) native_flags |= O_EXCL;
            if ((flags & macosarm::kDarwinOpenTruncate) != 0) native_flags |= O_TRUNC;
            const int native_fd = ::open(resolved.c_str(), native_flags, static_cast<mode_t>(mode & 0777U));
            if (native_fd < 0) return {0, guest_file_error(std::error_code(errno, std::generic_category()))};
#endif
            // Raw descriptor I/O never keeps host stdio read-ahead between
            // guest syscalls; another description's writes stay visible.
            file->native_fd = native_fd;
            const auto native = regular_status_fd(native_fd);
            if (native.error != 0) return {0, native.error};
            file->identity = regular_identity_for(file->guest_path, native.key);
        }
        std::int64_t lowest = 0;
        for (const auto& entry : descriptors_) {
            if (entry.first != lowest) break;
            ++lowest;
        }
        if (lowest > std::numeric_limits<std::int32_t>::max()) return {0, macosarm::kDarwinErrnoEmfile};
        const auto descriptor = static_cast<std::int32_t>(lowest);
        all_files_.erase(std::remove_if(all_files_.begin(), all_files_.end(), [](const auto& weak) { return weak.expired(); }), all_files_.end());
        all_files_.push_back(file);
        if (const auto found = shared_files_.find(file->identity); found != shared_files_.end()) {
            if (auto shared = found->second.lock()) {
                if (file->writable()) shared->writer = file;
                if ((flags & macosarm::kDarwinOpenTruncate) != 0) {
                    shared->padding.reset();
                    shared->observed_size = file->size();
                }
            }
        }
        const std::string opened_guest_path = file->guest_path;
        descriptors_.emplace(descriptor, GuestDescriptor{
            -1, (flags & macosarm::kDarwinOpenCloseOnExec) != 0, std::move(file)});
        if (creating) {
            notify_fs_event(opened_guest_path,
                macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemIsFile);
        } else if (!directory && (flags & macosarm::kDarwinOpenTruncate) != 0) {
            notify_fs_event(opened_guest_path,
                macosarm::kFSEventWireItemModified | macosarm::kFSEventWireItemIsFile);
        }
        return {descriptor, 0};
    }

    macosarm::HostPathOperationResult resize_file(std::int32_t fd, std::int64_t length) override {
        if (length < 0) return {macosarm::kDarwinErrnoEinval};
        if (!is_open(fd)) return {macosarm::kDarwinErrnoEbadf};
        auto* file = file_of(fd);
        if (!file || !file->writable()) return {macosarm::kDarwinErrnoEinval};
        if (file->directory) return {macosarm::kDarwinErrnoEisdir};
        const std::int64_t old_size = file->size();
        const auto result = file->resize(length);
        if (const auto found = shared_files_.find(file->identity); found != shared_files_.end()) {
            if (auto shared = found->second.lock()) {
                if (result) shared->padding.reset();
                shared->observe(file->size());
            }
        }
        if (result) {
            if (file->unlinked) {
                notify_vnode_file(*file, macosarm::kDarwinNoteWrite | macosarm::kDarwinNoteAttrib |
                    (length > old_size ? macosarm::kDarwinNoteExtend : 0U));
            } else {
                notify_fs_event(file->guest_path,
                    macosarm::kFSEventWireItemModified | macosarm::kFSEventWireItemInodeMetaMod |
                    macosarm::kFSEventWireItemIsFile);
                if (length > old_size) notify_vnode_key(file->guest_path, macosarm::kDarwinNoteExtend);
            }
        }
        return result;
    }

    macosarm::HostPathOperationResult resize_path(std::string_view path, std::int64_t length) override {
        if (length < 0) return {macosarm::kDarwinErrnoEinval};
        const auto opened = open_file(path, macosarm::kDarwinOpenWriteOnly, 0);
        if (!opened) return {opened.error};
        const auto result = resize_file(opened.descriptor, length);
        static_cast<void>(close(opened.descriptor));
        return result;
    }

    macosarm::HostOpenResult open_file_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t flags, std::uint32_t mode) override {
        const auto bound = bind_directory(dirfd, path);
        return bound ? open_file(bound.path, flags, mode) : macosarm::HostOpenResult{0, bound.error};
    }

    macosarm::HostPathOperationResult make_directory_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t mode) override {
        const auto bound = bind_directory(dirfd, path);
        return bound ? make_directory(bound.path, mode) : macosarm::HostPathOperationResult{bound.error};
    }

    macosarm::HostPathOperationResult remove_file_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t flags) override {
        if ((flags & ~macosarm::kDarwinAtRemovedir) != 0) return {macosarm::kDarwinErrnoEinval};
        const auto bound = bind_directory(dirfd, path);
        if (!bound) return {bound.error};
        return (flags & macosarm::kDarwinAtRemovedir) != 0 ? remove_directory(bound.path) : remove_file(bound.path);
    }

    macosarm::HostPathOperationResult rename_path_at(
        std::int32_t fromfd, std::string_view from, std::int32_t tofd, std::string_view to) override {
        const auto source = bind_directory(fromfd, from);
        if (!source) return {source.error};
        const auto target = bind_directory(tofd, to);
        return target ? rename_path(source.path, target.path) : macosarm::HostPathOperationResult{target.error};
    }

    macosarm::HostPathOperationResult rename_path_at_ex(
        std::int32_t fromfd, std::string_view from, std::int32_t tofd, std::string_view to, std::uint32_t flags) override {
        constexpr std::uint32_t kAllowed =
            macosarm::kDarwinRenameSeclude | macosarm::kDarwinRenameSwap |
            macosarm::kDarwinRenameExcl | macosarm::kDarwinRenameNofollowAny;
        if ((flags & ~kAllowed) != 0U ||
            ((flags & macosarm::kDarwinRenameSwap) != 0U && (flags & macosarm::kDarwinRenameExcl) != 0U)) {
            return {macosarm::kDarwinErrnoEinval};
        }
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto source_bound = bind_directory(fromfd, from);
        if (!source_bound) return {source_bound.error};
        const auto target_bound = bind_directory(tofd, to);
        if (!target_bound) return {target_bound.error};
        if ((flags & macosarm::kDarwinRenameExcl) != 0U) {
            const auto existing = resolve_path(target_bound.path, LeafMode::no_follow);
            if (existing.error == 0U) return {17U}; // EEXIST
            if (existing.error != macosarm::kDarwinErrnoEnoent) return {existing.error};
            return rename_path(source_bound.path, target_bound.path);
        }
        if ((flags & macosarm::kDarwinRenameSwap) != 0U) {
            const auto lhs = resolve_path(source_bound.path, LeafMode::no_follow);
            if (lhs.error != 0U) return {lhs.error};
            const auto rhs = resolve_path(target_bound.path, LeafMode::no_follow);
            if (rhs.error != 0U) return {rhs.error};
            if (lhs.guest == "/" || rhs.guest == "/") return {16U}; // EBUSY
            if (lhs.guest == rhs.guest) return {0U};
            std::error_code ec;
            const bool lhs_dir = std::filesystem::is_directory(host_symlink_status(lhs.host, ec));
            if (ec) return {guest_file_error(ec)};
            const bool rhs_dir = std::filesystem::is_directory(host_symlink_status(rhs.host, ec));
            if (ec) return {guest_file_error(ec)};
            if ((lhs_dir && names_path(rhs.guest, lhs.guest, true)) ||
                (rhs_dir && names_path(lhs.guest, rhs.guest, true))) {
                return {macosarm::kDarwinErrnoEinval};
            }
#if defined(_WIN32)
            if (lhs_dir) {
                if (const auto f = prepare_file_handles(lhs.guest, true, true); f != 0U) return {f};
            }
            if (rhs_dir) {
                if (const auto f = prepare_file_handles(rhs.guest, true, true); f != 0U) return {f};
            }
#endif
            const auto staging = lhs.host.parent_path() /
                (".macosarm_swap_" + std::to_string(next_swap_seq_++));
            if (const auto f1 = rename_host_path(lhs.host, staging); f1 != 0U) return {f1};
            if (const auto f2 = rename_host_path(rhs.host, lhs.host); f2 != 0U) {
                (void)rename_host_path(staging, lhs.host);
                return {f2};
            }
            if (const auto f3 = rename_host_path(staging, rhs.host); f3 != 0U) {
                (void)rename_host_path(lhs.host, rhs.host);
                (void)rename_host_path(staging, lhs.host);
                return {f3};
            }
            const std::string tmp_guest = "/.__macosarm_swap_tmp_" + std::to_string(next_swap_seq_++);
            move_path_name(lhs.guest, tmp_guest, lhs_dir);
            move_path_name(rhs.guest, lhs.guest, rhs_dir);
            move_path_name(tmp_guest, rhs.guest, lhs_dir);
            return {0U};
        }
        return rename_path(source_bound.path, target_bound.path);
    }

    macosarm::HostDescriptorPathResult path_by_object_id(
        std::int32_t fsid0, std::int32_t fsid1, std::uint64_t object_id) override {
        if (!file_root_) return {{}, macosarm::kDarwinErrnoEnosys};
        if (fsid0 != 1 || fsid1 != 0 || object_id == 0U) return {{}, macosarm::kDarwinErrnoEnoent};
        for (const auto& [guest_path, ident] : file_identities_) {
            if (ident == object_id) {
                if (guest_path.size() >= macosarm::kDarwinMaxPathLength) {
                    return {{}, macosarm::kDarwinErrnoEnametoolong};
                }
                return {guest_path, 0U};
            }
        }
        return {{}, macosarm::kDarwinErrnoEnoent};
    }

    struct ResolvedXattrTarget {
        std::string key;
        bool read_only_virtual{};
        bool directory{};
        std::uint32_t error{};
    };

    [[nodiscard]] ResolvedXattrTarget resolve_xattr_path(std::string_view path, std::uint32_t options) {
        if (path.empty()) return {{}, false, false, macosarm::kDarwinErrnoEnoent};
        if (path == "/dev" || path == "/dev/" || is_virtual_char_device(path)) {
            return {std::string(path), true, path == "/dev" || path == "/dev/", 0U};
        }
        if (!file_root_) return {{}, false, false, macosarm::kDarwinErrnoEnosys};
        const bool nofollow = (options & macosarm::kDarwinXattrNofollow) != 0U;
        const auto resolved = resolve_path(path, nofollow ? LeafMode::no_follow : LeafMode::follow);
        if (resolved.error != 0U) {
            if (resolved.error == macosarm::kDarwinErrnoEnoent) {
                if (is_virtual_framework_dir(path)) {
                    return {expand_virtual_framework_symlinks(path, true), true, true, 0U};
                }
                if (find_virtual_file(path)) {
                    return {expand_virtual_framework_symlinks(path, true), true, false, 0U};
                }
            }
            return {{}, false, false, resolved.error};
        }
        std::error_code ec;
        const auto st = host_symlink_status(resolved.host, ec);
        if (ec) return {{}, false, false, guest_file_error(ec)};
        return {resolved.guest, false, std::filesystem::is_directory(st), 0U};
    }

    [[nodiscard]] ResolvedXattrTarget resolve_xattr_fd(std::int32_t fd) {
        const auto* file = file_of(fd);
        if (file == nullptr) {
            return {{}, false, false, is_open(fd) ? macosarm::kDarwinErrnoEnotsup : kGuestErrnoEbadf};
        }
        if (file->virtual_dev_dir || file->virtual_framework_dir || file->virtual_file_bytes) {
            return {file->guest_path, true, file->directory, 0U};
        }
        if (file->shm_backing) {
            return {{}, false, false, macosarm::kDarwinErrnoEnotsup};
        }
        const std::string key = file->unlinked
            ? macosarm::HostFileMetaStore::unlinked_ofd_key(file->ofd_id)
            : file->guest_path;
        return {key, false, file->directory, 0U};
    }

    HostXattrDataResult get_xattr_path(
        std::string_view path, std::string_view name, std::uint32_t position,
        std::uint32_t options, bool size_only, std::size_t max_size) override {
        const auto target = resolve_xattr_path(path, options);
        if (target.error != 0U) return {{}, 0U, target.error};
        const auto r = file_meta_store_->get_xattr(target.key, name, position, size_only, max_size);
        return {r.bytes, r.total_size, r.error};
    }

    HostXattrDataResult get_xattr_fd(
        std::int32_t fd, std::string_view name, std::uint32_t position,
        std::uint32_t options, bool size_only, std::size_t max_size) override {
        static_cast<void>(options);
        const auto target = resolve_xattr_fd(fd);
        if (target.error != 0U) return {{}, 0U, target.error};
        const auto r = file_meta_store_->get_xattr(target.key, name, position, size_only, max_size);
        return {r.bytes, r.total_size, r.error};
    }

    macosarm::HostPathOperationResult set_xattr_path(
        std::string_view path, std::string_view name, std::span<const std::byte> value,
        std::uint32_t position, std::uint32_t options) override {
        const auto target = resolve_xattr_path(path, options);
        if (target.error != 0U) return {target.error};
        if (!writable_files_ || target.read_only_virtual) return {macosarm::kDarwinErrnoErofs};
        const auto err = file_meta_store_->set_xattr(target.key, name, value, position, options);
        if (err == 0U && !target.key.empty() && target.key.front() == '/') {
            notify_fs_event(target.key, macosarm::kFSEventWireItemInodeMetaMod |
                (target.directory ? macosarm::kFSEventWireItemIsDir : macosarm::kFSEventWireItemIsFile));
        }
        return {err};
    }

    macosarm::HostPathOperationResult set_xattr_fd(
        std::int32_t fd, std::string_view name, std::span<const std::byte> value,
        std::uint32_t position, std::uint32_t options) override {
        const auto target = resolve_xattr_fd(fd);
        if (target.error != 0U) return {target.error};
        if (!writable_files_ || target.read_only_virtual) return {macosarm::kDarwinErrnoErofs};
        const auto err = file_meta_store_->set_xattr(target.key, name, value, position, options);
        if (err == 0U && !target.key.empty()) {
            if (target.key.front() == '/') {
                notify_fs_event(target.key, macosarm::kFSEventWireItemInodeMetaMod |
                    (target.directory ? macosarm::kFSEventWireItemIsDir : macosarm::kFSEventWireItemIsFile));
            } else {
                notify_vnode_key(target.key, macosarm::kDarwinNoteAttrib);
            }
        }
        return {err};
    }

    macosarm::HostPathOperationResult remove_xattr_path(
        std::string_view path, std::string_view name, std::uint32_t options) override {
        const auto target = resolve_xattr_path(path, options);
        if (target.error != 0U) return {target.error};
        if (!writable_files_ || target.read_only_virtual) return {macosarm::kDarwinErrnoErofs};
        const auto err = file_meta_store_->remove_xattr(target.key, name);
        if (err == 0U && !target.key.empty() && target.key.front() == '/') {
            notify_fs_event(target.key, macosarm::kFSEventWireItemInodeMetaMod |
                (target.directory ? macosarm::kFSEventWireItemIsDir : macosarm::kFSEventWireItemIsFile));
        }
        return {err};
    }

    macosarm::HostPathOperationResult remove_xattr_fd(
        std::int32_t fd, std::string_view name, std::uint32_t options) override {
        static_cast<void>(options);
        const auto target = resolve_xattr_fd(fd);
        if (target.error != 0U) return {target.error};
        if (!writable_files_ || target.read_only_virtual) return {macosarm::kDarwinErrnoErofs};
        const auto err = file_meta_store_->remove_xattr(target.key, name);
        if (err == 0U && !target.key.empty()) {
            if (target.key.front() == '/') {
                notify_fs_event(target.key, macosarm::kFSEventWireItemInodeMetaMod |
                    (target.directory ? macosarm::kFSEventWireItemIsDir : macosarm::kFSEventWireItemIsFile));
            } else {
                notify_vnode_key(target.key, macosarm::kDarwinNoteAttrib);
            }
        }
        return {err};
    }

    HostXattrDataResult list_xattr_path(
        std::string_view path, std::uint32_t options, bool size_only, std::size_t max_size) override {
        const auto target = resolve_xattr_path(path, options);
        if (target.error != 0U) return {{}, 0U, target.error};
        const auto r = file_meta_store_->list_xattr(target.key, size_only, max_size);
        return {r.bytes, r.total_size, r.error};
    }

    HostXattrDataResult list_xattr_fd(
        std::int32_t fd, std::uint32_t options, bool size_only, std::size_t max_size) override {
        static_cast<void>(options);
        const auto target = resolve_xattr_fd(fd);
        if (target.error != 0U) return {{}, 0U, target.error};
        const auto r = file_meta_store_->list_xattr(target.key, size_only, max_size);
        return {r.bytes, r.total_size, r.error};
    }

    std::uint32_t clone_host_entry(
        const std::filesystem::path& src_host,
        const std::filesystem::path& dst_host,
        const std::string& src_guest,
        const std::string& dst_guest,
        std::uint32_t flags,
        std::uint32_t depth) {
        if (depth > 64U) return 62U; // ELOOP
        std::error_code ec;
        const auto st = host_symlink_status(src_host, ec);
        if (ec) return guest_file_error(ec);

        if (std::filesystem::is_symlink(st)) {
            const auto link = read_host_link(src_host);
            if (link.error != 0U) return link.error;
            const auto guest_target = virtual_link_text(link.target);
            if (!guest_target) return guest_target.error;
            const auto mk = make_symlink(guest_target.target, dst_guest);
            if (!mk) return mk.error;
            file_meta_store_->clone_xattrs(src_guest, dst_guest, false);
            return 0U;
        }
        if (std::filesystem::is_regular_file(st)) {
            std::filesystem::copy_file(src_host, dst_host, std::filesystem::copy_options::none, ec);
            if (ec) return guest_file_error(ec);
            const auto src_id = identity_for(src_guest);
            file_identities_.erase(dst_guest);
            const auto dst_id = identity_for(dst_guest);
            if (const auto mit = file_meta_overrides_.find(src_id); mit != file_meta_overrides_.end()) {
                FileMetaOverride copy = mit->second;
                if ((flags & macosarm::kDarwinCloneNoownercopy) != 0U) {
                    copy.uid.reset();
                    copy.gid.reset();
                }
                file_meta_overrides_[dst_id] = std::move(copy);
            }
            file_meta_store_->clone_xattrs(src_guest, dst_guest, false);
            notify_fs_event(dst_guest, macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemIsFile);
            return 0U;
        }
        if (std::filesystem::is_directory(st)) {
            if (names_path(dst_guest, src_guest, true)) return macosarm::kDarwinErrnoEinval;
            if (!std::filesystem::create_directory(dst_host, ec) || ec) {
                return ec ? guest_file_error(ec) : macosarm::kDarwinErrnoEexist;
            }
            file_identities_.erase(dst_guest);
            static_cast<void>(identity_for(dst_guest));
            std::filesystem::directory_iterator it(src_host, ec);
            if (ec) return guest_file_error(ec);
            for (const auto& entry : it) {
                const auto u8name = entry.path().filename().u8string();
                const std::string name(u8name.begin(), u8name.end());
                const std::string child_src_guest =
                    (src_guest == "/" ? std::string() : src_guest) + "/" + name;
                const std::string child_dst_guest =
                    (dst_guest == "/" ? std::string() : dst_guest) + "/" + name;
                const auto child_err = clone_host_entry(
                    entry.path(), dst_host / entry.path().filename(),
                    child_src_guest, child_dst_guest, flags, depth + 1U);
                if (child_err != 0U) return child_err;
            }
            file_meta_store_->clone_xattrs(src_guest, dst_guest, false);
            notify_fs_event(dst_guest, macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemIsDir);
            return 0U;
        }
        return macosarm::kDarwinErrnoEnotsup;
    }

    macosarm::HostPathOperationResult clone_resolved(
        const ExistingPath& source,
        std::int32_t dst_dirfd,
        std::string_view dst_path,
        std::uint32_t flags) {
        const auto dst_bound = bind_directory(dst_dirfd, dst_path);
        if (!dst_bound) return {dst_bound.error};
        const bool nofollow_any = (flags & macosarm::kDarwinCloneNofollowAny) != 0U;
        const auto target = resolve_path(dst_bound.path, LeafMode::rename_file, nofollow_any, false);
        if (target.error != 0U) return {target.error};
        if (!target.creating) return {macosarm::kDarwinErrnoEexist};
        return {clone_host_entry(source.host, target.host, source.guest, target.guest, flags, 0U)};
    }

    macosarm::HostPathOperationResult clone_file_at(
        std::int32_t src_dirfd, std::string_view src_path,
        std::int32_t dst_dirfd, std::string_view dst_path, std::uint32_t flags) override {
        constexpr std::uint32_t kAllowed =
            macosarm::kDarwinCloneNofollow | macosarm::kDarwinCloneNoownercopy |
            macosarm::kDarwinCloneAcl | macosarm::kDarwinCloneNofollowAny;
        if ((flags & ~kAllowed) != 0U) return {macosarm::kDarwinErrnoEinval};
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if (src_path.empty() || dst_path.empty()) return {macosarm::kDarwinErrnoEnoent};
        const auto src_bound = bind_directory(src_dirfd, src_path);
        if (!src_bound) return {src_bound.error};
        const bool nofollow = (flags & macosarm::kDarwinCloneNofollow) != 0U;
        const bool nofollow_any = (flags & macosarm::kDarwinCloneNofollowAny) != 0U;
        const auto source = resolve_path(
            src_bound.path, nofollow ? LeafMode::no_follow : LeafMode::follow, nofollow_any, false);
        if (source.error != 0U) return {source.error};
        return clone_resolved(source, dst_dirfd, dst_path, flags);
    }

    macosarm::HostPathOperationResult clone_file_fd(
        std::int32_t src_fd, std::int32_t dst_dirfd, std::string_view dst_path, std::uint32_t flags) override {
        constexpr std::uint32_t kAllowed =
            macosarm::kDarwinCloneNofollow | macosarm::kDarwinCloneNoownercopy |
            macosarm::kDarwinCloneAcl | macosarm::kDarwinCloneNofollowAny;
        if ((flags & ~kAllowed) != 0U) return {macosarm::kDarwinErrnoEinval};
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if (dst_path.empty()) return {macosarm::kDarwinErrnoEnoent};
        const auto* file = file_of(src_fd);
        if (file == nullptr) {
            return {is_open(src_fd) ? macosarm::kDarwinErrnoEnotsup : kGuestErrnoEbadf};
        }
        if (file->unlinked || file->guest_path.empty() ||
            file->virtual_dev_dir || file->virtual_framework_dir ||
            file->virtual_file_bytes || file->shm_backing || file->symlink) {
            return {file->unlinked ? macosarm::kDarwinErrnoEnoent : macosarm::kDarwinErrnoEnotsup};
        }
        const auto source = resolve_path(file->guest_path, LeafMode::follow);
        if (source.error != 0U) return {source.error};
        return clone_resolved(source, dst_dirfd, dst_path, flags);
    }

    HostAdvisoryLockResult advisory_lock_fcntl(
        std::int32_t fd, std::uint32_t caller_pid, bool ofd, bool query_only,
        std::int16_t type, std::int16_t whence, std::int64_t start, std::int64_t len) override {
        if (caller_pid != 0U) process_id_ = caller_pid;
        const auto* file = file_of(fd);
        if (file == nullptr) {
            if (!is_open(fd)) return {false, 2, 0, 0, 0, kGuestErrnoEbadf};
            return {false, 2, 0, 0, 0, 0U};
        }
        std::int64_t norm_start = 0;
        std::int64_t norm_end = 0;
        const auto rerr = macosarm::normalize_flock_range(
            start, len, whence, file->offset(), file->size(), norm_start, norm_end);
        if (rerr != 0U) return {false, 2, 0, 0, 0, rerr};

        const std::string key = file->unlinked
            ? macosarm::HostFileMetaStore::unlinked_ofd_key(file->ofd_id)
            : file->guest_path;
        macosarm::FileLockRequest req{};
        req.kind = ofd ? macosarm::FileLockKind::ofd : macosarm::FileLockKind::posix_pid;
        req.owner_id = ofd ? file->ofd_id : static_cast<std::uint64_t>(process_id_);
        req.holder_pid = ofd ? -1 : static_cast<std::int32_t>(process_id_);
        req.type = type;
        req.start = norm_start;
        req.end = norm_end;

        if (query_only) {
            const auto q = file_meta_store_->test_lock(key, req);
            return {q.conflict, q.type, q.pid, q.start, q.len, 0U};
        }
        const auto err = file_meta_store_->set_lock(key, req);
        return {false, 2, 0, 0, 0, err};
    }

    macosarm::HostPathOperationResult advisory_lock_flock(
        std::int32_t fd, std::uint32_t operation) override {
        const auto* file = file_of(fd);
        if (file == nullptr) {
            return {is_open(fd) ? 0U : kGuestErrnoEbadf};
        }
        std::int16_t lock_type = 0;
        if ((operation & macosarm::kDarwinFlockLockUn) != 0U) {
            lock_type = 2; // F_UNLCK
        } else if ((operation & macosarm::kDarwinFlockLockEx) != 0U) {
            lock_type = 3; // F_WRLCK
        } else if ((operation & macosarm::kDarwinFlockLockSh) != 0U) {
            lock_type = 1; // F_RDLCK
        } else {
            return {macosarm::kDarwinErrnoEinval};
        }
        const std::string key = file->unlinked
            ? macosarm::HostFileMetaStore::unlinked_ofd_key(file->ofd_id)
            : file->guest_path;
        macosarm::FileLockRequest req{};
        req.kind = macosarm::FileLockKind::bsd_flock;
        req.owner_id = file->ofd_id;
        req.holder_pid = -1;
        req.type = lock_type;
        req.start = 0;
        req.end = std::numeric_limits<std::int64_t>::max();
        return {file_meta_store_->set_lock(key, req)};
    }

    macosarm::HostPathOperationResult link_path_at(
        std::int32_t fromfd, std::string_view from, std::int32_t tofd, std::string_view to, std::uint32_t flags) override {
        if ((flags & ~macosarm::kDarwinAtSymlinkFollow) != 0) return {macosarm::kDarwinErrnoEinval};
        const auto source = bind_directory(fromfd, from);
        if (!source) return {source.error};
        const auto target = bind_directory(tofd, to);
        return target ? link_path(source.path, target.path, (flags & macosarm::kDarwinAtSymlinkFollow) != 0)
                      : macosarm::HostPathOperationResult{target.error};
    }

    macosarm::HostPathOperationResult make_symlink_at(
        std::string_view target, std::int32_t dirfd, std::string_view path) override {
        const auto bound = bind_directory(dirfd, path);
        return bound ? make_symlink(target, bound.path) : macosarm::HostPathOperationResult{bound.error};
    }

    macosarm::HostStatResult path_status_at(
        std::int32_t dirfd, std::string_view path, std::uint32_t flags) override {
        if ((flags & ~(macosarm::kDarwinAtSymlinkNofollow | macosarm::kDarwinAtFdonly)) != 0) {
            return {{}, macosarm::kDarwinErrnoEinval};
        }
        if ((flags & macosarm::kDarwinAtFdonly) != 0) return file_status(dirfd);
        const auto bound = bind_directory(dirfd, path);
        if (!bound) return {{}, bound.error};
        return (flags & macosarm::kDarwinAtSymlinkNofollow) != 0 ? link_status(bound.path) : path_status(bound.path);
    }

    macosarm::HostReadlinkResult read_link_at(std::int32_t dirfd, std::string_view path) override {
        const auto bound = bind_directory(dirfd, path);
        return bound ? read_link(bound.path) : macosarm::HostReadlinkResult{{}, bound.error};
    }

    macosarm::HostReadlinkResult read_link_fd(std::int32_t fd) override {
        if (!is_open(fd)) return {{}, macosarm::kDarwinErrnoEbadf};
        const auto* file = file_of(fd);
        if (file == nullptr || !file->symlink) return {{}, macosarm::kDarwinErrnoEinval};
        return {file->symlink_target, 0};
    }

    void set_active_thread_id(std::uint64_t thread_id) noexcept override {
        active_thread_id_ = thread_id;
    }

    void clear_thread_directory(std::uint64_t thread_id) noexcept override {
        thread_directories_.erase(thread_id);
    }

    macosarm::HostDirectoryChangeResult change_directory(std::string_view path) override {
        const auto resolved = resolve_path(path);
        if (resolved.error != 0) return {resolved.error};
        std::error_code error;
        if (!std::filesystem::is_directory(resolved.host, error)) {
            return {error ? guest_file_error(error) : macosarm::kDarwinErrnoEnotdir};
        }
#if !defined(_WIN32)
        if (::access(resolved.host.c_str(), X_OK) != 0) {
            return {guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        current_directory_ = resolved.guest;
        current_directory_unlinked_ = false;
        return {0};
    }

    macosarm::HostDirectoryChangeResult change_directory_fd(std::int32_t fd) override {
        if (!is_open(fd)) return {macosarm::kDarwinErrnoEbadf};
        const auto* file = file_of(fd);
        if (file == nullptr || !file->directory) return {macosarm::kDarwinErrnoEnotdir};
        if (file->unlinked) return {macosarm::kDarwinErrnoEnoent};
        return change_directory(file->guest_path);
    }

    macosarm::HostDirectoryChangeResult change_thread_directory(std::string_view path) override {
        const auto resolved = resolve_path(path);
        if (resolved.error != 0) return {resolved.error};
        std::error_code error;
        if (!std::filesystem::is_directory(resolved.host, error)) {
            return {error ? guest_file_error(error) : macosarm::kDarwinErrnoEnotdir};
        }
#if !defined(_WIN32)
        if (::access(resolved.host.c_str(), X_OK) != 0) {
            return {guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        thread_directories_[active_thread_id_] = {resolved.guest, false};
        return {0};
    }

    macosarm::HostDirectoryChangeResult change_thread_directory_fd(std::int32_t fd) override {
        if (fd == -1) {
            // XNU vfs_syscalls.c fchdir: __pthread_fchdir(-1) reverts to process CWD,
            // returning EBADF when the thread had no per-thread CWD set.
            return {thread_directories_.erase(active_thread_id_) != 0U ? 0U : macosarm::kDarwinErrnoEbadf};
        }
        if (!is_open(fd)) return {macosarm::kDarwinErrnoEbadf};
        const auto* file = file_of(fd);
        if (file == nullptr || !file->directory) return {macosarm::kDarwinErrnoEnotdir};
        if (file->unlinked) return {macosarm::kDarwinErrnoEnoent};
        return change_thread_directory(file->guest_path);
    }

    macosarm::HostPathOperationResult make_directory(std::string_view path, std::uint32_t mode) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto location = resolve_path(path, LeafMode::create_directory);
        if (location.error != 0) return {location.error};
        if (!location.creating) return {17}; // EEXIST, including an existing symlink.
#if defined(_WIN32)
        static_cast<void>(mode); // Directory ACLs are inherited from the host parent.
        const int result = ::_wmkdir(location.host.c_str());
#else
        const int result = ::mkdir(location.host.c_str(), static_cast<mode_t>(mode & 0777U));
#endif
        if (result != 0) return {guest_file_error(std::error_code(errno, std::generic_category()))};
        file_identities_.erase(location.guest);
        static_cast<void>(identity_for(location.guest));
        notify_fs_event(location.guest,
            macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemIsDir);
        return {0};
    }

    macosarm::HostPathOperationResult remove_directory(std::string_view path) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto location = resolve_path(path, LeafMode::no_follow);
        if (location.error != 0) return {location.error};
        if (location.guest == "/") return {16}; // The modeled filesystem root is busy.
        while (path.size() > 1 && path.back() == '/') path.remove_suffix(1);
        const auto last_slash = path.find_last_of('/');
        if (path.substr(last_slash == std::string_view::npos ? 0 : last_slash + 1) == ".") {
            return {macosarm::kDarwinErrnoEinval};
        }
        std::error_code error;
        const auto status = host_symlink_status(location.host, error);
        if (error) return {guest_file_error(error)};
        if (!std::filesystem::is_directory(status)) return {macosarm::kDarwinErrnoEnotdir};
        // Use directory-only host operations rather than generic remove.
#if defined(_WIN32)
        if (::RemoveDirectoryW(location.host.c_str()) == 0) {
            return {guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
        }
#else
        if (::rmdir(location.host.c_str()) != 0) {
            return {guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        retire_path_name(location.guest, true);
        notify_fs_event(location.guest,
            macosarm::kFSEventWireItemRemoved | macosarm::kFSEventWireItemIsDir);
        return {0};
    }

    macosarm::HostPathOperationResult make_fifo(std::string_view path, std::uint32_t mode) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto location = resolve_path(path, LeafMode::rename_file);
        if (location.error != 0U) return {location.error};
        if (!location.creating || io_engine_->has_named_fifo(location.guest)) {
            return {macosarm::kDarwinErrnoEexist};
        }
        const auto err = io_engine_->create_named_fifo(location.guest, mode);
        if (err != 0U) return {err};
        file_identities_.erase(location.guest);
        static_cast<void>(identity_for(location.guest));
        notify_fs_event(location.guest, macosarm::kFSEventWireItemCreated);
        return {0U};
    }

    macosarm::HostPathOperationResult make_fifo_at(std::int32_t dirfd, std::string_view path, std::uint32_t mode) override {
        const auto bound = bind_directory(dirfd, path);
        return bound ? make_fifo(bound.path, mode) : macosarm::HostPathOperationResult{bound.error};
    }

    macosarm::HostPathOperationResult remove_file(std::string_view path) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (path.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto location = resolve_path(path, LeafMode::no_follow);
        if (location.error != 0) {
            if (location.error == macosarm::kDarwinErrnoEnoent) {
                const auto floc = resolve_path(path, LeafMode::rename_file);
                if (floc.error == 0U && io_engine_->remove_named_fifo(floc.guest)) {
                    file_identities_.erase(floc.guest);
                    notify_fs_event(floc.guest, macosarm::kFSEventWireItemRemoved);
                    return {0U};
                }
            }
            return {location.error};
        }
        if (location.guest == "/") return {16}; // XNU rejects mounted roots with EBUSY.
        std::error_code error;
        const auto status = host_symlink_status(location.host, error);
        if (error) return {guest_file_error(error)};
        if (std::filesystem::is_directory(status)) return {macosarm::kDarwinErrnoEperm};
#if defined(_WIN32)
        if (const auto failure = prepare_file_handles(location.guest, false, false); failure != 0) return {failure};
        {
            const HANDLE opened = ::CreateFileW(location.host.c_str(), DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            if (opened == INVALID_HANDLE_VALUE) {
                return {guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
            }
            const auto close = [](void* handle) { ::CloseHandle(handle); };
            const std::unique_ptr<void, decltype(close)> handle(opened, close);
            FILE_ATTRIBUTE_TAG_INFO tag{};
            if (::GetFileInformationByHandleEx(handle.get(), FileAttributeTagInfo, &tag, sizeof(tag)) == 0) {
                return {guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
            }
            if ((tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && !IsReparseTagNameSurrogate(tag.ReparseTag)) {
                return {macosarm::kDarwinErrnoEperm};
            }
            // POSIX disposition removes the name when this handle closes,
            // while existing guest streams can still read/write the old file.
            FILE_DISPOSITION_INFO_EX disposition{FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS |
                                                  FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE};
            if (::SetFileInformationByHandle(handle.get(), FileDispositionInfoEx, &disposition, sizeof(disposition)) == 0) {
                const DWORD failure = ::GetLastError();
                if (failure == ERROR_INVALID_PARAMETER || failure == ERROR_NOT_SUPPORTED || failure == ERROR_INVALID_FUNCTION) {
                    return {macosarm::kDarwinErrnoEnotsup};
                }
                return {guest_file_error(std::error_code(static_cast<int>(failure), std::system_category()))};
            }
        }
#else
        if (::unlink(location.host.c_str()) != 0) {
            return {guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        retire_path_name(location.guest, false);
        notify_fs_event(location.guest,
            macosarm::kFSEventWireItemRemoved |
            (std::filesystem::is_symlink(status)
                ? macosarm::kFSEventWireItemIsSymlink
                : macosarm::kFSEventWireItemIsFile));
        return {0};
    }

    macosarm::HostPathOperationResult make_symlink(std::string_view target, std::string_view path) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (target.empty() || path.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if (target.find('\0') != std::string_view::npos || target.find_first_of("\\:") != std::string_view::npos) {
            return {macosarm::kDarwinErrnoEinval};
        }
        const auto location = resolve_path(path, LeafMode::rename_file);
        if (location.error != 0) return {location.error};
        if (!location.creating) return {17};
        std::error_code error;
        auto native_target = from_guest_text(target, error);
        if (error) return {guest_file_error(error)};
        if (target.front() == '/') {
            auto mapped = host_canonical_path(*file_root_, error);
            if (error) return {guest_file_error(error)};
            mapped += native_target.native();
            native_target = std::move(mapped);
            const auto checked = virtual_link_text(native_target);
            if (!checked) return {checked.error};
        }
#if defined(_WIN32)
        bool directory = target.back() == '/';
        const auto slash = location.guest.find_last_of('/');
        const auto parent = location.guest.substr(0, slash + 1);
        const auto destination = resolve_path(target.front() == '/' ? std::string(target) : parent + std::string(target));
        if (destination.error == 0) directory = std::filesystem::is_directory(destination.host, error);
        const DWORD flags = directory ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0U;
        constexpr DWORD allow_unprivileged = 0x2;
        if (::CreateSymbolicLinkW(location.host.c_str(), native_target.c_str(), flags | allow_unprivileged) == 0) {
            DWORD failure = ::GetLastError();
            if (failure == ERROR_INVALID_PARAMETER &&
                ::CreateSymbolicLinkW(location.host.c_str(), native_target.c_str(), flags) != 0) failure = ERROR_SUCCESS;
            else if (failure == ERROR_INVALID_PARAMETER) failure = ::GetLastError();
            if (failure == ERROR_PRIVILEGE_NOT_HELD) return {macosarm::kDarwinErrnoEperm};
            if (failure != ERROR_SUCCESS) return {guest_file_error(std::error_code(static_cast<int>(failure), std::system_category()))};
        }
#else
        if (::symlink(native_target.c_str(), location.host.c_str()) != 0) {
            return {guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        file_identities_.erase(location.guest);
        static_cast<void>(identity_for(location.guest));
        notify_fs_event(location.guest,
            macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemIsSymlink);
        return {0};
    }

    macosarm::HostPathOperationResult link_path(std::string_view from, std::string_view to, bool follow) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (from.empty() || to.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto source = resolve_path(from, follow ? LeafMode::follow : LeafMode::no_follow);
        if (source.error != 0) return {source.error};
        std::error_code error;
        const auto kind = host_symlink_status(source.host, error);
        if (error) return {guest_file_error(error)};
        if (std::filesystem::is_directory(kind)) return {macosarm::kDarwinErrnoEperm};
        if (!std::filesystem::is_regular_file(kind)) return {macosarm::kDarwinErrnoEnotsup};
        const auto target = resolve_path(to, LeafMode::rename_file);
        if (target.error != 0) return {target.error};
        if (!target.creating) return {17}; // EEXIST, including dangling symlink destinations.
        const auto native = regular_status_path(source.host);
        if (native.error != 0) return {native.error};
        const auto identity = regular_identity_for(source.guest, native.key);
#if defined(_WIN32)
        if (::CreateHardLinkW(target.host.c_str(), source.host.c_str(), nullptr) == 0) {
            return {guest_file_error(std::error_code(static_cast<int>(::GetLastError()), std::system_category()))};
        }
#else
        if (::link(source.host.c_str(), target.host.c_str()) != 0) {
            return {guest_file_error(std::error_code(errno, std::generic_category()))};
        }
#endif
        file_identities_.insert_or_assign(target.guest, identity);
        notify_vnode_key(source.guest, macosarm::kDarwinNoteLink);
        notify_fs_event(target.guest,
            macosarm::kFSEventWireItemCreated | macosarm::kFSEventWireItemIsHardlink | macosarm::kFSEventWireItemIsFile);
        return {0};
    }

    macosarm::HostPathOperationResult rename_path(std::string_view from, std::string_view to) override {
        if (!file_root_) return {macosarm::kDarwinErrnoEnosys};
        if (from.empty() || to.empty()) return {macosarm::kDarwinErrnoEnoent};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        const auto source = resolve_path(from, LeafMode::no_follow);
        if (source.error != 0) {
            if (source.error == macosarm::kDarwinErrnoEnoent) {
                const auto fsrc = resolve_path(from, LeafMode::rename_file);
                if (fsrc.error == 0U && io_engine_->has_named_fifo(fsrc.guest)) {
                    const auto fdst = resolve_path(to, LeafMode::rename_file);
                    if (fdst.error != 0U) return {fdst.error};
                    if (!fdst.creating) {
                        std::error_code ec;
                        if (std::filesystem::is_directory(host_symlink_status(fdst.host, ec))) {
                            return {macosarm::kDarwinErrnoEisdir};
                        }
                    }
                    if (io_engine_->rename_named_fifo(fsrc.guest, fdst.guest)) {
                        move_path_name(fsrc.guest, fdst.guest, false);
                        notify_fs_event(fsrc.guest, macosarm::kFSEventWireItemRenamed);
                        notify_fs_event(fdst.guest, macosarm::kFSEventWireItemRenamed);
                        return {0U};
                    }
                }
            }
            return {source.error};
        }
        std::error_code error;
        const auto source_status = host_symlink_status(source.host, error);
        if (error) return {guest_file_error(error)};
        const bool directory = std::filesystem::is_directory(source_status);
        const auto target = resolve_path(to, directory ? LeafMode::rename_directory : LeafMode::rename_file);
        if (target.error != 0) return {target.error};
        if (source.guest == "/" || target.guest == "/") return {16}; // The configured root is fixed.
        const auto dot_leaf = [](std::string_view path) {
            while (!path.empty() && path.back() == '/') path.remove_suffix(1);
            const auto slash = path.find_last_of('/');
            const auto name = path.substr(slash == std::string_view::npos ? 0 : slash + 1);
            return name == "." || name == "..";
        };
        if (directory && (dot_leaf(from) || dot_leaf(to))) return {macosarm::kDarwinErrnoEinval};
        const auto existing = target.creating ? target : resolve_path(to, LeafMode::no_follow);
        if (existing.error != 0) return {existing.error};
        const bool same_entry = !target.creating && source.guest == existing.guest;
        if (same_entry && source.guest == target.guest) return {0};
        if (directory && names_path(target.guest, source.guest, true) && !same_entry) {
            return {macosarm::kDarwinErrnoEinval};
        }
        if (!target.creating && !same_entry) {
            const auto target_status = host_symlink_status(existing.host, error);
            if (error) return {guest_file_error(error)};
            const bool target_directory = std::filesystem::is_directory(target_status);
            if (directory != target_directory) {
                return {directory ? macosarm::kDarwinErrnoEnotdir : macosarm::kDarwinErrnoEisdir};
            }
            if (!std::filesystem::is_symlink(source_status) && !std::filesystem::is_symlink(target_status)) {
                const bool same_file = host_same_file(source.host, existing.host, error);
                if (error) return {guest_file_error(error)};
                if (same_file) return {0}; // Distinct hard links to the same object are a no-op.
            }
            if (directory && !std::filesystem::is_empty(existing.host, error)) {
                return {error ? guest_file_error(error) : 66U}; // ENOTEMPTY
            }
        }
#if defined(_WIN32)
        if (directory) {
            if (const auto failure = prepare_file_handles(source.guest, true, true); failure != 0) return {failure};
        }
        if (!target.creating && !same_entry) {
            if (const auto failure = prepare_file_handles(existing.guest, directory, false); failure != 0) return {failure};
        }
#endif
        const auto failure = rename_host_path(source.host, target.host);
        if (failure != 0) return {failure};
        if (!target.creating && !same_entry) retire_path_name(existing.guest, directory);
        move_path_name(source.guest, target.guest, directory);
        const std::uint32_t kind_flag = directory
            ? macosarm::kFSEventWireItemIsDir
            : (std::filesystem::is_symlink(source_status)
                ? macosarm::kFSEventWireItemIsSymlink
                : macosarm::kFSEventWireItemIsFile);
        notify_fs_event(source.guest, macosarm::kFSEventWireItemRenamed | kind_flag);
        notify_fs_event(target.guest, macosarm::kFSEventWireItemRenamed | kind_flag);
        return {0};
    }

    macosarm::HostDescriptorPathResult descriptor_path(std::int32_t fd) override {
        if (const auto* io = io_of(fd)) {
            const auto dev_path = io_engine_->virtual_device_path(*io);
            if (!dev_path.empty()) return {dev_path, 0};
        }
        const auto* file = file_of(fd);
        if (file == nullptr) return {{}, is_open(fd) ? macosarm::kDarwinErrnoEnotsup : macosarm::kDarwinErrnoEbadf};
        if (file->unlinked) return {{}, macosarm::kDarwinErrnoEnoent};
        if (file->guest_path.size() >= macosarm::kDarwinMaxPathLength) return {{}, macosarm::kDarwinErrnoEnametoolong};
        return {file->guest_path, 0};
    }

    macosarm::HostStatResult path_status(std::string_view path) override {
        if (path == "/dev" || path == "/dev/") {
            return {status_for(true, 0, identity_for("/dev")), 0};
        }
        if (is_virtual_char_device(path)) {
            auto status = status_for(false, 0, identity_for(std::string(path)));
            status.mode = static_cast<std::uint16_t>(0020000U | 0666U); // S_IFCHR | 0666
            const std::string_view rdev_path = (path == "/dev/tty") ? std::string_view(controlling_tty_) : path;
            status.special_device = io_engine_->virtual_device_rdev(rdev_path);
            return {status, 0};
        }
        const auto resolved = resolve_path(path);
        if (resolved.error != 0) {
            if (resolved.error == macosarm::kDarwinErrnoEnoent) {
                if (file_root_) {
                    const auto floc = resolve_path(path, LeafMode::rename_file);
                    if (floc.error == 0U) {
                        if (const auto fmode = io_engine_->named_fifo_mode(floc.guest)) {
                            auto status = status_for(false, 0, identity_for(floc.guest));
                            status.mode = *fmode;
                            return {status, 0};
                        }
                    }
                }
                if (is_virtual_framework_dir(path)) {
                    auto status = status_for(true, 0, identity_for(expand_virtual_framework_symlinks(path, true)));
                    status.mode = macosarm::kDarwinModeDirectory | 0555U;
                    return {status, 0};
                }
                if (auto vbytes = find_virtual_file(path)) {
                    auto status = status_for(false, vbytes->size(), identity_for(expand_virtual_framework_symlinks(path, true)));
                    status.mode = static_cast<std::uint16_t>(0100000U | 0444U);
                    return {status, 0};
                }
            }
            return {{}, resolved.error};
        }
        std::error_code error;
        const bool directory = std::filesystem::is_directory(resolved.host, error);
        if (error) return {{}, guest_file_error(error)};
        if (directory) {
            const auto times = native_times_path(resolved.host);
            if (times.error != 0) return {{}, times.error};
            auto status = status_for(true, 0, identity_for(resolved.guest));
            times.times.copy_to(status);
            return {status, 0};
        }
        if (!std::filesystem::is_regular_file(resolved.host, error)) {
            return {{}, error ? guest_file_error(error) : macosarm::kDarwinErrnoEnotsup};
        }
        const auto native = regular_status_path(resolved.host);
        if (native.error != 0) return {{}, native.error};
        auto status = status_for(false, native.size, regular_identity_for(resolved.guest, native.key));
        status.link_count = native.links;
        status.blocks = native.blocks;
        native.times.copy_to(status);
        return {status, 0};
    }

    macosarm::HostReadlinkResult read_link(std::string_view path) override {
        const auto location = resolve_path(path, LeafMode::no_follow);
        if (location.error != 0) {
            if (location.error == macosarm::kDarwinErrnoEnoent) {
                if (const auto target = virtual_framework_symlink_target(path)) {
                    return {*target, 0};
                }
            }
            return {{}, location.error};
        }
        std::error_code error;
        const auto status = host_symlink_status(location.host, error);
        if (error) return {{}, guest_file_error(error)};
        if (!std::filesystem::is_symlink(status)) return {{}, macosarm::kDarwinErrnoEinval};
        const auto link = read_host_link(location.host);
        if (link.error != 0) return {{}, link.error};
        return virtual_link_text(link.target);
    }

    macosarm::HostStatResult link_status(std::string_view path) override {
        if (path == "/dev" || path == "/dev/") {
            return {status_for(true, 0, identity_for("/dev")), 0};
        }
        if (is_virtual_char_device(path)) {
            auto status = status_for(false, 0, identity_for(std::string(path)));
            status.mode = static_cast<std::uint16_t>(0020000U | 0666U); // S_IFCHR | 0666
            const std::string_view rdev_path = (path == "/dev/tty") ? std::string_view(controlling_tty_) : path;
            status.special_device = io_engine_->virtual_device_rdev(rdev_path);
            return {status, 0};
        }
        const auto location = resolve_path(path, LeafMode::no_follow);
        if (location.error != 0) {
            if (location.error == macosarm::kDarwinErrnoEnoent) {
                if (file_root_) {
                    const auto floc = resolve_path(path, LeafMode::rename_file);
                    if (floc.error == 0U) {
                        if (const auto fmode = io_engine_->named_fifo_mode(floc.guest)) {
                            auto status = status_for(false, 0, identity_for(floc.guest));
                            status.mode = *fmode;
                            return {status, 0};
                        }
                    }
                }
                if (const auto target = virtual_framework_symlink_target(path)) {
                    auto status = status_for(false, target->size(), identity_for(expand_virtual_framework_symlinks(path, false)));
                    status.mode = static_cast<std::uint16_t>(0120000U | 0755U); // S_IFLNK | 0755
                    return {status, 0};
                }
                if (is_virtual_framework_dir(path)) {
                    auto status = status_for(true, 0, identity_for(expand_virtual_framework_symlinks(path, true)));
                    status.mode = macosarm::kDarwinModeDirectory | 0555U;
                    return {status, 0};
                }
                if (auto vbytes = find_virtual_file(path)) {
                    auto status = status_for(false, vbytes->size(), identity_for(expand_virtual_framework_symlinks(path, true)));
                    status.mode = static_cast<std::uint16_t>(0100000U | 0444U);
                    return {status, 0};
                }
            }
            return {{}, location.error};
        }
        std::error_code error;
        const auto native_status = host_symlink_status(location.host, error);
        if (error) return {{}, guest_file_error(error)};
        if (!std::filesystem::is_symlink(native_status)) return path_status(path);
        const auto link = read_host_link(location.host);
        if (link.error != 0) return {{}, link.error};
        const auto visible = virtual_link_text(link.target);
        // lstat does not require access to the target namespace. For a blocked
        // absolute target, retain the encoded host-target length as metadata.
        if (!visible && visible.error != macosarm::kDarwinErrnoEacces) return {{}, visible.error};
        const auto size = visible ? visible.target.size() : link_text(link.target).size();
        auto status = status_for(false, static_cast<std::int64_t>(size), identity_for(location.guest));
        status.mode = macosarm::kDarwinModeSymlink | 0777;
        const auto times = native_times_path(location.host);
        if (times.error != 0) return {{}, times.error};
        times.times.copy_to(status);
        return {status, 0};
    }

    macosarm::HostDirectoryReadResult directory_entries(std::int32_t fd, std::size_t max_bytes) override {
        auto result = peek_directory_entries(fd, max_bytes);
        if (result && !result.entries.empty()) file_of(fd)->directory_position = result.entries.back().seek_offset;
        return result;
    }

    macosarm::HostDirectoryReadResult peek_directory_entries(std::int32_t fd, std::size_t max_bytes) override {
        auto* file = file_of(fd);
        if (file == nullptr) return {{}, 0, false, is_open(fd) ? macosarm::kDarwinErrnoEinval : kGuestErrnoEbadf};
        if (!file->readable()) return {{}, 0, false, kGuestErrnoEbadf};
        if (!file->directory) return {{}, 0, false, macosarm::kDarwinErrnoEinval};
        if (file->unlinked) return {{}, 0, false, macosarm::kDarwinErrnoEnoent};
        if (!file->directory_loaded) {
            if (file->virtual_dev_dir) {
                std::vector<macosarm::HostDirectoryEntry> entries{
                    {file->identity, 0, 4, "."}, {identity_for("/"), 0, 4, ".."},
                    {identity_for("/dev/null"), 0, 2, "null"},
                    {identity_for("/dev/ptmx"), 0, 2, "ptmx"},
                    {identity_for("/dev/random"), 0, 2, "random"},
                    {identity_for("/dev/urandom"), 0, 2, "urandom"},
                    {identity_for("/dev/zero"), 0, 2, "zero"}};
                if (!controlling_tty_.empty() && io_engine_->has_pty_slave(controlling_tty_)) {
                    entries.push_back({identity_for("/dev/tty"), 0, 2, "tty"});
                }
                for (const auto& name : io_engine_->list_pty_slave_names()) {
                    entries.push_back({identity_for("/dev/" + name), 0, 2, name});
                }
                std::sort(entries.begin() + 2, entries.end(), [](const auto& l, const auto& r) { return l.name < r.name; });
                for (std::size_t index = 0; index < entries.size(); ++index) entries[index].seek_offset = index + 1;
                file->directory_snapshot = std::move(entries);
                file->directory_loaded = true;
            } else if (file->virtual_framework_dir) {
                std::string parent = file->guest_path.substr(0, file->guest_path.find_last_of('/'));
                if (parent.empty()) parent = "/";
                std::vector<macosarm::HostDirectoryEntry> entries{
                    {file->identity, 0, 4, "."}, {identity_for(parent), 0, 4, ".."}};
                std::unordered_set<std::string> seen;
                const std::string prefix = file->guest_path == "/" ? "/" : (file->guest_path + "/");
                const auto add_child = [&](const std::string& full, std::uint8_t dtype) {
                    if (!full.starts_with(prefix)) return;
                    const std::string_view rest(full.data() + prefix.size(), full.size() - prefix.size());
                    if (rest.empty() || rest.find('/') != std::string_view::npos) return;
                    if (seen.insert(std::string(rest)).second) {
                        entries.push_back({identity_for(full), 0, dtype, std::string(rest)});
                    }
                };
                for (const auto& d : virtual_framework_dirs_) add_child(d, 4U);
                for (const auto& [lnk, _] : virtual_framework_symlinks_) add_child(lnk, 10U);
                for (const auto& [vf, _] : virtual_files_) add_child(vf, 8U);
                if (host_font_bridge_) {
                    for (const auto& vfont : host_font_bridge_->virtual_font_paths()) add_child(vfont, 8U);
                }
                std::sort(entries.begin() + 2, entries.end(), [](const auto& l, const auto& r) { return l.name < r.name; });
                for (std::size_t index = 0; index < entries.size(); ++index) entries[index].seek_offset = index + 1;
                file->directory_snapshot = std::move(entries);
                file->directory_loaded = true;
            } else {
            const auto location = resolve_path(file->guest_path);
            if (location.error != 0) return {{}, 0, false, location.error};
            std::string parent = file->guest_path.substr(0, file->guest_path.find_last_of('/'));
            if (parent.empty()) parent = "/";
            std::vector<macosarm::HostDirectoryEntry> entries{
                {file->identity, 0, 4, "."}, {identity_for(parent), 0, 4, ".."}};
            std::error_code error;
            constexpr std::size_t max_entries = 4096;
            for (std::filesystem::directory_iterator it(location.host, error), end;
                 !error && it != end; it.increment(error)) {
                if (entries.size() == max_entries) return {{}, 0, false, macosarm::kDarwinErrnoEnomem};
                const auto name = link_text(it->path().filename());
                if (name.empty() || name.size() >= macosarm::kDarwinMaxPathLength) {
                    return {{}, 0, false, macosarm::kDarwinErrnoEnametoolong};
                }
                const auto status = host_symlink_status(it->path(), error);
                if (error) break;
                std::uint8_t type = 0;
                if (std::filesystem::is_directory(status)) type = 4;
                else if (std::filesystem::is_regular_file(status)) type = 8;
                else if (std::filesystem::is_symlink(status)) type = 10;
                else if (std::filesystem::is_fifo(status)) type = 1;
                else if (std::filesystem::is_character_file(status)) type = 2;
                else if (std::filesystem::is_block_file(status)) type = 6;
                else if (std::filesystem::is_socket(status)) type = 12;
                const auto path = file->guest_path == "/" ? "/" + name : file->guest_path + "/" + name;
                std::uint64_t identity = 0;
                if (type == 8) {
                    const auto native = regular_status_path(it->path());
                    if (native.error != 0) return {{}, 0, false, native.error};
                    identity = regular_identity_for(path, native.key);
                } else identity = identity_for(path);
                entries.push_back({identity, 0, type, name});
            }
            if (error) return {{}, 0, false, guest_file_error(error)};
            for (const auto& fifo_name : io_engine_->list_named_fifos_in_dir(file->guest_path)) {
                const std::string fpath = file->guest_path == "/" ? "/" + fifo_name : file->guest_path + "/" + fifo_name;
                entries.push_back({identity_for(fpath), 0, 1U /* DT_FIFO */, fifo_name});
            }
            if (host_font_bridge_ &&
                (file->guest_path == "/System/Library/Fonts" ||
                 file->guest_path == "/System/Library/Fonts/Supplemental")) {
                std::unordered_set<std::string> seen;
                for (const auto& entry : entries) seen.insert(entry.name);
                const std::string prefix = file->guest_path + "/";
                const auto add_virtual_child = [&](const std::string& full, std::uint8_t dtype) {
                    if (!full.starts_with(prefix)) return;
                    const std::string_view rest(full.data() + prefix.size(), full.size() - prefix.size());
                    if (rest.empty() || rest.find('/') != std::string_view::npos) return;
                    if (seen.insert(std::string(rest)).second) {
                        entries.push_back({identity_for(full), 0, dtype, std::string(rest)});
                    }
                };
                for (const auto& d : virtual_framework_dirs_) add_virtual_child(d, 4U);
                for (const auto& vfont : host_font_bridge_->virtual_font_paths()) add_virtual_child(vfont, 8U);
            }
            std::sort(entries.begin() + 2, entries.end(), [](const auto& left, const auto& right) {
                return left.name < right.name;
            });
            for (std::size_t index = 0; index < entries.size(); ++index) entries[index].seek_offset = index + 1;
            file->directory_snapshot = std::move(entries);
            file->directory_loaded = true;
            }
        }
        macosarm::HostDirectoryReadResult result;
        result.base_offset = static_cast<std::int64_t>(file->directory_position);
        std::size_t used = 0;
        std::size_t next = file->directory_position;
        while (next < file->directory_snapshot.size()) {
            const auto& entry = file->directory_snapshot[next];
            const auto size = macosarm::darwin_dirent64_record_size(entry.name.size());
            if (size > max_bytes - used) break;
            result.entries.push_back(entry);
            used += size;
            ++next;
        }
        result.end_of_directory = next == file->directory_snapshot.size();
        if (result.entries.empty() && !result.end_of_directory) {
            return {{}, result.base_offset, false, macosarm::kDarwinErrnoEinval};
        }
        return result;
    }

    // close(2) releases the guest descriptor. Standard streams stay open for
    // diagnostics; a regular file closes when its last shared owner goes away.
    // A released or unknown descriptor reports EBADF, so
    // a second close never succeeds. Releasing a descriptor also drops its
    // close-on-exec flag, as XNU clears a released slot's descriptor flags,
    // so no stale flag outlives it, and frees it for a later dup(2).
    macosarm::HostCloseResult close(std::int32_t fd) override {
        const auto found = descriptors_.find(fd);
        if (found == descriptors_.end()) {
            return {kGuestErrnoEbadf};
        }
        if (found->second.guard && (found->second.guard_flags & macosarm::kDarwinGuardClose) != 0U) {
            return {macosarm::kDarwinErrnoEperm};
        }
        if (found->second.file && file_meta_store_) {
            const std::string key = found->second.file->unlinked
                ? macosarm::HostFileMetaStore::unlinked_ofd_key(found->second.file->ofd_id)
                : found->second.file->guest_path;
            if (!key.empty()) {
                file_meta_store_->release_posix_locks_for_file(key, process_id_);
            }
        }
        descriptors_.erase(found);
        return {0};
    }

    macosarm::HostCloseResult set_descriptor_guard(
        std::int32_t fd, std::uint64_t guard, std::uint32_t guard_flags) override {
        const auto found = descriptors_.find(fd);
        if (found == descriptors_.end()) return {kGuestErrnoEbadf};
        found->second.guard = guard;
        found->second.guard_flags = guard_flags;
        return {0};
    }

    macosarm::HostCloseResult check_descriptor_guard(
        std::int32_t fd, std::uint64_t guard, std::uint32_t required_flag) override {
        const auto found = descriptors_.find(fd);
        if (found == descriptors_.end()) return {kGuestErrnoEbadf};
        if (!found->second.guard || *found->second.guard != guard ||
            (required_flag != 0U && (found->second.guard_flags & required_flag) == 0U)) {
            return {macosarm::kDarwinErrnoEperm};
        }
        return {0};
    }

    macosarm::HostCloseResult guarded_close(std::int32_t fd, std::uint64_t guard) override {
        const auto found = descriptors_.find(fd);
        if (found == descriptors_.end()) return {kGuestErrnoEbadf};
        if (!found->second.guard || *found->second.guard != guard) {
            return {macosarm::kDarwinErrnoEperm};
        }
        if (found->second.file && file_meta_store_) {
            const std::string key = found->second.file->unlinked
                ? macosarm::HostFileMetaStore::unlinked_ofd_key(found->second.file->ofd_id)
                : found->second.file->guest_path;
            if (!key.empty()) {
                file_meta_store_->release_posix_locks_for_file(key, process_id_);
            }
        }
        descriptors_.erase(found);
        return {0};
    }

    std::uint64_t identity_for_resolved(const ExistingPath& resolved) {
        std::error_code ec;
        const auto st = host_symlink_status(resolved.host, ec);
        if (!ec && std::filesystem::is_regular_file(st)) {
            const auto native = regular_status_path(resolved.host);
            if (native.error == 0U) return regular_identity_for(resolved.guest, native.key);
        }
        return identity_for(resolved.guest);
    }

    macosarm::HostCloseResult change_path_mode(
        std::int32_t dirfd, std::string_view path, std::uint32_t mode, std::uint32_t flags) override {
        if ((flags & ~macosarm::kDarwinAtSymlinkNofollow) != 0U) return {macosarm::kDarwinErrnoEinval};
        const auto bound = bind_directory(dirfd, path);
        if (!bound) return {bound.error};
        const auto resolved = resolve_path(bound.path,
            (flags & macosarm::kDarwinAtSymlinkNofollow) != 0U ? LeafMode::no_follow : LeafMode::follow);
        if (resolved.error != 0U) {
            if (resolved.error == macosarm::kDarwinErrnoEnoent && file_root_ && writable_files_) {
                const auto floc = resolve_path(bound.path, LeafMode::rename_file);
                if (floc.error == 0U && io_engine_->set_named_fifo_mode(floc.guest, mode)) {
                    notify_vnode_key(floc.guest, macosarm::kDarwinNoteAttrib);
                    return {0};
                }
            }
            return {resolved.error};
        }
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        file_meta_overrides_[identity_for_resolved(resolved)].perm_mode = static_cast<std::uint16_t>(mode & 07777U);
        notify_vnode_key(resolved.guest, macosarm::kDarwinNoteAttrib);
        return {0};
    }

    macosarm::HostCloseResult change_fd_mode(std::int32_t fd, std::uint32_t mode) override {
        if (!is_open(fd)) return {kGuestErrnoEbadf};
        const auto* file = file_of(fd);
        if (!file) return {macosarm::kDarwinErrnoEinval};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        file_meta_overrides_[file->identity].perm_mode = static_cast<std::uint16_t>(mode & 07777U);
        notify_vnode_file(*file, macosarm::kDarwinNoteAttrib);
        return {0};
    }

    macosarm::HostCloseResult change_path_owner(
        std::int32_t dirfd, std::string_view path, std::uint32_t uid, std::uint32_t gid, std::uint32_t flags) override {
        if ((flags & ~macosarm::kDarwinAtSymlinkNofollow) != 0U) return {macosarm::kDarwinErrnoEinval};
        const auto bound = bind_directory(dirfd, path);
        if (!bound) return {bound.error};
        const auto resolved = resolve_path(bound.path,
            (flags & macosarm::kDarwinAtSymlinkNofollow) != 0U ? LeafMode::no_follow : LeafMode::follow);
        if (resolved.error != 0U) return {resolved.error};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if (uid != 0xffffffffU && uid != macosarm::kDarwinSyntheticUserId) return {macosarm::kDarwinErrnoEperm};
        if (gid != 0xffffffffU && gid != macosarm::kDarwinSyntheticGroupId) return {macosarm::kDarwinErrnoEperm};
        auto& meta = file_meta_overrides_[identity_for_resolved(resolved)];
        if (uid != 0xffffffffU) meta.uid = uid;
        if (gid != 0xffffffffU) meta.gid = gid;
        notify_vnode_key(resolved.guest, macosarm::kDarwinNoteAttrib);
        return {0};
    }

    macosarm::HostCloseResult change_fd_owner(
        std::int32_t fd, std::uint32_t uid, std::uint32_t gid) override {
        if (!is_open(fd)) return {kGuestErrnoEbadf};
        const auto* file = file_of(fd);
        if (!file) return {macosarm::kDarwinErrnoEinval};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if (uid != 0xffffffffU && uid != macosarm::kDarwinSyntheticUserId) return {macosarm::kDarwinErrnoEperm};
        if (gid != 0xffffffffU && gid != macosarm::kDarwinSyntheticGroupId) return {macosarm::kDarwinErrnoEperm};
        auto& meta = file_meta_overrides_[file->identity];
        if (uid != 0xffffffffU) meta.uid = uid;
        if (gid != 0xffffffffU) meta.gid = gid;
        notify_vnode_file(*file, macosarm::kDarwinNoteAttrib);
        return {0};
    }

    macosarm::HostCloseResult change_path_flags(
        std::string_view path, std::uint32_t flags, bool follow) override {
        const auto resolved = resolve_path(path, follow ? LeafMode::follow : LeafMode::no_follow);
        if (resolved.error != 0U) return {resolved.error};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if ((flags & 0xffff0000U) != 0U) return {macosarm::kDarwinErrnoEperm};
        file_meta_overrides_[identity_for_resolved(resolved)].flags = flags;
        notify_vnode_key(resolved.guest, macosarm::kDarwinNoteAttrib);
        return {0};
    }

    macosarm::HostCloseResult change_fd_flags(std::int32_t fd, std::uint32_t flags) override {
        if (!is_open(fd)) return {kGuestErrnoEbadf};
        const auto* file = file_of(fd);
        if (!file) return {macosarm::kDarwinErrnoEinval};
        if (!writable_files_) return {macosarm::kDarwinErrnoErofs};
        if ((flags & 0xffff0000U) != 0U) return {macosarm::kDarwinErrnoEperm};
        file_meta_overrides_[file->identity].flags = flags;
        notify_vnode_file(*file, macosarm::kDarwinNoteAttrib);
        return {0};
    }

    // dup(2), as fdalloc and finishdup do together: the lowest free guest
    // descriptor now names the same open file description as fd, so the two share
    // its file offset and status flags, while the new descriptor's own
    // close-on-exec flag starts clear. The table is ordered and holds no
    // negative descriptor, so the lowest free one is the first gap in its
    // keys counting up from 0. macho-run enforces no RLIMIT_NOFILE limit, so
    // dup(2) reports EMFILE only once no int could name a further
    // descriptor. On error nothing is allocated.
    macosarm::HostDuplicateResult duplicate(std::int32_t fd) override {
        if (!is_open(fd)) {
            return {0, kGuestErrnoEbadf};
        }
        std::int64_t lowest = 0;
        for (const auto& entry : descriptors_) {
            if (entry.first != lowest) {
                break;
            }
            ++lowest;
        }
        if (lowest > std::numeric_limits<std::int32_t>::max()) {
            return {0, kGuestErrnoEmfile};
        }
        const auto descriptor = static_cast<std::int32_t>(lowest);
        auto copy = descriptors_.at(fd);
        copy.close_on_exec = false;
        descriptors_.emplace(descriptor, std::move(copy));
        return {descriptor, 0};
    }

    // dup2(2), as XNU's dup2 does: a from the guest does not have open
    // reports EBADF. macho-run enforces no RLIMIT_NOFILE limit, so no to
    // that is not negative lies at or above it, and the sparse table records
    // even the highest one as a single entry. A to equal to from returns to
    // and changes nothing, not even its close-on-exec flag. Otherwise any
    // descriptor open at to is released, which for a guest descriptor never
    // fails, so there is no close error to discard, and to then names from's
    // open file description with its own close-on-exec flag clear. On error no
    // descriptor changes.
    macosarm::HostDuplicateResult duplicate_to(std::int32_t from, std::int32_t to) override {
        if (!is_open(from) || to < 0) {
            return {0, kGuestErrnoEbadf};
        }
        if (to != from) {
            auto copy = descriptors_.at(from);
            copy.close_on_exec = false;
            descriptors_.insert_or_assign(to, std::move(copy));
        }
        return {to, 0};
    }

    // fcntl(2) F_DUPFD and F_DUPFD_CLOEXEC, as fdalloc and finishdup do
    // together: the lowest free guest descriptor at or above minimum now
    // names the same open file description as fd, so the two share its file offset
    // and status flags, while the new descriptor's own close-on-exec flag is
    // set exactly when close_on_exec is true. The table is ordered and holds
    // no negative descriptor, so the lowest free one is the first gap in its
    // keys counting up from minimum, and it is never fd, which is open. A fd
    // the guest does not have open reports EBADF and a negative minimum,
    // which the dispatcher never passes, reports EINVAL as XNU does.
    // macho-run enforces no RLIMIT_NOFILE limit, so this reports EMFILE only
    // once no int at or above minimum could name a further descriptor. On
    // error nothing is allocated.
    macosarm::HostDuplicateResult duplicate_at_least(
        std::int32_t fd,
        std::int32_t minimum,
        bool close_on_exec) override {
        if (!is_open(fd)) {
            return {0, kGuestErrnoEbadf};
        }
        if (minimum < 0) {
            return {0, macosarm::kDarwinErrnoEinval};
        }
        std::int64_t lowest = minimum;
        for (auto entry = descriptors_.lower_bound(minimum);
             entry != descriptors_.end() && entry->first == lowest;
             ++entry) {
            ++lowest;
        }
        if (lowest > std::numeric_limits<std::int32_t>::max()) {
            return {0, kGuestErrnoEmfile};
        }
        const auto descriptor = static_cast<std::int32_t>(lowest);
        auto copy = descriptors_.at(fd);
        copy.close_on_exec = close_on_exec;
        descriptors_.emplace(descriptor, std::move(copy));
        return {descriptor, 0};
    }

    // Opened regular files report their current size and the root's access policy.
    // Standard streams retain the synthetic stat contract: host file type,
    // owner read/write permissions, synthetic ownership and zeroed metadata.
    macosarm::HostStatResult file_status(std::int32_t fd) override {
        if (auto* io = io_of(fd)) {
            macosarm::HostFileStatus status{};
            status.mode = io->darwin_mode();
            status.link_count = 1;
            status.user_id = macosarm::kDarwinSyntheticUserId;
            status.group_id = macosarm::kDarwinSyntheticGroupId;
            status.special_device = io->darwin_rdev();
            status.block_size = kGuestBlockSize;
            return {status, 0};
        }
        if (auto* file = file_of(fd)) {
            if (file->directory) {
                if (file->virtual_dev_dir || file->virtual_framework_dir) {
                    auto status = status_for(true, 0, file->identity);
                    if (file->virtual_framework_dir) status.mode = macosarm::kDarwinModeDirectory | 0555U;
                    return {status, 0};
                }
                if (!file->unlinked) {
                    const auto location = resolve_path(file->guest_path);
                    if (location.error != 0) return {{}, location.error};
                    const auto times = native_times_path(location.host);
                    if (times.error != 0) return {{}, times.error};
                    file->directory_times = times.times;
                }
                auto status = status_for(true, 0, file->identity);
                if (file->unlinked) status.link_count = 0;
                file->directory_times.copy_to(status);
                return {status, 0};
            }
            if (file->symlink) {
                auto status = status_for(false, file->symlink_target.size(), file->identity);
                status.mode = static_cast<std::uint16_t>(macosarm::kDarwinModeSymlink | 0777U);
                file->directory_times.copy_to(status);
                return {status, 0};
            }
            if (file->shm_backing) {
                auto status = status_for(false, file->shm_backing->size(), file->identity);
                status.mode = static_cast<std::uint16_t>(0100000U | 0666U);
                return {status, 0};
            }
            if (file->virtual_file_bytes) {
                auto status = status_for(false, file->virtual_file_bytes->size(), file->identity);
                status.mode = static_cast<std::uint16_t>(0100000U | 0444U);
                return {status, 0};
            }
            if (file->native_fd < 0) {
                auto status = status_for(false, 4096U, file->identity);
                status.mode = static_cast<std::uint16_t>(0100000U | 0555U);
                return {status, 0};
            }
            const auto native = regular_status_fd(file->native_fd);
            if (native.error != 0) return {{}, native.error};
            auto status = status_for(false, native.size, file->identity);
            status.link_count = native.links;
            status.blocks = native.blocks;
            native.times.copy_to(status);
            return {status, 0};
        }
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {{}, kGuestErrnoEbadf};
        }
        const std::uint16_t type = host_stream_type(stream);
        if (type == 0) {
            return {{}, kGuestErrnoEio};
        }
        macosarm::HostFileStatus status{};
        status.mode = static_cast<std::uint16_t>(type | 0600U);
        status.link_count = 1;
        status.user_id = macosarm::kDarwinSyntheticUserId;
        status.group_id = macosarm::kDarwinSyntheticGroupId;
        status.block_size = kGuestBlockSize;
        return {status, 0};
    }

    macosarm::HostStatResult file_mapping_status(std::int32_t fd) override {
        if (file_of(fd)) return file_status(fd);
        return {{}, is_open(fd) ? macosarm::kDarwinErrnoEnotsup : macosarm::kDarwinErrnoEbadf};
    }

    std::optional<macosarm::macho::VerifiedDylib>* dylib_snapshot(std::int32_t fd) override {
        auto* file = file_of(fd);
        if (!file || file->directory || file->symlink || !file->readable() || file->writable()) return nullptr;
        return &file->dylib;
    }

    macosarm::HostSharedMappingResult shared_file_mapping(std::int32_t fd) override {
        const auto found = descriptors_.find(fd);
        if (found == descriptors_.end()) return {{}, macosarm::kDarwinErrnoEbadf};
        auto file = found->second.file;
        if (!file || file->directory) return {{}, macosarm::kDarwinErrnoEnotsup};
        if (file->symlink) return {{}, macosarm::kDarwinErrnoEinval};
        if (!file->readable()) return {{}, macosarm::kDarwinErrnoEacces};
        if (file->shm_backing) {
            return {file->shm_backing, 0};
        }
        for (auto it = shared_files_.begin(); it != shared_files_.end();) {
            if (it->second.expired()) it = shared_files_.erase(it);
            else ++it;
        }
        auto shared = shared_files_[file->identity].lock();
        if (!shared) {
            shared = std::make_shared<SharedFileState>();
            shared_files_[file->identity] = shared;
            for (const auto& weak : all_files_) {
                if (auto other = weak.lock(); other && other->identity == file->identity && other->writable()) {
                    shared->writer = std::move(other);
                    break;
                }
            }
        }
        if (file->writable()) shared->writer = file;
        return {std::make_shared<SharedFileBacking>(std::move(file), std::move(shared)), 0};
    }

    // ioctl(2) TIOCGETA and TIOCGWINSZ describe only an open guest
    // descriptor, through the standard stream it names. The host contributes
    // just whether the stream is an interactive terminal and its window size;
    // the dispatcher encodes a synthetic termios, so no host terminal settings
    // reach the guest. A redirected or piped stream reports ENOTTY, as
    // isatty(3) expects.
    macosarm::HostTerminalResult terminal_status(std::int32_t fd) override {
        if (const auto* io = io_of(fd)) {
            if (io->kind() == macosarm::GuestIoKind::pty_master || io->kind() == macosarm::GuestIoKind::pty_slave) {
                return {24, 80, 0, 0, 0};
            }
            return {0, 0, 0, 0, kGuestErrnoEnotty};
        }
        if (file_of(fd)) return {0, 0, 0, 0, kGuestErrnoEnotty};
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {0, 0, 0, 0, kGuestErrnoEbadf};
        }
        const HostStreamTerminal terminal = host_stream_terminal(stream);
        if (!terminal.is_terminal) {
            return {0, 0, 0, 0, kGuestErrnoEnotty};
        }
        return {terminal.rows, terminal.columns, terminal.x_pixels, terminal.y_pixels, 0};
    }

    // For standard streams, lseek(2) describes the descriptor through the host
    // stream it names, so a dup(2) copy shares that stream's offset. As XNU
    // refuses a FIFO, socket or terminal with ESPIPE, so does a piped,
    // socket-backed or console stream here; only a stream redirected from or
    // to a file can seek. The host contributes just its C stream's logical
    // offset and the regular file's size, so no other host metadata reaches
    // the guest. A stream the host cannot classify or position reports EIO
    // rather than a guessed offset. A host C stream never holds a negative
    // position, so no stream claims a character device's negative-offset
    // allowance and the dispatcher fails a negative result with EINVAL
    // before anything is committed.
    macosarm::HostSeekResult seek_status(std::int32_t fd) override {
        if (io_of(fd)) return {0, 0, 0, false, kGuestErrnoEspipe};
        if (auto* file = file_of(fd)) {
            if (file->directory) return {file->offset(), 0, macosarm::kDarwinErrnoEinval, false, 0};
            const auto offset = file->offset();
            const auto size = file->size();
            return {offset, size, 0, false, offset < 0 || size < 0 ? kGuestErrnoEio : 0U};
        }
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {0, 0, 0, false, kGuestErrnoEbadf};
        }
        const std::uint16_t type = host_stream_type(stream);
        if (type == 0) {
            return {0, 0, 0, false, kGuestErrnoEio};
        }
        if (type == macosarm::kDarwinModeFifo || type == macosarm::kDarwinModeSocket ||
            host_stream_terminal(stream).is_terminal) {
            return {0, 0, 0, false, kGuestErrnoEspipe};
        }
        const std::int64_t offset = host_stream_offset(stream);
        if (offset < 0) {
            return {0, 0, 0, false, kGuestErrnoEio};
        }
        // An unknown size, as for a non-file character device, fails only
        // SEEK_END, like a failed vnode_size.
        const std::int64_t size = host_stream_size(stream);
        if (size < 0) {
            return {offset, 0, kGuestErrnoEio, false, 0};
        }
        return {offset, size, 0, false, 0};
    }

    // Commit a validated lseek(2) offset by repositioning the host C stream,
    // which also discards any stdin bytes stdio buffered from the old
    // position. If the host rejects the position, the guest sees EIO.
    macosarm::HostSetOffsetResult set_offset(std::int32_t fd, std::int64_t offset) override {
        if (auto* file = file_of(fd)) {
            if (file->directory) return {file->seek(offset) ? 0U : macosarm::kDarwinErrnoEinval};
            return {file->seek(offset) ? 0U : kGuestErrnoEio};
        }
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {kGuestErrnoEbadf};
        }
        if (!seek_host_stream(stream, offset)) {
            return {kGuestErrnoEio};
        }
        return {0};
    }

    // For standard streams, pread(2) and pwrite(2) describe the descriptor through
    // the standard stream it names, and only in the direction the guest can use
    // that stream: stdin is open just for reading and stdout and stderr just
    // for writing, so the other direction reports EBADF, as preparefileread and
    // preparefilewrite do. As valid_for_random_access refuses a FIFO or socket
    // with ESPIPE and a terminal with ENXIO, so does a piped, socket-backed or
    // console stream here; only a stream redirected from or to a file is
    // accessed at an offset. A stream the host cannot classify reports EIO
    // rather than a guessed type. As for lseek(2), no stream claims a character
    // device's negative-offset allowance, so the dispatcher fails a negative
    // offset with EINVAL before the host is asked to transfer anything.
    macosarm::HostRandomAccessResult random_access_status(
        std::int32_t fd,
        bool for_write) override {
        if (io_of(fd)) return {false, kGuestErrnoEspipe};
        if (auto* file = file_of(fd)) {
            if (!(for_write ? file->writable() : file->readable())) return {false, kGuestErrnoEbadf};
            return {false, file->directory ? macosarm::kDarwinErrnoEisdir : 0U};
        }
        const std::int32_t stream = stream_of(fd);
        const bool usable = for_write ? (stream == 1 || stream == 2) : stream == 0;
        if (!usable) {
            return {false, kGuestErrnoEbadf};
        }
        const std::uint16_t type = host_stream_type(stream);
        if (type == 0) {
            return {false, kGuestErrnoEio};
        }
        if (type == macosarm::kDarwinModeFifo || type == macosarm::kDarwinModeSocket) {
            return {false, kGuestErrnoEspipe};
        }
        if (host_stream_terminal(stream).is_terminal) {
            return {false, kGuestErrnoEnxio};
        }
        return {false, 0};
    }

    // Read stdin's file at offset for pread(2) without moving its host file
    // offset or disturbing bytes stdio has buffered for read(2). A host
    // failure reports EIO; a successful zero-byte result is end-of-file.
    macosarm::HostReadResult read_at(
        std::int32_t fd,
        std::span<std::byte> bytes,
        std::int64_t offset) override {
        if (auto* file = file_of(fd)) return file->read_at(bytes, offset);
        const std::int32_t stream = stream_of(fd);
        if (stream != 0) {
            return {0, kGuestErrnoEbadf};
        }
        const std::int64_t received = read_host_stream_at(stream, bytes, offset);
        if (received < 0) {
            return {0, kGuestErrnoEio};
        }
        return {static_cast<std::uint64_t>(received), 0};
    }

    // Write stdout's or stderr's file at offset for pwrite(2) without moving
    // its host file offset. As for write(2), a host that stores none of a
    // nonempty request reports EIO.
    macosarm::HostWriteResult write_at(
        std::int32_t fd,
        std::span<const std::byte> bytes,
        std::int64_t offset) override {
        if (auto* file = file_of(fd)) {
            const std::int64_t old_size = file->size();
            const auto res = file->write_at(bytes, offset);
            if (res.error == 0 && !bytes.empty()) {
                const bool extended = file->size() > old_size;
                if (file->unlinked) {
                    notify_vnode_file(*file, macosarm::kDarwinNoteWrite | (extended ? macosarm::kDarwinNoteExtend : 0U));
                } else {
                    notify_fs_event(file->guest_path,
                        macosarm::kFSEventWireItemModified | macosarm::kFSEventWireItemIsFile);
                    if (extended) notify_vnode_key(file->guest_path, macosarm::kDarwinNoteExtend);
                }
            }
            return res;
        }
        const std::int32_t stream = stream_of(fd);
        if (stream != 1 && stream != 2) {
            return {0, kGuestErrnoEbadf};
        }
        const std::int64_t written = write_host_stream_at(stream, bytes, offset);
        if (written < 0 || (written == 0 && !bytes.empty())) {
            return {0, kGuestErrnoEio};
        }
        return {static_cast<std::uint64_t>(written), 0};
    }

    // fcntl(2) F_GETFD, F_SETFD and F_GETFL describe only an open guest
    // descriptor. The close-on-exec flag is that descriptor's own, changed only
    // through F_SETFD and never shared with a dup(2) copy, while the status
    // flags belong to the standard stream it names. The access mode follows the
    // direction the guest can use that stream, as for pread(2) and pwrite(2):
    // stdin is open just for reading and stdout and stderr just for writing.
    // macho-run never puts a stream in nonblocking, asynchronous or synchronous
    // mode, so of the host's status flags only O_APPEND can reach the guest, on
    // a POSIX host whose descriptor really appends every write. A host that
    // cannot report its flags reports EIO rather than guessed ones.
    macosarm::HostDescriptorFlagsResult descriptor_flags(std::int32_t fd) override {
        if (auto* io = io_of(fd)) return {descriptors_.at(fd).close_on_exec, io->status_flags(), 0};
        if (auto* file = file_of(fd)) return {descriptors_.at(fd).close_on_exec, file->status_flags, 0};
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {false, 0, kGuestErrnoEbadf};
        }
        std::uint32_t status_flags =
            stream == 0 ? macosarm::kDarwinOpenReadOnly : macosarm::kDarwinOpenWriteOnly;
#if !defined(_WIN32)
        const int host_flags = ::fcntl(stream, F_GETFL);
        if (host_flags < 0) {
            return {false, 0, kGuestErrnoEio};
        }
        if ((host_flags & O_APPEND) != 0) {
            status_flags |= macosarm::kDarwinOpenAppend;
        }
#endif
        const bool close_on_exec = descriptors_.at(fd).close_on_exec;
        return {close_on_exec, status_flags, 0};
    }

    // Set or clear guest descriptor fd's own close-on-exec flag for fcntl(2)
    // F_SETFD and ioctl(2) FIOCLEX and FIONCLEX; any other descriptor naming
    // the same stream keeps its own. The host descriptor's flags never
    // change, so macho-run's own streams stay as they were for its
    // diagnostics.
    macosarm::HostSetCloseOnExecResult set_close_on_exec(
        std::int32_t fd,
        bool close_on_exec) override {
        if (!is_open(fd)) {
            return {kGuestErrnoEbadf};
        }
        descriptors_.at(fd).close_on_exec = close_on_exec;
        return {0};
    }

    // fcntl(2) F_SETFL and ioctl(2) FIONBIO and FIOASYNC can only keep a
    // standard stream's status flags as descriptor_flags reports them. Any
    // change would have to reach the host's open file description, which
    // macho-run shares with its own diagnostics and with the process that
    // launched it, and the streams cannot honor nonblocking, asynchronous
    // or synchronous I/O. A request to change them reports ENOTSUP, never a
    // fabricated success, and leaves the flags as they were, so a later
    // F_GETFL still tells the truth.
    macosarm::HostSetStatusFlagsResult set_status_flags(
        std::int32_t fd,
        std::uint32_t status_flags) override {
        if (auto* io = io_of(fd)) {
            constexpr auto mutable_flags = macosarm::kDarwinOpenNonblock;
            if ((status_flags & ~mutable_flags) != (io->status_flags() & ~mutable_flags)) return {kGuestErrnoEnotsup};
            io->set_nonblocking((status_flags & macosarm::kDarwinOpenNonblock) != 0U);
            return {0};
        }
        if (auto* file = file_of(fd)) {
            constexpr auto mutable_flags = macosarm::kDarwinOpenAppend | macosarm::kDarwinOpenNonblock;
            if ((status_flags & ~mutable_flags) != (file->status_flags & ~mutable_flags)) return {kGuestErrnoEnotsup};
            file->status_flags = status_flags;
            return {0};
        }
        const macosarm::HostDescriptorFlagsResult current = descriptor_flags(fd);
        if (!current) {
            return {current.error};
        }
        if (status_flags != current.status_flags) {
            return {kGuestErrnoEnotsup};
        }
        return {0};
    }

    // Every standard stream does blocking I/O, so the FIONBIO step of
    // fcntl(2) F_SETFL and ioctl(2) FIONBIO can only confirm that mode;
    // asking for nonblocking I/O reports ENOTSUP rather than a mode the
    // stream would not honor.
    macosarm::HostFileModeResult set_nonblocking_io(
        std::int32_t fd,
        bool nonblocking) override {
        if (!is_open(fd)) {
            return {kGuestErrnoEbadf};
        }
        if (auto* io = io_of(fd)) {
            io->set_nonblocking(nonblocking);
            return {0};
        }
        return {nonblocking && !file_of(fd) ? kGuestErrnoEnotsup : 0U};
    }

    // No standard stream ever raises SIGIO, so the FIOASYNC step of fcntl(2)
    // F_SETFL and ioctl(2) FIOASYNC can only confirm ordinary I/O; asking
    // for asynchronous I/O reports ENOTSUP.
    macosarm::HostFileModeResult set_async_io(
        std::int32_t fd,
        bool asynchronous) override {
        if (!is_open(fd)) {
            return {kGuestErrnoEbadf};
        }
        return {asynchronous ? kGuestErrnoEnotsup : 0U};
    }

    // fcntl(2) F_SETNOSIGPIPE and F_GETNOSIGPIPE keep FG_NOSIGPIPE with the
    // open file description, which for a guest descriptor is the standard
    // stream it names: setting it through one descriptor shows through every
    // dup(2) copy of that stream, while another stream keeps its own flag.
    // Every flag starts clear, as for a freshly opened file. Only the guest's
    // view changes; the host stream and macho-run's own diagnostics are never
    // touched, and a write keeps reporting failures exactly as before.
    macosarm::HostSetNoSigpipeResult set_no_sigpipe(
        std::int32_t fd,
        bool enabled) override {
        if (auto* io = io_of(fd)) {
            io->set_no_sigpipe(enabled);
            return {0};
        }
        if (auto* file = file_of(fd)) {
            file->no_sigpipe = enabled;
            return {0};
        }
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {kGuestErrnoEbadf};
        }
        no_sigpipe_.at(static_cast<std::size_t>(stream)) = enabled;
        return {0};
    }

    macosarm::HostNoSigpipeResult no_sigpipe(std::int32_t fd) override {
        if (auto* io = io_of(fd)) return {io->no_sigpipe(), 0};
        if (auto* file = file_of(fd)) return {file->no_sigpipe, 0};
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {false, kGuestErrnoEbadf};
        }
        return {no_sigpipe_.at(static_cast<std::size_t>(stream)), 0};
    }

    macosarm::HostSyncResult synchronize_file(
        std::int32_t fd,
        bool data_only) override {
        if (io_of(fd)) return {kGuestErrnoEnotsup};
        if (auto* file = file_of(fd)) return file->sync(data_only);
        const std::int32_t stream = stream_of(fd);
        if (stream < 0) {
            return {kGuestErrnoEbadf};
        }
        switch (host_stream_type(stream)) {
        case macosarm::kDarwinModeFifo:
        case macosarm::kDarwinModeSocket:
            return {kGuestErrnoEnotsup};
        case macosarm::kDarwinModeCharDevice:
            return {0};
        case macosarm::kDarwinModeRegular:
        case macosarm::kDarwinModeDirectory:
        case macosarm::kDarwinModeBlockDevice:
            return {sync_host_stream(stream, data_only) ? 0U : kGuestErrnoEio};
        default:
            return {kGuestErrnoEio};
        }
    }

    // Like a canonical-mode terminal read, return after a newline, a full
    // buffer or end-of-file rather than blocking until the buffer fills.
    // A zero-length request only validates the descriptor and consumes nothing.
    macosarm::HostReadResult read(
        std::int32_t fd,
        std::span<std::byte> bytes) override {
        if (auto* io = io_of(fd)) return io_engine_->read(*io, bytes);
        if (auto* file = file_of(fd)) return file->read(bytes);
        if (stream_of(fd) != 0) {
            return {0, kGuestErrnoEbadf};
        }
        std::size_t received = 0;
        while (received < bytes.size()) {
            const int value = std::fgetc(stdin);
            if (value == EOF) {
                break;
            }
            bytes[received++] = static_cast<std::byte>(static_cast<unsigned char>(value));
            if (value == '\n') {
                break;
            }
        }
        const bool failed = received == 0 && !bytes.empty() && std::ferror(stdin) != 0;
        // Keep end-of-file non-sticky, like a terminal after an EOF keystroke.
        std::clearerr(stdin);
        if (failed) {
            return {0, kGuestErrnoEio};
        }
        return {received, 0};
    }

    macosarm::HostWriteResult write(
        std::int32_t fd,
        std::span<const std::byte> bytes) override {
        if (auto* io = io_of(fd)) return io_engine_->write(*io, bytes);
        if (auto* file = file_of(fd)) {
            const std::int64_t old_size = file->size();
            const auto res = file->write(bytes);
            if (res.error == 0 && !bytes.empty()) {
                const bool extended = file->size() > old_size;
                if (file->unlinked) {
                    notify_vnode_file(*file, macosarm::kDarwinNoteWrite | (extended ? macosarm::kDarwinNoteExtend : 0U));
                } else {
                    notify_fs_event(file->guest_path,
                        macosarm::kFSEventWireItemModified | macosarm::kFSEventWireItemIsFile);
                    if (extended) notify_vnode_key(file->guest_path, macosarm::kDarwinNoteExtend);
                }
            }
            return res;
        }
        // Only a descriptor naming stdout or stderr reaches a host stream.
        // Once the guest closes one, its writes report EBADF like any other
        // unknown descriptor, while a dup(2) copy still reaches the stream.
        const std::int32_t named = stream_of(fd);
        std::FILE* const stream = named == 1 ? stdout : named == 2 ? stderr : nullptr;
        if (stream == nullptr) {
            return {0, kGuestErrnoEbadf};
        }
        const std::size_t written = std::fwrite(bytes.data(), 1, bytes.size(), stream);
        std::fflush(stream);
        if (written == 0 && !bytes.empty()) {
            return {0, kGuestErrnoEio};
        }
        return {written, 0};
    }

    // getentropy(2) bytes come only from the host operating system's CSPRNG,
    // drawn in bounded chunks. Any host failure reports EIO; the dispatcher
    // then discards the staging buffer rather than copying partial output.
    macosarm::HostEntropyResult fill_entropy(std::span<std::byte> bytes) override {
        constexpr std::size_t kEntropyChunk = 256;
        std::size_t offset = 0;
        while (offset < bytes.size()) {
            const std::size_t remaining = bytes.size() - offset;
            const std::size_t count = remaining < kEntropyChunk ? remaining : kEntropyChunk;
#if defined(_WIN32)
            const NTSTATUS status = ::BCryptGenRandom(
                nullptr,
                reinterpret_cast<PUCHAR>(bytes.data() + offset),
                static_cast<ULONG>(count),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
            if (!BCRYPT_SUCCESS(status)) {
                return {kGuestErrnoEio};
            }
#else
            if (::getentropy(bytes.data() + offset, count) != 0) {
                return {kGuestErrnoEio};
            }
#endif
            offset += count;
        }
        return {0};
    }

    // gettimeofday(2) time comes only from the host's real-time clock, as
    // whole seconds plus microseconds since the Unix epoch. Flooring keeps
    // the microsecond part in [0, 1000000) even for a pre-epoch host clock.
    macosarm::HostWallClockResult wall_clock() override {
        const auto since_epoch = std::chrono::time_point_cast<std::chrono::microseconds>(
            std::chrono::system_clock::now()).time_since_epoch();
        const auto whole = std::chrono::floor<std::chrono::seconds>(since_epoch);
        const auto fraction = since_epoch - whole;
        return {static_cast<std::int64_t>(whole.count()),
                static_cast<std::uint32_t>(fraction.count()), 0};
    }

    macosarm::HostMonotonicTimeResult monotonic_time() override {
#if defined(_WIN32)
        ULONGLONG ticks{};
        ::QueryUnbiasedInterruptTimePrecise(&ticks);
        if (ticks > std::numeric_limits<std::uint64_t>::max() / 100U) return {0, macosarm::kDarwinErrnoEoverflow};
        return {ticks * 100U, 0};
#else
        struct timespec value{};
#if defined(__APPLE__)
        constexpr auto clock = CLOCK_UPTIME_RAW;
#else
        constexpr auto clock = CLOCK_MONOTONIC;
#endif
        if (::clock_gettime(clock, &value) != 0 || value.tv_sec < 0 || value.tv_nsec < 0 || value.tv_nsec >= 1000000000) {
            return {0, macosarm::kDarwinErrnoEio};
        }
        const auto seconds = static_cast<std::uint64_t>(value.tv_sec), nanos = static_cast<std::uint64_t>(value.tv_nsec);
        if (seconds > (std::numeric_limits<std::uint64_t>::max() - nanos) / 1000000000U) return {0, macosarm::kDarwinErrnoEoverflow};
        return {seconds * 1000000000U + nanos, 0};
#endif
    }

    macosarm::HostClockPairResult wall_clock_with_absolute_time() override {
        const auto before = monotonic_time();
        if (!before) return {{0, 0, before.error}, 0};
        const auto wall = wall_clock();
        if (!wall) return {wall, 0};
        const auto after = monotonic_time();
        if (!after) return {{0, 0, after.error}, 0};
        if (after.nanoseconds < before.nanoseconds) return {{0, 0, macosarm::kDarwinErrnoEio}, 0};
        // The wall read is bracketed, not hardware-atomic. Midpoint arithmetic
        // retains the common counter epoch without an overflowing sum.
        return {wall, before.nanoseconds + (after.nanoseconds - before.nanoseconds) / 2U};
    }

    macosarm::HostMonotonicTimeResult continuous_time() override {
#if defined(_WIN32)
        ULONGLONG ticks{};
        ::QueryInterruptTimePrecise(&ticks);
        if (ticks > std::numeric_limits<std::uint64_t>::max() / 100U) return {0, macosarm::kDarwinErrnoEoverflow};
        return {ticks * 100U, 0};
#else
        struct timespec value{};
#if defined(__APPLE__)
        constexpr auto clock = CLOCK_MONOTONIC_RAW;
#else
        constexpr auto clock = CLOCK_BOOTTIME;
#endif
        if (::clock_gettime(clock, &value) != 0 || value.tv_sec < 0 || value.tv_nsec < 0 || value.tv_nsec >= 1000000000) {
            return {0, macosarm::kDarwinErrnoEio};
        }
        const auto seconds = static_cast<std::uint64_t>(value.tv_sec), nanos = static_cast<std::uint64_t>(value.tv_nsec);
        if (seconds > (std::numeric_limits<std::uint64_t>::max() - nanos) / 1000000000U) return {0, macosarm::kDarwinErrnoEoverflow};
        return {seconds * 1000000000U + nanos, 0};
#endif
    }

    macosarm::HostWaitResult wait_until(std::uint64_t deadline) override {
        using macosarm::HostWaitStatus;
        // An indefinite wait has no finite reservation within this runner's
        // aggregate budget. It must not masquerade as an already-passed time.
        if (deadline == 0) return {HostWaitStatus::budget_exhausted, 0};
        auto now = monotonic_time();
        if (!now) return {};
        if (deadline <= now.nanoseconds) return {HostWaitStatus::reached, now.nanoseconds};
        const auto requested = deadline - now.nanoseconds;
        if (requested > wait_budget_remaining_) return {HostWaitStatus::budget_exhausted, now.nanoseconds};
        // Charge one reservation per call, including interrupted attempts. The
        // shared host spans initializers and main, so callers cannot reset it.
        wait_budget_remaining_ -= requested;
        const auto started = now.nanoseconds;
        const auto completed = [&](HostWaitStatus status) {
            const auto elapsed = now.nanoseconds - started;
            // Timer rounding and scheduler latency consume allowance too.
            // Otherwise repeated tiny sleeps could vastly outlast the budget.
            if (elapsed > requested) wait_budget_remaining_ -= std::min(elapsed - requested, wait_budget_remaining_);
            return macosarm::HostWaitResult{status, now.nanoseconds};
        };
        while (now.nanoseconds < deadline) {
            const auto chunk = std::min(deadline - now.nanoseconds, std::uint64_t{1000000000});
            bool interrupted = false;
#if defined(_WIN32)
            ::Sleep(static_cast<DWORD>((chunk + 999999U) / 1000000U));
#else
            const struct timespec delay{static_cast<time_t>(chunk / 1000000000U), static_cast<long>(chunk % 1000000000U)};
            if (::nanosleep(&delay, nullptr) != 0) {
                if (errno != EINTR) return {};
                interrupted = true;
            }
#endif
            const auto next = monotonic_time();
            if (!next || next.nanoseconds < now.nanoseconds) return {};
            now = next;
            if (interrupted) return completed(HostWaitStatus::interrupted);
        }
        return completed(HostWaitStatus::reached);
    }

    macosarm::HostPhysicalMemoryResult physical_memory() override {
#if defined(_WIN32)
        MEMORYSTATUSEX status{};
        status.dwLength = sizeof(status);
        if (::GlobalMemoryStatusEx(&status) == 0) return {0, macosarm::kDarwinErrnoEio};
        return {status.ullTotalPhys, 0};
#elif defined(__APPLE__)
        int oid[] = {CTL_HW, HW_MEMSIZE};
        std::uint64_t bytes{};
        std::size_t size = sizeof(bytes);
        if (::sysctl(oid, 2, &bytes, &size, nullptr, 0) != 0 || size != sizeof(bytes)) return {0, macosarm::kDarwinErrnoEio};
        return {bytes, 0};
#else
        const long pages = ::sysconf(_SC_PHYS_PAGES), page_size = ::sysconf(_SC_PAGESIZE);
        if (pages <= 0 || page_size <= 0) return {0, macosarm::kDarwinErrnoEio};
        if (static_cast<std::uint64_t>(pages) > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) /
            static_cast<std::uint64_t>(page_size)) return {0, macosarm::kDarwinErrnoEoverflow};
        return {static_cast<std::uint64_t>(pages) * static_cast<std::uint64_t>(page_size), 0};
#endif
    }

    // getrlimit(2) reports only a limit the session really imposes on the
    // guest. RLIMIT_STACK is the fixed main-thread stack mapping, reported as
    // both the soft and the hard limit and capped at RLIM_INFINITY so the
    // dispatcher's contract holds. RLIMIT_NOFILE is RLIM_INFINITY for both:
    // the sparse descriptor table bounds descriptors only by the int range,
    // an unlimited soft limit is what getdtablesize(2) and fdalloc cap at the
    // modeled kern.maxfilesperproc value INT_MAX, the bound
    // dup(2), dup2(2) and fcntl(2) F_DUPFD enforce here. Reporting it lets
    // F_DUPFD consult the limit as XNU does instead of failing for every
    // guest. No other resource is enforced, so each reports ENOSYS rather
    // than a fabricated limit.
    macosarm::HostResourceLimitResult resource_limit(std::uint32_t resource) override {
        if (resource == macosarm::kDarwinRlimitStack) {
            const std::uint64_t limit = stack_size_ < macosarm::kDarwinRlimInfinity
                                            ? stack_size_
                                            : macosarm::kDarwinRlimInfinity;
            return {limit, limit, 0};
        }
        if (resource == macosarm::kDarwinRlimitNofile) {
            return {macosarm::kDarwinRlimInfinity, macosarm::kDarwinRlimInfinity, 0};
        }
        return {0, 0, kGuestErrnoEnosys};
    }

    // setrlimit(2) changes only a limit the session really imposes. The
    // dispatcher has already refused raising either RLIMIT_STACK limit above
    // the fixed main-thread stack mapping with EPERM, so a request reaching
    // here either restates that limit or lowers it. Restating it changes
    // nothing and succeeds. Lowering it would need the stack beyond the new
    // soft limit made inaccessible, as XNU's dosetrlimit protects it, and the
    // session's mapping cannot shrink, so the request reports EINVAL as XNU
    // does when the stack protection cannot change, and the previous limits
    // stay in effect. RLIMIT_NOFILE reads as RLIM_INFINITY because the sparse
    // descriptor table enforces no limit, and the table cannot start
    // enforcing one, so a request for it reports ENOSYS rather than a limit
    // dup(2), dup2(2) and fcntl(2) F_DUPFD would ignore. No other resource is
    // enforced, so each reports ENOSYS, matching getrlimit(2).
    macosarm::HostSetResourceLimitResult set_resource_limit(
        std::uint32_t resource,
        std::uint64_t soft_limit,
        std::uint64_t hard_limit) override {
        if (resource != macosarm::kDarwinRlimitStack) {
            return {kGuestErrnoEnosys};
        }
        const std::uint64_t limit = stack_size_ < macosarm::kDarwinRlimInfinity
                                        ? stack_size_
                                        : macosarm::kDarwinRlimInfinity;
        if (soft_limit != limit || hard_limit != limit) {
            return {macosarm::kDarwinErrnoEinval};
        }
        return {0};
    }

    HostPipeResult create_pipe() override {
        auto pair = io_engine_->create_pipe();
        if (pair.error != 0U) return {-1, -1, pair.error};
        const std::int32_t rfd = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(pair.read_end)});
        if (rfd < 0) return {-1, -1, kGuestErrnoEmfile};
        const std::int32_t wfd = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(pair.write_end)});
        if (wfd < 0) {
            descriptors_.erase(rfd);
            return {-1, -1, kGuestErrnoEmfile};
        }
        return {rfd, wfd, 0};
    }

    std::uint32_t query_descriptor_readiness(std::span<HostPollQuery> queries) override {
        for (auto& q : queries) {
            q.revents = 0;
            q.read_bytes = 0;
            q.write_bytes = 0;
            q.eof = false;
            q.is_host_socket = false;
            if (q.fd < 0) continue;
            const auto found = descriptors_.find(q.fd);
            if (found == descriptors_.end()) {
                q.revents = macosarm::kDarwinPollNval;
                continue;
            }
            if (found->second.io) {
                io_engine_->query_object_readiness(*found->second.io, q);
            } else if (found->second.file) {
                if (found->second.file->readable()) {
                    q.revents |= static_cast<std::int16_t>(q.events & (macosarm::kDarwinPollIn | macosarm::kDarwinPollRdnorm));
                    const auto sz = found->second.file->size();
                    const auto off = found->second.file->offset();
                    q.read_bytes = (sz > off && off >= 0) ? (sz - off) : 0;
                }
                if (found->second.file->writable()) {
                    q.revents |= static_cast<std::int16_t>(q.events & macosarm::kDarwinPollOut);
                    q.write_bytes = 65536;
                }
            } else if (found->second.stream == 0) {
                q.revents |= static_cast<std::int16_t>(q.events & (macosarm::kDarwinPollIn | macosarm::kDarwinPollRdnorm));
            } else if (found->second.stream == 1 || found->second.stream == 2) {
                q.revents |= static_cast<std::int16_t>(q.events & macosarm::kDarwinPollOut);
                q.write_bytes = 65536;
            }
        }
        return 0;
    }

    macosarm::HostOpenResult open_necp(std::uint32_t flags) override {
        auto created = io_engine_->open_necp(flags);
        if (created.error != 0U) return {0, created.error};
        const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, true /* CLOEXEC */, {}, std::move(created.object)});
        if (fd < 0) return {0, kGuestErrnoEmfile};
        return {fd, 0};
    }

    macosarm::DarwinHostServices::HostNecpActionResult necp_client_action(
        std::int32_t fd,
        std::uint32_t action,
        std::span<const std::byte> client_id,
        std::span<const std::byte> in_buffer,
        std::size_t out_buffer_cap) override {
        auto* io = io_of(fd);
        if (!io) return {0, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEinval : kGuestErrnoEbadf};
        return io_engine_->necp_client_action(*io, action, client_id, in_buffer, out_buffer_cap);
    }

    std::uint32_t descriptor_pty_ioctl(
        std::int32_t fd,
        std::uint32_t command,
        std::span<std::byte> arg_bytes,
        std::uint32_t caller_pid) override {
        auto* io = io_of(fd);
        if (!io) return is_open(fd) ? kGuestErrnoEnotty : kGuestErrnoEbadf;
        const std::uint32_t err = io_engine_->pty_ioctl(*io, command, arg_bytes, caller_pid);
        if (err == 0U) {
            if (command == macosarm::kDarwinIoctlTiocsctty) {
                controlling_tty_ = io_engine_->pty_slave_path(*io);
            } else if (command == macosarm::kDarwinIoctlTiocnotty) {
                controlling_tty_.clear();
            }
        }
        return err;
    }

    std::uint32_t descriptor_bytes_available(std::int32_t fd, std::uint32_t& bytes) override {
        bytes = 0;
        if (auto* io = io_of(fd)) return io_engine_->bytes_available(*io, bytes);
        if (auto* file = file_of(fd)) {
            if (file->directory) return kGuestErrnoEnotty;
            const auto sz = file->size();
            const auto off = file->offset();
            if (sz > off && off >= 0) {
                bytes = static_cast<std::uint32_t>(std::min<std::int64_t>(
                    sz - off, std::numeric_limits<std::int32_t>::max()));
            }
            return 0;
        }
        return is_open(fd) ? kGuestErrnoEnotty : kGuestErrnoEbadf;
    }

    HostKqueueResult create_kqueue(bool guarded, std::uint64_t guard, std::uint32_t guard_flags) override {
        auto created = io_engine_->create_kqueue(guarded, guard, guard_flags);
        if (created.error != 0U) return {-1, created.error};
        const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(created.object)});
        if (fd < 0) return {-1, kGuestErrnoEmfile};
        return {fd, 0};
    }

    HostKeventResult poll_kqueue(
        std::int32_t kq_fd,
        std::span<const DarwinKevent> changes,
        std::span<DarwinKevent> events,
        std::uint64_t now_nanoseconds,
        std::uint32_t pending_signals) override {
        auto* io = io_of(kq_fd);
        if (!io) return {0, is_open(kq_fd) ? macosarm::kDarwinErrnoEbadf : kGuestErrnoEbadf, std::nullopt, false};
        return io_engine_->poll_kqueue(*io, changes, events, now_nanoseconds, pending_signals, io_bridge());
    }

    HostSocketResult create_socket(std::int32_t domain, std::int32_t type, std::int32_t protocol) override {
        auto created = io_engine_->create_socket(domain, type, protocol, process_id_);
        if (created.error != 0U) return {-1, created.error};
        const std::int32_t fd = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(created.object)});
        if (fd < 0) return {-1, kGuestErrnoEmfile};
        return {fd, 0};
    }

    HostSocketPairResult create_socketpair(std::int32_t domain, std::int32_t type, std::int32_t protocol) override {
        auto created = io_engine_->create_socketpair(domain, type, protocol, process_id_);
        if (created.error != 0U) return {-1, -1, created.error};
        const std::int32_t fd0 = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(created.first)});
        if (fd0 < 0) return {-1, -1, kGuestErrnoEmfile};
        const std::int32_t fd1 = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(created.second)});
        if (fd1 < 0) {
            descriptors_.erase(fd0);
            return {-1, -1, kGuestErrnoEmfile};
        }
        return {fd0, fd1, 0};
    }

    macosarm::HostCloseResult bind_socket(std::int32_t fd, std::span<const std::byte> darwin_addr) override {
        auto* io = io_of(fd);
        if (!io) return {is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return {io_engine_->bind(*io, darwin_addr)};
    }

    macosarm::HostCloseResult listen_socket(std::int32_t fd, std::int32_t backlog) override {
        auto* io = io_of(fd);
        if (!io) return {is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return {io_engine_->listen(*io, backlog)};
    }

    HostSocketTransferResult accept_socket(std::int32_t fd, bool nonblocking) override {
        auto* io = io_of(fd);
        if (!io) return {0, -1, 0, {}, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        auto accepted = io_engine_->accept(*io, nonblocking);
        if (accepted.error != 0U) return {0, -1, 0, {}, {}, {}, accepted.error};
        const std::int32_t client_fd = allocate_descriptor(GuestDescriptor{-1, false, {}, std::move(accepted.client)});
        if (client_fd < 0) return {0, -1, 0, {}, {}, {}, kGuestErrnoEmfile};
        return {0, client_fd, 0, std::move(accepted.peer_address), {}, {}, 0};
    }

    macosarm::HostCloseResult connect_socket(
        std::int32_t fd, std::span<const std::byte> darwin_addr, bool nonblocking) override {
        auto* io = io_of(fd);
        if (!io) return {is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return {io_engine_->connect(*io, darwin_addr, nonblocking, process_id_)};
    }

    HostSocketTransferResult send_socket(
        std::int32_t fd, std::span<const std::byte> data, std::uint32_t flags,
        std::span<const std::byte> dest_addr, std::span<const std::int32_t> pass_fds) override {
        auto* io = io_of(fd);
        if (!io) return {0, -1, 0, {}, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return io_engine_->send(*io, data, flags, dest_addr, pass_fds, io_bridge());
    }

    HostSocketTransferResult recv_socket(
        std::int32_t fd, std::span<std::byte> buffer, std::uint32_t flags,
        bool want_addr, bool want_fds) override {
        auto* io = io_of(fd);
        if (!io) return {0, -1, 0, {}, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return io_engine_->recv(*io, buffer, flags, want_addr, want_fds, io_bridge());
    }

    macosarm::HostCloseResult shutdown_socket(std::int32_t fd, std::int32_t how) override {
        auto* io = io_of(fd);
        if (!io) return {is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return {io_engine_->shutdown(*io, how)};
    }

    HostSocketTransferResult socket_address(std::int32_t fd, bool peer) override {
        auto* io = io_of(fd);
        if (!io) return {0, -1, 0, {}, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return io_engine_->address(*io, peer);
    }

    macosarm::HostCloseResult set_socket_option(
        std::int32_t fd, std::int32_t level, std::int32_t option, std::span<const std::byte> value) override {
        auto* io = io_of(fd);
        if (!io) return {is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return {io_engine_->set_option(*io, level, option, value)};
    }

    HostSocketTransferResult get_socket_option(
        std::int32_t fd, std::int32_t level, std::int32_t option, std::size_t max_len) override {
        auto* io = io_of(fd);
        if (!io) return {0, -1, 0, {}, {}, {}, is_open(fd) ? macosarm::kDarwinErrnoEnotsock : kGuestErrnoEbadf};
        return io_engine_->get_option(*io, level, option, max_len);
    }

    std::uint64_t socket_timeout_ns(std::int32_t fd, bool is_send) override {
        auto* io = io_of(fd);
        if (!io) return 0ULL;
        return is_send ? io->snd_timeout_ns() : io->rcv_timeout_ns();
    }

    HostSpawnResult spawn_process(const HostSpawnRequest& request) override;
    HostForkResult fork_process(const macosarm::CpuState& parent_state,
                                const macosarm::GuestAddressSpace& parent_address_space,
                                const macosarm::MachContext& parent_mach) override;
    HostExecResult exec_image(const HostSpawnRequest& request) override;

    HostVnodeEventResult query_vnode_events(std::int32_t fd, std::uint64_t since_seq) override {
        const auto* file = file_of(fd);
        if (file == nullptr) {
            return {0U, 0ULL, true, is_open(fd) ? macosarm::kDarwinErrnoEinval : kGuestErrnoEbadf};
        }
        const std::string key = file->unlinked
            ? macosarm::HostFileMetaStore::unlinked_ofd_key(file->ofd_id)
            : file->guest_path;
        if (key.empty() || !file_meta_store_) return {0U, 0ULL, false, 0U};
        const auto [notes, latest] = file_meta_store_->query_vnode_events(key, since_seq);
        return {notes, latest, false, 0U};
    }

    HostChildWaitResult wait_child(std::int32_t pid, std::uint32_t options) override {
        const bool nowait = (options & 0x20U /* WNOWAIT */) != 0U;
        for (auto it = children_.begin(); it != children_.end(); ++it) {
            if (pid == -1 || pid == 0 || (pid > 0 && static_cast<std::uint32_t>(pid) == it->pid) ||
                (pid < -1 && 0U - static_cast<std::uint32_t>(pid) == it->pgid)) {
                const auto found = *it;
                if (!nowait) children_.erase(it);
                return {found.pid, found.wait_status, 0, found.exit_code};
            }
        }
        return {0, 0, macosarm::kDarwinErrnoEchild};
    }

    HostChildWaitResult wait_child_pgid(std::uint32_t pgid, std::uint32_t options) override {
        const bool nowait = (options & 0x20U /* WNOWAIT */) != 0U;
        for (auto it = children_.begin(); it != children_.end(); ++it) {
            if (it->pgid == pgid) {
                const auto found = *it;
                if (!nowait) children_.erase(it);
                return {found.pid, found.wait_status, 0, found.exit_code};
            }
        }
        return {0, 0, macosarm::kDarwinErrnoEchild};
    }

    HostChildJobInfo query_child_job_info(std::uint32_t pid) override {
        for (const auto& entry : children_) {
            if (entry.pid == pid) return {entry.pgid, entry.sid, 0U};
        }
        return {0U, 0U, macosarm::kDarwinErrnoEsrch};
    }

    std::uint32_t set_child_process_group(std::uint32_t pid, std::uint32_t pgid) override {
        for (auto& entry : children_) {
            if (entry.pid == pid) {
                entry.pgid = pgid;
                return 0U;
            }
        }
        return macosarm::kDarwinErrnoEsrch;
    }

    bool has_child_in_pgid(std::uint32_t pgid) override {
        for (const auto& entry : children_) {
            if (entry.pgid == pgid) return true;
        }
        return false;
    }

    HostChildWaitResult peek_child_exit(std::uint32_t pid) override {
        for (const auto& entry : children_) {
            if (entry.pid == pid) {
                return {entry.pid, entry.wait_status, 0};
            }
        }
        return {0, 0, macosarm::kDarwinErrnoEsrch};
    }
};

// Guest image names use POSIX paths on every host. Normalize dot components
// within the guest root before joining to the selected host directory.
std::optional<std::string> guest_image_path(std::string_view path) {
    if (path.empty() || path.front() != '/' || path.find('\0') != std::string_view::npos ||
        path.find_first_of("\\:") != std::string_view::npos) {
        return std::nullopt;
    }
    std::vector<std::string_view> components;
    for (std::size_t start = 1; start < path.size();) {
        const auto end = path.find('/', start);
        const auto component = path.substr(start, end == std::string_view::npos ? end : end - start);
        if (component == "..") {
            if (!components.empty()) {
                components.pop_back();
            }
        } else if (!component.empty() && component != ".") {
            components.push_back(component);
        }
        if (end == std::string_view::npos) {
            break;
        }
        start = end + 1;
    }
    std::string normalized;
    for (const auto component : components) {
        normalized += '/';
        normalized += component;
    }
    return normalized.empty() ? std::string("/") : normalized;
}

macosarm::dyld::ImageLookupResult read_image(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        std::error_code error;
        const bool exists = std::filesystem::exists(path, error);
        return {!exists && !error ? macosarm::dyld::ImageLookupStatus::not_found
                                  : macosarm::dyld::ImageLookupStatus::failure, {}};
    }
    const std::vector<char> raw((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    if (input.bad()) {
        return {macosarm::dyld::ImageLookupStatus::failure, {}};
    }
    std::vector<std::byte> bytes;
    bytes.reserve(raw.size());
    for (const char value : raw) {
        bytes.push_back(static_cast<std::byte>(static_cast<unsigned char>(value)));
    }
    return {macosarm::dyld::ImageLookupStatus::found, std::move(bytes)};
}

macosarm::DarwinHostServices::HostSpawnResult ConsoleHost::spawn_process(const HostSpawnRequest& request) {
    if (!spawn_env_ || !file_root_) return {0, macosarm::kDarwinErrnoEnosys};
    if (spawn_env_->spawn_depth >= 8U) return {0, macosarm::kDarwinErrnoEagain};

    std::string raw_path = request.path;
    if (raw_path.empty()) return {0, macosarm::kDarwinErrnoEnoent};
    if (raw_path.front() != '/') {
        const auto& cwd = effective_directory();
        raw_path = cwd + (cwd == "/" ? "" : "/") + raw_path;
    }
    const auto normalized = guest_image_path(raw_path);
    if (!normalized) return {0, macosarm::kDarwinErrnoEnoent};
    const std::filesystem::path host_img =
        *file_root_ / std::filesystem::path(std::u8string(normalized->begin() + 1, normalized->end()));
    std::error_code ec;
    if (std::filesystem::is_directory(host_img, ec)) return {0, macosarm::kDarwinErrnoEacces};
    const auto image = read_image(host_img);
    if (image.status == macosarm::dyld::ImageLookupStatus::not_found) return {0, macosarm::kDarwinErrnoEnoent};
    if (image.status != macosarm::dyld::ImageLookupStatus::found) return {0, macosarm::kDarwinErrnoEacces};
    const auto slice = macosarm::macho::select_arm64_slice(image.bytes);
    if (!slice) return {0, macosarm::kDarwinErrnoEnoexec};
    const auto parsed = macosarm::macho::parse(slice.bytes);
    if (!parsed) return {0, macosarm::kDarwinErrnoEnoexec};

    // Build child ConsoleHost sharing our GuestIoEngine (pipes & Unix sockets!), PosixShmRegistry, and HostFileMetaStore.
    ConsoleHost child_host(
        stack_size_, file_root_, writable_files_, wait_budget_remaining_,
        io_engine_->allow_external_network(), io_engine_, shm_registry_, file_meta_store_, sysv_ipc_registry_);
    child_host.current_directory_ = effective_directory();
    child_host.virtual_framework_dirs_ = virtual_framework_dirs_;
    child_host.virtual_framework_symlinks_ = virtual_framework_symlinks_;
    child_host.virtual_files_ = virtual_files_;
    child_host.host_font_bridge_ = host_font_bridge_;
    child_host.virtual_cache_images_ = virtual_cache_images_;
    child_host.controlling_tty_ = controlling_tty_;
    SpawnEnvironment child_env = *spawn_env_;
    ++child_env.spawn_depth;
    child_host.set_spawn_environment(child_env);

    // Snapshot parent descriptors and apply POSIX_SPAWN_CLOEXEC_DEFAULT (0x4000).
    const bool cloexec_default = (request.flags & 0x4000U) != 0U;
    child_host.descriptors_.clear();
    if (!cloexec_default) {
        for (const auto& [fd, desc] : descriptors_) {
            if (!desc.close_on_exec) {
                GuestDescriptor copy = desc;
                copy.close_on_exec = false;
                copy.guard.reset();
                copy.guard_flags = 0;
                child_host.descriptors_.emplace(fd, std::move(copy));
            }
        }
    }

    const auto lookup_source = [&](std::int32_t fd) -> const GuestDescriptor* {
        if (const auto it = child_host.descriptors_.find(fd); it != child_host.descriptors_.end()) {
            return &it->second;
        }
        if (cloexec_default) {
            if (const auto it = descriptors_.find(fd); it != descriptors_.end()) {
                return &it->second;
            }
        }
        return nullptr;
    };

    for (const auto& act : request.file_actions) {
        if (act.type == 1U) { // PSFA_CLOSE
            child_host.descriptors_.erase(act.fd);
        } else if (act.type == 2U) { // PSFA_DUP2
            if (act.fd < 0 || act.new_fd < 0) return {0, kGuestErrnoEbadf};
            const auto* src = lookup_source(act.fd);
            if (!src) return {0, kGuestErrnoEbadf};
            GuestDescriptor copy = *src;
            copy.close_on_exec = false;
            copy.guard.reset();
            copy.guard_flags = 0;
            child_host.descriptors_.insert_or_assign(act.new_fd, std::move(copy));
        } else if (act.type == 3U) { // PSFA_INHERIT
            const auto* src = lookup_source(act.fd);
            if (!src) return {0, kGuestErrnoEbadf};
            GuestDescriptor copy = *src;
            copy.close_on_exec = false;
            copy.guard.reset();
            copy.guard_flags = 0;
            child_host.descriptors_.insert_or_assign(act.fd, std::move(copy));
        } else if (act.type == 0U) { // PSFA_OPEN
            if (act.fd < 0) return {0, kGuestErrnoEbadf};
            const auto opened = child_host.open_file(act.path, act.open_flags & ~0x08020000U, act.open_mode);
            if (!opened) return {0, opened.error};
            if (opened.descriptor != act.fd) {
                auto moved = std::move(child_host.descriptors_.at(opened.descriptor));
                moved.close_on_exec = false;
                child_host.descriptors_.erase(opened.descriptor);
                child_host.descriptors_.insert_or_assign(act.fd, std::move(moved));
            }
        } else if (act.type == 4U) { // PSFA_FILEPORT_DUP2
            if (act.new_fd < 0 || !act.fileport_object) return {0, kGuestErrnoEbadf};
            const auto desc = std::static_pointer_cast<GuestDescriptor>(act.fileport_object);
            GuestDescriptor installed = *desc;
            installed.close_on_exec = false;
            installed.guard.reset();
            installed.guard_flags = 0;
            child_host.descriptors_.insert_or_assign(act.new_fd, std::move(installed));
        } else if (act.type == 5U) { // PSFA_CHDIR
            const auto ch = child_host.change_directory(act.path);
            if (!ch) return {0, ch.error};
        } else if (act.type == 6U) { // PSFA_FCHDIR
            const auto ch = child_host.change_directory_fd(act.fd);
            if (!ch) return {0, ch.error};
        }
    }

    std::vector<std::string_view> arg_views;
    arg_views.reserve(request.arguments.size());
    for (const auto& a : request.arguments) arg_views.emplace_back(a);
    std::vector<std::string_view> env_views;
    env_views.reserve(request.environment.size());
    for (const auto& e : request.environment) env_views.emplace_back(e);

    macosarm::MachContext child_mach;
    child_mach.set_parent_process_id(process_id_);
    const std::uint32_t child_pid = child_mach.process_id();
    if ((request.flags & 0x0400U) != 0U) { // POSIX_SPAWN_SETSID
        child_mach.set_session_id(child_pid);
        child_mach.set_process_group_id(child_pid);
    } else if ((request.flags & 0x0002U) != 0U) { // POSIX_SPAWN_SETPGROUP
        if (request.parent_sid != 0U) child_mach.set_session_id(request.parent_sid);
        child_mach.set_process_group_id(request.pgroup == 0U ? child_pid : request.pgroup);
    } else {
        if (request.parent_sid != 0U) child_mach.set_session_id(request.parent_sid);
        if (request.parent_pgroup != 0U) child_mach.set_process_group_id(request.parent_pgroup);
    }
    {
        constexpr std::uint32_t kCantMask = (1U << 8U) | (1U << 16U); // SIGKILL=9, SIGSTOP=17
        const std::uint32_t eff_mask = ((request.flags & 0x0008U) != 0U)
            ? (request.sigmask & ~kCantMask)
            : (request.parent_sigmask & ~kCantMask);
        child_mach.thread_signals(child_mach.main_thread_identity().thread_id).mask = eff_mask;
        for (std::uint32_t sig = 1U; sig < 32U; ++sig) {
            const std::uint32_t bit = 1U << (sig - 1U);
            const bool parent_ignored = (request.parent_ignored_signals & bit) != 0U;
            const bool reset_default = ((request.flags & 0x0004U) != 0U) && ((request.sigdefault & bit) != 0U);
            if (parent_ignored && !reset_default) {
                child_mach.signals().actions[sig].handler = 1U; // SIG_IGN
            }
        }
    }
    child_host.set_process_id(child_pid);
    if (spawn_env_->install_child_daemons) {
        spawn_env_->install_child_daemons(child_mach, child_host);
    }
    macosarm::SessionConfig child_cfg{};
    child_cfg.instruction_budget = spawn_env_->instruction_budget;
    child_cfg.startup.arguments = arg_views;
    child_cfg.startup.environment = env_views;
    child_cfg.mach_context = &child_mach;
    child_cfg.trace_sink = spawn_env_->trace_sink;
    child_cfg.dyld.emplace();
    child_cfg.dyld->root_path = *normalized;
    child_cfg.dyld->executable_path = *normalized;
    child_cfg.dyld->execute_dylinker = spawn_env_->native_dyld;
    child_cfg.dyld->bootstrap.dependency_graph.relocate_dependencies = true;
    child_cfg.budget_includes_initializers = true;
    child_cfg.dyld->image_lookup = [root = *file_root_](std::string_view path) {
        const auto norm = guest_image_path(path);
        if (!norm) return macosarm::dyld::ImageLookupResult{macosarm::dyld::ImageLookupStatus::failure, {}};
        try {
            return read_image(root / std::filesystem::path(std::u8string(norm->begin() + 1, norm->end())));
        } catch (const std::filesystem::filesystem_error&) {
            return macosarm::dyld::ImageLookupResult{macosarm::dyld::ImageLookupStatus::failure, {}};
        }
    };
    if (spawn_env_->cache_views && !spawn_env_->cache_views->empty()) {
        auto& cache = child_cfg.dyld->bootstrap.dependency_graph;
        cache.shared_cache = *spawn_env_->cache_views;
        cache.max_shared_cache_bytes = 16ULL * 1024 * 1024 * 1024;
        cache.shared_cache_fixups.max_fixups = 1U << 26;
        cache.shared_cache_fixups.max_fixup_pages = 1U << 16;
    }

    std::optional<macosarm::PointerAuthenticator> child_auth;
    std::optional<macosarm::DynarmicBackend> child_backend;
    if (spawn_env_->arm64e_cache) {
        macosarm::PointerAuthKeySet keys{};
        if (fill_entropy(std::as_writable_bytes(std::span(&keys, 1))).error != 0) {
            return {0, macosarm::kDarwinErrnoEio};
        }
        auto abi = macosarm::PointerAuthAbi::arm64e;
        if (spawn_env_->native_dyld && (parsed.image.cpu_subtype & 0x00ffffff) < macosarm::macho::kCpuSubtypeArm64e) {
            abi = macosarm::PointerAuthAbi::arm64;
        }
        child_auth.emplace(keys, abi);
        child_backend.emplace(*child_auth);
        child_cfg.dyld->bootstrap.fixups.pointer_auth = &*child_auth;
    } else {
        child_backend.emplace();
    }
    child_env.parent_auth = child_auth ? &*child_auth : nullptr;
    child_host.set_spawn_environment(child_env);

    const auto child_res = macosarm::run_macho_session(image.bytes, *child_backend, child_host, child_cfg);
    std::int32_t wait_status = (1 << 8);
    std::optional<std::uint32_t> exit_code;
    if (child_res) {
        if (child_res.process.terminating_signal != 0U) {
            wait_status = static_cast<std::int32_t>(child_res.process.terminating_signal & 0x7fU);
        } else if (child_res.process.reason == macosarm::ProcessStopReason::exited) {
            wait_status = (child_res.process.exit_status & 0xff) << 8;
            exit_code = static_cast<std::uint32_t>(child_res.process.exit_status);
        }
    }
    children_.push_back({child_pid, child_mach.process_group_id(), child_mach.session_id(), wait_status, exit_code});
    return {child_pid, 0};
}

macosarm::DarwinHostServices::HostForkResult ConsoleHost::fork_process(
    const macosarm::CpuState& parent_state,
    const macosarm::GuestAddressSpace& parent_address_space,
    const macosarm::MachContext& parent_mach) {
    if (!spawn_env_) return {0, macosarm::kDarwinErrnoEnosys};
    if (spawn_env_->spawn_depth >= 8U) return {0, macosarm::kDarwinErrnoEagain};

    macosarm::GuestAddressSpace child_vm = parent_address_space.clone();
    ConsoleHost child_host(
        stack_size_, file_root_, writable_files_, wait_budget_remaining_,
        io_engine_->allow_external_network(), io_engine_, shm_registry_, file_meta_store_, sysv_ipc_registry_);
    child_host.current_directory_ = effective_directory();
    child_host.virtual_framework_dirs_ = virtual_framework_dirs_;
    child_host.virtual_framework_symlinks_ = virtual_framework_symlinks_;
    child_host.virtual_files_ = virtual_files_;
    child_host.host_font_bridge_ = host_font_bridge_;
    child_host.virtual_cache_images_ = virtual_cache_images_;
    child_host.controlling_tty_ = controlling_tty_;
    child_host.descriptors_ = descriptors_; // fork preserves all descriptors including O_CLOEXEC
    child_host.posix_sems_ = posix_sems_;
    child_host.next_sem_handle_ = next_sem_handle_;
    SpawnEnvironment child_env = *spawn_env_;
    ++child_env.spawn_depth;
    child_env.parent_pid = parent_mach.process_id();
    child_host.set_spawn_environment(child_env);

    macosarm::MachContext child_mach;
    child_mach.copy_fork_state_from(parent_mach);
    for (const auto& [addr, att] : child_mach.sysv_shm_attachments()) {
        static_cast<void>(addr);
        sysv_ipc_registry_->shmat_note_inherited(att.shmid);
    }
    child_host.set_process_id(child_mach.process_id());
    if (spawn_env_->install_child_daemons) {
        spawn_env_->install_child_daemons(child_mach, child_host);
    }
    const std::uint32_t child_pid = child_mach.process_id();

    macosarm::CpuState child_state = parent_state;
    child_state.x[0] = 0U;
    child_state.x[1] = 1U; // XNU ___fork child indicator
    child_state.pstate &= ~macosarm::kA64PstateCarry;

    std::optional<macosarm::DynarmicBackend> child_backend;
    if (spawn_env_->parent_auth != nullptr) {
        child_backend.emplace(*spawn_env_->parent_auth);
    } else {
        child_backend.emplace();
    }

    macosarm::GuestThreadGroup child_threads(child_vm, child_mach, spawn_env_->instruction_budget);
    const auto child_proc = child_threads.run_with_workloops(
        child_state, *child_backend, child_host, spawn_env_->trace_sink);

    std::int32_t wait_status = (1 << 8);
    std::optional<std::uint32_t> exit_code;
    if (child_proc.terminating_signal != 0U) {
        wait_status = static_cast<std::int32_t>(child_proc.terminating_signal & 0x7fU);
    } else if (child_proc.reason == macosarm::ProcessStopReason::exited) {
        wait_status = (child_proc.exit_status & 0xff) << 8;
        exit_code = static_cast<std::uint32_t>(child_proc.exit_status);
    }
    children_.push_back({child_pid, child_mach.process_group_id(), child_mach.session_id(), wait_status, exit_code});
    return {child_pid, 0};
}

macosarm::DarwinHostServices::HostExecResult ConsoleHost::exec_image(const HostSpawnRequest& request) {
    if (!spawn_env_ || !file_root_) return {macosarm::kDarwinErrnoEnosys, false, 0, 0};
    if (spawn_env_->spawn_depth >= 12U) return {macosarm::kDarwinErrnoEagain, false, 0, 0};

    std::string raw_path = request.path;
    if (raw_path.empty()) return {macosarm::kDarwinErrnoEnoent, false, 0, 0};
    if (raw_path.front() != '/') {
        const auto& cwd = effective_directory();
        raw_path = cwd + (cwd == "/" ? "" : "/") + raw_path;
    }
    const auto normalized = guest_image_path(raw_path);
    if (!normalized) return {macosarm::kDarwinErrnoEnoent, false, 0, 0};
    const std::filesystem::path host_img =
        *file_root_ / std::filesystem::path(std::u8string(normalized->begin() + 1, normalized->end()));
    std::error_code ec;
    if (std::filesystem::is_directory(host_img, ec)) return {macosarm::kDarwinErrnoEacces, false, 0, 0};
    const auto image = read_image(host_img);
    if (image.status == macosarm::dyld::ImageLookupStatus::not_found) return {macosarm::kDarwinErrnoEnoent, false, 0, 0};
    if (image.status != macosarm::dyld::ImageLookupStatus::found) return {macosarm::kDarwinErrnoEacces, false, 0, 0};
    const auto slice = macosarm::macho::select_arm64_slice(image.bytes);
    if (!slice) return {macosarm::kDarwinErrnoEnoexec, false, 0, 0};
    const auto parsed = macosarm::macho::parse(slice.bytes);
    if (!parsed) return {macosarm::kDarwinErrnoEnoexec, false, 0, 0};

    // Close all FD_CLOEXEC descriptors and transfer surviving descriptors into the new image.
    ConsoleHost exec_host(
        stack_size_, file_root_, writable_files_, wait_budget_remaining_,
        io_engine_->allow_external_network(), io_engine_, shm_registry_, file_meta_store_, sysv_ipc_registry_);
    exec_host.current_directory_ = effective_directory();
    exec_host.virtual_framework_dirs_ = virtual_framework_dirs_;
    exec_host.virtual_framework_symlinks_ = virtual_framework_symlinks_;
    exec_host.virtual_files_ = virtual_files_;
    exec_host.host_font_bridge_ = host_font_bridge_;
    exec_host.virtual_cache_images_ = virtual_cache_images_;
    exec_host.controlling_tty_ = controlling_tty_;
    exec_host.descriptors_.clear();
    const bool exec_cloexec_default = (request.flags & 0x4000U) != 0U;
    if (!exec_cloexec_default) {
        for (const auto& [fd, desc] : descriptors_) {
            if (!desc.close_on_exec) {
                GuestDescriptor copy = desc;
                copy.close_on_exec = false;
                copy.guard.reset();
                copy.guard_flags = 0;
                exec_host.descriptors_.emplace(fd, std::move(copy));
            }
        }
    }
    const auto lookup_exec_src = [&](std::int32_t fd) -> const GuestDescriptor* {
        if (const auto it = exec_host.descriptors_.find(fd); it != exec_host.descriptors_.end()) return &it->second;
        if (exec_cloexec_default) {
            if (const auto it = descriptors_.find(fd); it != descriptors_.end()) return &it->second;
        }
        return nullptr;
    };
    for (const auto& act : request.file_actions) {
        if (act.type == 1U) {
            exec_host.descriptors_.erase(act.fd);
        } else if (act.type == 2U) {
            const auto* src = lookup_exec_src(act.fd);
            if (!src || act.new_fd < 0) return {kGuestErrnoEbadf, false, 0, 0};
            GuestDescriptor copy = *src;
            copy.close_on_exec = false;
            copy.guard.reset();
            copy.guard_flags = 0;
            exec_host.descriptors_.insert_or_assign(act.new_fd, std::move(copy));
        } else if (act.type == 3U) {
            const auto* src = lookup_exec_src(act.fd);
            if (!src) return {kGuestErrnoEbadf, false, 0, 0};
            GuestDescriptor copy = *src;
            copy.close_on_exec = false;
            copy.guard.reset();
            copy.guard_flags = 0;
            exec_host.descriptors_.insert_or_assign(act.fd, std::move(copy));
        } else if (act.type == 0U) {
            if (act.fd < 0) return {kGuestErrnoEbadf, false, 0, 0};
            const auto opened = exec_host.open_file(act.path, act.open_flags & ~0x08020000U, act.open_mode);
            if (!opened) return {opened.error, false, 0, 0};
            if (opened.descriptor != act.fd) {
                auto moved = std::move(exec_host.descriptors_.at(opened.descriptor));
                moved.close_on_exec = false;
                exec_host.descriptors_.erase(opened.descriptor);
                exec_host.descriptors_.insert_or_assign(act.fd, std::move(moved));
            }
        } else if (act.type == 4U) {
            if (act.new_fd < 0 || !act.fileport_object) return {kGuestErrnoEbadf, false, 0, 0};
            const auto desc = std::static_pointer_cast<GuestDescriptor>(act.fileport_object);
            GuestDescriptor installed = *desc;
            installed.close_on_exec = false;
            installed.guard.reset();
            installed.guard_flags = 0;
            exec_host.descriptors_.insert_or_assign(act.new_fd, std::move(installed));
        } else if (act.type == 5U) {
            const auto ch = exec_host.change_directory(act.path);
            if (!ch) return {ch.error, false, 0, 0};
        } else if (act.type == 6U) {
            const auto ch = exec_host.change_directory_fd(act.fd);
            if (!ch) return {ch.error, false, 0, 0};
        }
    }

    std::vector<std::string_view> arg_views;
    arg_views.reserve(request.arguments.size());
    for (const auto& a : request.arguments) arg_views.emplace_back(a);
    std::vector<std::string_view> env_views;
    env_views.reserve(request.environment.size());
    for (const auto& e : request.environment) env_views.emplace_back(e);

    macosarm::MachContext exec_mach;
    exec_mach.set_parent_process_id(spawn_env_->parent_pid);
    if ((request.flags & 0x0400U) != 0U) {
        exec_mach.set_session_id(exec_mach.process_id());
        exec_mach.set_process_group_id(exec_mach.process_id());
    } else if ((request.flags & 0x0002U) != 0U) {
        if (request.parent_sid != 0U) exec_mach.set_session_id(request.parent_sid);
        exec_mach.set_process_group_id(request.pgroup == 0U ? exec_mach.process_id() : request.pgroup);
    } else {
        if (request.parent_sid != 0U) exec_mach.set_session_id(request.parent_sid);
        if (request.parent_pgroup != 0U) exec_mach.set_process_group_id(request.parent_pgroup);
    }
    {
        constexpr std::uint32_t kCantMask = (1U << 8U) | (1U << 16U);
        const std::uint32_t eff_mask = ((request.flags & 0x0008U) != 0U)
            ? (request.sigmask & ~kCantMask)
            : (request.parent_sigmask & ~kCantMask);
        exec_mach.thread_signals(exec_mach.main_thread_identity().thread_id).mask = eff_mask;
        for (std::uint32_t sig = 1U; sig < 32U; ++sig) {
            const std::uint32_t bit = 1U << (sig - 1U);
            const bool parent_ignored = (request.parent_ignored_signals & bit) != 0U;
            const bool reset_default = ((request.flags & 0x0004U) != 0U) && ((request.sigdefault & bit) != 0U);
            if (parent_ignored && !reset_default) {
                exec_mach.signals().actions[sig].handler = 1U;
            }
        }
    }
    exec_host.set_process_id(exec_mach.process_id());
    if (spawn_env_->install_child_daemons) {
        spawn_env_->install_child_daemons(exec_mach, exec_host);
    }
    macosarm::SessionConfig exec_cfg{};
    exec_cfg.instruction_budget = spawn_env_->instruction_budget;
    exec_cfg.startup.arguments = arg_views;
    exec_cfg.startup.environment = env_views;
    exec_cfg.mach_context = &exec_mach;
    exec_cfg.trace_sink = spawn_env_->trace_sink;
    exec_cfg.dyld.emplace();
    exec_cfg.dyld->root_path = *normalized;
    exec_cfg.dyld->executable_path = *normalized;
    exec_cfg.dyld->execute_dylinker = spawn_env_->native_dyld;
    exec_cfg.dyld->bootstrap.dependency_graph.relocate_dependencies = true;
    exec_cfg.budget_includes_initializers = true;
    exec_cfg.dyld->image_lookup = [root = *file_root_](std::string_view path) {
        const auto norm = guest_image_path(path);
        if (!norm) return macosarm::dyld::ImageLookupResult{macosarm::dyld::ImageLookupStatus::failure, {}};
        try {
            return read_image(root / std::filesystem::path(std::u8string(norm->begin() + 1, norm->end())));
        } catch (const std::filesystem::filesystem_error&) {
            return macosarm::dyld::ImageLookupResult{macosarm::dyld::ImageLookupStatus::failure, {}};
        }
    };
    if (spawn_env_->cache_views && !spawn_env_->cache_views->empty()) {
        auto& cache = exec_cfg.dyld->bootstrap.dependency_graph;
        cache.shared_cache = *spawn_env_->cache_views;
        cache.max_shared_cache_bytes = 16ULL * 1024 * 1024 * 1024;
        cache.shared_cache_fixups.max_fixups = 1U << 26;
        cache.shared_cache_fixups.max_fixup_pages = 1U << 16;
    }

    std::optional<macosarm::PointerAuthenticator> exec_auth;
    std::optional<macosarm::DynarmicBackend> exec_backend;
    if (spawn_env_->arm64e_cache) {
        macosarm::PointerAuthKeySet keys{};
        if (fill_entropy(std::as_writable_bytes(std::span(&keys, 1))).error != 0) {
            return {macosarm::kDarwinErrnoEio, false, 0, 0};
        }
        auto abi = macosarm::PointerAuthAbi::arm64e;
        if (spawn_env_->native_dyld && (parsed.image.cpu_subtype & 0x00ffffff) < macosarm::macho::kCpuSubtypeArm64e) {
            abi = macosarm::PointerAuthAbi::arm64;
        }
        exec_auth.emplace(keys, abi);
        exec_backend.emplace(*exec_auth);
        exec_cfg.dyld->bootstrap.fixups.pointer_auth = &*exec_auth;
    } else {
        exec_backend.emplace();
    }

    SpawnEnvironment next_env = *spawn_env_;
    ++next_env.spawn_depth;
    next_env.parent_auth = exec_auth ? &*exec_auth : nullptr;
    exec_host.set_spawn_environment(next_env);

    const auto exec_res = macosarm::run_macho_session(image.bytes, *exec_backend, exec_host, exec_cfg);
    if (!exec_res) return {0, true, 1, 0};
    return {0, true, exec_res.process.exit_status, exec_res.process.terminating_signal};
}

bool open_shared_cache(const std::filesystem::path& path,
                       std::vector<std::shared_ptr<const macosarm::SharedCacheFile>>& files,
                       std::vector<macosarm::dyld::SharedCacheIndex>& indexes) {
    for (std::size_t index = 0;; ++index) {
        auto member_path = path;
        if (index != 0) {
            member_path += indexes.front().subcaches[index - 1].suffix;
        }
        auto file = std::make_shared<macosarm::SharedCacheFile>(member_path);
        if (file->bytes().empty()) {
            std::cerr << "error: unable to map shared-cache file " << member_path << '\n';
            return false;
        }
        auto parsed = macosarm::dyld::parse_shared_cache_index(file->bytes());
        if (!parsed) {
            std::cerr << "error: shared-cache file " << member_path << " ["
                      << macosarm::dyld::shared_cache_error_name(parsed.error) << "] at 0x"
                      << std::hex << parsed.error_offset << std::dec << '\n';
            return false;
        }
        files.push_back(std::move(file));
        indexes.push_back(std::move(parsed.index));
        if (index == indexes.front().subcaches.size()) {
            return true;
        }
    }
}

class StderrTraceSink final : public macosarm::ProcessTraceSink {
public:
    void on_supervisor_call(const macosarm::ProcessTrapTrace& trace) override {
        // Streaming is bounded even if a guest repeatedly probes an unsupported
        // syscall. The instruction budget continues to apply after truncation.
        constexpr std::size_t kMaxEvents = 1024;
        if (events_ >= kMaxEvents) {
            if (events_ == kMaxEvents) {
                std::cerr << "macho-run: syscall trace truncated after " << kMaxEvents << " events\n";
                ++events_;
            }
            return;
        }
        ++events_;
        std::cerr << "macho-run: pc=0x" << std::hex << trace.pc << std::dec
                  << (trace.number < 0 ? " mach_trap=" : " syscall=") << trace.number
                  << " svc=0x" << std::hex << trace.immediate << " args=[";
        for (std::size_t index = 0; index < trace.arguments.size(); ++index) {
            std::cerr << (index == 0 ? "0x" : ",0x") << trace.arguments[index];
        }
        std::cerr << ']' << std::dec;
        if (trace.syscall_error != macosarm::SyscallDispatchError::none) {
            std::cerr << " dispatch=" << macosarm::syscall_dispatch_error_name(trace.syscall_error);
        } else if (trace.mach_trap_error != macosarm::MachTrapDispatchError::none) {
            std::cerr << " dispatch=" << macosarm::mach_trap_dispatch_error_name(trace.mach_trap_error);
        } else if (trace.action == macosarm::SyscallAction::exit_process) {
            std::cerr << " exit=" << static_cast<std::int32_t>(static_cast<std::uint32_t>(trace.result));
        } else if (trace.action == macosarm::SyscallAction::exit_thread) {
            std::cerr << " thread_exit";
        } else if (trace.number >= 0 && trace.carry) {
            std::cerr << " errno=" << trace.result;
        } else {
            std::cerr << " result=0x" << std::hex << trace.result << std::dec;
        }
        std::cerr << '\n';
    }

private:
    std::size_t events_{};
};

int usage() {
    std::cerr << "usage: macho-run [--budget <instructions>] [--wait-budget-ms <milliseconds>] [--trace-syscalls] [--trace-oslog] "
                 "[--sysroot <directory>] [--shared-cache <cache-file>] [--native-dyld] [--writable-files] "
                 "[--allow-network] [--host-bootstrap] [--host-windowserver] [--host-gpu] [--save-png <file>] [--save-wav <file>] [--play-audio] [--present] [--present-ms <ms>] "
                 "[--inject-click X,Y]... [--inject-drag X1,Y1,X2,Y2]... [--inject-text STR]... [--inject-cmd-key CHAR]... [--inject-scroll X,Y,DY]... [--inject-close] [--env NAME=VALUE]... [--] <arm64-mach-o> [guest-args...]\n";
    return 2;
}

} // namespace

std::filesystem::path utf8_host_path(std::string_view text) {
    return std::filesystem::path(std::u8string(text.begin(), text.end()));
}

int run_cli(int argc, char** argv) {
    std::uint64_t budget = macosarm::SessionConfig{}.instruction_budget;
    bool trace_syscalls = false;
    bool trace_oslog = false;
    bool writable_files = false;
    bool native_dyld = false;
    bool allow_network = false;
    bool host_bootstrap = false;
    bool host_windowserver = false;
    bool host_gpu = false;
    bool present_display = false;
    bool play_audio = false;
    std::uint32_t present_ms = 0;
    std::optional<std::filesystem::path> save_png_path;
    std::optional<std::filesystem::path> save_wav_path;
    std::vector<macosarm::HostInputEvent> injected_events;
    std::uint64_t wait_budget_ms = 5000;
    std::optional<std::filesystem::path> sysroot;
    std::optional<std::filesystem::path> cache_path;
    std::vector<std::string_view> environment;
    int index = 1;
    while (index < argc) {
        const std::string_view option(argv[index]);
        if (option == "--") {
            ++index;
            break;
        }
        if (option == "--trace-syscalls") {
            trace_syscalls = true;
            ++index;
        } else if (option == "--trace-oslog") {
            trace_oslog = true;
            ++index;
        } else if (option == "--writable-files") {
            writable_files = true;
            ++index;
        } else if (option == "--native-dyld") {
            native_dyld = true;
            ++index;
        } else if (option == "--allow-network") {
            allow_network = true;
            ++index;
        } else if (option == "--host-bootstrap") {
            host_bootstrap = true;
            ++index;
        } else if (option == "--host-windowserver") {
            host_bootstrap = true;
            host_windowserver = true;
            ++index;
        } else if (option == "--host-gpu") {
            host_bootstrap = true;
            host_gpu = true;
            ++index;
        } else if (option == "--present") {
            present_display = true;
            host_bootstrap = true;
            ++index;
        } else if (option == "--present-ms") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            const char* const last = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), last, present_ms);
            if (parsed.ec != std::errc{} || parsed.ptr != last) {
                std::cerr << "error: invalid --present-ms '" << text << "'\n";
                return 2;
            }
            present_display = true;
            host_bootstrap = true;
            index += 2;
        } else if (option == "--save-png") {
            if (index + 1 >= argc) return usage();
            save_png_path = utf8_host_path(argv[index + 1]);
            host_bootstrap = true;
            index += 2;
        } else if (option == "--save-wav") {
            if (index + 1 >= argc) return usage();
            save_wav_path = utf8_host_path(argv[index + 1]);
            host_bootstrap = true;
            index += 2;
        } else if (option == "--play-audio") {
            play_audio = true;
            host_bootstrap = true;
            index += 1;
        } else if (option == "--inject-click") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            const auto comma = text.find(',');
            std::int32_t cx = 0, cy = 0;
            if (comma == std::string_view::npos ||
                std::from_chars(text.data(), text.data() + comma, cx).ec != std::errc{} ||
                std::from_chars(text.data() + comma + 1U, text.data() + text.size(), cy).ec != std::errc{}) {
                std::cerr << "error: --inject-click requires X,Y\n";
                return 2;
            }
            injected_events.push_back({macosarm::HostInputEvent::kMouseDown, cx, cy, 0U, 0U, 0U});
            injected_events.push_back({macosarm::HostInputEvent::kMouseUp, cx, cy, 0U, 0U, 0U});
            host_bootstrap = true;
            index += 2;
        } else if (option == "--inject-drag") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            const auto c1 = text.find(',');
            const auto c2 = c1 == std::string_view::npos ? std::string_view::npos : text.find(',', c1 + 1U);
            const auto c3 = c2 == std::string_view::npos ? std::string_view::npos : text.find(',', c2 + 1U);
            std::int32_t x1 = 0, y1 = 0, x2 = 0, y2 = 0;
            if (c1 == std::string_view::npos || c2 == std::string_view::npos || c3 == std::string_view::npos ||
                std::from_chars(text.data(), text.data() + c1, x1).ec != std::errc{} ||
                std::from_chars(text.data() + c1 + 1U, text.data() + c2, y1).ec != std::errc{} ||
                std::from_chars(text.data() + c2 + 1U, text.data() + c3, x2).ec != std::errc{} ||
                std::from_chars(text.data() + c3 + 1U, text.data() + text.size(), y2).ec != std::errc{}) {
                std::cerr << "error: --inject-drag requires X1,Y1,X2,Y2\n";
                return 2;
            }
            injected_events.push_back({macosarm::HostInputEvent::kMouseDown, x1, y1, 0U, 0U, 0U});
            for (int step = 1; step <= 4; ++step) {
                const std::int32_t mx = x1 + ((x2 - x1) * step) / 4;
                const std::int32_t my = y1 + ((y2 - y1) * step) / 4;
                injected_events.push_back({macosarm::HostInputEvent::kMouseMove, mx, my, 0U, 0U, 0U});
            }
            injected_events.push_back({macosarm::HostInputEvent::kMouseUp, x2, y2, 0U, 0U, 0U});
            host_bootstrap = true;
            index += 2;
        } else if (option == "--inject-text") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            const auto ascii_to_macos_vk = [](unsigned char ch, std::uint32_t& mods) noexcept -> std::uint32_t {
                mods = 0U;
                if (ch >= 'A' && ch <= 'Z') {
                    mods = 1U << 17U; // NSEventModifierFlagShift
                    ch = static_cast<unsigned char>(ch - 'A' + 'a');
                }
                switch (ch) {
                case 'a': return 0x00U; case 's': return 0x01U; case 'd': return 0x02U; case 'f': return 0x03U;
                case 'h': return 0x04U; case 'g': return 0x05U; case 'z': return 0x06U; case 'x': return 0x07U;
                case 'c': return 0x08U; case 'v': return 0x09U; case 'b': return 0x0bU; case 'q': return 0x0cU;
                case 'w': return 0x0dU; case 'e': return 0x0eU; case 'r': return 0x0fU; case 'y': return 0x10U;
                case 't': return 0x11U; case '1': return 0x12U; case '2': return 0x13U; case '3': return 0x14U;
                case '4': return 0x15U; case '6': return 0x16U; case '5': return 0x17U; case '=': return 0x18U;
                case '9': return 0x19U; case '7': return 0x1aU; case '-': return 0x1bU; case '8': return 0x1cU;
                case '0': return 0x1dU; case ']': return 0x1eU; case 'o': return 0x1fU; case 'u': return 0x20U;
                case '[': return 0x21U; case 'i': return 0x22U; case 'p': return 0x23U; case '\r': case '\n': return 0x24U;
                case 'l': return 0x25U; case 'j': return 0x26U; case '\'': return 0x27U; case 'k': return 0x28U;
                case ';': return 0x29U; case '\\': return 0x2aU; case ',': return 0x2bU; case '/': return 0x2cU;
                case 'n': return 0x2dU; case 'm': return 0x2eU; case '.': return 0x2fU; case '\t': return 0x30U;
                case ' ': return 0x31U; case '`': return 0x32U; case 0x7fU: case '\b': return 0x33U;
                default: return 0x00U;
                }
            };
            for (char c : text) {
                std::uint32_t mods = 0U;
                const auto uc = static_cast<unsigned char>(c);
                const std::uint32_t vk = ascii_to_macos_vk(uc, mods);
                injected_events.push_back({macosarm::HostInputEvent::kKeyDown, 0, 0, vk, mods, uc});
                injected_events.push_back({macosarm::HostInputEvent::kKeyUp, 0, 0, vk, mods, uc});
            }
            host_bootstrap = true;
            index += 2;
        } else if (option == "--inject-cmd-key") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            if (text.empty()) return usage();
            const auto ch_raw = static_cast<unsigned char>(text[0]);
            const unsigned char ch = (ch_raw >= 'A' && ch_raw <= 'Z')
                ? static_cast<unsigned char>(ch_raw - 'A' + 'a') : ch_raw;
            std::uint32_t vk = 0x00U;
            switch (ch) {
            case 'a': vk = 0x00U; break; case 's': vk = 0x01U; break; case 'd': vk = 0x02U; break;
            case 'f': vk = 0x03U; break; case 'h': vk = 0x04U; break; case 'g': vk = 0x05U; break;
            case 'z': vk = 0x06U; break; case 'x': vk = 0x07U; break; case 'c': vk = 0x08U; break;
            case 'v': vk = 0x09U; break; case 'b': vk = 0x0bU; break; case 'q': vk = 0x0cU; break;
            case 'w': vk = 0x0dU; break; case 'e': vk = 0x0eU; break; case 'r': vk = 0x0fU; break;
            case 'y': vk = 0x10U; break; case 't': vk = 0x11U; break; case '1': vk = 0x12U; break;
            case '2': vk = 0x13U; break; case '3': vk = 0x14U; break; case '4': vk = 0x15U; break;
            case '5': vk = 0x17U; break; case '6': vk = 0x16U; break; case '7': vk = 0x1aU; break;
            case '8': vk = 0x1cU; break; case '9': vk = 0x19U; break; case '0': vk = 0x1dU; break;
            case 'o': vk = 0x1fU; break; case 'u': vk = 0x20U; break; case 'i': vk = 0x22U; break;
            case 'p': vk = 0x23U; break; case 'l': vk = 0x25U; break; case 'j': vk = 0x26U; break;
            case 'k': vk = 0x28U; break; case 'n': vk = 0x2dU; break; case 'm': vk = 0x2eU; break;
            default: vk = 0x00U; break;
            }
            constexpr std::uint32_t kCmdMod = 0x00100008U; // kCGEventFlagMaskCommand | NX_DEVICELCMDKEYMASK
            injected_events.push_back({macosarm::HostInputEvent::kKeyDown, 0, 0, vk, kCmdMod, ch});
            injected_events.push_back({macosarm::HostInputEvent::kKeyUp, 0, 0, vk, kCmdMod, ch});
            host_bootstrap = true;
            index += 2;
        } else if (option == "--inject-scroll") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            const auto c1 = text.find(',');
            const auto c2 = c1 == std::string_view::npos ? std::string_view::npos : text.find(',', c1 + 1U);
            std::int32_t sx = 0, sy = 0, dy = 0;
            if (c1 == std::string_view::npos || c2 == std::string_view::npos ||
                std::from_chars(text.data(), text.data() + c1, sx).ec != std::errc{} ||
                std::from_chars(text.data() + c1 + 1U, text.data() + c2, sy).ec != std::errc{} ||
                std::from_chars(text.data() + c2 + 1U, text.data() + text.size(), dy).ec != std::errc{}) {
                std::cerr << "error: --inject-scroll requires X,Y,DY\n";
                return 2;
            }
            injected_events.push_back({
                macosarm::HostInputEvent::kScroll, sx, sy, static_cast<std::uint32_t>(dy), 0U, 0U});
            host_bootstrap = true;
            index += 2;
        } else if (option == "--inject-close") {
            injected_events.push_back({macosarm::HostInputEvent::kClose, 0, 0, 0U, 0U, 0U});
            host_bootstrap = true;
            index += 1;
        } else if (option == "--env") {
            if (index + 1 >= argc) return usage();
            const std::string_view entry(argv[index + 1]);
            const auto separator = entry.find('=');
            if (!separator || separator == std::string_view::npos) {
                std::cerr << "error: --env requires NAME=VALUE\n";
                return 2;
            }
            const auto prefix = entry.substr(0, separator + 1);
            const auto existing = std::find_if(environment.begin(), environment.end(),
                [prefix](std::string_view item) { return item.starts_with(prefix); });
            if (existing == environment.end()) environment.push_back(entry);
            else *existing = entry;
            index += 2;
        } else if (option == "--sysroot") {
            if (index + 1 >= argc) {
                return usage();
            }
            sysroot = utf8_host_path(argv[index + 1]);
            index += 2;
        } else if (option == "--shared-cache") {
            if (index + 1 >= argc) {
                return usage();
            }
            cache_path = utf8_host_path(argv[index + 1]);
            index += 2;
        } else if (option == "--wait-budget-ms") {
            if (index + 1 >= argc) return usage();
            const std::string_view text(argv[index + 1]);
            const char* const last = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), last, wait_budget_ms);
            if (parsed.ec != std::errc{} || parsed.ptr != last || wait_budget_ms > std::numeric_limits<std::uint64_t>::max() / 1000000U) {
                std::cerr << "error: invalid wait budget '" << text << "'\n";
                return 2;
            }
            index += 2;
        } else if (option == "--budget") {
            if (index + 1 >= argc) {
                return usage();
            }
            const std::string_view text(argv[index + 1]);
            const char* const last = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), last, budget);
            if (parsed.ec != std::errc{} || parsed.ptr != last || budget == 0) {
                std::cerr << "error: invalid instruction budget '" << text << "'\n";
                return 2;
            }
            index += 2;
        } else if (option.starts_with('-')) {
            std::cerr << "error: unknown option '" << option << "'\n";
            return usage();
        } else {
            break;
        }
    }
    if (index >= argc) {
        return usage();
    }
    if (writable_files && !sysroot) {
        std::cerr << "error: --writable-files requires --sysroot\n";
        return 2;
    }
    if (native_dyld && (!sysroot || !cache_path)) {
        std::cerr << "error: --native-dyld requires --sysroot and --shared-cache\n";
        return 2;
    }

    std::string executable_path = argv[index];
    std::filesystem::path host_path = utf8_host_path(executable_path);
    if (sysroot) {
        const auto normalized = guest_image_path(executable_path);
        if (!normalized) {
            std::cerr << "error: --sysroot requires an absolute POSIX guest image path\n";
            return 2;
        }
        executable_path = *normalized;
        host_path = *sysroot / utf8_host_path(executable_path.substr(1));
    }
    const auto input = read_image(host_path);
    if (input.status != macosarm::dyld::ImageLookupStatus::found) {
        std::cerr << "error: unable to open '" << argv[index] << "'\n";
        return 2;
    }

    // The guest argv starts with the image path, like a native exec.
    const std::vector<std::string_view> arguments(argv + index, argv + argc);
    macosarm::SessionConfig config{};
    config.instruction_budget = budget;
    config.startup.arguments = std::span<const std::string_view>(arguments);
    config.startup.environment = environment;
    StderrTraceSink trace_sink;
    if (trace_syscalls) {
        config.trace_sink = &trace_sink;
    }
    std::string graph_path;
    if (sysroot || cache_path) {
        config.dyld.emplace();
        graph_path = sysroot ? executable_path
            : std::filesystem::absolute(host_path).lexically_normal().generic_string();
        if (!graph_path.starts_with('/')) {
            graph_path.insert(graph_path.begin(), '/');
        }
        config.dyld->root_path = graph_path;
        config.dyld->executable_path = graph_path;
        config.dyld->execute_dylinker = native_dyld;
        config.dyld->bootstrap.dependency_graph.relocate_dependencies = true;
        config.budget_includes_initializers = true;
    }
    if (sysroot) {
        config.dyld->image_lookup = [root = *sysroot](std::string_view path) {
            const auto normalized = guest_image_path(path);
            if (!normalized) {
                return macosarm::dyld::ImageLookupResult{macosarm::dyld::ImageLookupStatus::failure, {}};
            }
            try {
                return read_image(root / utf8_host_path(normalized->substr(1)));
            } catch (const std::filesystem::filesystem_error&) {
                return macosarm::dyld::ImageLookupResult{macosarm::dyld::ImageLookupStatus::failure, {}};
            }
        };
    }
    std::vector<std::shared_ptr<const macosarm::SharedCacheFile>> cache_files;
    std::vector<macosarm::dyld::SharedCacheIndex> cache_indexes;
    std::vector<macosarm::dyld::SharedCacheFileView> cache_views;
    if (cache_path) {
        if (!open_shared_cache(*cache_path, cache_files, cache_indexes)) {
            return 2;
        }
        for (std::size_t member = 0; member < cache_files.size(); ++member) {
            cache_views.push_back({cache_files[member]->bytes(), &cache_indexes[member], cache_files[member]});
        }
        auto& cache = config.dyld->bootstrap.dependency_graph;
        cache.shared_cache = cache_views;
        cache.max_shared_cache_bytes = 16ULL * 1024 * 1024 * 1024;
        cache.shared_cache_fixups.max_fixups = 1U << 26;
        cache.shared_cache_fixups.max_fixup_pages = 1U << 16;
    }
    // The host reports RLIMIT_STACK from the very stack mapping the session
    // creates, so it is built only after the session config is final.
    ConsoleHost host(config.stack_size, sysroot, writable_files, wait_budget_ms * 1000000U, allow_network);
    if (!cache_indexes.empty()) {
        host.register_shared_cache_framework_dirs(cache_indexes);
    }
    const bool arm64e_cache = !cache_indexes.empty() &&
        cache_indexes.front().architecture == macosarm::dyld::SharedCacheArchitecture::arm64e;
    std::optional<macosarm::PointerAuthenticator> authenticator;
    std::optional<macosarm::DynarmicBackend> backend;
    if (arm64e_cache) {
        macosarm::PointerAuthKeySet keys;
        if (host.fill_entropy(std::as_writable_bytes(std::span(&keys, 1))).error != 0) {
            std::cerr << "error: unable to initialize guest pointer authentication keys\n";
            return 2;
        }
        // XNU selects the process ABI from the main executable, even when
        // dyld and the shared cache are ARM64e. Use it for both cache slides
        // and executed instructions so pointer representations agree.
        auto abi = macosarm::PointerAuthAbi::arm64e;
        if (native_dyld) {
            const auto slice = macosarm::macho::select_arm64_slice(input.bytes);
            if (slice) {
                const auto parsed = macosarm::macho::parse(slice.bytes);
                if (parsed && (parsed.image.cpu_subtype & 0x00ffffff) < macosarm::macho::kCpuSubtypeArm64e) {
                    abi = macosarm::PointerAuthAbi::arm64;
                }
            }
        }
        authenticator.emplace(keys, abi);
        backend.emplace(*authenticator);
        config.dyld->bootstrap.fixups.pointer_auth = &*authenticator;
    } else {
        backend.emplace();
    }

#if defined(_WIN32)
    // Guest I/O is bytes, including CRLF and 0x1a. The CRT's default text
    // mode would translate newlines and treat 0x1a as end-of-file on stdin.
    if (::_setmode(::_fileno(stdin), _O_BINARY) == -1 ||
        ::_setmode(::_fileno(stdout), _O_BINARY) == -1 ||
        ::_setmode(::_fileno(stderr), _O_BINARY) == -1) {
        std::cerr << "error: unable to configure binary standard streams\n";
        return 2;
    }
#endif

    std::optional<macosarm::HostAudioSession> audio_session;
    std::optional<macosarm::HostMidiSession> midi_session;
    std::optional<macosarm::HostDisplaySession> display_session;
    std::shared_ptr<macosarm::HostNotifydBus> notifyd_bus;
    std::shared_ptr<macosarm::HostCfprefsdStore> cfprefsd_store;
    std::shared_ptr<macosarm::HostKeychainStore> keychain_store;
    std::shared_ptr<macosarm::HostPasteboardStore> pasteboard_store;
    std::shared_ptr<macosarm::HostLogdSession> logd_session;
    std::optional<macosarm::MachContext> host_mach_context;
    std::function<void(macosarm::MachContext&, ConsoleHost&)> attach_system_daemons;
    if (host_bootstrap) {
        audio_session.emplace(play_audio);
        midi_session.emplace();
        notifyd_bus = macosarm::create_host_notifyd_bus(host.shm_registry());
        cfprefsd_store = macosarm::create_host_cfprefsd_store(host.shm_registry());
        keychain_store = macosarm::create_host_keychain_store();
        pasteboard_store = macosarm::create_host_pasteboard_store();
        logd_session = std::make_shared<macosarm::HostLogdSession>();

        attach_system_daemons = [&](macosarm::MachContext& ctx, ConsoleHost& target_host) {
            macosarm::install_host_bootstrap(ctx);
            macosarm::install_host_pasteboard(ctx, pasteboard_store);
            macosarm::install_host_keychain(ctx, keychain_store);
            macosarm::install_host_dnssd(ctx, target_host.dns_config());
            (void)macosarm::install_host_audio_service(ctx, *audio_session);
            macosarm::install_host_midi_server(ctx, target_host.shm_registry(), *midi_session);
            macosarm::install_host_notifyd(ctx, notifyd_bus);
            macosarm::install_host_configd(ctx);
            target_host.set_fsevents_bus(macosarm::install_host_fsevents(ctx));
            macosarm::install_host_diskarbitration(ctx, [&target_host]() {
                macosarm::HostDiskCapacity cap{};
                if (const auto fs = target_host.root_filesystem(); fs) {
                    cap.block_size_bytes = fs.status.block_size;
                    cap.media_size_bytes = fs.status.blocks * static_cast<std::uint64_t>(fs.status.block_size);
                    cap.writable = (fs.status.flags & macosarm::kDarwinMountReadonly) == 0U;
                }
                return cap;
            });
            macosarm::install_host_powerd(ctx);
            macosarm::install_host_distnoted(ctx);
            macosarm::install_host_cfprefsd(ctx, cfprefsd_store);
            macosarm::install_host_opendirectoryd(ctx);
            (void)macosarm::install_host_logd(ctx, {}, logd_session);
        };

        host_mach_context.emplace();
        host.set_process_id(host_mach_context->process_id());
        attach_system_daemons(*host_mach_context, host);
        if (save_png_path || present_display || !injected_events.empty()) {
            display_session.emplace(present_display);
            for (const auto& ev : injected_events) {
                display_session->inject_event(ev);
            }
            (void)macosarm::install_host_display_service(
                *host_mach_context,
                [&display_session](macosarm::HostFramebuffer fb) {
                    display_session->present(std::move(fb));
                },
                [&display_session](std::uint32_t timeout_ms) {
                    return display_session->poll_event(timeout_ms);
                });
        }
        if (host_windowserver) {
            macosarm::HostFramebufferCallback ws_present{};
            macosarm::HostEventPollCallback ws_poll{};
            if (display_session) {
                ws_present = [&display_session](macosarm::HostFramebuffer fb) {
                    display_session->present(std::move(fb));
                };
                ws_poll = [&display_session](std::uint32_t timeout_ms) {
                    return display_session->poll_event(timeout_ms);
                };
            }
            (void)macosarm::install_host_windowserver(
                *host_mach_context, std::move(ws_present), std::move(ws_poll));
        }
        if (host_gpu) {
            macosarm::HostFramebufferCallback gpu_present{};
            if (display_session) {
                gpu_present = [&display_session](macosarm::HostFramebuffer fb) {
                    display_session->present(std::move(fb));
                };
            }
            (void)macosarm::install_host_gpu(*host_mach_context, std::move(gpu_present));
        }
        config.mach_context = &*host_mach_context;
    } else {
        host_mach_context.emplace();
        host.set_process_id(host_mach_context->process_id());
        config.mach_context = &*host_mach_context;
    }

    host.set_spawn_environment(SpawnEnvironment{
        native_dyld, arm64e_cache, budget, &cache_views, config.trace_sink, 0,
        authenticator ? &*authenticator : nullptr, 1U, attach_system_daemons});

    const auto result = macosarm::run_macho_session(input.bytes, *backend, host, config);
    if (!result) {
        std::cerr << "macho-run: session error [" << macosarm::session_error_name(result.error) << ']';
        if (result.error == macosarm::SessionError::container_failure) {
            std::cerr << " slice=" << macosarm::macho::slice_error_name(result.slice_error);
        } else if (result.error == macosarm::SessionError::parse_failure) {
            std::cerr << " parse=" << macosarm::macho::error_name(result.parse_error);
        } else if (result.error == macosarm::SessionError::load_failure ||
                   result.error == macosarm::SessionError::dylinker_failure) {
            std::cerr << " load=" << macosarm::load_error_name(result.load_error);
        } else if (result.error == macosarm::SessionError::cpu_init_failure) {
            std::cerr << " cpu=" << macosarm::cpu_init_error_name(result.cpu_error);
        } else if (result.error == macosarm::SessionError::bootstrap_failure) {
            const auto& bootstrap = result.bootstrap;
            std::cerr << " bootstrap=" << macosarm::dyld::image_graph_bootstrap_error_name(bootstrap.error);
            if (!bootstrap.loading) {
                std::cerr << " graph=" << macosarm::dyld::dependency_graph_error_name(bootstrap.loading.error)
                          << " load=" << macosarm::load_error_name(bootstrap.loading.load_error)
                          << " parse=" << macosarm::macho::error_name(bootstrap.loading.parse_error)
                          << " slice=" << macosarm::macho::slice_error_name(bootstrap.loading.slice_error)
                          << " image=" << bootstrap.loading.failed_image_index
                          << " dependency=" << bootstrap.loading.failed_dependency_index;
                if (bootstrap.loading.error == macosarm::dyld::DependencyGraphError::shared_cache_failure) {
                    std::cerr << " cache_slide=" << macosarm::dyld::shared_cache_slide_error_name(bootstrap.loading.cache_slide_error)
                              << " cache_vm=" << macosarm::vm_error_name(bootstrap.loading.vm_error)
                              << " exports=" << macosarm::dyld::export_trie_error_name(bootstrap.loading.exports_error)
                              << " initializers=" << macosarm::macho::initializer_metadata_error_name(bootstrap.loading.initializer_error)
                              << ": " << bootstrap.loading.cache_error_detail;
                }
            } else if (!bootstrap.fixups) {
                std::cerr << " fixups=" << macosarm::dyld::loaded_image_graph_fixups_error_name(bootstrap.fixups.error)
                          << " metadata=" << macosarm::dyld::chained_fixups_error_name(bootstrap.fixups.metadata_error)
                          << " apply=" << macosarm::dyld::chained_fixups_apply_error_name(bootstrap.fixups.generic_error);
                if (bootstrap.fixups.scan_error != macosarm::dyld::GraphFixupScanError::none) {
                    std::cerr << " scan=" << macosarm::dyld::graph_fixup_scan_error_name(bootstrap.fixups.scan_error);
                }
                const auto index = bootstrap.fixups.failed_image_index;
                if (index < bootstrap.loading.graph.images.size()) {
                    std::cerr << " image=" << bootstrap.loading.graph.images[index].path;
                }
                if (bootstrap.fixups.vm_error != macosarm::VmError::none) {
                    std::cerr << " fixup_vm=" << macosarm::vm_error_name(bootstrap.fixups.vm_error);
                }
            } else {
                std::cerr << " planning=" << macosarm::dyld::authenticated_initializer_plan_error_name(
                                  bootstrap.initialization.planning.error)
                           << " initializer=" << macosarm::dyld::initializer_execution_error_name(
                                  bootstrap.initialization.execution.error)
                           << " instructions=" << bootstrap.initialization.execution.instructions_executed;
                const auto& execution = bootstrap.initialization.execution;
                if (execution.failed_image_index < bootstrap.loading.graph.images.size()) {
                    std::cerr << " image=" << bootstrap.loading.graph.images[execution.failed_image_index].path
                              << " pc=0x" << std::hex << execution.failed_pc;
                    if (execution.failed_instruction) {
                        std::cerr << " instruction=0x" << *execution.failed_instruction;
                    }
                    if (execution.fault) {
                        std::cerr << " address=0x" << execution.fault->address;
                    }
                    std::cerr << std::dec;
                }
                const auto trap_error = bootstrap.initialization.execution.mach_trap_error;
                if (trap_error != macosarm::MachTrapDispatchError::none) {
                    std::cerr << " mach_trap=" << macosarm::mach_trap_dispatch_error_name(trap_error);
                }
                const auto syscall_error = bootstrap.initialization.execution.syscall_error;
                if (syscall_error != macosarm::SyscallDispatchError::none) {
                    std::cerr << " syscall=" << macosarm::syscall_dispatch_error_name(syscall_error);
                }
            }
        }
        if (result.vm_error != macosarm::VmError::none) {
            std::cerr << " vm=" << macosarm::vm_error_name(result.vm_error);
        }
        if (!result.message.empty()) {
            std::cerr << ": " << result.message;
        }
        std::cerr << '\n';
        return 1;
    }

    const macosarm::ProcessResult& process = result.process;
    if (process.reason == macosarm::ProcessStopReason::exited) {
        const auto* captured_framebuffer = display_session ? display_session->last_framebuffer() : nullptr;
        if (save_png_path) {
            if (!captured_framebuffer) {
                std::cerr << "macho-run: --save-png requested, but guest did not present a framebuffer\n";
                return 1;
            }
            std::string png_error;
            if (!macosarm::write_rgba_png(*save_png_path, captured_framebuffer->width,
                                          captured_framebuffer->height, captured_framebuffer->stride,
                                          captured_framebuffer->rgba, &png_error)) {
                std::cerr << "macho-run: failed to save PNG: " << png_error << '\n';
                return 1;
            }
        }
        if (save_wav_path) {
            if (!audio_session || audio_session->captured_pcm16().empty()) {
                std::cerr << "macho-run: --save-wav requested, but guest did not submit audio (exit="
                          << process.exit_status << ")\n";
                return process.exit_status != 0 ? process.exit_status : 1;
            }
            std::string wav_error;
            if (!macosarm::write_wav_pcm16(*save_wav_path, audio_session->format().sample_rate,
                                           audio_session->format().channels,
                                           audio_session->captured_pcm16(), &wav_error)) {
                std::cerr << "macho-run: failed to save WAV: " << wav_error << '\n';
                return 1;
            }
        }
        if (trace_oslog && logd_session) {
            const auto s = logd_session->stats();
            std::cerr << "oslog: registers=" << s.register_count
                      << " push_sync=" << s.push_sync_count
                      << " push_async=" << s.push_async_count
                      << " chunks=" << s.drained_chunk_count
                      << " tracepoints=" << s.tracepoint_count
                      << " oversize=" << s.oversize_count
                      << " sections=" << s.image_sections_count << '\n';
        }
        if (audio_session) audio_session->flush_playback();
        if (present_display && display_session && captured_framebuffer) {
            display_session->hold_open(present_ms);
        }
        return process.exit_status;
    }
    // Any other stop means the guest did not finish; never report success.
    std::cerr << "macho-run: stop=" << macosarm::process_stop_reason_name(process.reason)
              << " instructions=" << process.instructions_executed
              << " pc=0x" << std::hex << (process.fault ? process.fault->pc : result.final_state.pc);
    if (process.fault) {
        std::cerr << " address=0x" << process.fault->address;
    }
    std::cerr << std::dec;
    if (process.syscall_error != macosarm::SyscallDispatchError::none) {
        std::cerr << " syscall=" << macosarm::syscall_dispatch_error_name(process.syscall_error);
    }
    if (process.mach_trap_error != macosarm::MachTrapDispatchError::none) {
        std::cerr << " mach_trap=" << macosarm::mach_trap_dispatch_error_name(process.mach_trap_error);
    }
    if (process.vm_error != macosarm::VmError::none) {
        std::cerr << " vm=" << macosarm::vm_error_name(process.vm_error);
    }
    if (trace_syscalls) {
        std::cerr << std::hex
                  << " lr=0x" << result.final_state.x[30]
                  << " fp=0x" << result.final_state.x[29]
                  << " x0=0x" << result.final_state.x[0]
                  << " x8=0x" << result.final_state.x[8]
                  << " x16=0x" << result.final_state.x[16]
                  << " x17=0x" << result.final_state.x[17]
                  << std::dec;
    }
    std::cerr << '\n';
    return 1;
}

#if defined(_WIN32)
int wmain(int argc, wchar_t** argv) {
    // Use the CRT's Unicode argument parser, preserving empty/quoted arguments
    // and characters that cannot survive the process ANSI code page.
    std::vector<std::string> storage;
    storage.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
        const int size = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1, nullptr, 0, nullptr, nullptr);
        if (size <= 0) {
            std::cerr << "error: invalid Unicode command-line argument\n";
            return 2;
        }
        std::string text(static_cast<std::size_t>(size), '\0');
        if (::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1, text.data(), size, nullptr, nullptr) != size) {
            std::cerr << "error: unable to convert command-line argument to UTF-8\n";
            return 2;
        }
        text.pop_back();
        storage.push_back(std::move(text));
    }
    std::vector<char*> arguments;
    arguments.reserve(storage.size() + 1);
    for (auto& argument : storage) arguments.push_back(argument.data());
    arguments.push_back(nullptr);
    return run_cli(argc, arguments.data());
}
#else
int main(int argc, char** argv) {
    return run_cli(argc, argv);
}
#endif
