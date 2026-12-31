cmake_minimum_required(VERSION 3.20)
project(mac_os_arm VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

function(macosarm_enable_warnings target)
    target_compile_options(${target} PRIVATE
        $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall;-Wextra;-Wpedantic;-Werror>
        $<$<CXX_COMPILER_ID:MSVC>:/W4;/WX>
    )
endfunction()

add_library(macosarm_macho
    src/macho.cpp
    src/macho_function_starts.cpp
    src/macho_container.cpp
    src/macho_signature.cpp
    src/address_space.cpp
    src/image_loader.cpp
    src/dyld_paths.cpp
    src/dyld_dependencies.cpp
    src/dyld_exports.cpp
    src/dyld_graph.cpp
    src/dyld_shared_cache.cpp
    src/dyld_symbols.cpp
    src/dyld_fixups.cpp
    src/dyld_fixup_apply.cpp
    src/dyld_fixup_pauth.cpp
    src/pointer_auth.cpp
    src/execution.cpp
    src/darwin_syscall.cpp
    src/darwin_io.cpp
    src/darwin_io_syscalls.cpp
    src/darwin_psynch.cpp
    src/darwin_signal.cpp
    src/darwin_sysctl.cpp
    src/darwin_time.cpp
    src/darwin_commpage.cpp
    src/mach_trap.cpp
    src/mach_port.cpp
    src/mach_bootstrap.cpp
    src/host_trustd.cpp
    src/host_keychain.cpp
    src/host_dns.cpp
    src/host_file_meta.cpp
    src/sysv_ipc.cpp
    src/host_fonts.cpp
    src/host_windowserver.cpp
    src/darwin_iokit.cpp
    src/host_gpu.cpp
    src/host_gpu_d3d11.cpp
    src/msl_translator.cpp
    src/air_metallib.cpp
    src/host_audio.cpp
    src/host_midi.cpp
    src/host_notifyd.cpp
    src/host_configd.cpp
    src/host_fsevents.cpp
    src/host_diskarbitration.cpp
    src/host_powerd.cpp
    src/host_distnoted.cpp
    src/host_cfprefsd.cpp
    src/host_opendirectoryd.cpp
    src/host_logd.cpp
    src/host_display.cpp
    src/mach_wait.cpp
    src/mach_continuation.cpp
    src/mach_semaphore.cpp
    src/process.cpp
    src/guest_scheduler.cpp
    src/session.cpp
)
target_include_directories(macosarm_macho PUBLIC include)
if(WIN32)
    target_compile_definitions(macosarm_macho PRIVATE _WIN32_WINNT=0x0A00)
    target_link_libraries(macosarm_macho PRIVATE bcrypt ws2_32 gdi32 user32)
elseif(NOT APPLE)
    find_package(OpenSSL QUIET COMPONENTS Crypto)
    if(OpenSSL_FOUND)
        target_compile_definitions(macosarm_macho PRIVATE MACOSARM_USE_OPENSSL)
        target_link_libraries(macosarm_macho PRIVATE OpenSSL::Crypto)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Minimal Linux installations often ship the OpenSSL 3 runtime without
        # development headers or the unversioned linker symlink. Only the
        # stable one-shot SHA256 entry point is needed to check Mach-O pages.
        find_library(MACOSARM_LIBCRYPTO3 NAMES libcrypto.so.3)
        if(MACOSARM_LIBCRYPTO3)
            set_property(SOURCE src/macho_signature.cpp APPEND PROPERTY COMPILE_DEFINITIONS MACOSARM_USE_LIBCRYPTO3)
            target_link_libraries(macosarm_macho PRIVATE "${MACOSARM_LIBCRYPTO3}")
            message(STATUS "Mach-O integrity checks: ${MACOSARM_LIBCRYPTO3} (runtime ABI)")
        endif()
    endif()
    if(NOT OpenSSL_FOUND AND NOT MACOSARM_LIBCRYPTO3)
        message(WARNING "No SHA-256 provider found. Signed guest dylib registration will fail closed; install OpenSSL development files to enable it.")
    endif()
endif()
macosarm_enable_warnings(macosarm_macho)

add_executable(macho-inspect src/macho_inspect.cpp)
target_link_libraries(macho-inspect PRIVATE macosarm_macho)
macosarm_enable_warnings(macho-inspect)
# MinGW: macho-inspect prints its report through libstdc++ iostreams. If PATH
# resolves an older, ABI-incompatible libstdc++-6.dll first (for example Git's
# mingw64/bin), the tool segfaults instead of printing. Link the GCC runtime
# statically so it behaves the same from any shell.
if(MINGW)
    target_link_options(macho-inspect PRIVATE -static-libstdc++ -static-libgcc)
endif()

option(MACOSARM_ENABLE_DYNARMIC "Build the pinned Dynarmic ARM64 JIT backend" OFF)
option(MACOSARM_ENABLE_COMPILED_GUEST_TESTS "Build independent ARM64 Mach-O tests with Clang/LLD" OFF)

if(MACOSARM_ENABLE_DYNARMIC)
    include(FetchContent)
    set(DYNARMIC_FRONTENDS "A64" CACHE STRING "" FORCE)
    set(DYNARMIC_TESTS OFF CACHE BOOL "" FORCE)
    set(DYNARMIC_TESTS_USE_UNICORN OFF CACHE BOOL "" FORCE)
    set(DYNARMIC_USE_LLVM OFF CACHE BOOL "" FORCE)
    set(DYNARMIC_USE_BUNDLED_EXTERNALS ON CACHE BOOL "" FORCE)
    set(DYNARMIC_WARNINGS_AS_ERRORS OFF CACHE BOOL "" FORCE)

    FetchContent_Declare(
        dynarmic
        GIT_REPOSITORY https://github.com/azahar-emu/dynarmic.git
        GIT_TAG a46601580d5512d324104f985b5f0209dc980ddc
        GIT_SHALLOW FALSE
        GIT_SUBMODULES_RECURSE TRUE
    )
    FetchContent_MakeAvailable(dynarmic)

    add_library(macosarm_dynarmic src/dynarmic_backend.cpp)
    target_include_directories(macosarm_dynarmic PUBLIC include)
    # Dynarmic's software FP helpers use the bundled mcl types in their headers.
    target_link_libraries(macosarm_dynarmic PUBLIC macosarm_macho PRIVATE dynarmic merry::mcl)
    macosarm_enable_warnings(macosarm_dynarmic)

    # Runs supported ARM64 Mach-O images with byte stdio and optional sysroot files.
    add_executable(macho-run src/macho_run.cpp)
    target_link_libraries(macho-run PRIVATE macosarm_dynarmic)
    # The console host serves guest getentropy(2) from BCryptGenRandom on
    # Windows; other hosts use libc getentropy and need no extra library.
    if(WIN32)
        # Precise active-time sampling is imported by the Windows SDK's mincore library.
        target_link_libraries(macho-run PRIVATE bcrypt mincore)
        target_compile_definitions(macho-run PRIVATE _WIN32_WINNT=0x0A00)
    endif()
    macosarm_enable_warnings(macho-run)
    # MinGW: no executable that links the JIT backend (macho-run and every
    # Dynarmic test) may resolve libstdc++-6.dll or libgcc_s_seh-1.dll from
    # PATH at load time. If PATH finds an older, ABI-incompatible copy first
    # (for example Git's mingw64/bin), the executable fails to start with
    # STATUS_ENTRYPOINT_NOT_FOUND (0xc0000139) under CTest. INTERFACE link
    # options carry over to the link step of each consumer.
    if(MINGW)
        # macho-run consumes UTF-16 command-line arguments through wmain.
        target_link_options(macho-run PRIVATE -municode)
        # -static also links libwinpthread statically. Without it, macho-run
        # imports libwinpthread-1.dll, and PATH can resolve an older copy
        # (for example Tesseract-OCR's) that fails with 0xc0000139.
        target_link_options(macosarm_dynarmic INTERFACE -static -static-libstdc++ -static-libgcc)
    endif()
endif()

include(CTest)
if(MACOSARM_ENABLE_COMPILED_GUEST_TESTS AND (NOT BUILD_TESTING OR NOT MACOSARM_ENABLE_DYNARMIC))
    message(FATAL_ERROR "Compiled guest tests require BUILD_TESTING and MACOSARM_ENABLE_DYNARMIC")
endif()
if(BUILD_TESTING)
    find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME macos-system-boot-control
            COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_macos_boot.py")
        set(MACOSARM_SYSTEM_QEMU "" CACHE FILEPATH "Optional qemu-system-aarch64 for the translated system reset test")
        if(MACOSARM_SYSTEM_QEMU)
            add_test(NAME macos-system-arm64-reset
                COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_macos_boot.py"
                    --qemu "${MACOSARM_SYSTEM_QEMU}")
            set_tests_properties(macos-system-arm64-reset PROPERTIES TIMEOUT 45)
        endif()
    endif()

    add_executable(test_macho tests/test_macho.cpp)
    target_link_libraries(test_macho PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_macho)
    add_test(NAME macho-parser COMMAND test_macho)

    add_executable(test_macho_function_starts tests/test_macho_function_starts.cpp)
    target_link_libraries(test_macho_function_starts PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_macho_function_starts)
    add_test(NAME macho-function-starts COMMAND test_macho_function_starts)

    add_executable(test_macho_container tests/test_macho_container.cpp)
    target_link_libraries(test_macho_container PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_macho_container)
    add_test(NAME macho-universal-selection COMMAND test_macho_container)

    add_executable(test_address_space tests/test_address_space.cpp)
    target_link_libraries(test_address_space PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_address_space)
    add_test(NAME guest-address-space COMMAND test_address_space)

    add_executable(test_image_loader tests/test_image_loader.cpp)
    target_link_libraries(test_image_loader PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_image_loader)
    add_test(NAME image-loader COMMAND test_image_loader)

    add_executable(test_dyld_paths tests/test_dyld_paths.cpp)
    target_link_libraries(test_dyld_paths PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_paths)
    add_test(NAME dyld-path-resolution COMMAND test_dyld_paths)

    add_executable(test_dyld_dependencies tests/test_dyld_dependencies.cpp)
    target_link_libraries(test_dyld_dependencies PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_dependencies)
    add_test(NAME dyld-dependency-planning COMMAND test_dyld_dependencies)

    add_executable(test_dyld_exports tests/test_dyld_exports.cpp)
    target_link_libraries(test_dyld_exports PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_exports)
    add_test(NAME dyld-exports-trie COMMAND test_dyld_exports)

    add_executable(test_dyld_graph tests/test_dyld_graph.cpp)
    target_link_libraries(test_dyld_graph PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_graph)
    add_test(NAME dyld-loaded-image-graph COMMAND test_dyld_graph)

    add_executable(test_dyld_shared_cache tests/test_dyld_shared_cache.cpp)
    target_link_libraries(test_dyld_shared_cache PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_shared_cache)
    add_test(NAME dyld-shared-cache-index COMMAND test_dyld_shared_cache)

    add_executable(test_dyld_symbols tests/test_dyld_symbols.cpp)
    target_link_libraries(test_dyld_symbols PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_symbols)
    add_test(NAME dyld-symbol-resolution COMMAND test_dyld_symbols)

    add_executable(test_dyld_fixups tests/test_dyld_fixups.cpp)
    target_link_libraries(test_dyld_fixups PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_fixups)
    add_test(NAME dyld-chained-fixups-metadata COMMAND test_dyld_fixups)

    add_executable(test_dyld_fixup_apply tests/test_dyld_fixup_apply.cpp)
    target_link_libraries(test_dyld_fixup_apply PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_fixup_apply)
    add_test(NAME dyld-generic-chained-fixup-apply COMMAND test_dyld_fixup_apply)

    add_executable(test_dyld_fixup_arm64e tests/test_dyld_fixup_arm64e.cpp)
    target_link_libraries(test_dyld_fixup_arm64e PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_fixup_arm64e)
    add_test(NAME dyld-arm64e-chained-fixup-apply COMMAND test_dyld_fixup_arm64e)

    add_executable(test_dyld_fixup_pauth tests/test_dyld_fixup_pauth.cpp)
    target_link_libraries(test_dyld_fixup_pauth PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_dyld_fixup_pauth)
    add_test(NAME dyld-authenticated-arm64e-fixup-apply COMMAND test_dyld_fixup_pauth)

    add_executable(test_pointer_auth tests/test_pointer_auth.cpp)
    target_link_libraries(test_pointer_auth PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_pointer_auth)
    add_test(NAME pointer-auth-policy COMMAND test_pointer_auth)

    add_executable(test_parse_load_integration tests/test_parse_load_integration.cpp)
    target_link_libraries(test_parse_load_integration PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_parse_load_integration)
    add_test(NAME parse-load-integration COMMAND test_parse_load_integration)

    add_executable(test_execution tests/test_execution.cpp)
    target_link_libraries(test_execution PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_execution)
    add_test(NAME execution-contract COMMAND test_execution)

    add_executable(test_darwin_syscall tests/test_darwin_syscall.cpp)
    target_link_libraries(test_darwin_syscall PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_syscall)
    add_test(NAME darwin-syscall-dispatch COMMAND test_darwin_syscall)

    add_executable(test_darwin_signals tests/test_darwin_signals.cpp)
    target_link_libraries(test_darwin_signals PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_signals)
    add_test(NAME darwin-signals COMMAND test_darwin_signals)

    add_executable(test_darwin_io_sockets tests/test_darwin_io_sockets.cpp)
    target_link_libraries(test_darwin_io_sockets PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_io_sockets)
    add_test(NAME darwin-io-sockets COMMAND test_darwin_io_sockets)

    add_executable(test_darwin_psynch tests/test_darwin_psynch.cpp)
    target_link_libraries(test_darwin_psynch PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_psynch)
    add_test(NAME darwin-psynch COMMAND test_darwin_psynch)

    add_executable(test_darwin_bsd_extra tests/test_darwin_bsd_extra.cpp)
    target_link_libraries(test_darwin_bsd_extra PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_bsd_extra)
    add_test(NAME darwin-bsd-extra COMMAND test_darwin_bsd_extra)

    add_executable(test_darwin_open tests/test_darwin_open.cpp)
    target_link_libraries(test_darwin_open PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_open)
    add_test(NAME darwin-open-dispatch COMMAND test_darwin_open)

    add_executable(test_darwin_directory tests/test_darwin_directory.cpp)
    target_link_libraries(test_darwin_directory PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_directory)
    add_test(NAME darwin-directory-dispatch COMMAND test_darwin_directory)

    add_executable(test_darwin_directory_entries tests/test_darwin_directory_entries.cpp)
    target_link_libraries(test_darwin_directory_entries PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_directory_entries)
    add_test(NAME darwin-directory-entries COMMAND test_darwin_directory_entries)

    add_executable(test_darwin_namespace tests/test_darwin_namespace.cpp)
    target_link_libraries(test_darwin_namespace PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_namespace)
    add_test(NAME darwin-namespace-mutation COMMAND test_darwin_namespace)

    add_executable(test_darwin_symlinks tests/test_darwin_symlinks.cpp)
    target_link_libraries(test_darwin_symlinks PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_symlinks)
    add_test(NAME darwin-symlink-dispatch COMMAND test_darwin_symlinks)

    add_executable(test_darwin_at tests/test_darwin_at.cpp)
    target_link_libraries(test_darwin_at PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_at)
    add_test(NAME darwin-at-dispatch COMMAND test_darwin_at)

    add_executable(test_darwin_truncate tests/test_darwin_truncate.cpp)
    target_link_libraries(test_darwin_truncate PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_truncate)
    add_test(NAME darwin-truncate-dispatch COMMAND test_darwin_truncate)

    add_executable(test_darwin_hardlinks tests/test_darwin_hardlinks.cpp)
    target_link_libraries(test_darwin_hardlinks PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_hardlinks)
    add_test(NAME darwin-hardlink-dispatch COMMAND test_darwin_hardlinks)

    add_executable(test_darwin_file_mmap tests/test_darwin_file_mmap.cpp)
    target_link_libraries(test_darwin_file_mmap PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_file_mmap)
    if(MINGW)
        # std::ifstream must use the compiler's runtime even if another copy
        # of libstdc++ precedes MinGW on the user's PATH.
        target_link_options(test_darwin_file_mmap PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    if(MACOSARM_ENABLE_COMPILED_GUEST_TESTS AND (WIN32 OR APPLE OR OpenSSL_FOUND OR MACOSARM_LIBCRYPTO3))
        add_test(NAME darwin-file-mmap COMMAND test_darwin_file_mmap
            "${CMAKE_CURRENT_BINARY_DIR}/compiled-guest/libguest.dylib"
            "${CMAKE_CURRENT_BINARY_DIR}/compiled-guest/libguest-legacy-exports.dylib")
    else()
        add_test(NAME darwin-file-mmap COMMAND test_darwin_file_mmap)
    endif()

    add_executable(test_darwin_shared_mmap tests/test_darwin_shared_mmap.cpp)
    target_link_libraries(test_darwin_shared_mmap PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_shared_mmap)
    add_test(NAME darwin-shared-mmap COMMAND test_darwin_shared_mmap)

    add_executable(test_darwin_memory_advice tests/test_darwin_memory_advice.cpp)
    target_link_libraries(test_darwin_memory_advice PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_memory_advice)
    add_test(NAME darwin-memory-advice COMMAND test_darwin_memory_advice)

    add_executable(test_darwin_file_metadata tests/test_darwin_file_metadata.cpp)
    target_link_libraries(test_darwin_file_metadata PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_file_metadata)
    add_test(NAME darwin-file-metadata COMMAND test_darwin_file_metadata)

    add_executable(test_darwin_filesystem_info tests/test_darwin_filesystem_info.cpp)
    target_link_libraries(test_darwin_filesystem_info PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_filesystem_info)
    add_test(NAME darwin-filesystem-info COMMAND test_darwin_filesystem_info)

    add_executable(test_darwin_sysctl tests/test_darwin_sysctl.cpp)
    target_link_libraries(test_darwin_sysctl PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_sysctl)
    add_test(NAME darwin-sysctl COMMAND test_darwin_sysctl)

    add_executable(test_darwin_time tests/test_darwin_time.cpp)
    target_link_libraries(test_darwin_time PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_time)
    add_test(NAME darwin-time COMMAND test_darwin_time)

    add_executable(test_mach_trap tests/test_mach_trap.cpp)
    target_link_libraries(test_mach_trap PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_trap)
    add_test(NAME mach-trap-dispatch COMMAND test_mach_trap)

    add_executable(test_mach_msg tests/test_mach_msg.cpp)
    target_link_libraries(test_mach_msg PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_msg)
    add_test(NAME mach-msg-transport COMMAND test_mach_msg)

    add_executable(test_mach_bootstrap tests/test_mach_bootstrap.cpp)
    target_link_libraries(test_mach_bootstrap PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_bootstrap)
    if(MINGW)
        target_link_options(test_mach_bootstrap PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-bootstrap-services COMMAND test_mach_bootstrap)

    add_executable(test_host_trustd tests/test_host_trustd.cpp)
    target_link_libraries(test_host_trustd PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_trustd)
    if(MINGW)
        target_link_options(test_host_trustd PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-trustd-x509 COMMAND test_host_trustd)

    add_executable(test_host_dns tests/test_host_dns.cpp)
    target_link_libraries(test_host_dns PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_dns)
    if(MINGW)
        target_link_options(test_host_dns PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-dns COMMAND test_host_dns)

    add_executable(test_host_fonts tests/test_host_fonts.cpp)
    target_link_libraries(test_host_fonts PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_fonts)
    if(MINGW)
        target_link_options(test_host_fonts PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-fonts COMMAND test_host_fonts)

    add_executable(test_darwin_iokit tests/test_darwin_iokit.cpp)
    target_link_libraries(test_darwin_iokit PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_iokit)
    add_test(NAME darwin-iokit COMMAND test_darwin_iokit)

    add_executable(test_host_gpu tests/test_host_gpu.cpp)
    target_link_libraries(test_host_gpu PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_gpu)
    add_test(NAME host-gpu-translation COMMAND test_host_gpu)

    add_executable(test_host_audio tests/test_host_audio.cpp)
    target_link_libraries(test_host_audio PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_audio)
    if(MINGW)
        target_link_options(test_host_audio PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-audio-output COMMAND test_host_audio)

    add_executable(test_posix_shm_and_midi tests/test_posix_shm_and_midi.cpp)
    target_link_libraries(test_posix_shm_and_midi PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_posix_shm_and_midi)
    if(MINGW)
        target_link_options(test_posix_shm_and_midi PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME posix-shm-and-midi COMMAND test_posix_shm_and_midi)

    add_executable(test_host_notifyd_configd tests/test_host_notifyd_configd.cpp)
    target_link_libraries(test_host_notifyd_configd PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_notifyd_configd)
    if(MINGW)
        target_link_options(test_host_notifyd_configd PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-notifyd-configd COMMAND test_host_notifyd_configd)

    add_executable(test_host_fsevents_diskarbitration tests/test_host_fsevents_diskarbitration.cpp)
    target_link_libraries(test_host_fsevents_diskarbitration PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_fsevents_diskarbitration)
    if(MINGW)
        target_link_options(test_host_fsevents_diskarbitration PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-fsevents-diskarbitration COMMAND test_host_fsevents_diskarbitration)

    add_executable(test_host_powerd_distnoted tests/test_host_powerd_distnoted.cpp)
    target_link_libraries(test_host_powerd_distnoted PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_powerd_distnoted)
    if(MINGW)
        target_link_options(test_host_powerd_distnoted PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-powerd-distnoted COMMAND test_host_powerd_distnoted)

    add_executable(test_host_cfprefsd tests/test_host_cfprefsd.cpp)
    target_link_libraries(test_host_cfprefsd PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_cfprefsd)
    if(MINGW)
        target_link_options(test_host_cfprefsd PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-cfprefsd COMMAND test_host_cfprefsd)

    add_executable(test_host_opendirectoryd_logd tests/test_host_opendirectoryd_logd.cpp)
    target_link_libraries(test_host_opendirectoryd_logd PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_opendirectoryd_logd)
    if(MINGW)
        target_link_options(test_host_opendirectoryd_logd PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-opendirectoryd-logd COMMAND test_host_opendirectoryd_logd)

    add_executable(test_multiprocess_daemons tests/test_multiprocess_daemons.cpp)
    target_link_libraries(test_multiprocess_daemons PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_multiprocess_daemons)
    if(MINGW)
        target_link_options(test_multiprocess_daemons PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME multiprocess-shared-daemons COMMAND test_multiprocess_daemons)

    add_executable(test_host_file_meta tests/test_host_file_meta.cpp)
    target_link_libraries(test_host_file_meta PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_file_meta)
    if(MINGW)
        target_link_options(test_host_file_meta PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-file-meta-and-pasteboard COMMAND test_host_file_meta)

    add_executable(test_kqueue_vnode_proc_waitid tests/test_kqueue_vnode_proc_waitid.cpp)
    target_link_libraries(test_kqueue_vnode_proc_waitid PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_kqueue_vnode_proc_waitid)
    if(MINGW)
        target_link_options(test_kqueue_vnode_proc_waitid PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME kqueue-vnode-proc-waitid COMMAND test_kqueue_vnode_proc_waitid)

    add_executable(test_mach_vm_mig tests/test_mach_vm_mig.cpp)
    target_link_libraries(test_mach_vm_mig PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_vm_mig)
    if(MINGW)
        target_link_options(test_mach_vm_mig PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-vm-mig COMMAND test_mach_vm_mig)

    add_executable(test_fifo_sendfile_itimer tests/test_fifo_sendfile_itimer.cpp)
    target_link_libraries(test_fifo_sendfile_itimer PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_fifo_sendfile_itimer)
    if(MINGW)
        target_link_options(test_fifo_sendfile_itimer PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME fifo-sendfile-itimer COMMAND test_fifo_sendfile_itimer)

    add_executable(test_mach_thread_mig tests/test_mach_thread_mig.cpp)
    target_link_libraries(test_mach_thread_mig PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_thread_mig)
    if(MINGW)
        target_link_options(test_mach_thread_mig PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-thread-mig COMMAND test_mach_thread_mig)

    add_executable(test_posix_sem_and_proc_info tests/test_posix_sem_and_proc_info.cpp)
    target_link_libraries(test_posix_sem_and_proc_info PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_posix_sem_and_proc_info)
    if(MINGW)
        target_link_options(test_posix_sem_and_proc_info PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME posix-sem-and-proc-info COMMAND test_posix_sem_and_proc_info)

    add_executable(test_sysv_ipc tests/test_sysv_ipc.cpp)
    target_link_libraries(test_sysv_ipc PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_sysv_ipc)
    if(MINGW)
        target_link_options(test_sysv_ipc PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME sysv-ipc COMMAND test_sysv_ipc)

    add_executable(test_fileport_threadname_mlock tests/test_fileport_threadname_mlock.cpp)
    target_link_libraries(test_fileport_threadname_mlock PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_fileport_threadname_mlock)
    if(MINGW)
        target_link_options(test_fileport_threadname_mlock PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME fileport-threadname-mlock COMMAND test_fileport_threadname_mlock)

    add_executable(test_mach_host_task_stats tests/test_mach_host_task_stats.cpp)
    target_link_libraries(test_mach_host_task_stats PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_host_task_stats)
    if(MINGW)
        target_link_options(test_mach_host_task_stats PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-host-task-stats COMMAND test_mach_host_task_stats)

    add_executable(test_socket_peercred_timeo_ifaddrs tests/test_socket_peercred_timeo_ifaddrs.cpp)
    target_link_libraries(test_socket_peercred_timeo_ifaddrs PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_socket_peercred_timeo_ifaddrs)
    if(MINGW)
        target_link_options(test_socket_peercred_timeo_ifaddrs PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME socket-peercred-timeo-ifaddrs COMMAND test_socket_peercred_timeo_ifaddrs)

    add_executable(test_arm64e_proc_ioctl tests/test_arm64e_proc_ioctl.cpp)
    target_link_libraries(test_arm64e_proc_ioctl PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_arm64e_proc_ioctl)
    if(MINGW)
        target_link_options(test_arm64e_proc_ioctl PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME arm64e-proc-ioctl COMMAND test_arm64e_proc_ioctl)

    add_executable(test_mach_vm_shmem_remap tests/test_mach_vm_shmem_remap.cpp)
    target_link_libraries(test_mach_vm_shmem_remap PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_vm_shmem_remap)
    if(MINGW)
        target_link_options(test_mach_vm_shmem_remap PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-vm-shmem-remap COMMAND test_mach_vm_shmem_remap)

    add_executable(test_posix_spawn_attrs tests/test_posix_spawn_attrs.cpp)
    target_link_libraries(test_posix_spawn_attrs PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_posix_spawn_attrs)
    if(MINGW)
        target_link_options(test_posix_spawn_attrs PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME posix-spawn-attrs COMMAND test_posix_spawn_attrs)

    add_executable(test_vfs_creds_kdebug tests/test_vfs_creds_kdebug.cpp)
    target_link_libraries(test_vfs_creds_kdebug PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_vfs_creds_kdebug)
    if(MINGW)
        target_link_options(test_vfs_creds_kdebug PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME vfs-creds-kdebug COMMAND test_vfs_creds_kdebug)

    add_executable(test_sysctl_kinfo_boottime tests/test_sysctl_kinfo_boottime.cpp)
    target_link_libraries(test_sysctl_kinfo_boottime PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_sysctl_kinfo_boottime)
    if(MINGW)
        target_link_options(test_sysctl_kinfo_boottime PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME sysctl-kinfo-boottime COMMAND test_sysctl_kinfo_boottime)

    add_executable(test_procargs_cpu_fdinfo tests/test_procargs_cpu_fdinfo.cpp)
    target_link_libraries(test_procargs_cpu_fdinfo PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_procargs_cpu_fdinfo)
    if(MINGW)
        target_link_options(test_procargs_cpu_fdinfo PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME procargs-cpu-fdinfo COMMAND test_procargs_cpu_fdinfo)

    add_executable(test_jobcontrol_sigpipe tests/test_jobcontrol_sigpipe.cpp)
    target_link_libraries(test_jobcontrol_sigpipe PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_jobcontrol_sigpipe)
    if(MINGW)
        target_link_options(test_jobcontrol_sigpipe PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME jobcontrol-sigpipe COMMAND test_jobcontrol_sigpipe)

    add_executable(test_mach_notify_vm_fcntl tests/test_mach_notify_vm_fcntl.cpp)
    target_link_libraries(test_mach_notify_vm_fcntl PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_notify_vm_fcntl)
    if(MINGW)
        target_link_options(test_mach_notify_vm_fcntl PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-notify-vm-fcntl COMMAND test_mach_notify_vm_fcntl)

    add_executable(test_sendmsgx_portinfo tests/test_sendmsgx_portinfo.cpp)
    target_link_libraries(test_sendmsgx_portinfo PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_sendmsgx_portinfo)
    if(MINGW)
        target_link_options(test_sendmsgx_portinfo PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME sendmsgx-portinfo COMMAND test_sendmsgx_portinfo)

    add_executable(test_modern_bsd_syscalls tests/test_modern_bsd_syscalls.cpp)
    target_link_libraries(test_modern_bsd_syscalls PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_modern_bsd_syscalls)
    if(MINGW)
        target_link_options(test_modern_bsd_syscalls PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME modern-bsd-syscalls COMMAND test_modern_bsd_syscalls)

    add_executable(test_posix_aio_pthread_chdir tests/test_posix_aio_pthread_chdir.cpp)
    target_link_libraries(test_posix_aio_pthread_chdir PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_posix_aio_pthread_chdir)
    if(MINGW)
        target_link_options(test_posix_aio_pthread_chdir PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME posix-aio-pthread-chdir COMMAND test_posix_aio_pthread_chdir)

    add_executable(test_eventlink_persona_coalition tests/test_eventlink_persona_coalition.cpp)
    target_link_libraries(test_eventlink_persona_coalition PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_eventlink_persona_coalition)
    if(MINGW)
        target_link_options(test_eventlink_persona_coalition PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME eventlink-persona-coalition COMMAND test_eventlink_persona_coalition)

    add_executable(test_iopolicy_cancel_dprotected tests/test_iopolicy_cancel_dprotected.cpp)
    target_link_libraries(test_iopolicy_cancel_dprotected PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_iopolicy_cancel_dprotected)
    if(MINGW)
        target_link_options(test_iopolicy_cancel_dprotected PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME iopolicy-cancel-dprotected COMMAND test_iopolicy_cancel_dprotected)

    add_executable(test_policy_fsctl_memstatus tests/test_policy_fsctl_memstatus.cpp)
    target_link_libraries(test_policy_fsctl_memstatus PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_policy_fsctl_memstatus)
    if(MINGW)
        target_link_options(test_policy_fsctl_memstatus PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME policy-fsctl-memstatus COMMAND test_policy_fsctl_memstatus)

    add_executable(test_accessx_procinfo_traps tests/test_accessx_procinfo_traps.cpp)
    target_link_libraries(test_accessx_procinfo_traps PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_accessx_procinfo_traps)
    if(MINGW)
        target_link_options(test_accessx_procinfo_traps PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME accessx-procinfo-traps COMMAND test_accessx_procinfo_traps)

    add_executable(test_ledger_ntp_necp tests/test_ledger_ntp_necp.cpp)
    target_link_libraries(test_ledger_ntp_necp PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_ledger_ntp_necp)
    if(MINGW)
        target_link_options(test_ledger_ntp_necp PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME ledger-ntp-necp COMMAND test_ledger_ntp_necp)

    add_executable(test_mach_migs_extended tests/test_mach_migs_extended.cpp)
    target_link_libraries(test_mach_migs_extended PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_migs_extended)
    if(MINGW)
        target_link_options(test_mach_migs_extended PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-migs-extended COMMAND test_mach_migs_extended)

    add_executable(test_ptrace_sfi_audit_qos tests/test_ptrace_sfi_audit_qos.cpp)
    target_link_libraries(test_ptrace_sfi_audit_qos PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_ptrace_sfi_audit_qos)
    if(MINGW)
        target_link_options(test_ptrace_sfi_audit_qos PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME ptrace-sfi-audit-qos COMMAND test_ptrace_sfi_audit_qos)

    add_executable(test_mac_necp_mremap_kdebug tests/test_mac_necp_mremap_kdebug.cpp)
    target_link_libraries(test_mac_necp_mremap_kdebug PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mac_necp_mremap_kdebug)
    if(MINGW)
        target_link_options(test_mac_necp_mremap_kdebug PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mac-necp-mremap-kdebug COMMAND test_mac_necp_mremap_kdebug)

    add_executable(test_mach_traps_complete_and_skywalk tests/test_mach_traps_complete_and_skywalk.cpp)
    target_link_libraries(test_mach_traps_complete_and_skywalk PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_traps_complete_and_skywalk)
    if(MINGW)
        target_link_options(test_mach_traps_complete_and_skywalk PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-traps-complete-and-skywalk COMMAND test_mach_traps_complete_and_skywalk)

    add_executable(test_legacy_vfs_sysv_complete tests/test_legacy_vfs_sysv_complete.cpp)
    target_link_libraries(test_legacy_vfs_sysv_complete PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_legacy_vfs_sysv_complete)
    if(MINGW)
        target_link_options(test_legacy_vfs_sysv_complete PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME legacy-vfs-sysv-complete COMMAND test_legacy_vfs_sysv_complete)

    add_executable(test_mach_vm_migs_and_fcntl tests/test_mach_vm_migs_and_fcntl.cpp)
    target_link_libraries(test_mach_vm_migs_and_fcntl PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_vm_migs_and_fcntl)
    if(MINGW)
        target_link_options(test_mach_vm_migs_and_fcntl PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-vm-migs-and-fcntl COMMAND test_mach_vm_migs_and_fcntl)

    add_executable(test_host_migs_port_assert_ioctl tests/test_host_migs_port_assert_ioctl.cpp)
    target_link_libraries(test_host_migs_port_assert_ioctl PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_host_migs_port_assert_ioctl)
    if(MINGW)
        target_link_options(test_host_migs_port_assert_ioctl PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME host-migs-port-assert-ioctl COMMAND test_host_migs_port_assert_ioctl)

    add_executable(test_darwin_sysctl_extended tests/test_darwin_sysctl_extended.cpp)
    target_link_libraries(test_darwin_sysctl_extended PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_sysctl_extended)
    if(MINGW)
        target_link_options(test_darwin_sysctl_extended PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME darwin-sysctl-extended COMMAND test_darwin_sysctl_extended)

    add_executable(test_procinfo_extended tests/test_procinfo_extended.cpp)
    target_link_libraries(test_procinfo_extended PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_procinfo_extended)
    if(MINGW)
        target_link_options(test_procinfo_extended PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME procinfo-extended COMMAND test_procinfo_extended)

    add_executable(test_socket_options_extended tests/test_socket_options_extended.cpp)
    target_link_libraries(test_socket_options_extended PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_socket_options_extended)
    if(MINGW)
        target_link_options(test_socket_options_extended PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME socket-options-extended COMMAND test_socket_options_extended)

    add_executable(test_kqueue_filters_and_unix_opts tests/test_kqueue_filters_and_unix_opts.cpp)
    target_link_libraries(test_kqueue_filters_and_unix_opts PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_kqueue_filters_and_unix_opts)
    if(MINGW)
        target_link_options(test_kqueue_filters_and_unix_opts PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME kqueue-filters-and-unix-opts COMMAND test_kqueue_filters_and_unix_opts)

    add_executable(test_proc_fdsocket_and_thread_sched tests/test_proc_fdsocket_and_thread_sched.cpp)
    target_link_libraries(test_proc_fdsocket_and_thread_sched PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_proc_fdsocket_and_thread_sched)
    if(MINGW)
        target_link_options(test_proc_fdsocket_and_thread_sched PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME proc-fdsocket-and-thread-sched COMMAND test_proc_fdsocket_and_thread_sched)

    add_executable(test_commpage_capabilities tests/test_commpage_capabilities.cpp)
    target_link_libraries(test_commpage_capabilities PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_commpage_capabilities)
    if(MINGW)
        target_link_options(test_commpage_capabilities PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME commpage-capabilities COMMAND test_commpage_capabilities)

    add_executable(test_task_identity_voucher_migs tests/test_task_identity_voucher_migs.cpp)
    target_link_libraries(test_task_identity_voucher_migs PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_task_identity_voucher_migs)
    if(MINGW)
        target_link_options(test_task_identity_voucher_migs PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME task-identity-voucher-migs COMMAND test_task_identity_voucher_migs)

    add_executable(test_mach_registered_ports tests/test_mach_registered_ports.cpp)
    target_link_libraries(test_mach_registered_ports PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_registered_ports)
    if(MINGW)
        target_link_options(test_mach_registered_ports PRIVATE -static -static-libstdc++ -static-libgcc)
    endif()
    add_test(NAME mach-registered-ports COMMAND test_mach_registered_ports)

    add_executable(test_mach_host tests/test_mach_host.cpp)
    target_link_libraries(test_mach_host PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_host)
    add_test(NAME mach-host-discovery COMMAND test_mach_host)

    add_executable(test_mach_clock tests/test_mach_clock.cpp)
    target_link_libraries(test_mach_clock PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_clock)
    add_test(NAME mach-clock-services COMMAND test_mach_clock)

    add_executable(test_mach_wait tests/test_mach_wait.cpp)
    target_link_libraries(test_mach_wait PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_wait)
    add_test(NAME mach-deadline-waits COMMAND test_mach_wait)

    add_executable(test_mach_semaphore tests/test_mach_semaphore.cpp)
    target_link_libraries(test_mach_semaphore PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_semaphore)
    add_test(NAME mach-semaphore-services COMMAND test_mach_semaphore)

    add_executable(test_darwin_semwait tests/test_darwin_semwait.cpp)
    target_link_libraries(test_darwin_semwait PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_semwait)
    add_test(NAME darwin-semwait-signal COMMAND test_darwin_semwait)

    add_executable(test_cooperative_semaphore tests/test_cooperative_semaphore.cpp)
    target_link_libraries(test_cooperative_semaphore PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_cooperative_semaphore)
    add_test(NAME cooperative-semaphore-waits COMMAND test_cooperative_semaphore)

    add_executable(test_guest_scheduler tests/test_guest_scheduler.cpp)
    target_link_libraries(test_guest_scheduler PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_guest_scheduler)
    add_test(NAME guest-thread-scheduler COMMAND test_guest_scheduler)

    add_executable(test_cooperative_time tests/test_cooperative_time.cpp)
    target_link_libraries(test_cooperative_time PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_cooperative_time)
    add_test(NAME cooperative-clock-waits COMMAND test_cooperative_time)

    add_executable(test_continuous_time tests/test_continuous_time.cpp)
    target_link_libraries(test_continuous_time PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_continuous_time)
    add_test(NAME continuous-time-services COMMAND test_continuous_time)

    add_executable(test_mach_ports tests/test_mach_ports.cpp)
    target_link_libraries(test_mach_ports PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_mach_ports)
    add_test(NAME mach-port-rights COMMAND test_mach_ports)

    add_executable(test_process tests/test_process.cpp)
    target_link_libraries(test_process PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_process)
    add_test(NAME process-runner COMMAND test_process)

    add_executable(test_session tests/test_session.cpp)
    target_link_libraries(test_session PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_session)
    add_test(NAME macho-session-bootstrap COMMAND test_session)

    if(MACOSARM_ENABLE_DYNARMIC)
        add_executable(test_dynarmic_time tests/test_dynarmic_time.cpp)
        target_link_libraries(test_dynarmic_time PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_dynarmic_time)
        add_test(NAME dynarmic-clock-counter COMMAND test_dynarmic_time)

        add_executable(test_dynarmic_yield tests/test_dynarmic_yield.cpp)
        target_link_libraries(test_dynarmic_yield PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_dynarmic_yield)
        add_test(NAME dynarmic-yield-hint COMMAND test_dynarmic_yield)

        add_executable(test_dynarmic tests/test_dynarmic.cpp)
        target_link_libraries(test_dynarmic PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_dynarmic)
        add_test(NAME dynarmic-arm64-jit COMMAND test_dynarmic)

        add_executable(test_dynarmic_arm_extensions tests/test_dynarmic_arm_extensions.cpp)
        target_link_libraries(test_dynarmic_arm_extensions PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_dynarmic_arm_extensions)
        add_test(NAME dynarmic-arm-extensions COMMAND test_dynarmic_arm_extensions)

        add_executable(test_session_dynarmic tests/test_session_dynarmic.cpp)
        target_link_libraries(test_session_dynarmic PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_session_dynarmic)
        add_test(NAME raw-macho-dynarmic-session COMMAND test_session_dynarmic)

        add_executable(test_program_vars_dynarmic tests/test_program_vars_dynarmic.cpp)
        target_link_libraries(test_program_vars_dynarmic PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_program_vars_dynarmic)
        add_test(
            NAME raw-macho-dynarmic-session-program-vars
            COMMAND test_program_vars_dynarmic)

        add_executable(test_mach_msg_dynarmic tests/test_mach_msg_dynarmic.cpp)
        target_link_libraries(test_mach_msg_dynarmic PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_mach_msg_dynarmic)
        add_test(NAME dynarmic-mach-msg-transport COMMAND test_mach_msg_dynarmic)

        if(MACOSARM_ENABLE_COMPILED_GUEST_TESTS)
            include(tests/compiled_guest.cmake)
            add_dependencies(test_darwin_file_mmap macosarm_compiled_dependencies)
        endif()

        # End-to-end macho-run checks. The fixture tool writes a raw ARM64
        # Mach-O; macho_run_check.cmake runs it through macho-run and compares
        # the exact guest exit status and stdout bytes.
        add_executable(macho_run_fixture tests/macho_run_fixture.cpp)
        macosarm_enable_warnings(macho_run_fixture)
        # MinGW: an ABI-incompatible libstdc++-6.dll found earlier on PATH
        # (for example Git's mingw64/bin) crashes the generator inside
        # std::ofstream. Link the GCC runtime statically so the fixture does
        # not depend on whichever runtime DLL the PATH resolves first.
        if(MINGW)
            target_link_options(macho_run_fixture PRIVATE -static-libstdc++ -static-libgcc)
        endif()
        add_test(
            NAME macho-run-hello-exit-status
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=hello
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-hello.bin"
                -DEXPECTED_EXIT=7
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
        add_test(
            NAME macho-run-guest-argc
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=argc
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-argc.bin"
                "-DGUEST_ARGS=one two"
                -DEXPECTED_EXIT=3
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
        # Guest stdin is a file that macho_run_check.cmake writes next to
        # IMAGE, so each stdin test needs its own IMAGE path. The echo fixture
        # reads once, writes back exactly the bytes received and exits with
        # that count; a failed read exits 100.
        add_test(
            NAME macho-run-stdin-echo
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=echo
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-echo.bin"
                -DSTDIN_TEXT=ping
                -DEXPECTED_EXIT=4
                -DEXPECTED_STDOUT=ping
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
        # Empty stdin is end-of-file: read succeeds with 0 bytes, not an errno.
        add_test(
            NAME macho-run-stdin-eof
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=echo
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-echo-eof.bin"
                -DEXPECTED_EXIT=0
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
        # close(2) end to end: once the guest closes stdout, its write fails
        # with EBADF, so the guest exits 9 and no byte reaches the host stdout.
        # A failed close exits 100 and a write that still succeeds exits 101.
        add_test(
            NAME macho-run-close-stdout
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=close-stdout
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-close-stdout.bin"
                -DEXPECTED_EXIT=9
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
        # fstat64(2) end to end: macho_run_check.cmake always redirects guest
        # stdin from a file, so the guest exits with its S_IFREG file type
        # (st_mode >> 12 == 8) and writes nothing. A failed fstat64 exits 100,
        # so an errno cannot pass for a file type.
        add_test(
            NAME macho-run-fstat-stdin
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=fstat-stdin
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-fstat-stdin.bin"
                -DEXPECTED_EXIT=8
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
        # ioctl(2) end to end: macho_run_check.cmake always redirects guest
        # stdin from a file, so the TIOCGETA probe behind isatty(3) fails with
        # ENOTTY and the guest exits 25 without writing. An ioctl that succeeds
        # exits 101, so a fabricated terminal cannot pass for ENOTTY.
        add_test(
            NAME macho-run-ioctl-stdin
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=ioctl-stdin
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-ioctl-stdin.bin"
                -DEXPECTED_EXIT=25
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # writev(1, iov, 3) gathers {"hel", 3}, {"hello", 0} and {"lo", 2} into
        # the host stdout, so the guest writes "hello", skips the empty middle
        # vector and exits with the 5-byte total. A failed writev exits 100, so
        # an errno cannot pass for a byte count.
        add_test(
            NAME macho-run-writev-stdout
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=writev-stdout
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-writev-stdout.bin"
                -DEXPECTED_EXIT=5
                "-DEXPECTED_STDOUT=hello"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # readv(0, iov, 3) scatters the 4-byte stdin "ping" as "pi" into
        # buffer + 2, skips the empty middle vector without touching its base
        # and stores "ng" at buffer, so the guest writes back "ngpi" and exits
        # with the 4-byte total, short of the 5 bytes requested. A failed readv
        # exits 100, so an errno cannot pass for a byte count.
        add_test(
            NAME macho-run-readv-stdin
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=readv-stdin
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-readv-stdin.bin"
                -DSTDIN_TEXT=ping
                -DEXPECTED_EXIT=4
                "-DEXPECTED_STDOUT=ngpi"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # lseek(0, -3, SEEK_END) on the 8-byte stdin file "seekable" lands at
        # offset 5, so the following read resumes there, the guest writes back
        # "ble" and exits with that offset. A failed lseek exits 100 and a
        # failed read exits 101, so neither errno can pass for an offset.
        add_test(
            NAME macho-run-lseek-stdin
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=lseek-stdin
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-lseek-stdin.bin"
                -DSTDIN_TEXT=seekable
                -DEXPECTED_EXIT=5
                "-DEXPECTED_STDOUT=ble"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # pread(0, buffer, 3, 4) on the 10-byte stdin file "positioned" copies
        # "tio" from offset 4 without moving the file offset, so the read that
        # follows still starts at offset 0 and returns the whole file. The guest
        # writes back "tiopositioned" and exits with the 3-byte pread count. A
        # failed pread exits 100 and a failed read exits 101, so neither errno
        # can pass for a count.
        add_test(
            NAME macho-run-pread-stdin
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=pread-stdin
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-pread-stdin.bin"
                -DSTDIN_TEXT=positioned
                -DEXPECTED_EXIT=3
                "-DEXPECTED_STDOUT=tiopositioned"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # fcntl(2) end to end: the guest's stdin starts without FD_CLOEXEC, so
        # F_GETFD reports 0, F_SETFD sets it and the next F_GETFD reports 1.
        # macho_run_check.cmake captures guest stdout through a pipe opened
        # without O_APPEND, so F_GETFL on stdout reports O_WRONLY (1). The guest
        # exits with before << 6 | after << 4 | getfl == 17 and writes nothing.
        # Each failed fcntl exits with its own status from 100 to 103, so no
        # errno can pass for a flag word.
        add_test(
            NAME macho-run-fcntl-stdio
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=fcntl-stdio
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-fcntl-stdio.bin"
                -DEXPECTED_EXIT=17
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # fcntl(2) F_SETFL end to end: handing stdout's F_GETFL flags back to
        # F_SETFL changes nothing and succeeds with 0, while asking for
        # O_NONBLOCK fails with ENOTSUP (45) because macho-run's standard
        # streams only do blocking I/O. A second F_GETFL proves the flags are
        # still O_WRONLY (1), as the pipe macho_run_check.cmake opens is not
        # O_APPEND. The guest exits with getfl << 6 | errno == 109 and writes
        # nothing; every other outcome exits with its own status from 100 to
        # 104.
        add_test(
            NAME macho-run-fcntl-setfl-stdio
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=fcntl-setfl-stdio
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-fcntl-setfl-stdio.bin"
                -DEXPECTED_EXIT=109
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # getrlimit(2) end to end: RLIMIT_STACK reports macho-run's fixed 8 MiB
        # main-thread stack mapping as both the soft and the hard limit, and
        # RLIMIT_NOFILE reports RLIM_INFINITY as both because the sparse
        # descriptor table bounds descriptors only by the int range. The guest
        # exits with the top byte of RLIM_INFINITY, 127, and writes nothing;
        # every other outcome exits with its own status from 100 to 104.
        add_test(
            NAME macho-run-getrlimit-stack
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=getrlimit-stack
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-getrlimit-stack.bin"
                -DEXPECTED_EXIT=127
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # setrlimit(2) end to end: restating macho-run's fixed 8 MiB RLIMIT_STACK
        # limits succeeds, lowering the soft limit fails with EINVAL because the
        # main-thread stack mapping cannot shrink, and raising both limits fails
        # with EPERM because the synthetic user is not root. Neither failure
        # changes the limits. RLIMIT_NOFILE fails with ENOSYS (78), so the guest
        # exits 78 and writes nothing; every other outcome exits from 100 to 108.
        add_test(
            NAME macho-run-setrlimit-stack
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=setrlimit-stack
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-setrlimit-stack.bin"
                -DEXPECTED_EXIT=78
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # getdtablesize(2) end to end: the call reports the soft RLIMIT_NOFILE
        # limit capped at INT_MAX, and macho-run reports RLIM_INFINITY for it
        # because the sparse descriptor table bounds descriptors only by the
        # int range, so the call returns INT_MAX. The guest exits with its top
        # byte, 127, and writes nothing; a failed getdtablesize exits 100 and
        # any other table size exits 101, so no errno can pass for INT_MAX.
        add_test(
            NAME macho-run-getdtablesize
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=getdtablesize
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-getdtablesize.bin"
                -DEXPECTED_EXIT=127
                "-DEXPECTED_STDOUT="
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # dup(2) end to end: dup(1) takes the lowest free descriptor, 3, which
        # still writes "hello" to the host stdout after the guest closes 1, and
        # duplicating it again reuses the freed slot 1. The guest exits with
        # the first copy << 4 | the second, so a correct host exits 49; a
        # failed dup, close, write or second dup exits 100 to 103 instead.
        add_test(
            NAME macho-run-dup-stdout
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=dup-stdout
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-dup-stdout.bin"
                -DEXPECTED_EXIT=49
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # dup2(2) end to end: dup2(1, 9) names 9 even though only 0 to 2 are
        # open, since macho-run enforces no RLIMIT_NOFILE limit, and that copy
        # writes "hel" after the guest closes 1. dup2(9, 9) returns 9 and
        # changes nothing, and dup2(9, 1) reopens 1 onto the same stream,
        # which writes "lo" after the guest closes 9. The guest exits with
        # the copy << 4 | the reopened descriptor, so a correct host exits 145;
        # a failed call along the way exits 100 to 106 instead.
        add_test(
            NAME macho-run-dup2-stdout
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=dup2-stdout
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-dup2-stdout.bin"
                -DEXPECTED_EXIT=145
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # fcntl(2) F_DUPFD end to end: fcntl(1, F_DUPFD, 5) names 5, the lowest
        # free descriptor at or above newmin while only 0 to 2 are open, and a
        # negative newmin fails with EINVAL. That copy writes "hel" after the
        # guest closes 1, and fcntl(5, F_DUPFD_CLOEXEC, 0) then reuses slot 1
        # with its own close-on-exec flag set while 5 keeps its flag clear.
        # The reused 1 writes "lo" after the guest closes 5, and the guest
        # exits with the copy << 4 | the reused descriptor, so a correct host
        # exits 81; a failed call along the way exits 100 to 106 instead.
        add_test(
            NAME macho-run-fcntl-dupfd-stdout
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=fcntl-dupfd-stdout
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-fcntl-dupfd-stdout.bin"
                -DEXPECTED_EXIT=81
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # ioctl(2) FIOCLEX and FIONCLEX end to end: FIOCLEX sets stdout's own
        # close-on-exec flag, so F_GETFD reports FD_CLOEXEC while stdout still
        # writes "hel", and the dup(2) copy, 3, starts with its flag clear.
        # FIONCLEX clears stdout's flag again. stdin, redirected from a file
        # and so no terminal, accepts FIOCLEX too, as XNU acts on the file
        # table entry before the device sees it, while ioctl(9, FIOCLEX) fails
        # with EBADF (9) because 9 is not open. The copy writes "lo" and the
        # guest exits with the copy << 4 | that errno, so a correct host exits
        # 57; a failed call or wrong flag along the way exits 100 to 107.
        add_test(
            NAME macho-run-ioctl-fioclex-stdio
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=ioctl-fioclex-stdio
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-ioctl-fioclex-stdio.bin"
                -DEXPECTED_EXIT=57
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # ioctl(2) FIONBIO and FIOASYNC end to end: macho-run's standard
        # streams only do blocking, ordinary I/O, so turning either mode on
        # for stdout fails with ENOTSUP (45) and leaves F_GETFL as it was,
        # while turning either mode off succeeds with 0 on stdout and on
        # stdin, which is no terminal. ioctl(9, FIONBIO) fails with EBADF (9)
        # because 9 is not open, and a NULL argument fails with EFAULT (14)
        # even for descriptor 9, as XNU copies the int in before it resolves
        # the descriptor. The pipe macho_run_check.cmake opens is not
        # O_APPEND, so F_GETFL reports O_WRONLY (1). The guest writes "hello"
        # and exits with getfl << 6 | errno, so a correct host exits 109; a
        # failed call or wrong result along the way exits 100 to 108.
        add_test(
            NAME macho-run-ioctl-fionbio-stdio
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=ioctl-fionbio-stdio
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-ioctl-fionbio-stdio.bin"
                -DEXPECTED_EXIT=109
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # fcntl(2) F_SETNOSIGPIPE and F_GETNOSIGPIPE end to end: FG_NOSIGPIPE
        # belongs to the open file description, so setting it on stdout shows
        # through a dup(2) copy while stderr keeps its own flag clear, and an
        # arg whose int low half is 0 clears it again through the copy.
        # fcntl(9, F_SETNOSIGPIPE) fails with EBADF (9) because 9 is not open.
        # The guest writes "hello" through the copy, descriptor 3, and exits
        # with nosigpipe << 6 | copy << 4 | errno, so a correct host exits
        # 121; a failed call or wrong result along the way exits 100 to 108.
        add_test(
            NAME macho-run-fcntl-nosigpipe-stdio
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=fcntl-nosigpipe-stdio
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-fcntl-nosigpipe-stdio.bin"
                -DEXPECTED_EXIT=121
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")

        # fsync(2), fsync_nocancel and fdatasync(2) end to end: with stdout
        # redirected to a regular file, fsync(1) and fdatasync(1) flush it
        # through the host and succeed with 0, as does fsync_nocancel through
        # the dup(2) copy, 3, that names the same file. stderr reaches
        # macho_run_check.cmake through a pipe or socket, neither of which
        # names a vnode, so fsync(2) on it fails with ENOTSUP (45), and once
        # the guest closes the copy fdatasync on it fails with EBADF (9). The
        # guest writes "hello" and exits with copy << 6 | the ENOTSUP errno,
        # so a correct host exits 237; a failed call or wrong result along the
        # way exits 100 to 107 instead.
        add_test(
            NAME macho-run-fsync-stdio
            COMMAND "${CMAKE_COMMAND}"
                "-DFIXTURE_TOOL=$<TARGET_FILE:macho_run_fixture>"
                "-DRUNNER=$<TARGET_FILE:macho-run>"
                -DKIND=fsync-stdio
                "-DIMAGE=${CMAKE_CURRENT_BINARY_DIR}/macho-run-fsync-stdio.bin"
                -DSTDOUT_TO_FILE=ON
                -DEXPECTED_EXIT=237
                -DEXPECTED_STDOUT=hello
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/macho_run_check.cmake")
    endif()
endif()

if(BUILD_TESTING)
    add_executable(test_darwin_commpage tests/test_darwin_commpage.cpp)
    target_link_libraries(test_darwin_commpage PRIVATE macosarm_macho)
    macosarm_enable_warnings(test_darwin_commpage)
    add_test(NAME darwin-commpage-bootstrap COMMAND test_darwin_commpage)

    if(MACOSARM_ENABLE_DYNARMIC)
        add_executable(test_commpage_dynarmic tests/test_commpage_dynarmic.cpp)
        target_link_libraries(test_commpage_dynarmic PRIVATE macosarm_dynarmic)
        macosarm_enable_warnings(test_commpage_dynarmic)
        add_test(
            NAME raw-macho-dynarmic-session-commpage
            COMMAND test_commpage_dynarmic)
    endif()
endif()
