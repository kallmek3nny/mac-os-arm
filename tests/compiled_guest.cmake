# Optional independent toolchain test. No host SDK, runtime library or binary
# patcher participates in producing this ARM64 Mach-O.
find_program(MACOSARM_GUEST_CLANG NAMES clang clang-22 clang-21 clang-20 clang-19 REQUIRED)
find_program(MACOSARM_GUEST_LINKER NAMES ld64.lld lld REQUIRED)
find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)

# A local cache and matching sysroot enable the optional stock probes. Keep
# Apple binaries out of the build tree and serialize the large cache loads.
set(MACOSARM_STOCK_CACHE "" CACHE FILEPATH "Path to a local ARM64 dyld shared cache")
set(MACOSARM_STOCK_SYSROOT "" CACHE PATH "Matching macOS root with usr/lib/dyld and usr/bin tools")
if(MACOSARM_STOCK_SYSROOT AND NOT MACOSARM_STOCK_CACHE)
    message(FATAL_ERROR "MACOSARM_STOCK_SYSROOT requires MACOSARM_STOCK_CACHE")
endif()
if(MACOSARM_STOCK_CACHE)
    function(macosarm_stock_probe name)
        add_test(NAME "macho-run-stock-${name}"
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_stock_cache_guest.py"
                --runner "$<TARGET_FILE:macho-run>" --inspector "$<TARGET_FILE:macho-inspect>"
                --clang "${MACOSARM_GUEST_CLANG}" --linker "${MACOSARM_GUEST_LINKER}"
                --cache "${MACOSARM_STOCK_CACHE}" ${ARGN})
        set_tests_properties("macho-run-stock-${name}" PROPERTIES
            LABELS stock RESOURCE_LOCK stock_cache TIMEOUT 420)
    endfunction()
    macosarm_stock_probe(kernel)
    if(MACOSARM_STOCK_SYSROOT)
        macosarm_stock_probe(libsystem --libsystem --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(pthread --pthread --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(psynch --psynch --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(dispatch-source --dispatch-source --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(sqlite --sqlite --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        if(EXISTS "${MACOSARM_STOCK_SYSROOT}/usr/bin/sort" AND EXISTS "${MACOSARM_STOCK_SYSROOT}/usr/bin/uname")
            macosarm_stock_probe(spawn --spawn "${MACOSARM_STOCK_SYSROOT}")
            macosarm_stock_probe(fork-exec --fork-exec "${MACOSARM_STOCK_SYSROOT}")
        endif()
        macosarm_stock_probe(jsc --jsc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(jsc-jit --jsc-jit --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        set_tests_properties(macho-run-stock-jsc-jit PROPERTIES SKIP_RETURN_CODE 77)
        macosarm_stock_probe(map-jit --map-jit --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(dlopen --dlopen --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(cpp-eh --cpp-eh --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(coretext --coretext --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        set_tests_properties(macho-run-stock-coretext PROPERTIES SKIP_RETURN_CODE 77)
        macosarm_stock_probe(frameworks --frameworks "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(signals --signals --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fault-recovery --fault-recovery --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-exc --mach-exc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(iokit-skylight --iokit-skylight --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(metal --metal --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        set_tests_properties(macho-run-stock-metal PROPERTIES SKIP_RETURN_CODE 77)
        macosarm_stock_probe(io-sockets --io-sockets --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fs-b7 --fs-b7 --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(pty --pty --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(audio-security --audio-security --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(coreaudio --coreaudio --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(audioqueue --audioqueue --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(coremidi --coremidi --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(notify-sysconfig --notify-sysconfig --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fsevents-diskarb --fsevents-diskarb --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(powerd-distnoted --powerd-distnoted --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(cfprefs-userinfo --cfprefs-userinfo --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(opendirectory-logd --opendirectory-logd --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(xpc-nsxpc --xpc-nsxpc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(multiprocess-ipc --multiprocess-ipc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fs-xattr-clone-lock --fs-xattr-clone-lock --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(kqueue-dispatch-ipc --kqueue-dispatch-ipc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(metal-compute --metal-compute --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(metal-shaders --metal-shaders --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-vm --mach-vm --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fifo-sendfile-itimer --fifo-sendfile-itimer --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-thread --mach-thread --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(posix-sem-proc-info --posix-sem-proc-info --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(sysv-ipc --sysv-ipc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fileport-misc --fileport-misc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-host-task-stats --mach-host-task-stats --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(socket-peercred-timeo --socket-peercred-timeo --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(arm64e-proc-ioctl --arm64e-proc-ioctl --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-vm-shmem-remap --mach-vm-shmem-remap --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(posix-spawn-nstask --posix-spawn-nstask --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(vfs-creds-kdebug --vfs-creds-kdebug --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(coreimage-crypto-audio --coreimage-crypto-audio --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(procargs-cpu-fdinfo --procargs-cpu-fdinfo --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(jobcontrol-frameworks --jobcontrol-frameworks --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-notify-vm-iconv --mach-notify-vm-iconv --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(sendmsgx-portinfo-pcap --sendmsgx-portinfo-pcap --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(modern-bsd-applearchive --modern-bsd-applearchive --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(aio-chdir-tidy-ffi --aio-chdir-tidy-ffi --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(eventlink-persona-colorsync --eventlink-persona-colorsync --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(iopolicy-cancel-vdsp --iopolicy-cancel-vdsp --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(policy-fsctl-network-tk --policy-fsctl-network-tk --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(accessx-contacts-blas --accessx-contacts-blas --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(ledger-ntp-gameplay-quartz --ledger-ntp-gameplay-quartz --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-migs-cfnet-eventkit-modelio --mach-migs-cfnet-eventkit-modelio --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(ptrace-sfi-mapkit-scenekit-pdf-xslt --ptrace-sfi-mapkit-scenekit-pdf-xslt --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mac-necp-sprite-cloud-un-expat --mac-necp-sprite-cloud-un-expat --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(mach-traps-archive-bz2-lzma-vision --mach-traps-archive-bz2-lzma-vision --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(sysv-compression-la-photos-storekit --sysv-compression-la-photos-storekit --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(vm-migs-fcntl-nghttp2-haptics-speech --vm-migs-fcntl-nghttp2-haptics-speech --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(host-migs-callkit-metrickit-pam-menu --host-migs-callkit-metrickit-pam-menu --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(sysctl-ext-form-exchandler-devicecheck --sysctl-ext-form-exchandler-devicecheck --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(procinfo-kerberos-gss-ldap-bt-wlan --procinfo-kerberos-gss-ldap-bt-wlan --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(sockopts-coremedia-collab-sb-zlib --sockopts-coremedia-collab-sb-zlib --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(kqueue-vm-fs-cv-imageio-ls-mecab --kqueue-vm-fs-cv-imageio-ls-mecab --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(fdsocket-vimage-ate-shazam --fdsocket-vimage-ate-shazam --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(commpage-neon-vimage-shazam-oslog --commpage-neon-vimage-shazam-oslog --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(task-migs-linalg-quad-multipeer-pencil --task-migs-linalg-quad-multipeer-pencil --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(arm-extensions --arm-extensions --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(registered-ports --registered-ports --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(port-namespace --port-namespace --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(http-net --http-net --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(system-stack --system-stack --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(tls-https --tls-https --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(dns --dns --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(objc --objc --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        macosarm_stock_probe(foundation --foundation --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        foreach(framework IN ITEMS coregraphics appkit dispatch png)
            macosarm_stock_probe(${framework} --graphics ${framework} --dylinker "${MACOSARM_STOCK_SYSROOT}/usr/lib/dyld")
        endforeach()
        set_tests_properties(macho-run-stock-png PROPERTIES SKIP_RETURN_CODE 77)
        set(appearance "${MACOSARM_STOCK_SYSROOT}/System/Library/CoreServices/SystemAppearance.bundle/Contents")
        if(EXISTS "${MACOSARM_STOCK_SYSROOT}/usr/lib/libobjc-trampolines.dylib" AND
           EXISTS "${appearance}/Info.plist" AND EXISTS "${appearance}/Resources/SystemAppearance.car" AND
           EXISTS "${appearance}/Resources/Aqua.car")
            macosarm_stock_probe(view --view "${MACOSARM_STOCK_SYSROOT}")
            macosarm_stock_probe(nswindow --nswindow "${MACOSARM_STOCK_SYSROOT}")
            set_tests_properties(macho-run-stock-nswindow PROPERTIES SKIP_RETURN_CODE 77)
        macosarm_stock_probe(unmodified-appkit --unmodified-appkit "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(multiwindow-appkit --multiwindow-appkit "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(appkit-controls --appkit-controls "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(appkit-metal --appkit-metal "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(webkit --webkit "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(pdfkit --pdfkit "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(ml-frameworks --ml-frameworks "${MACOSARM_STOCK_SYSROOT}")
        macosarm_stock_probe(avfoundation-media --avfoundation-media "${MACOSARM_STOCK_SYSROOT}")
        set_tests_properties(macho-run-stock-unmodified-appkit PROPERTIES SKIP_RETURN_CODE 77)
        set_tests_properties(macho-run-stock-multiwindow-appkit PROPERTIES SKIP_RETURN_CODE 77)
        set_tests_properties(macho-run-stock-appkit-controls PROPERTIES SKIP_RETURN_CODE 77)
        set_tests_properties(macho-run-stock-webkit PROPERTIES SKIP_RETURN_CODE 77)
        set_tests_properties(macho-run-stock-pdfkit PROPERTIES SKIP_RETURN_CODE 77)
        endif()
        macosarm_stock_probe(utilities --utilities "${MACOSARM_STOCK_SYSROOT}")
        if(EXISTS "${MACOSARM_STOCK_SYSROOT}/bin/ls" AND EXISTS "${MACOSARM_STOCK_SYSROOT}/usr/bin/plutil" AND
           EXISTS "${MACOSARM_STOCK_SYSROOT}/usr/bin/sw_vers" AND
           EXISTS "${MACOSARM_STOCK_SYSROOT}/System/Library/CoreServices/SystemVersion.plist")
            macosarm_stock_probe(files --files "${MACOSARM_STOCK_SYSROOT}")
        endif()
    endif()
endif()

set(guest_directory "${CMAKE_CURRENT_BINARY_DIR}/compiled-guest")
# Exercise the same linker stub lists as local stock runs. This build check
# requires only Clang, LLD and Python, and never counts as guest execution.
set(probe_link_stamp "${guest_directory}/stock-probes.linked")
add_custom_command(
    OUTPUT "${probe_link_stamp}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_appkit_controls.py"
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_stock_cache_guest.py"
        --check-links --clang "${MACOSARM_GUEST_CLANG}" --linker "${MACOSARM_GUEST_LINKER}"
    COMMAND "${CMAKE_COMMAND}" -E touch "${probe_link_stamp}"
    DEPENDS tests/check_stock_cache_guest.py tests/test_appkit_controls.py
        tests/guest/arm_extensions_probe.m tests/guest/registered_ports_probe.c tests/guest/port_namespace_probe.c
        tests/guest/mach_host_task_stats_probe.c tests/guest/mach_vm_shmem_remap_probe.c
        tests/guest/fork_exec_probe.c tests/guest/spawn_probe.m tests/guest/dlopen_probe.c tests/guest/jsc_jit_probe.c
        tests/guest/posix_sem_proc_info_probe.c tests/guest/posix_sem_helper.c
        tests/guest/procargs_cpu_fdinfo_probe.c
        tests/guest/appkit_probe.h tests/guest/unmodified_appkit_probe.m tests/guest/multiwindow_appkit_probe.m
        tests/guest/appkit_controls_probe.m
        tests/guest/coreaudio_probe.c tests/guest/audio_security_probe.m tests/guest/coremidi_probe.m
        tests/guest/macosarm_metal_plugin.m tests/guest/metal_geometry.inc tests/guest/metal_compute_probe.m
        tests/guest/metal_shaders_probe.m tests/guest/metal_probe.m tests/guest/appkit_metal_probe.m
    COMMENT "Cross-linking ARM64 probes and Metal driver without a stock sysroot"
    VERBATIM)
add_custom_target(macosarm_stock_probe_links ALL DEPENDS "${probe_link_stamp}")
set(guest_image "${guest_directory}/cli.arm64")
add_custom_command(
    OUTPUT "${guest_directory}/cli.o" "${guest_directory}/darwin_syscalls.o"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin
        -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cli.c"
        -o "${guest_directory}/cli.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/darwin_syscalls.S"
        -o "${guest_directory}/darwin_syscalls.o"
    DEPENDS tests/guest/cli.c tests/guest/darwin_syscalls.S
    VERBATIM)
add_custom_command(
    OUTPUT "${guest_image}"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64
        -platform_version macos 11.0 11.0 -e _main
        -o "${guest_image}" "${guest_directory}/cli.o" "${guest_directory}/darwin_syscalls.o"
    DEPENDS "${guest_directory}/cli.o" "${guest_directory}/darwin_syscalls.o"
    VERBATIM)
add_custom_target(macosarm_compiled_guests ALL DEPENDS "${guest_image}")

foreach(guest_case IN ITEMS args env echo enosys budget universal)
    add_test(
        NAME "macho-run-compiled-${guest_case}"
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_compiled_guest.py"
            --runner "$<TARGET_FILE:macho-run>" --image "${guest_image}"
            --inspector "$<TARGET_FILE:macho-inspect>" --case "${guest_case}")
endforeach()

add_custom_command(
    OUTPUT "${guest_directory}/spawn-actions.arm64"
    BYPRODUCTS "${guest_directory}/spawn-actions.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/spawn_actions.c" -o "${guest_directory}/spawn-actions.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64
        -platform_version macos 11.0 11.0 -e _main -o "${guest_directory}/spawn-actions.arm64"
        "${guest_directory}/spawn-actions.o" "${guest_directory}/darwin_syscalls.o"
    DEPENDS tests/guest/spawn_actions.c "${guest_directory}/darwin_syscalls.o"
    VERBATIM)
add_custom_target(macosarm_compiled_spawn ALL DEPENDS "${guest_directory}/spawn-actions.arm64")
add_test(NAME macho-run-compiled-spawn-actions
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_compiled_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/spawn-actions.arm64"
        --inspector "$<TARGET_FILE:macho-inspect>" --case spawn-actions)

add_custom_command(
    OUTPUT "${guest_directory}/library.o" "${guest_directory}/dependent.o" "${guest_directory}/library_syscall.o"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/library.c" -o "${guest_directory}/library.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/dependent.c" -o "${guest_directory}/dependent.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/library_syscall.S" -o "${guest_directory}/library_syscall.o"
    DEPENDS tests/guest/library.c tests/guest/dependent.c tests/guest/library_syscall.S
    VERBATIM)
add_custom_command(
    OUTPUT "${guest_directory}/libguest.dylib"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -dylib
        -platform_version macos 13.0 13.0 -fixup_chains -install_name /usr/lib/libguest.dylib
        -o "${guest_directory}/libguest.dylib" "${guest_directory}/library.o" "${guest_directory}/library_syscall.o"
    DEPENDS "${guest_directory}/library.o" "${guest_directory}/library_syscall.o"
    VERBATIM)
add_custom_command(
    OUTPUT "${guest_directory}/dependent.arm64"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64
        -platform_version macos 13.0 13.0 -fixup_chains -e _main
        -o "${guest_directory}/dependent.arm64" "${guest_directory}/dependent.o"
        "${guest_directory}/darwin_syscalls.o" "${guest_directory}/libguest.dylib"
    DEPENDS "${guest_directory}/dependent.o" "${guest_directory}/darwin_syscalls.o" "${guest_directory}/libguest.dylib"
    VERBATIM)
add_custom_command(
    OUTPUT "${guest_directory}/libguest-legacy-exports.dylib"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -dylib
        -platform_version macos 13.0 13.0 -no_fixup_chains -init_offsets -install_name /usr/lib/libguest.dylib
        -o "${guest_directory}/libguest-legacy-exports.dylib" "${guest_directory}/library.o" "${guest_directory}/library_syscall.o"
    DEPENDS "${guest_directory}/library.o" "${guest_directory}/library_syscall.o"
    VERBATIM)
add_custom_command(
    OUTPUT "${guest_directory}/dependent-legacy.arm64"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13 -DGUEST_EAGER_IMPORTS
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/dependent.c" -o "${guest_directory}/dependent-legacy.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64
        -platform_version macos 13.0 13.0 -no_fixup_chains -e _main
        -o "${guest_directory}/dependent-legacy.arm64" "${guest_directory}/dependent-legacy.o"
        "${guest_directory}/darwin_syscalls.o" "${guest_directory}/libguest-legacy-exports.dylib"
    DEPENDS tests/guest/dependent.c "${guest_directory}/darwin_syscalls.o" "${guest_directory}/libguest-legacy-exports.dylib"
    VERBATIM)
add_custom_target(macosarm_compiled_dependencies ALL DEPENDS
    "${guest_directory}/dependent.arm64" "${guest_directory}/dependent-legacy.arm64")
add_test(
    NAME macho-run-compiled-dylib
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_dependent_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/dependent.arm64"
        --library "${guest_directory}/libguest.dylib"
        --legacy-library "${guest_directory}/libguest-legacy-exports.dylib"
        --legacy-image "${guest_directory}/dependent-legacy.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/file-read.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_read.c" -o "${guest_directory}/file_read.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_syscalls.S" -o "${guest_directory}/file_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/file-read.arm64" "${guest_directory}/file_read.o" "${guest_directory}/file_syscalls.o"
    DEPENDS tests/guest/file_read.c tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_file_guest ALL DEPENDS "${guest_directory}/file-read.arm64")
add_test(
    NAME macho-run-compiled-file-read
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_file_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/file-read.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/file-write.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_write.c" -o "${guest_directory}/file_write.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/write_syscalls.S" -o "${guest_directory}/write_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/file-write.arm64" "${guest_directory}/file_write.o" "${guest_directory}/write_syscalls.o"
    DEPENDS tests/guest/file_write.c tests/guest/write_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_write_guest ALL DEPENDS "${guest_directory}/file-write.arm64")
add_test(
    NAME macho-run-compiled-file-write
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_write_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/file-write.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/cwd.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cwd.c" -o "${guest_directory}/cwd.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cwd_syscalls.S" -o "${guest_directory}/cwd_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/cwd.arm64" "${guest_directory}/cwd.o" "${guest_directory}/cwd_syscalls.o"
    DEPENDS tests/guest/cwd.c tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_cwd_guest ALL DEPENDS "${guest_directory}/cwd.arm64")
add_test(
    NAME macho-run-compiled-cwd
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_cwd_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/cwd.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/directory.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/directory_list.c" -o "${guest_directory}/directory_list.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/directory_syscalls.S" -o "${guest_directory}/directory_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/directory.arm64" "${guest_directory}/directory_list.o" "${guest_directory}/directory_syscalls.o"
    DEPENDS tests/guest/directory_list.c tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_directory_guest ALL DEPENDS "${guest_directory}/directory.arm64")
add_test(
    NAME macho-run-compiled-directory
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_directory_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/directory.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/namespace.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/directory_lifecycle.c" -o "${guest_directory}/directory_lifecycle.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/namespace_syscalls.S" -o "${guest_directory}/namespace_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/namespace.arm64" "${guest_directory}/directory_lifecycle.o" "${guest_directory}/namespace_syscalls.o"
    DEPENDS tests/guest/directory_lifecycle.c tests/guest/namespace_syscalls.S tests/guest/directory_syscalls.S
        tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_namespace_guest ALL DEPENDS "${guest_directory}/namespace.arm64")
add_test(
    NAME macho-run-compiled-namespace
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_namespace_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/namespace.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/unlink.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_unlink.c" -o "${guest_directory}/file_unlink.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/unlink_syscalls.S" -o "${guest_directory}/unlink_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/unlink.arm64" "${guest_directory}/file_unlink.o" "${guest_directory}/unlink_syscalls.o"
    DEPENDS tests/guest/file_unlink.c tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S
        tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_unlink_guest ALL DEPENDS "${guest_directory}/unlink.arm64")
add_test(
    NAME macho-run-compiled-unlink
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_unlink_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/unlink.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/rename.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_rename.c" -o "${guest_directory}/file_rename.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/rename_syscalls.S" -o "${guest_directory}/rename_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/rename.arm64" "${guest_directory}/file_rename.o" "${guest_directory}/rename_syscalls.o"
    DEPENDS tests/guest/file_rename.c tests/guest/rename_syscalls.S tests/guest/unlink_syscalls.S
        tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_rename_guest ALL DEPENDS "${guest_directory}/rename.arm64")
add_test(
    NAME macho-run-compiled-rename
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_rename_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/rename.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/symlinks.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/symlink_query.c" -o "${guest_directory}/symlink_query.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/symlink_syscalls.S" -o "${guest_directory}/symlink_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/symlinks.arm64" "${guest_directory}/symlink_query.o" "${guest_directory}/symlink_syscalls.o"
    DEPENDS tests/guest/symlink_query.c tests/guest/symlink_syscalls.S tests/guest/rename_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_symlink_guest ALL DEPENDS "${guest_directory}/symlinks.arm64")
add_test(
    NAME macho-run-compiled-symlinks
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_symlink_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/symlinks.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/at.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/at_filesystem.c" -o "${guest_directory}/at_filesystem.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/at_syscalls.S" -o "${guest_directory}/at_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/at.arm64" "${guest_directory}/at_filesystem.o" "${guest_directory}/at_syscalls.o"
    DEPENDS tests/guest/at_filesystem.c tests/guest/at_syscalls.S tests/guest/symlink_syscalls.S
        tests/guest/rename_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S
        tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_at_guest ALL DEPENDS "${guest_directory}/at.arm64")
add_test(
    NAME macho-run-compiled-at-filesystem
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_at_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/at.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/resize.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_resize.c" -o "${guest_directory}/file_resize.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/resize_syscalls.S" -o "${guest_directory}/resize_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/resize.arm64" "${guest_directory}/file_resize.o" "${guest_directory}/resize_syscalls.o"
    DEPENDS tests/guest/file_resize.c tests/guest/resize_syscalls.S tests/guest/at_syscalls.S tests/guest/symlink_syscalls.S
        tests/guest/rename_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S
        tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_resize_guest ALL DEPENDS "${guest_directory}/resize.arm64")
add_test(
    NAME macho-run-compiled-resize
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_resize_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/resize.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/hardlinks.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/hardlink_lifecycle.c" -o "${guest_directory}/hardlink_lifecycle.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/hardlink_syscalls.S" -o "${guest_directory}/hardlink_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/hardlinks.arm64" "${guest_directory}/hardlink_lifecycle.o" "${guest_directory}/hardlink_syscalls.o"
    DEPENDS tests/guest/hardlink_lifecycle.c tests/guest/hardlink_syscalls.S tests/guest/resize_syscalls.S
        tests/guest/at_syscalls.S tests/guest/symlink_syscalls.S tests/guest/rename_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_hardlink_guest ALL DEPENDS "${guest_directory}/hardlinks.arm64")
add_test(
    NAME macho-run-compiled-hardlinks
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_hardlink_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/hardlinks.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/symlink-create.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/symlink_create.c" -o "${guest_directory}/symlink_create.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/symlink_create_syscalls.S" -o "${guest_directory}/symlink_create_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/symlink-create.arm64" "${guest_directory}/symlink_create.o" "${guest_directory}/symlink_create_syscalls.o"
    DEPENDS tests/guest/symlink_create.c tests/guest/symlink_create_syscalls.S tests/guest/hardlink_syscalls.S
        tests/guest/resize_syscalls.S tests/guest/at_syscalls.S tests/guest/symlink_syscalls.S tests/guest/rename_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_symlink_create_guest ALL DEPENDS "${guest_directory}/symlink-create.arm64")
add_test(
    NAME macho-run-compiled-symlink-create
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_symlink_create_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/symlink-create.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/file-map.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_map.c" -o "${guest_directory}/file_map.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_map_syscalls.S" -o "${guest_directory}/file_map_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/file-map.arm64" "${guest_directory}/file_map.o" "${guest_directory}/file_map_syscalls.o"
    DEPENDS tests/guest/file_map.c tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S
        tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_file_map_guest ALL DEPENDS "${guest_directory}/file-map.arm64")
add_test(
    NAME macho-run-compiled-file-map
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_file_map_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/file-map.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/shared-map.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/shared_map.c" -o "${guest_directory}/shared_map.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/shared_map_syscalls.S" -o "${guest_directory}/shared_map_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/shared-map.arm64" "${guest_directory}/shared_map.o" "${guest_directory}/shared_map_syscalls.o"
    DEPENDS tests/guest/shared_map.c tests/guest/shared_map_syscalls.S tests/guest/file_map_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_shared_map_guest ALL DEPENDS "${guest_directory}/shared-map.arm64")
add_test(
    NAME macho-run-compiled-shared-map
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_shared_map_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/shared-map.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/memory-advice.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/memory_advice.c" -o "${guest_directory}/memory_advice.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/memory_advice_syscalls.S" -o "${guest_directory}/memory_advice_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/memory-advice.arm64" "${guest_directory}/memory_advice.o" "${guest_directory}/memory_advice_syscalls.o"
    DEPENDS tests/guest/memory_advice.c tests/guest/memory_advice_syscalls.S tests/guest/file_map_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_memory_advice_guest ALL DEPENDS "${guest_directory}/memory-advice.arm64")
add_test(
    NAME macho-run-compiled-memory-advice
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_memory_advice_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/memory-advice.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/file-metadata.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_metadata.c" -o "${guest_directory}/file_metadata.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/file_metadata_syscalls.S" -o "${guest_directory}/file_metadata_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/file-metadata.arm64" "${guest_directory}/file_metadata.o" "${guest_directory}/file_metadata_syscalls.o"
    DEPENDS tests/guest/file_metadata.c tests/guest/file_metadata_syscalls.S tests/guest/at_syscalls.S
        tests/guest/symlink_syscalls.S tests/guest/rename_syscalls.S tests/guest/unlink_syscalls.S
        tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_file_metadata_guest ALL DEPENDS "${guest_directory}/file-metadata.arm64")
add_test(
    NAME macho-run-compiled-file-metadata
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_file_metadata_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/file-metadata.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/filesystem-info.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/filesystem_info.c" -o "${guest_directory}/filesystem_info.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/filesystem_info_syscalls.S" -o "${guest_directory}/filesystem_info_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/filesystem-info.arm64" "${guest_directory}/filesystem_info.o" "${guest_directory}/filesystem_info_syscalls.o"
    DEPENDS tests/guest/filesystem_info.c tests/guest/filesystem_info_syscalls.S tests/guest/rename_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_filesystem_info_guest ALL DEPENDS "${guest_directory}/filesystem-info.arm64")
add_test(
    NAME macho-run-compiled-filesystem-info
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_filesystem_info_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/filesystem-info.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/sysctl.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/sysctl_probe.c" -o "${guest_directory}/sysctl_probe.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/sysctl_syscalls.S" -o "${guest_directory}/sysctl_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/sysctl.arm64" "${guest_directory}/sysctl_probe.o" "${guest_directory}/sysctl_syscalls.o"
    DEPENDS tests/guest/sysctl_probe.c tests/guest/sysctl_syscalls.S tests/guest/file_map_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_sysctl_guest ALL DEPENDS "${guest_directory}/sysctl.arm64")
add_test(
    NAME macho-run-compiled-sysctl
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_sysctl_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/sysctl.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/mach-host.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/mach_host.c" -o "${guest_directory}/mach_host.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/mach_host_syscalls.S" -o "${guest_directory}/mach_host_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/mach-host.arm64" "${guest_directory}/mach_host.o" "${guest_directory}/mach_host_syscalls.o"
    DEPENDS tests/guest/mach_host.c tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S tests/guest/file_map_syscalls.S
        tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_mach_host_guest ALL DEPENDS "${guest_directory}/mach-host.arm64")
add_test(
    NAME macho-run-compiled-mach-host
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_mach_host_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/mach-host.arm64")

foreach(clock_probe IN ITEMS time_probe mach_clock)
    add_custom_command(
        OUTPUT "${guest_directory}/${clock_probe}.arm64"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
        COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
            -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/${clock_probe}.c" -o "${guest_directory}/${clock_probe}.o"
        COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/time_syscalls.S" -o "${guest_directory}/${clock_probe}_syscalls.o"
        COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
            -o "${guest_directory}/${clock_probe}.arm64" "${guest_directory}/${clock_probe}.o" "${guest_directory}/${clock_probe}_syscalls.o"
        DEPENDS "tests/guest/${clock_probe}.c" tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S
            tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
        VERBATIM)
    add_custom_target(macosarm_compiled_${clock_probe}_guest ALL DEPENDS "${guest_directory}/${clock_probe}.arm64")
endforeach()
add_test(
    NAME macho-run-compiled-time
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_time_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/time_probe.arm64" --mode counter)
add_test(
    NAME macho-run-compiled-mach-clock
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_time_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/mach_clock.arm64" --mode services)

add_custom_command(
    OUTPUT "${guest_directory}/wait.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/wait_probe.c" -o "${guest_directory}/wait_probe.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos11
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/wait_syscalls.S" -o "${guest_directory}/wait_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 11.0 11.0 -e _main
        -o "${guest_directory}/wait.arm64" "${guest_directory}/wait_probe.o" "${guest_directory}/wait_syscalls.o"
    DEPENDS tests/guest/wait_probe.c tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S
        tests/guest/sysctl_syscalls.S tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S
        tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_wait_guest ALL DEPENDS "${guest_directory}/wait.arm64")
foreach(wait_mode IN ITEMS wait sleep)
    add_test(
        NAME macho-run-compiled-${wait_mode}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_wait_guest.py"
            --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/wait.arm64" --mode ${wait_mode})
endforeach()

add_custom_command(
    OUTPUT "${guest_directory}/wait-startup.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/wait_startup.c" -o "${guest_directory}/wait_startup.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/wait_syscalls.S" -o "${guest_directory}/wait_startup_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _main
        -o "${guest_directory}/wait-startup.arm64" "${guest_directory}/wait_startup.o" "${guest_directory}/wait_startup_syscalls.o"
    DEPENDS tests/guest/wait_startup.c tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S
        tests/guest/sysctl_syscalls.S tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S
        tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_wait_startup_guest ALL DEPENDS "${guest_directory}/wait-startup.arm64")
add_test(
    NAME macho-run-compiled-wait-startup
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_wait_startup_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/wait-startup.arm64")

foreach(semaphore_probe IN ITEMS semaphore semwait semwait-startup)
    if(semaphore_probe STREQUAL "semaphore")
        set(semaphore_source semaphore_probe)
        set(semaphore_mode mach)
        set(semaphore_defines)
    elseif(semaphore_probe STREQUAL "semwait-startup")
        set(semaphore_source semwait_probe)
        set(semaphore_mode startup)
        set(semaphore_defines -DSEMWAIT_STARTUP=1)
    else()
        set(semaphore_source semwait_probe)
        set(semaphore_mode bsd)
        set(semaphore_defines)
    endif()
    add_custom_command(
        OUTPUT "${guest_directory}/${semaphore_probe}.arm64"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
        COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
            -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror ${semaphore_defines}
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/${semaphore_source}.c" -o "${guest_directory}/${semaphore_probe}.o"
        COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/semaphore_syscalls.S" -o "${guest_directory}/${semaphore_probe}_syscalls.o"
        COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _main
            -o "${guest_directory}/${semaphore_probe}.arm64" "${guest_directory}/${semaphore_probe}.o" "${guest_directory}/${semaphore_probe}_syscalls.o"
        DEPENDS "tests/guest/${semaphore_source}.c" tests/guest/semaphore_client.h tests/guest/semaphore_syscalls.S
            tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S
            tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
        VERBATIM)
    add_custom_target(macosarm_compiled_${semaphore_probe}_guest ALL DEPENDS "${guest_directory}/${semaphore_probe}.arm64")
    add_test(
        NAME macho-run-compiled-${semaphore_probe}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_semaphore_guest.py"
            --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/${semaphore_probe}.arm64" --mode ${semaphore_mode})
endforeach()

add_custom_command(
    OUTPUT "${guest_directory}/cooperative-semaphore.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cooperative_semaphore.c" -o "${guest_directory}/cooperative_semaphore.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cooperative_semaphore_syscalls.S" -o "${guest_directory}/cooperative_semaphore_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _thread_entry
        -o "${guest_directory}/cooperative-semaphore.arm64" "${guest_directory}/cooperative_semaphore.o" "${guest_directory}/cooperative_semaphore_syscalls.o"
    DEPENDS tests/guest/cooperative_semaphore.c tests/guest/cooperative_semaphore_syscalls.S tests/guest/semaphore_syscalls.S
        tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S
        tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_cooperative_semaphore_guest ALL DEPENDS "${guest_directory}/cooperative-semaphore.arm64")
add_executable(test_cooperative_guest tests/test_cooperative_guest.cpp)
target_link_libraries(test_cooperative_guest PRIVATE macosarm_dynarmic)
macosarm_enable_warnings(test_cooperative_guest)
add_dependencies(test_cooperative_guest macosarm_compiled_cooperative_semaphore_guest)
add_test(NAME dynarmic-compiled-semaphore-threads
    COMMAND test_cooperative_guest "${guest_directory}/cooperative-semaphore.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/scheduled-semaphore.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/scheduled_semaphore.c" -o "${guest_directory}/scheduled_semaphore.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cooperative_semaphore_syscalls.S" -o "${guest_directory}/scheduled_semaphore_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _thread_entry
        -o "${guest_directory}/scheduled-semaphore.arm64" "${guest_directory}/scheduled_semaphore.o" "${guest_directory}/scheduled_semaphore_syscalls.o"
    DEPENDS tests/guest/scheduled_semaphore.c tests/guest/cooperative_semaphore.c tests/guest/cooperative_semaphore_syscalls.S tests/guest/semaphore_syscalls.S
        tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S
        tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_scheduled_semaphore_guest ALL DEPENDS "${guest_directory}/scheduled-semaphore.arm64")
add_dependencies(test_cooperative_guest macosarm_compiled_scheduled_semaphore_guest)
add_test(NAME dynarmic-scheduled-semaphore-threads
    COMMAND test_cooperative_guest "${guest_directory}/scheduled-semaphore.arm64" automatic)

add_custom_command(
    OUTPUT "${guest_directory}/scheduled-clock.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/scheduled_clock.c" -o "${guest_directory}/scheduled_clock.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/cooperative_semaphore_syscalls.S" -o "${guest_directory}/scheduled_clock_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _thread_entry
        -o "${guest_directory}/scheduled-clock.arm64" "${guest_directory}/scheduled_clock.o" "${guest_directory}/scheduled_clock_syscalls.o"
    DEPENDS tests/guest/scheduled_clock.c tests/guest/cooperative_semaphore_syscalls.S tests/guest/semaphore_syscalls.S
        tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S
        tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_scheduled_clock_guest ALL DEPENDS "${guest_directory}/scheduled-clock.arm64")
add_executable(test_scheduled_clock_guest tests/test_scheduled_clock_guest.cpp)
target_link_libraries(test_scheduled_clock_guest PRIVATE macosarm_dynarmic)
macosarm_enable_warnings(test_scheduled_clock_guest)
add_dependencies(test_scheduled_clock_guest macosarm_compiled_scheduled_clock_guest)
add_test(NAME dynarmic-scheduled-clock-threads
    COMMAND test_scheduled_clock_guest "${guest_directory}/scheduled-clock.arm64" expiry)
add_test(NAME dynarmic-interrupted-clock-threads
    COMMAND test_scheduled_clock_guest "${guest_directory}/scheduled-clock.arm64" interrupt)

foreach(clock_mode IN ITEMS continuous-clock continuous-clock-startup)
    set(clock_defines)
    set(clock_arguments)
    if(clock_mode STREQUAL "continuous-clock-startup")
        set(clock_defines -DCLOCK_STARTUP=1)
        set(clock_arguments --startup)
    endif()
    add_custom_command(
        OUTPUT "${guest_directory}/${clock_mode}.arm64"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
        COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
            -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror ${clock_defines}
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/continuous_clock.c" -o "${guest_directory}/${clock_mode}.o"
        COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
            -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/continuous_clock_syscalls.S" -o "${guest_directory}/${clock_mode}_syscalls.o"
        COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _main
            -o "${guest_directory}/${clock_mode}.arm64" "${guest_directory}/${clock_mode}.o" "${guest_directory}/${clock_mode}_syscalls.o"
        DEPENDS tests/guest/continuous_clock.c tests/guest/continuous_clock_syscalls.S tests/guest/time_syscalls.S
            tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S
            tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
        VERBATIM)
    add_custom_target(macosarm_compiled_${clock_mode}_guest ALL DEPENDS "${guest_directory}/${clock_mode}.arm64")
    add_test(NAME macho-run-compiled-${clock_mode}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_continuous_guest.py"
            --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/${clock_mode}.arm64" ${clock_arguments})
endforeach()
add_executable(test_continuous_guest tests/test_continuous_guest.cpp)
target_link_libraries(test_continuous_guest PRIVATE macosarm_dynarmic)
macosarm_enable_warnings(test_continuous_guest)
add_dependencies(test_continuous_guest macosarm_compiled_continuous-clock_guest)
add_test(NAME dynarmic-compiled-continuous-clock
    COMMAND test_continuous_guest "${guest_directory}/continuous-clock.arm64")

add_custom_command(
    OUTPUT "${guest_directory}/mach-ports.arm64"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${guest_directory}"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -std=c11 -O2 -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra -Wpedantic -Werror
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/mach_ports.c" -o "${guest_directory}/mach_ports.o"
    COMMAND "${MACOSARM_GUEST_CLANG}" --target=arm64-apple-macos13
        -c "${CMAKE_CURRENT_SOURCE_DIR}/tests/guest/mach_ports_syscalls.S" -o "${guest_directory}/mach_ports_syscalls.o"
    COMMAND "${MACOSARM_GUEST_LINKER}" -flavor darwin -arch arm64 -platform_version macos 13.0 13.0 -fixup_chains -e _main
        -o "${guest_directory}/mach-ports.arm64" "${guest_directory}/mach_ports.o" "${guest_directory}/mach_ports_syscalls.o"
    DEPENDS tests/guest/mach_ports.c tests/guest/mach_ports_syscalls.S tests/guest/cooperative_semaphore_syscalls.S tests/guest/semaphore_syscalls.S
        tests/guest/wait_syscalls.S tests/guest/time_syscalls.S tests/guest/mach_host_syscalls.S tests/guest/sysctl_syscalls.S
        tests/guest/file_map_syscalls.S tests/guest/unlink_syscalls.S tests/guest/directory_syscalls.S tests/guest/cwd_syscalls.S tests/guest/file_syscalls.S
    VERBATIM)
add_custom_target(macosarm_compiled_mach_ports_guest ALL DEPENDS "${guest_directory}/mach-ports.arm64")
add_test(NAME macho-run-compiled-mach-ports
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_mach_ports_guest.py"
        --runner "$<TARGET_FILE:macho-run>" --image "${guest_directory}/mach-ports.arm64")
add_executable(test_mach_ports_guest tests/test_mach_ports_guest.cpp)
target_link_libraries(test_mach_ports_guest PRIVATE macosarm_dynarmic)
macosarm_enable_warnings(test_mach_ports_guest)
add_dependencies(test_mach_ports_guest macosarm_compiled_mach_ports_guest)
add_test(NAME dynarmic-compiled-mach-port-threads
    COMMAND test_mach_ports_guest "${guest_directory}/mach-ports.arm64")
