"""Build an ARM64 probe and run it against a locally supplied macOS cache."""

import argparse
import io
import json
from pathlib import Path
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile


KERNEL_PROBE = """\
extern int getpid(void);
extern long darwin_write(int, const void *, unsigned long);
static int (*volatile process_id)(void) = getpid;

int main(void) {
    const char message[] = "stock cache closure\\n";
    if (process_id() <= 0) return 1;
    return darwin_write(1, message, sizeof(message) - 1) == sizeof(message) - 1 ? 43 : 2;
}
"""

LIBSYSTEM_PROBE = """\
extern int puts(const char *);
static int (*volatile print_line)(const char *) = puts;

int main(void) {
    return print_line("stock libSystem") < 0 ? 1 : 43;
}
"""


OBJC_PROBE = """\
extern int puts(const char *);
extern void *objc_getClass(const char *);
extern void *sel_registerName(const char *);
extern void *objc_msgSend(void *, void *);
extern void objc_release(void *);

int main(void) {
    void *root = objc_getClass("NSObject");
    if (!root) return 1;
    void *object = objc_msgSend(root, sel_registerName("new"));
    if (!object || object == root) return 2;
    void *class_selector = sel_registerName("class");
    if (objc_msgSend(object, class_selector) != root) return 3;
    if (objc_msgSend(0, class_selector) != 0) return 4;
    objc_release(object);
    return puts("stock Objective-C") < 0 ? 5 : 43;
}
"""


def write_stub(root, install_name, symbols):
    stub = root / (Path(install_name).stem + ".tbd")
    stub.write_text(
        "--- !tapi-tbd\n"
        "tbd-version: 4\n"
        "targets: [ arm64-macos ]\n"
        f"install-name: '{install_name}'\n"
        "exports:\n"
        "  - targets: [ arm64-macos ]\n"
        f"    symbols: [ {', '.join(symbols)} ]\n"
        "...\n",
        encoding="ascii",
    )
    return str(stub)


def run_utility(runner, cache, sysroot, command, budget=20000000, stdin_bytes=None, *, timeout=120):
    result = subprocess.run(
        [str(runner.resolve()), "--shared-cache", str(cache.resolve()), "--native-dyld",
         "--sysroot", str(sysroot.resolve()), "--budget", str(budget), *command],
        input=stdin_bytes, capture_output=True, timeout=timeout, check=False,
    )
    if result.returncode or result.stderr:
        raise AssertionError(f"{command} exited with {result.returncode}, stdout {result.stdout[:1024]!r}\n"
                             f"{result.stderr[-4096:].decode(errors='replace')}")
    return result.stdout


def check_utilities(runner, cache, sysroot, timeout=120):
    required = [
        (["/usr/bin/true"], b"", None, 20000000),
        (["/usr/bin/id", "-u"], b"501\n", None, 20000000),
        (["/usr/bin/id", "-G"], b"20 80\n", None, 20000000),
        (["/usr/bin/uname", "-m"], b"arm64\n", None, 20000000),
        (["/usr/bin/uname", "-a"],
         b"Darwin macosarm 26.0.0 Darwin Kernel Version 26.0.0: macosarm/ARM64 arm64\n", None, 20000000),
    ]
    optional = [
        (["/bin/echo", "hello", "macos27"], b"hello macos27\n", None, 20000000),
        (["/bin/pwd"], b"/\n", None, 20000000),
        (["/bin/cat"], b"line1\nline2\n", b"line1\nline2\n", 25000000),
        (["/usr/bin/arch"], b"arm64", None, 20000000),
        (["/usr/bin/basename", "/System/Library/Frameworks/AppKit.framework"], b"AppKit.framework\n", None, 20000000),
        (["/usr/bin/dirname", "/System/Library/Frameworks/AppKit.framework"], b"/System/Library/Frameworks\n", None, 20000000),
        (["/usr/bin/printf", "%s=%d\\n", "ans", "43"], b"ans=43\n", None, 25000000),
        (["/usr/bin/cut", "-d:", "-f2"], b"b\n", b"a:b:c\n", 25000000),
        (["/usr/bin/head", "-n", "1"], b"first\n", b"first\nsecond\n", 25000000),
        (["/usr/bin/tr", "a-z", "A-Z"], b"ARM64\n", b"arm64\n", 25000000),
        (["/usr/bin/wc", "-l"], b"       2\n", b"one\ntwo\n", 25000000),
        (["/usr/bin/sort"], b"apple\nbanana\npear\n", b"pear\napple\nbanana\n", 40000000),
    ]
    selected = required + [case for case in optional if (sysroot / case[0][0].lstrip("/")).is_file()]
    for command, expected, stdin_bytes, budget in selected:
        output = run_utility(runner, cache, sysroot, command, budget=budget, stdin_bytes=stdin_bytes, timeout=timeout)
        if output != expected:
            raise AssertionError(f"{command} returned {output!r}, expected {expected!r}")
        print(f"Passed {' '.join(command)}", flush=True)
    print(f"Passed {len(selected)} invocations across {len({case[0][0] for case in selected})} stock utilities")


def check_files(runner, cache, sysroot, timeout=120):
    # Give stock ls a known directory even if the source sysroot has thousands of files.
    version = 'System/Library/CoreServices/SystemVersion.plist'
    with tempfile.TemporaryDirectory(prefix='macosarm-utilities-') as directory:
        root = Path(directory)
        for name in ('usr/lib/dyld', 'bin/ls', 'usr/bin/plutil', 'usr/bin/sw_vers', version):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(sysroot / name, root / name)
        (root / 'items/dir').mkdir(parents=True)
        (root / 'items/alpha').write_bytes(b'test')
        (root / 'items/zulu').write_bytes(b'')
        listing = run_utility(runner, cache, root, ['/bin/ls', '-1F', '/items'], 45000000, timeout=timeout)
        if listing != b'alpha\ndir/\nzulu\n':
            raise AssertionError(f'Unexpected ls output {listing!r}')
        original = plistlib.loads((root / version).read_bytes())
        converted = run_utility(runner, cache, root, ['/usr/bin/plutil', '-convert', 'json', '-o', '-', '/' + version], 75000000, timeout=timeout)
        if json.loads(converted) != original:
            raise AssertionError('plutil did not preserve the system version dictionary')
        report = run_utility(runner, cache, root, ['/usr/bin/sw_vers'], 75000000, timeout=timeout).decode()
        values = dict(re.findall(r'^(\w+):\s*(.+)$', report, re.MULTILINE))
        for field, key in [('ProductName', 'ProductName'), ('ProductVersion', 'ProductVersion'),
                           ('BuildVersion', 'ProductBuildVersion')]:
            if values.get(field) != original[key]:
                raise AssertionError(f'sw_vers disagrees with {key} in {version}: {report!r}')
        print(f"Stock ls, plutil and sw_vers passed for macOS {original['ProductVersion']} ({original['ProductBuildVersion']})")


def check_bitmap(data):
    if len(data) != 32 * 32 * 4:
        raise AssertionError(f"expected 4096 RGBA bytes, received {len(data)}")
    blended = 0
    for index in range(32 * 32):
        y, x = divmod(index, 32)
        r, g, b, a = data[index * 4:index * 4 + 4]
        # Leave a one-pixel tolerance for antialiasing around the circle.
        radius_squared = (x + 0.5 - 16) ** 2 + (y + 0.5 - 16) ** 2
        if x in (0, 31) or y in (0, 31):
            valid = (r, g, b, a) == (0, 0, 0, 0)
        elif radius_squared < 11 ** 2:
            valid = (r, g, b, a) == (0, 0, 255, 255)
        elif radius_squared > 13 ** 2:
            valid = (r, g, b, a) == (255, 0, 0, 255)
        else:
            valid = a == 255 and g == 0 and abs(r + b - 255) <= 1
            blended += r > 0 and b > 0
        if not valid:
            raise AssertionError(f"unexpected RGBA at ({x}, {y}): {(r, g, b, a)}")
    if not blended:
        raise AssertionError("no antialiased pixels on the oval boundary")


# These modes can be compiled and linked without the stock cache, sysroot or
# framework resources. Keep link checks separate from translated execution.
LINK_PROBES = (
    "arm-extensions", "registered-ports", "port-namespace", "mach-host-task-stats", "mach-vm-shmem-remap",
    "fork-exec", "spawn", "dlopen", "jsc-jit", "coreaudio", "audio-security", "coremidi", "metal-compute", "metal-shaders",
    "metal", "appkit-metal", "posix-sem-proc-info", "procargs-cpu-fdinfo", "unmodified-appkit",
)


def main(argv=None, *, link_only=False):
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("runner", "cache"):
        parser.add_argument(f"--{option}", type=Path)
    for option in ("inspector", "clang", "linker"):
        parser.add_argument(f"--{option}", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check-links", action="store_true",
                       help="Cross-compile and link selected ARM64 probes and the Metal plug-in without running them")
    modes.add_argument("--libsystem", action="store_true", help="Require full stock libSystem startup and puts")
    modes.add_argument("--pthread", action="store_true", help="Create and join guest libpthread workers")
    modes.add_argument("--psynch", action="store_true", help="Exercise stock pthread_mutex, pthread_cond, pthread_rwlock and pthread_cancel")
    modes.add_argument("--dispatch-source", action="store_true", help="Exercise stock GCD DISPATCH_SOURCE_TYPE_READ and TIMER")
    modes.add_argument("--sqlite", action="store_true", help="Exercise stock libsqlite3.dylib on-disk database creation and queries")
    modes.add_argument("--spawn", type=Path, metavar="SYSROOT", help="Exercise stock posix_spawn and Foundation NSTask child processes")
    modes.add_argument("--jsc", action="store_true", help="Evaluate JavaScript through stock JavaScriptCore.framework")
    modes.add_argument("--jsc-jit", action="store_true", help="Compile and run JS (Baseline+DFG) and WebAssembly through stock JavaScriptCore ARM64 JIT")
    modes.add_argument("--map-jit", action="store_true", help="Emit, execute and rewrite ARM64 machine code in MAP_JIT memory")
    modes.add_argument("--dlopen", action="store_true", help="Load, call and unload an on-disk compiled ARM64 dylib via stock dyld dlopen")
    modes.add_argument("--cpp-eh", action="store_true", help="Throw and catch C++ exceptions across arm64 and arm64e libunwind")
    modes.add_argument("--coretext", action="store_true", help="Shape and rasterize text through stock CoreText + CoreGraphics")
    modes.add_argument("--frameworks", type=Path, metavar="SYSROOT", help="Exercise CommonCrypto, zlib, LZFSE, libxml2, Accelerate, Swift, CFRunLoop, ImageIO, QuartzCore and AppKit")
    modes.add_argument("--nswindow", type=Path, metavar="SYSROOT", help="Create stock AppKit NSWindow + controls and present framebuffer over Mach bootstrap IPC")
    modes.add_argument("--unmodified-appkit", type=Path, metavar="SYSROOT", help="Launch unmodified stock AppKit [NSApp run] via SkyLight WindowServer + CARenderServer with live click & PNG")
    modes.add_argument("--multiwindow-appkit", type=Path, metavar="SYSROOT", help="Launch unmodified multi-window AppKit with 2 NSWindows, NSMenu Cmd+key shortcuts, and NSTimer inside [NSApp run]")
    modes.add_argument("--appkit-controls", type=Path, metavar="SYSROOT", help="Exercise unmodified AppKit NSSlider drag, NSButton checkbox, NSScrollView+NSTextView, NSTableView, and live NSWindow resize")
    modes.add_argument("--appkit-metal", type=Path, metavar="SYSROOT", help="Render 3D Metal GPU triangle to IOSurface and composite zero-copy inside unmodified AppKit NSWindow")
    modes.add_argument("--webkit", type=Path, metavar="SYSROOT", help="Launch unmodified stock macOS 27 WebKit WebView inside AppKit NSWindow with loopback HTTP, HTML5/CSS3/SVG/Canvas2D, live DOM click, XHR and ICU Intl")
    modes.add_argument("--pdfkit", type=Path, metavar="SYSROOT", help="Generate a 2-page PDF via CGPDFContext+CoreText, verify PDFDocument text extraction/search, and render via stock PDFView IOSurface tiles in AppKit NSWindow")
    modes.add_argument("--signals", action="store_true", help="Exercise stock sigaction, __sigtramp, sigreturn and pthread_kill")
    modes.add_argument("--fault-recovery", action="store_true", help="Exercise synchronous SIGSEGV/SIGTRAP hardware fault recovery via stock __sigtramp")
    modes.add_argument("--mach-exc", action="store_true", help="Exercise stock Mach EXC_BAD_ACCESS exception port delivery and ARM_THREAD_STATE64 recovery")
    modes.add_argument("--iokit-skylight", action="store_true", help="Exercise stock SkyLight SLSNewConnection, IOKit IOSurface, CoreGraphics and Metal discovery")
    modes.add_argument("--metal", action="store_true", help="Run unmodified Metal.framework MTLCreateSystemDefaultDevice compute+render+IOSurface GPU pipeline")
    modes.add_argument("--metal-compute", action="store_true", help="Run unmodified Metal.framework structured MSL compute shaders (2D GEMM, 2D texture read/write filter, integer/bitwise/loops)")
    modes.add_argument("--metal-shaders", action="store_true", help="Run unmodified Metal.framework custom MSL vertex + procedural SDF and textured color-grading fragment shaders")
    modes.add_argument("--fork-exec", type=Path, metavar="SYSROOT", help="Exercise stock fork() COW isolation, pipes, waitpid and execve(/usr/bin/sort)")
    modes.add_argument("--io-sockets", action="store_true", help="Exercise stock pipe, poll, select, kqueue and AF_UNIX/AF_INET/AF_INET6 sockets")
    modes.add_argument("--fs-b7", action="store_true", help="Exercise stock renameatx_np SWAP/EXCL, exchangedata, chown, chflags, setattrlist/fsetattrlist and fsgetpath")
    modes.add_argument("--pty", action="store_true", help="Exercise stock posix_openpt, grantpt, unlockpt, ptsname, ttyname, termios, winsize, setsid/TIOCSCTTY, /dev/tty and /dev/null|zero|urandom")
    modes.add_argument("--audio-security", action="store_true", help="Exercise stock Security ECDSA P-256, CoreImage CIFilter/CIContext, AudioToolboxCore AudioConverter and HostAudioSession WAV output")
    modes.add_argument("--coreaudio", action="store_true", help="Exercise unmodified stock CoreAudio.framework HAL daemon (com.apple.audio.audiohald), default output device discovery, real-time HALB_IOThread AudioDeviceIOProc sine playback and WAV capture")
    modes.add_argument("--audioqueue", action="store_true", help="Exercise stock AudioToolbox.framework AudioFile WAV round-trip, AudioConverter LPCM conversion, and AudioQueue real-time playback through AQMixEngine/AQMEIO_HAL/audiohald to HostAudioSession WAV")
    modes.add_argument("--coremidi", action="store_true", help="Exercise POSIX shm_open/shm_unlink and unmodified stock CoreMIDI.framework (com.apple.midiserver MIG + com.apple.midiserver.io shared-memory ring buffer) with built-in loopback, virtual sources/destinations, properties, MIDI 1.0, and MIDI 2.0 UMP")
    modes.add_argument("--notify-sysconfig", action="store_true", help="Exercise unmodified stock libsystem_notify (notifyd + apple.shm.notification_center), CFNotificationCenterGetDarwinNotifyCenter, and SystemConfiguration.framework (configd SCDynamicStore + live watched-key dispatch callbacks + SCNetworkReachability)")
    modes.add_argument("--fsevents-diskarb", action="store_true", help="Exercise unmodified stock CoreServices/FSEvents (live filesystem change stream, exclusions, history replay, FlushSync) and DiskArbitration.framework (DASession, DADiskCopyDescription, DACopyAllDiskDescriptions, live DARegisterDiskAppearedCallback)")
    modes.add_argument("--powerd-distnoted", action="store_true", help="Exercise unmodified stock IOKit PowerManagement (powerd IOPMAssertion, IOPSCopyPowerSourcesInfo, IOPMConnection, NSProcessInfo activity) and CoreFoundation distributed notifications (distnoted XPC)")
    modes.add_argument("--cfprefs-userinfo", action="store_true", help="Exercise unmodified stock libsystem_info (getpwuid/getpwnam/getgrgid/getgrnam), Foundation (NSUserName/NSHomeDirectory/NSUserDefaults), and CoreFoundation CFPreferences via cfprefsd XPC + POSIX shm generation counters")
    modes.add_argument("--opendirectory-logd", action="store_true", help="Exercise unmodified stock libsystem_info opendirectoryd membership/libinfo RPCs (mbr_*, getpwuuid, getgruuid, getgrouplist, getpwent/getgrent, getservbyname/port) and libsystem_trace/libdispatch Unified Logging firehose + logd.events")
    modes.add_argument("--xpc-nsxpc", action="store_true", help="Exercise unmodified stock bootstrap_register2/bootstrap_check_in/bootstrap_look_up, libxpc named Mach service listener/client, and Foundation NSXPCListener/NSXPCConnection/NSXPCInterface remote ObjC proxy RPC")
    modes.add_argument("--multiprocess-ipc", action="store_true", help="Exercise unmodified stock Foundation NSTask/NSPipe child process sharing PosixShmRegistry (shm_open MAP_SHARED), CFPreferences/cfprefsd, notifyd state+posts, Keychain SecItemAdd/CopyMatching, opendirectoryd, and logd across processes")
    modes.add_argument("--fs-xattr-clone-lock", action="store_true", help="Exercise unmodified stock Darwin extended attributes (*xattr), APFS clonefile/clonefileat/fclonefileat, copyfile(3), Foundation NSFileManager copyItemAtURL, cross-fd/cross-process POSIX+OFD+flock advisory file locking, and shared multi-process Pasteboard")
    modes.add_argument("--kqueue-dispatch-ipc", action="store_true", help="Exercise unmodified stock BSD kqueue EVFILT_VNODE/EVFILT_PROC, libdispatch DISPATCH_SOURCE_TYPE_VNODE/PROC, POSIX waitid(WNOWAIT)+waitpid, and cross-process AF_UNIX SCM_RIGHTS FD passing")
    modes.add_argument("--mach-vm", action="store_true", help="Exercise unmodified stock libsystem_kernel mach_vm_{region,region_recurse,read,read_overwrite,write,copy,inherit,behavior_set,msync,page_range_query} MIG RPCs")
    modes.add_argument("--fifo-sendfile-itimer", action="store_true", help="Exercise unmodified stock mkfifo named pipes across processes, Darwin sendfile(2) with sf_hdtr headers/trailers, and POSIX setitimer/getitimer SIGALRM delivery")
    modes.add_argument("--mach-thread", action="store_true", help="Exercise unmodified stock task_threads, thread_suspend/resume, thread_info, and thread_get_state/thread_set_state GPR+NEON injection on a live pthread")
    modes.add_argument("--posix-sem-proc-info", action="store_true", help="Exercise unmodified stock cross-process & multi-threaded POSIX named semaphores (sem_open/wait/trywait/post/close/unlink) and expanded libproc proc_listpids/proc_pidinfo/proc_pidfdinfo")
    modes.add_argument("--sysv-ipc", action="store_true", help="Exercise unmodified stock cross-process & multi-threaded System V IPC (ftok, shmget/shmat/shmdt/shmctl, semget/semop/semctl, msgget/msgsnd/msgrcv/msgctl)")
    modes.add_argument("--fileport-misc", action="store_true", help="Exercise unmodified stock Darwin Mach fileports (fileport_makeport/makefd + mach_msg transfer + xpc_dictionary_set_fd/dup_fd), pthread_setname_np/getname_np + THREAD_EXTENDED_INFO, mlock/munlock, fcntl F_PREALLOCATE/F_SETSIZE/F_GETPATH_NOFIRMLINK, getrusage, and get/setpriority")
    modes.add_argument("--mach-host-task-stats", action="store_true", help="Exercise unmodified stock host_statistics, host_statistics64, host_processor_info, host_get_boot_info, expanded task_info, and task_get/set_special_port MIG RPCs")
    modes.add_argument("--socket-peercred-timeo", action="store_true", help="Exercise unmodified stock AF_UNIX SOL_LOCAL peer credentials (getpeereid/LOCAL_PEERPID/LOCAL_PEERTOKEN) across processes, cooperative SO_RCVTIMEO timeout, extended IP/TCP sockopts, and multi-interface getifaddrs/if_nametoindex (lo0 + en0)")
    modes.add_argument("--arm64e-proc-ioctl", action="store_true", help="Exercise unmodified stock ARM64e CLI execution (/usr/bin/true, /usr/bin/uname, /usr/bin/id via posix_spawn), expanded libproc (PROC_PIDT_SHORTBSDINFO/REGIONINFO/ARCHINFO, proc_pid_rusage V4/V6), and BSD SIOCGIF*/FIONREAD ioctls")
    modes.add_argument("--mach-vm-shmem-remap", action="store_true", help="Exercise unmodified stock libxpc xpc_shmem_create/xpc_shmem_map live shared memory, mach_make_memory_entry_64 promotion/sub-entries, mach_vm_map VM_PROT_IS_MASK + copy=1, mach_vm_remap mirrored ring buffers, and mach_vm_purgable_control")
    modes.add_argument("--posix-spawn-nstask", action="store_true", help="Exercise unmodified stock posix_spawn attributes (SETPGROUP/SETSID/SETSIGMASK/SETSIGDEF/CLOEXEC_DEFAULT), PSFA_FILEPORT_DUP2/CHDIR, and Foundation NSTask + NSPipe spawning stock /usr/bin/uname & /usr/bin/id")
    modes.add_argument("--vfs-creds-kdebug", action="store_true", help="Exercise unmodified stock utimensat/futimens, getattrlistat/setattrlistat, openbyid_np, getlogin_r, setuid/setgid/setreuid/setregid, sync, minherit, and kdebug_trace/kdebug_trace_string")
    modes.add_argument("--coreimage-crypto-audio", action="store_true", help="Exercise unmodified stock CoreImage (CIContext/CIImage/CIFilter CIColorInvert), libcompression (LZFSE/LZ4/ZLIB/LZMA), libz, CommonCrypto (SHA-256/HMAC/PBKDF2/AES-256-CBC), libxml2, and AudioToolboxCore ExtAudioFile WAV roundtrip")
    modes.add_argument("--procargs-cpu-fdinfo", action="store_true", help="Exercise unmodified stock KERN_PROCARGS2, Apple Silicon hw.optional.arm.FEAT_* + cache/machdep sysctls, and libproc proc_pidfdinfo (VNODE/PIPE/KQUEUE) + PROC_PIDLISTFILEPORTS")
    modes.add_argument("--jobcontrol-frameworks", action="store_true", help="Exercise unmodified stock writev SIGPIPE/F_SETNOSIGPIPE, PTY tcgetpgrp/tcsetpgrp/tcgetsid, posix_spawn SETPGROUP + waitid(P_PGID)/wait4(-pgid)/kill(-pgid), Foundation NSJSONSerialization/NSRegularExpression/NSKeyedArchiver, UniformTypeIdentifiers UTType, NaturalLanguage NLTagger, and AudioToolboxCore")
    modes.add_argument("--mach-notify-vm-iconv", action="store_true", help="Exercise live MACH_NOTIFY_DEAD_NAME & MACH_NOTIFY_SEND_POSSIBLE, mach_vm_remap_new/page_query/page_info/machine_attribute, fcntl F_PUNCHHOLE/F_LOG2PHYS_EXT/F_RDAHEAD/F_TRIM_ACTIVE_FILE/F_SPECULATIVE_READ, and stock libicucore + libexpat + libxslt")
    modes.add_argument("--sendmsgx-portinfo-pcap", action="store_true", help="Exercise Darwin sendmsg_x/recvmsg_x batch socket I/O, Mach port introspection & guard MIGs, and stock libpcap + liblzma + Security ECDSA + CoreGraphics PDF")
    modes.add_argument("--modern-bsd-applearchive", action="store_true", help="Exercise O_SYMLINK+freadlink, mkfifoat, fsgetpath_ext, thread_selfusage/selfcounts, memorystatus, os_fault_with_payload, task_inspect/read_for_pid, and stock libAppleArchive")
    modes.add_argument("--aio-chdir-tidy-ffi", action="store_true", help="Exercise POSIX AIO (aio_read/write/fsync/error/return/suspend/cancel, lio_listio, EVFILT_AIO, SIGEV_SIGNAL), per-thread CWD (pthread_chdir_np/pthread_fchdir_np), and stock libtidy + libffi")
    modes.add_argument("--eventlink-persona-colorsync", action="store_true", help="Exercise Mach eventlinks (MIGs 716200-716203 + syscalls #496-#498), BSD personas (#494), coalitions (#458/#459/#532/#556/#557), and stock libbsm + libutil + libpcre2 + ColorSync")
    modes.add_argument("--iopolicy-cancel-vdsp", action="store_true", help="Exercise iopolicysys (#322), open_dprotected_np (#216/#218), mknod/mknodat (#14/#554), proc_rlimit_control (#446), pthread_cancel (#332/#333), and stock libedit + libsasl2 + libresolv + Accelerate libvDSP")
    modes.add_argument("--policy-fsctl-network-tk", action="store_true", help="Exercise memorystatus_control (#440), process_policy (#323), fsctl/ffsctl (#242/#245), vm_pressure_monitor (#296), proc_uuid_policy (#452), vfs_purge (#455), and stock Network + CryptoTokenKit + Accelerate libvMisc")
    modes.add_argument("--accessx-contacts-blas", action="store_true", help="Exercise access_extended (#284), proc_info_extended_id (#545), pid_suspend/resume/hibernate/shutdown_sockets (#433-#436), mach_bridge_remote_time (#531), Mach traps -58/-63/-72/-96, and stock Contacts + CoreSpotlight + BLAS + LAPACK")
    modes.add_argument("--ledger-ntp-gameplay-quartz", action="store_true", help="Exercise ledger (#373), ntp_gettime/ntp_adjtime (#528/#527), necp_match_policy (#460), and stock GameplayKit + QuartzCore")
    modes.add_argument("--mach-migs-cfnet-eventkit-modelio", action="store_true", help="Exercise clock_get_attributes (1001), task_info flavors 1/16/21/28, task_policy_get/set (3420/3421), task_suspend/resume (3407/3408), thread_abort*/special_port (3607-3611), and stock CFNetwork + EventKit + ModelIO")
    modes.add_argument("--ptrace-sfi-mapkit-scenekit-pdf-xslt", action="store_true", help="Exercise ptrace (#26), setprivexec (#152), audit_session_join/port (#429/#432), sfi_ctl/sfi_pidctl (#456/#457), net_qos_guideline (#525), kas_info/usrctl/system_override/objc_bp_assist_cfg_np, and stock MapKit + SceneKit + PDFKit + libxslt")
    modes.add_argument("--mac-necp-sprite-cloud-un-expat", action="store_true", help="Exercise MAC framework (#382-#390), kdebug_typefilter (#177), mremap_encrypted (#489), netagent_trigger (#490), necp_session_open/action (#522/#523), and stock SpriteKit + CloudKit + UserNotifications + NetworkExtension + libexpat")
    modes.add_argument("--mach-traps-archive-bz2-lzma-vision", action="store_true", help="Exercise 100%% XNU Mach trap completion (-13, -48..-53, -88), Skywalk/delete syscalls, and stock libbz2 + liblzma + libarchive + libncurses + libcups + CoreBluetooth + AuthenticationServices + Vision")
    modes.add_argument("--sysv-compression-la-photos-storekit", action="store_true", help="Exercise 100%% XNU BSD syscall table completion (legacy stat/statfs/getdirentries, semsys/msgsys/shmsys), and stock libcompression (LZFSE/LZ4) + libexslt + LocalAuthentication + Photos + StoreKit + LinkPresentation + GameController")
    modes.add_argument("--vm-migs-fcntl-nghttp2-haptics-speech", action="store_true", help="Exercise mach_vm MIGs 4800/4801/4802/4805, extended fcntl commands, and stock libapple_nghttp2 + FileProvider + CoreHaptics + QuickLookThumbnailing + SoundAnalysis + Speech")
    modes.add_argument("--host-migs-callkit-metrickit-pam-menu", action="store_true", help="Exercise host MIGs (201/217/226/229/230), host_info flavors 3/7/8/11, mach_port_assert_attributes (3242), ioctl extensions, and stock CallKit + MediaPlayer + MetricKit + Automator + libpam + libmenu")
    modes.add_argument("--sysctl-ext-form-exchandler-devicecheck", action="store_true", help="Exercise 55+ extended sysctl MIBs (proc_translated, clockrate, loadavg, swapusage, perflevel0, user.cs_path, FEAT_*), confstr/getloadavg, and stock libform + ExceptionHandling + OpenDirectory + ServiceManagement + DeviceCheck")
    modes.add_argument("--procinfo-kerberos-gss-ldap-bt-wlan", action="store_true", help="Exercise 12 new proc_pidinfo flavors (thread/regionpath/workqueue/uniqid/coalition/platform/ipctable), and stock Kerberos + GSS + LDAP + IOBluetooth + CoreWLAN")
    modes.add_argument("--sockopts-coremedia-collab-sb-zlib", action="store_true", help="Exercise 25+ Darwin SOL_SOCKET/TCP/IP/IPV6 socket options (incl. TCP_CONNECTION_INFO, SO_NET_SERVICE_TYPE, TCP_NOTSENT_LOWAT), and stock libz + libcharset + libenergytrace + CoreMedia + ScriptingBridge + Collaboration + PreferencePanes")
    modes.add_argument("--kqueue-vm-fs-cv-imageio-ls-mecab", action="store_true", help="Exercise kqueue EVFILT_FS/VM/MEMORYSTATUS/EXCEPT, Unix socket options & LOCAL_PEERTOKEN, and stock CoreVideo + ImageIO + LaunchServices + libmecab + libxar")
    modes.add_argument("--fdsocket-vimage-ate-shazam", action="store_true", help="Exercise PROC_PIDFDSOCKETINFO (792B), thread_info sched flavors 10/11/12, libdispatch DISPATCH_SOURCE_TYPE_MEMORYPRESSURE, and stock Accelerate/vImage + libate + ShazamKit")
    modes.add_argument("--commpage-neon-vimage-shazam-oslog", action="store_true", help="Verify ARM64 commpage CPU capabilities, Accelerate/vImage NEON fast path without heap corruption, and stock ShazamKit + OSLog")
    modes.add_argument("--task-migs-linalg-quad-multipeer-pencil", action="store_true", help="Exercise 16 Mach task/thread MIGs (identity tokens, suspend2/resume2, inspect, exc_guard, footprint limit, purgable_info, vouchers) and stock libLinearAlgebra + libQuadrature + MultipeerConnectivity + PencilKit + Symbols")
    modes.add_argument("--arm-extensions", action="store_true", help="Check ARM64 commpage and sysctl features with real instructions and stock framework configurations")
    modes.add_argument("--registered-ports", action="store_true", help="Exercise stock Mach port registration, allocation and kernel object queries")
    modes.add_argument("--port-namespace", action="store_true", help="Check stock Mach IPC space snapshots, set membership, receive status and strict guards")
    modes.add_argument("--ml-frameworks", type=Path, metavar="SYSROOT", help="Exercise stock Accelerate (BLAS/LAPACK/vImage/BNNS), on-disk SQLite WAL CoreData, CoreML MLMultiArray, and SceneKit")
    modes.add_argument("--avfoundation-media", type=Path, metavar="SYSROOT", help="Exercise stock ImageIO (PNG+JPEG), CoreVideo, CoreMedia, VideoToolbox (VTPixelTransfer + JPEG encode/decode), AVFAudio AVAudioFile, and AVFoundation AVAssetWriter/AVAssetReader QuickTime .mov round-trip")
    modes.add_argument("--http-net", action="store_true", help="Exercise stock libcurl HTTP/1.1 GET+POST over multi-threaded loopback TCP plus libarchive ustar + libbz2")
    modes.add_argument("--system-stack", action="store_true", help="Exercise stock libcompression (LZ4/LZFSE/ZLIB), CommonCrypto (SHA-256/HMAC/PBKDF2/AES-256-CBC), libxml2 XPath, Foundation ICU regex/NSKeyedArchiver, and Network.framework nw_listener+nw_connection")
    modes.add_argument("--tls-https", action="store_true", help="Exercise stock Security.framework SecTrust/trustd X.509 validation, Network.framework TLS 1.3, NSURLSession HTTPS and libcurl HTTPS")
    modes.add_argument("--dns", action="store_true", help="Exercise stock getaddrinfo, getnameinfo, DNSServiceGetAddrInfo/QueryRecord (/var/run/mDNSResponder), Network.framework & NSURLSession hostname resolution (com.apple.dnssd.service), and libcurl hostname HTTPS")
    modes.add_argument("--objc", action="store_true", help="Allocate and message an NSObject through libobjc")
    modes.add_argument("--foundation", action="store_true", help="Read and decode a JSON file through stock Foundation")
    modes.add_argument("--graphics", choices=("coregraphics", "appkit", "dispatch", "png"), help="Render an offscreen bitmap")
    modes.add_argument("--view", type=Path, metavar="SYSROOT", help="Display an NSView with stock appearance resources")
    parser.add_argument("--save-png", type=Path, help="Save the verified guest PNG to a new file")
    modes.add_argument("--utilities", type=Path, metavar="SYSROOT", help="Run stock true, id, uname and available text and path utilities")
    modes.add_argument("--files", type=Path, metavar="SYSROOT", help="Check stock ls, plutil and sw_vers")
    parser.add_argument("--dylinker", type=Path, help="Use a stock /usr/lib/dyld for guest startup")
    parser.add_argument("--icu-resources", type=Path, metavar="DIR",
                        help="Local directory containing ICU timezone .res files for --jsc-jit")
    parser.add_argument("--runner-timeout", type=int, metavar="SECONDS",
                        help="Wall limit per invocation (default: 120 for utilities/files, 180 for compiled probes)")
    args = parser.parse_args(argv)
    if args.check_links:
        if not (args.clang and args.linker) or any((args.runner, args.cache, args.dylinker, args.save_png, args.icu_resources)):
            parser.error("--check-links takes --clang and --linker without runtime inputs")
        for probe in LINK_PROBES:
            command = ["--clang", str(args.clang), "--linker", str(args.linker), "--" + probe]
            if probe in ("appkit-metal", "fork-exec", "spawn", "unmodified-appkit"):
                command.append(".")  # required positional sysroot is never accessed in this mode
            main(command, link_only=True)
        print(f"Linked {len(LINK_PROBES)} ARM64 probes, the POSIX semaphore helper and the Metal driver without Apple binaries")
        return
    if not link_only and not (args.runner and args.cache):
        parser.error("translated execution requires --runner and --cache")
    if args.runner_timeout is None:
        args.runner_timeout = 120 if args.utilities or args.files else 180
    if args.runner_timeout <= 0:
        parser.error("--runner-timeout must be positive")
    if args.icu_resources and not args.jsc_jit:
        parser.error("--icu-resources requires --jsc-jit")
    if args.save_png and args.graphics != "png" and not args.appkit_metal and not args.unmodified_appkit and not args.multiwindow_appkit and not args.appkit_controls and not args.webkit and not args.pdfkit:
        parser.error("--save-png requires --graphics png, --unmodified-appkit, --multiwindow-appkit, --appkit-controls, --appkit-metal, --webkit, or --pdfkit")
    if args.view:
        if args.dylinker:
            parser.error("--view uses the dylinker from its sysroot")
        args.graphics = "view"
        args.dylinker = args.view / "usr/lib/dyld"
    if args.spawn:
        if args.dylinker:
            parser.error("--spawn uses the dylinker from its sysroot")
        args.dylinker = args.spawn / "usr/lib/dyld"
    if args.fork_exec:
        if args.dylinker:
            parser.error("--fork-exec uses the dylinker from its sysroot")
        args.dylinker = args.fork_exec / "usr/lib/dyld"
    if args.frameworks:
        if args.dylinker:
            parser.error("--frameworks uses the dylinker from its sysroot")
        args.dylinker = args.frameworks / "usr/lib/dyld"
    if args.nswindow:
        if args.dylinker:
            parser.error("--nswindow uses the dylinker from its sysroot")
        args.dylinker = args.nswindow / "usr/lib/dyld"
    if args.unmodified_appkit:
        if args.dylinker:
            parser.error("--unmodified-appkit uses the dylinker from its sysroot")
        args.dylinker = args.unmodified_appkit / "usr/lib/dyld"
    if args.multiwindow_appkit:
        if args.dylinker:
            parser.error("--multiwindow-appkit uses the dylinker from its sysroot")
        args.dylinker = args.multiwindow_appkit / "usr/lib/dyld"
    if args.appkit_controls:
        if args.dylinker:
            parser.error("--appkit-controls uses the dylinker from its sysroot")
        args.dylinker = args.appkit_controls / "usr/lib/dyld"
    if args.appkit_metal:
        if args.dylinker:
            parser.error("--appkit-metal uses the dylinker from its sysroot")
        args.dylinker = args.appkit_metal / "usr/lib/dyld"
    if args.webkit:
        if args.dylinker:
            parser.error("--webkit uses the dylinker from its sysroot")
        args.dylinker = args.webkit / "usr/lib/dyld"
    if args.pdfkit:
        if args.dylinker:
            parser.error("--pdfkit uses the dylinker from its sysroot")
        args.dylinker = args.pdfkit / "usr/lib/dyld"
    if args.ml_frameworks:
        if args.dylinker:
            parser.error("--ml-frameworks uses the dylinker from its sysroot")
        args.dylinker = args.ml_frameworks / "usr/lib/dyld"
    if args.avfoundation_media:
        if args.dylinker:
            parser.error("--avfoundation-media uses the dylinker from its sysroot")
        args.dylinker = args.avfoundation_media / "usr/lib/dyld"
    if not link_only and (args.graphics == "png" or args.nswindow or args.unmodified_appkit or args.multiwindow_appkit or args.appkit_controls or args.appkit_metal or args.webkit or args.pdfkit or args.metal):
        try:
            from PIL import Image
        except ImportError:
            print("The optional PNG verification requires Pillow")
            raise SystemExit(77)
    icu_res_dir = None
    if args.jsc_jit and not link_only:
        candidates = (args.icu_resources,) if args.icu_resources else (
            Path(r"C:\Windows\Globalization\ICU"), Path("/usr/share/icu/icudt78l"), Path("/mnt/c/Windows/Globalization/ICU"))
        for candidate in candidates:
            if candidate.is_dir() and any(candidate.glob("*.res")):
                icu_res_dir = candidate
                break
        if icu_res_dir is None:
            if args.icu_resources:
                parser.error("--icu-resources must name a directory containing .res files")
            print("The optional JSC JIT verification requires host ICU timezone .res files")
            raise SystemExit(77)
    coretext_font = None
    if not link_only and (args.coretext or args.nswindow or args.unmodified_appkit or args.appkit_controls or args.appkit_metal):
        for candidate in (
            Path(r"C:\Windows\Fonts\arial.ttf"),
            Path(r"C:\Windows\Fonts\segoeui.ttf"),
            Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
            Path("/usr/share/fonts/TTF/DejaVuSans.ttf"),
        ):
            if candidate.is_file():
                coretext_font = candidate
                break
        if args.coretext and coretext_font is None:
            print("The optional CoreText verification requires a host TTF font")
            raise SystemExit(77)
    requires_dyld = (
        args.arm_extensions or args.registered_ports or args.port_namespace or
        args.pthread or args.psynch or args.dispatch_source or args.sqlite or args.spawn or
        args.fork_exec or args.jsc or args.jsc_jit or args.map_jit or args.dlopen or args.cpp_eh or
        args.coretext or args.frameworks or args.nswindow or args.unmodified_appkit or args.multiwindow_appkit or args.appkit_controls or args.appkit_metal or args.webkit or args.pdfkit or
        args.signals or args.fault_recovery or args.mach_exc or args.iokit_skylight or args.metal or args.metal_compute or args.metal_shaders or
        args.io_sockets or args.fs_b7 or args.pty or args.audio_security or args.coreaudio or args.audioqueue or args.coremidi or args.notify_sysconfig or args.fsevents_diskarb or args.powerd_distnoted or args.cfprefs_userinfo or args.opendirectory_logd or args.xpc_nsxpc or args.multiprocess_ipc or args.fs_xattr_clone_lock or args.kqueue_dispatch_ipc or args.mach_vm or args.fifo_sendfile_itimer or args.mach_thread or args.posix_sem_proc_info or args.sysv_ipc or args.fileport_misc or args.mach_host_task_stats or args.socket_peercred_timeo or args.arm64e_proc_ioctl or args.mach_vm_shmem_remap or args.posix_spawn_nstask or args.vfs_creds_kdebug or args.coreimage_crypto_audio or args.procargs_cpu_fdinfo or args.jobcontrol_frameworks or args.mach_notify_vm_iconv or args.sendmsgx_portinfo_pcap or args.modern_bsd_applearchive or args.aio_chdir_tidy_ffi or args.eventlink_persona_colorsync or args.iopolicy_cancel_vdsp or args.policy_fsctl_network_tk or args.accessx_contacts_blas or args.ledger_ntp_gameplay_quartz or args.mach_migs_cfnet_eventkit_modelio or args.ptrace_sfi_mapkit_scenekit_pdf_xslt or args.mac_necp_sprite_cloud_un_expat or args.mach_traps_archive_bz2_lzma_vision or args.sysv_compression_la_photos_storekit or args.vm_migs_fcntl_nghttp2_haptics_speech or args.host_migs_callkit_metrickit_pam_menu or args.sysctl_ext_form_exchandler_devicecheck or args.procinfo_kerberos_gss_ldap_bt_wlan or args.sockopts_coremedia_collab_sb_zlib or args.kqueue_vm_fs_cv_imageio_ls_mecab or args.fdsocket_vimage_ate_shazam or args.commpage_neon_vimage_shazam_oslog or args.task_migs_linalg_quad_multipeer_pencil or args.ml_frameworks or args.avfoundation_media or args.http_net or args.system_stack or args.tls_https or args.dns or args.objc or args.foundation or args.graphics
    )
    kernel_probe = not (args.libsystem or requires_dyld)
    if args.dylinker and kernel_probe:
        parser.error("--dylinker requires a stock runtime mode")
    if args.utilities:
        return check_utilities(args.runner, args.cache, args.utilities, args.runner_timeout)
    if args.files:
        return check_files(args.runner, args.cache, args.files, args.runner_timeout)
    if not link_only and not (args.inspector and args.clang and args.linker):
        parser.error("compiled probes require --inspector, --clang and --linker")
    if not link_only and requires_dyld and not args.dylinker:
        parser.error("selected stock runtime mode requires --dylinker")

    version = "27.0" if (requires_dyld and not args.objc) else "13.0"
    if kernel_probe:
        install_name = inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_getpid"
        source = KERNEL_PROBE
        expected_stdout = b"stock cache closure\n"
    elif args.pthread:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_pthread.dylib"
        symbol = "_pthread_create"
        expected_stdout = b"stock pthread\n"
    elif args.psynch:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_pthread.dylib"
        symbol = "_pthread_cond_timedwait"
        expected_stdout = b"stock psynch\n"
    elif args.dispatch_source:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libdispatch.dylib"
        symbol = "_dispatch_source_create"
        expected_stdout = b"stock dispatch source\n"
    elif args.sqlite:
        install_name = inspect_name = "/usr/lib/libsqlite3.dylib"
        symbol = "_sqlite3_open"
        expected_stdout = b"stock sqlite3\n"
    elif args.spawn:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_posix_spawn"
        expected_stdout = b"stock spawn nstask\n"
    elif args.jsc:
        install_name = inspect_name = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore"
        symbol = "_JSGlobalContextCreate"
        expected_stdout = b"stock JavaScriptCore\n"
    elif args.jsc_jit:
        install_name = inspect_name = "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore"
        symbol = "_JSGlobalContextCreate"
        expected_stdout = b"stock JavaScriptCore ARM64 JIT + Wasm\n"
    elif args.map_jit:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_pthread.dylib"
        symbol = "_pthread_jit_write_protect_np"
        expected_stdout = b"stock MAP_JIT codegen\n"
    elif args.dlopen:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libdyld.dylib"
        symbol = "_dlopen"
        expected_stdout = b"stock dyld dlopen\n"
    elif args.nswindow:
        install_name = inspect_name = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
        symbol = "_OBJC_CLASS_$_NSWindow"
        expected_stdout = b"stock NSWindow Mach display\n"
    elif args.unmodified_appkit:
        install_name = inspect_name = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
        symbol = "_OBJC_CLASS_$_NSApplication"
        expected_stdout = b"unmodified appkit ok\n"
    elif args.multiwindow_appkit:
        install_name = inspect_name = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
        symbol = "_OBJC_CLASS_$_NSMenu"
        expected_stdout = b"stock multiwindow appkit\n"
    elif args.appkit_controls:
        install_name = inspect_name = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
        symbol = "_OBJC_CLASS_$_NSSlider"
        expected_stdout = b"stock appkit controls\n"
    elif args.appkit_metal:
        install_name = inspect_name = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
        symbol = "_OBJC_CLASS_$_NSApplication"
        expected_stdout = b"stock appkit metal ok\n"
    elif args.webkit:
        install_name = inspect_name = "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebKitLegacy.framework/Versions/A/WebKitLegacy"
        symbol = "_OBJC_CLASS_$_WebView"
        expected_stdout = b"stock webkit ok\n"
    elif args.pdfkit:
        install_name = inspect_name = "/System/Library/Frameworks/PDFKit.framework/Versions/A/PDFKit"
        symbol = "_OBJC_CLASS_$_PDFView"
        expected_stdout = b"stock pdfkit ok\n"
    elif args.coreaudio:
        install_name = inspect_name = "/System/Library/Frameworks/CoreAudio.framework/Versions/A/CoreAudio"
        symbol = "_AudioDeviceCreateIOProcID"
        expected_stdout = b"stock coreaudio ok\n"
    elif args.audioqueue:
        install_name = inspect_name = "/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox"
        symbol = "_AudioQueueStart"
        expected_stdout = b"stock audioqueue ok\n"
    elif args.coremidi:
        install_name = inspect_name = "/System/Library/Frameworks/CoreMIDI.framework/Versions/A/CoreMIDI"
        symbol = "_MIDIClientCreate"
        expected_stdout = b"stock coremidi ok\n"
    elif args.notify_sysconfig:
        install_name = inspect_name = "/System/Library/Frameworks/SystemConfiguration.framework/Versions/A/SystemConfiguration"
        symbol = "_SCDynamicStoreCreate"
        expected_stdout = b"stock notify sysconfig ok\n"
    elif args.fsevents_diskarb:
        install_name = inspect_name = "/System/Library/Frameworks/DiskArbitration.framework/Versions/A/DiskArbitration"
        symbol = "_DASessionCreate"
        expected_stdout = b"stock fsevents diskarb ok\n"
    elif args.powerd_distnoted:
        install_name = inspect_name = "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
        symbol = "_IOPMAssertionCreateWithName"
        expected_stdout = b"stock powerd distnoted ok\n"
    elif args.cfprefs_userinfo:
        install_name = inspect_name = "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
        symbol = "_CFPreferencesCopyValue"
        expected_stdout = b"stock cfprefs userinfo ok\n"
    elif args.opendirectory_logd:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_info.dylib"
        symbol = "_mbr_uid_to_uuid"
        expected_stdout = b"stock opendirectory logd ok\n"
    elif args.xpc_nsxpc:
        install_name = inspect_name = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
        symbol = "_OBJC_CLASS_$_NSXPCListener"
        expected_stdout = b"stock xpc nsxpc ok\n"
    elif args.multiprocess_ipc:
        install_name = inspect_name = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
        symbol = "_OBJC_CLASS_$_NSTask"
        expected_stdout = b"stock multiprocess ipc ok\n"
    elif args.fs_xattr_clone_lock:
        install_name = inspect_name = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
        symbol = "_OBJC_CLASS_$_NSFileManager"
        expected_stdout = b"stock fs xattr clone lock ok\n"
    elif args.kqueue_dispatch_ipc:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libdispatch.dylib"
        symbol = "_dispatch_source_create"
        expected_stdout = b"stock kqueue dispatch ipc ok\n"
    elif args.mach_vm:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_mach_vm_region"
        expected_stdout = b"stock mach vm ok\n"
    elif args.fifo_sendfile_itimer:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_sendfile"
        expected_stdout = b"stock fifo sendfile itimer ok\n"
    elif args.mach_thread:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_task_threads"
        expected_stdout = b"stock mach thread ok\n"
    elif args.posix_sem_proc_info:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_sem_open"
        expected_stdout = b"stock posix sem proc info ok\n"
    elif args.sysv_ipc:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_shmget"
        expected_stdout = b"stock sysv ipc ok\n"
    elif args.fileport_misc:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_fileport_makeport"
        expected_stdout = b"stock fileport misc ok\n"
    elif args.mach_host_task_stats:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_host_statistics64"
        expected_stdout = b"stock mach host task stats ok\n"
    elif args.socket_peercred_timeo:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_c.dylib"
        symbol = "_getpeereid"
        expected_stdout = b"stock socket peercred timeo ok\n"
    elif args.arm64e_proc_ioctl:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_proc_pid_rusage"
        expected_stdout = b"stock arm64e proc ioctl ok\n"
    elif args.mach_vm_shmem_remap:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libxpc.dylib"
        symbol = "_xpc_shmem_create"
        expected_stdout = b"stock mach vm shmem remap ok\n"
    elif args.posix_spawn_nstask:
        install_name = inspect_name = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
        symbol = "_OBJC_CLASS_$_NSTask"
        expected_stdout = b"stock posix spawn nstask ok\n"
    elif args.vfs_creds_kdebug:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_utimensat"
        expected_stdout = b"stock vfs creds kdebug ok\n"
    elif args.coreimage_crypto_audio:
        install_name = inspect_name = "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage"
        symbol = "_OBJC_CLASS_$_CIContext"
        expected_stdout = b"stock coreimage crypto audio ok\n"
    elif args.procargs_cpu_fdinfo:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_proc_pidfdinfo"
        expected_stdout = b"stock procargs cpu fdinfo ok\n"
    elif args.jobcontrol_frameworks:
        install_name = inspect_name = "/System/Library/Frameworks/UniformTypeIdentifiers.framework/Versions/A/UniformTypeIdentifiers"
        symbol = "_UTTypePNG"
        expected_stdout = b"stock jobcontrol frameworks ok\n"
    elif args.mach_notify_vm_iconv:
        install_name = inspect_name = "/usr/lib/libxslt.1.dylib"
        symbol = "_xsltApplyStylesheet"
        expected_stdout = b"stock mach notify vm iconv ok\n"
    elif args.sendmsgx_portinfo_pcap:
        install_name = inspect_name = "/usr/lib/libpcap.A.dylib"
        symbol = "_pcap_compile"
        expected_stdout = b"stock sendmsgx portinfo pcap ok\n"
    elif args.modern_bsd_applearchive:
        install_name = inspect_name = "/usr/lib/libAppleArchive.dylib"
        symbol = "_AAHeaderCreate"
        expected_stdout = b"stock modern bsd applearchive ok\n"
    elif args.aio_chdir_tidy_ffi:
        install_name = inspect_name = "/usr/lib/libtidy.A.dylib"
        symbol = "_tidyCreate"
        expected_stdout = b"stock aio chdir tidy ffi ok\n"
    elif args.eventlink_persona_colorsync:
        install_name = inspect_name = "/System/Library/Frameworks/ColorSync.framework/Versions/A/ColorSync"
        symbol = "_ColorSyncProfileCreateWithName"
        expected_stdout = b"stock eventlink persona colorsync ok\n"
    elif args.iopolicy_cancel_vdsp:
        install_name = inspect_name = "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libvDSP.dylib"
        symbol = "_vDSP_dotpr"
        expected_stdout = b"stock iopolicy cancel vdsp ok\n"
    elif args.policy_fsctl_network_tk:
        install_name = inspect_name = "/System/Library/Frameworks/CryptoTokenKit.framework/Versions/A/CryptoTokenKit"
        symbol = "_OBJC_CLASS_$_TKBERTLVRecord"
        expected_stdout = b"stock policy fsctl network tk ok\n"
    elif args.accessx_contacts_blas:
        install_name = inspect_name = "/System/Library/Frameworks/Contacts.framework/Versions/A/Contacts"
        symbol = "_OBJC_CLASS_$_CNMutableContact"
        expected_stdout = b"stock accessx contacts blas ok\n"
    elif args.ledger_ntp_gameplay_quartz:
        install_name = inspect_name = "/System/Library/Frameworks/GameplayKit.framework/Versions/A/GameplayKit"
        symbol = "_OBJC_CLASS_$_GKARC4RandomSource"
        expected_stdout = b"stock ledger ntp gameplay quartz ok\n"
    elif args.mach_migs_cfnet_eventkit_modelio:
        install_name = inspect_name = "/System/Library/Frameworks/ModelIO.framework/Versions/A/ModelIO"
        symbol = "_OBJC_CLASS_$_MDLMesh"
        expected_stdout = b"stock mach migs cfnet eventkit modelio ok\n"
    elif args.ptrace_sfi_mapkit_scenekit_pdf_xslt:
        install_name = inspect_name = "/System/Library/Frameworks/PDFKit.framework/Versions/A/PDFKit"
        symbol = "_OBJC_CLASS_$_PDFDocument"
        expected_stdout = b"stock ptrace sfi mapkit scenekit pdf xslt ok\n"
    elif args.mac_necp_sprite_cloud_un_expat:
        install_name = inspect_name = "/System/Library/Frameworks/CloudKit.framework/Versions/A/CloudKit"
        symbol = "_OBJC_CLASS_$_CKRecord"
        expected_stdout = b"stock mac necp sprite cloud un expat ok\n"
    elif args.mach_traps_archive_bz2_lzma_vision:
        install_name = inspect_name = "/System/Library/Frameworks/Vision.framework/Versions/A/Vision"
        symbol = "_OBJC_CLASS_$_VNDetectRectanglesRequest"
        expected_stdout = b"stock mach traps archive bz2 lzma vision ok\n"
    elif args.sysv_compression_la_photos_storekit:
        install_name = inspect_name = "/usr/lib/libcompression.dylib"
        symbol = "_compression_encode_buffer"
        expected_stdout = b"stock sysv compression la photos storekit ok\n"
    elif args.vm_migs_fcntl_nghttp2_haptics_speech:
        install_name = inspect_name = "/usr/lib/libapple_nghttp2.dylib"
        symbol = "_nghttp2_version"
        expected_stdout = b"stock vm migs fcntl nghttp2 haptics speech ok\n"
    elif args.host_migs_callkit_metrickit_pam_menu:
        install_name = inspect_name = "/System/Library/Frameworks/CallKit.framework/Versions/A/CallKit"
        symbol = "_OBJC_CLASS_$_CXHandle"
        expected_stdout = b"stock host migs callkit metrickit pam menu ok\n"
    elif args.sysctl_ext_form_exchandler_devicecheck:
        install_name = inspect_name = "/System/Library/Frameworks/ExceptionHandling.framework/Versions/A/ExceptionHandling"
        symbol = "_OBJC_CLASS_$_NSExceptionHandler"
        expected_stdout = b"stock sysctl ext form exchandler devicecheck ok\n"
    elif args.procinfo_kerberos_gss_ldap_bt_wlan:
        install_name = inspect_name = "/System/Library/Frameworks/Kerberos.framework/Versions/A/Kerberos"
        symbol = "_krb5_init_context"
        expected_stdout = b"stock procinfo kerberos gss ldap bt wlan ok\n"
    elif args.sockopts_coremedia_collab_sb_zlib:
        install_name = inspect_name = "/System/Library/Frameworks/Collaboration.framework/Versions/A/Collaboration"
        symbol = "_OBJC_CLASS_$_CBIdentityAuthority"
        expected_stdout = b"stock sockopts coremedia collab sb zlib ok\n"
    elif args.kqueue_vm_fs_cv_imageio_ls_mecab:
        install_name = inspect_name = "/System/Library/Frameworks/CoreVideo.framework/Versions/A/CoreVideo"
        symbol = "_CVPixelBufferCreate"
        expected_stdout = b"stock kqueue vm fs cv imageio ls mecab ok\n"
    elif args.fdsocket_vimage_ate_shazam:
        install_name = inspect_name = "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/vImage"
        symbol = "_vImageBoxConvolve_Planar8"
        expected_stdout = b"stock fdsocket vimage ate pushkit mempressure ok\n"
    elif args.commpage_neon_vimage_shazam_oslog:
        install_name = inspect_name = "/System/Library/Frameworks/ShazamKit.framework/Versions/A/ShazamKit"
        symbol = "_OBJC_CLASS_$_SHMediaItem"
        expected_stdout = b"stock commpage neon vimage shazam oslog ok\n"
    elif args.arm_extensions:
        install_name = inspect_name = "/System/Library/Frameworks/ScreenCaptureKit.framework/Versions/A/ScreenCaptureKit"
        symbol = "_OBJC_CLASS_$_SCStreamConfiguration"
        expected_stdout = b"stock arm extensions screen capture virtualization motion ok\n"
    elif args.registered_ports:
        install_name = inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_mach_ports_lookup"
        expected_stdout = b"stock registered ports allocation kobject ok\n"
    elif args.port_namespace:
        install_name = inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_mach_port_space_info"
        expected_stdout = b"stock port namespace metadata ok\n"
    elif args.task_migs_linalg_quad_multipeer_pencil:
        install_name = inspect_name = "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libLinearAlgebra.dylib"
        symbol = "_la_matrix_from_double_buffer"
        expected_stdout = b"stock task migs linalg quad multipeer pencil symbols ok\n"
    elif args.ml_frameworks:
        install_name = inspect_name = "/System/Library/Frameworks/CoreML.framework/Versions/A/CoreML"
        symbol = "_OBJC_CLASS_$_MLMultiArray"
        expected_stdout = b"stock ml frameworks ok\n"
    elif args.avfoundation_media:
        install_name = inspect_name = "/System/Library/Frameworks/VideoToolbox.framework/Versions/A/VideoToolbox"
        symbol = "_VTPixelTransferSessionCreate"
        expected_stdout = b"stock avfoundation media ok\n"
    elif args.cpp_eh:
        install_name = inspect_name = "/usr/lib/libc++abi.dylib"
        symbol = "___cxa_throw"
        expected_stdout = b"stock C++ exceptions\n"
    elif args.coretext:
        install_name = inspect_name = "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText"
        symbol = "_CTLineDraw"
        expected_stdout = b"stock CoreText\n"
    elif args.frameworks:
        install_name = inspect_name = "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore"
        symbol = "_OBJC_CLASS_$_CALayer"
        expected_stdout = b"stock frameworks\n"
    elif args.signals:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_c.dylib"
        symbol = "_sigaction"
        expected_stdout = b"stock signals\n"
    elif args.fault_recovery:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_c.dylib"
        symbol = "_sigaction"
        expected_stdout = b"stock hardware fault recovery\n"
    elif args.mach_exc:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_task_set_exception_ports"
        expected_stdout = b"stock mach exception delivery\n"
    elif args.iokit_skylight:
        install_name = inspect_name = "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface"
        symbol = "_IOSurfaceCreate"
        expected_stdout = b"stock IOKit IOSurface SkyLight\n"
    elif args.metal:
        install_name = inspect_name = "/System/Library/Frameworks/Metal.framework/Versions/A/Metal"
        symbol = "_MTLCreateSystemDefaultDevice"
        expected_stdout = b"stock Metal GPU compute+render\n"
    elif args.metal_compute:
        install_name = inspect_name = "/System/Library/Frameworks/Metal.framework/Versions/A/Metal"
        symbol = "_MTLCreateSystemDefaultDevice"
        expected_stdout = b"stock metal compute ok\n"
    elif args.metal_shaders:
        install_name = inspect_name = "/System/Library/Frameworks/Metal.framework/Versions/A/Metal"
        symbol = "_MTLCreateSystemDefaultDevice"
        expected_stdout = b"stock metal shaders ok\n"
    elif args.fork_exec:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_c.dylib"
        symbol = "_fork"
        expected_stdout = b"stock fork execve\n"
    elif args.io_sockets:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_kqueue"
        expected_stdout = b"stock io sockets\n"
    elif args.fs_b7:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_kernel.dylib"
        symbol = "_renameatx_np"
        expected_stdout = b"stock b7 filesystem\n"
    elif args.pty:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_c.dylib"
        symbol = "_posix_openpt"
        expected_stdout = b"stock pty and devices\n"
    elif args.audio_security:
        install_name = "/System/Library/Frameworks/Security.framework/Versions/A/Security"
        inspect_name = install_name
        symbol = "_SecKeyCreateRandomKey"
        expected_stdout = b"stock audio coreimage security\n"
    elif args.http_net:
        install_name = "/usr/lib/libcurl.4.dylib"
        inspect_name = install_name
        symbol = "_curl_easy_perform"
        expected_stdout = b"stock http libcurl archive\n"
    elif args.system_stack:
        install_name = "/System/Library/Frameworks/Network.framework/Versions/A/Network"
        inspect_name = install_name
        symbol = "_nw_listener_create"
        expected_stdout = b"stock system stack\n"
    elif args.tls_https:
        install_name = "/System/Library/Frameworks/Security.framework/Versions/A/Security"
        inspect_name = install_name
        symbol = "_SecTrustEvaluateWithError"
        expected_stdout = b"stock tls13 trustd https\n"
    elif args.dns:
        install_name = "/usr/lib/system/libsystem_dnssd.dylib"
        inspect_name = install_name
        symbol = "_DNSServiceGetAddrInfo"
        expected_stdout = b"stock dns mdns dnssd https\n"
    elif args.graphics:
        core_graphics = "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"
        appkit = "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"
        use_appkit = args.graphics in ("appkit", "png", "view")
        inspect_name = appkit if use_appkit else core_graphics
        symbol = "_OBJC_CLASS_$_NSBezierPath" if use_appkit else "_CGBitmapContextCreate"
        if args.graphics == "png":
            symbol = "_OBJC_CLASS_$_NSBitmapImageRep"
        if args.graphics == "view":
            symbol = "_OBJC_CLASS_$_NSView"
    elif args.foundation:
        install_name = inspect_name = "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation"
        symbol = "_OBJC_CLASS_$_NSJSONSerialization"
        expected_stdout = "stock Foundation ✓\nstock-probe.arm64\n".encode("utf-8")
    else:
        install_name = "/usr/lib/libSystem.B.dylib"
        inspect_name = "/usr/lib/system/libsystem_c.dylib"
        symbol = "_puts"
        source = OBJC_PROBE if args.objc else LIBSYSTEM_PROBE
        expected_stdout = b"stock Objective-C\n" if args.objc else b"stock libSystem\n"

    if not link_only:
        inspected = subprocess.run(
            [str(args.inspector.resolve()), "--shared-cache", str(args.cache.resolve()), inspect_name, symbol],
            capture_output=True, text=True, check=True, timeout=90,
        )
        match = re.fullmatch(rf"export={re.escape(symbol)} vm=0x([0-9a-f]+)\s*", inspected.stdout)
        if not match:
            raise AssertionError(f"cache export lookup did not return an address: {inspected.stdout}")
        export_address = int(match[1], 16)

    with tempfile.TemporaryDirectory(prefix="macosarm-stock-probe-") as directory:
        root = Path(directory)
        tool_timeout = 90 if link_only else 30
        compiler = [str(args.clang.resolve()), f"--target=arm64-apple-macos{version}"]
        if link_only:
            compiler.extend(["-Wall", "-Wextra", "-Wpedantic", "-Werror"])
        if args.pthread:
            test_source = Path(__file__).resolve().parent / "guest" / "pthread_probe.c"
            stubs = [write_stub(root, install_name, [symbol, "_pthread_join", "_pthread_self",
                                "_pthread_mach_thread_np", "___error", "_write"])]
        elif args.psynch:
            test_source = Path(__file__).resolve().parent / "guest" / "psynch_probe.c"
            stubs = [write_stub(root, install_name, [
                "_pthread_create", "_pthread_join", "_pthread_cancel", "_pthread_testcancel", "_sched_yield",
                "_pthread_mutex_init", "_pthread_mutex_lock", "_pthread_mutex_unlock", "_pthread_mutex_destroy",
                "_pthread_cond_init", "_pthread_cond_wait", "_pthread_cond_timedwait",
                "_pthread_cond_broadcast", "_pthread_cond_destroy",
                "_pthread_rwlock_init", "_pthread_rwlock_rdlock", "_pthread_rwlock_wrlock",
                "_pthread_rwlock_unlock", "_pthread_rwlock_destroy",
                "_pthread_once", "_pthread_key_create", "_pthread_setspecific", "_pthread_getspecific",
                "_gettimeofday", "_puts"])]
        elif args.dispatch_source:
            test_source = Path(__file__).resolve().parent / "guest" / "dispatch_source_probe.c"
            stubs = [write_stub(root, install_name, [
                "__dispatch_source_type_read", "__dispatch_source_type_timer",
                "_dispatch_get_global_queue", "_dispatch_source_create",
                "_dispatch_source_set_event_handler_f", "_dispatch_source_set_timer",
                "_dispatch_source_cancel", "_dispatch_resume", "_dispatch_release",
                "_dispatch_time", "_dispatch_semaphore_create", "_dispatch_semaphore_wait",
                "_dispatch_semaphore_signal", "_dispatch_set_context",
                "_pipe", "_read", "_write", "_close", "_puts"])]
        elif args.sqlite:
            test_source = Path(__file__).resolve().parent / "guest" / "sqlite_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_strcmp", "_puts"]),
                write_stub(root, "/usr/lib/libsqlite3.dylib", [
                    "_sqlite3_open", "_sqlite3_close", "_sqlite3_exec",
                    "_sqlite3_prepare_v2", "_sqlite3_step", "_sqlite3_column_int",
                    "_sqlite3_column_text", "_sqlite3_finalize"]),
            ]
        elif args.spawn:
            test_source = Path(__file__).resolve().parent / "guest" / "spawn_probe.m"
            if not link_only:
                # NSTask checks X_OK before calling posix_spawn. Keep the
                # executable mode of each tool in the temporary guest root.
                for tool in ("usr/bin/sort", "usr/bin/uname"):
                    dst = root / tool
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy(args.spawn / tool, dst)
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_posix_spawn_file_actions_init", "_posix_spawn_file_actions_destroy",
                    "_posix_spawn_file_actions_adddup2", "_posix_spawn_file_actions_addclose",
                    "_posix_spawn", "_waitpid", "_pipe", "_read", "_write", "_close", "_fcntl", "_memcmp", "_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "___CFConstantStringClassReference"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSArray", "_OBJC_CLASS_$_NSPipe", "_OBJC_CLASS_$_NSTask"]),
            ]
        elif args.jsc:
            test_source = Path(__file__).resolve().parent / "guest" / "jsc_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts"]),
                write_stub(root, "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore", [
                    "_JSGlobalContextCreate", "_JSGlobalContextRelease",
                    "_JSStringCreateWithUTF8CString", "_JSStringRelease",
                    "_JSEvaluateScript", "_JSValueToNumber"]),
            ]
        elif args.jsc_jit:
            test_source = Path(__file__).resolve().parent / "guest" / "jsc_jit_probe.c"
            if not link_only:
                icu_dst = root / "usr" / "share" / "icu" / "icudt78l"
                icu_dst.mkdir(parents=True, exist_ok=True)
                for res_file in icu_res_dir.glob("*.res"):
                    shutil.copyfile(res_file, icu_dst / res_file.name)
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts"]),
                write_stub(root, "/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/JavaScriptCore", [
                    "_JSGlobalContextCreate", "_JSGlobalContextRelease",
                    "_JSStringCreateWithUTF8CString", "_JSStringRelease",
                    "_JSEvaluateScript", "_JSValueToNumber"]),
            ]
        elif args.map_jit:
            test_source = Path(__file__).resolve().parent / "guest" / "map_jit_probe.c"
            stubs = [write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_mmap", "_munmap", "_pthread_jit_write_protect_np", "_sys_icache_invalidate", "_puts"])]
        elif args.dlopen:
            test_source = Path(__file__).resolve().parent / "guest" / "dlopen_probe.c"
            sys_stub = write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_dlopen", "_dlsym", "_dlclose", "_dlerror", "_puts", "_snprintf"])
            plugin_c = root / "plugin.c"
            plugin_c.write_text(
                "extern int snprintf(char *, unsigned long, const char *, ...);\n"
                "static int g_init = 0;\n"
                "__attribute__((constructor)) static void init_plugin(void) { g_init = 10; }\n"
                "int compute_answer(int a, int b) { char buf[16]; snprintf(buf, sizeof(buf), \"%d\", a + b); return a * b + g_init + 1; }\n",
                encoding="utf-8",
            )
            plugin_o = root / "plugin.o"
            subprocess.run([*compiler, "-fPIC", "-fno-stack-protector", "-c", str(plugin_c), "-o", str(plugin_o)], check=True, timeout=tool_timeout)
            linker = args.linker.resolve()
            flavor = [] if linker.name.startswith("ld64.lld") else ["-flavor", "darwin"]
            subprocess.run(
                [str(linker), *flavor, "-dylib", "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-install_name", "/libplugin.dylib", "-fixup_chains", "-o", str(root / "libplugin.dylib"),
                 str(plugin_o), sys_stub],
                check=True, timeout=tool_timeout,
            )
            stubs = [sys_stub]
        elif args.nswindow:
            test_source = Path(__file__).resolve().parent / "guest" / "nswindow_probe.c"
            appkit_res = root / "System" / "Library" / "Frameworks" / "AppKit.framework" / "Versions" / "C" / "Resources"
            appkit_res.mkdir(parents=True, exist_ok=True)
            (appkit_res / "Info.plist").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>\n'
                '<key>CFBundleIdentifier</key><string>com.apple.AppKit</string>\n'
                '<key>CFBundleName</key><string>AppKit</string>\n'
                '<key>CFBundleExecutable</key><string>AppKit</string>\n'
                '<key>CFBundlePackageType</key><string>FMWK</string>\n'
                '</dict></plist>\n',
                encoding="utf-8",
            )
            if coretext_font is not None:
                fonts_dir = root / "System" / "Library" / "Fonts"
                fonts_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(coretext_font, fonts_dir / "Arial.ttf")
                bold_candidate = coretext_font.with_name("arialbd.ttf")
                shutil.copyfile(bold_candidate if bold_candidate.is_file() else coretext_font, fonts_dir / "Arial-Bold.ttf")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_mach_task_self_", "_task_get_special_port", "_bootstrap_look_up", "_mig_get_reply_port", "_mach_msg",
                    "_puts", "_fflush", "_calloc", "_free", "__exit", "_snprintf",
                    "_fopen", "_fseek", "_ftell", "_fread", "_fclose", "_malloc", "_memcpy", "_strlen"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText", [
                    "_CTFontCreateWithGraphicsFont"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGColorSpaceCreateDeviceRGB", "_CGColorSpaceRelease", "_CGBitmapContextCreate",
                    "_CGContextRelease", "_CGContextSetRGBFillColor", "_CGContextFillRect",
                    "_CGDataProviderCreateWithData", "_CGFontCreateWithDataProvider"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", ["_NSApp"]),
            ]
        elif args.appkit_controls:
            test_source = Path(__file__).resolve().parent / "guest" / "appkit_controls_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            if coretext_font is not None:
                fonts_dir = root / "System" / "Library" / "Fonts"
                fonts_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(coretext_font, fonts_dir / "Arial.ttf")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_snprintf", "_strstr"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", [
                    "_OBJC_CLASS_$_NSApplication", "_OBJC_CLASS_$_NSWindow",
                    "_OBJC_CLASS_$_NSMenu", "_OBJC_CLASS_$_NSMenuItem",
                    "_OBJC_CLASS_$_NSSlider", "_OBJC_CLASS_$_NSButton",
                    "_OBJC_CLASS_$_NSScrollView", "_OBJC_CLASS_$_NSTextView",
                    "_OBJC_CLASS_$_NSTableView", "_OBJC_CLASS_$_NSTableColumn"]),
            ]
        elif args.multiwindow_appkit:
            test_source = Path(__file__).resolve().parent / "guest" / "multiwindow_appkit_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            appkit_res = root / "System" / "Library" / "Frameworks" / "AppKit.framework" / "Versions" / "C" / "Resources"
            appkit_res.mkdir(parents=True, exist_ok=True)
            (appkit_res / "Info.plist").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>\n'
                '<key>CFBundleIdentifier</key><string>com.apple.AppKit</string>\n'
                '<key>CFBundleName</key><string>AppKit</string>\n'
                '<key>CFBundleExecutable</key><string>AppKit</string>\n'
                '<key>CFBundlePackageType</key><string>FMWK</string>\n'
                '</dict></plist>\n',
                encoding="utf-8",
            )
            if coretext_font is not None:
                fonts_dir = root / "System" / "Library" / "Fonts"
                fonts_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(coretext_font, fonts_dir / "Arial.ttf")
                bold_candidate = coretext_font.with_name("arialbd.ttf")
                shutil.copyfile(bold_candidate if bold_candidate.is_file() else coretext_font, fonts_dir / "Arial-Bold.ttf")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_snprintf"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGDataProviderCreateWithFilename", "_CGDataProviderRelease",
                    "_CGFontCreateWithDataProvider", "_CGFontRelease",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect"]),
                write_stub(root, "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText", [
                    "_CTFontCreateWithGraphicsFont"]),
                write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                    "_OBJC_CLASS_$_CATransaction"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", ["_NSApp"]),
            ]
        elif args.unmodified_appkit:
            test_source = Path(__file__).resolve().parent / "guest" / "unmodified_appkit_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            appkit_res = root / "System" / "Library" / "Frameworks" / "AppKit.framework" / "Versions" / "C" / "Resources"
            appkit_res.mkdir(parents=True, exist_ok=True)
            (appkit_res / "Info.plist").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>\n'
                '<key>CFBundleIdentifier</key><string>com.apple.AppKit</string>\n'
                '<key>CFBundleName</key><string>AppKit</string>\n'
                '<key>CFBundleExecutable</key><string>AppKit</string>\n'
                '<key>CFBundlePackageType</key><string>FMWK</string>\n'
                '</dict></plist>\n',
                encoding="utf-8",
            )
            if coretext_font is not None:
                fonts_dir = root / "System" / "Library" / "Fonts"
                fonts_dir.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(coretext_font, fonts_dir / "Arial.ttf")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_fflush"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend", "_objc_alloc", "_objc_opt_new",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGDataProviderCreateWithFilename", "_CGDataProviderRelease",
                    "_CGFontCreateWithDataProvider", "_CGFontRelease",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect"]),
                write_stub(root, "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText", [
                    "_CTFontCreateWithGraphicsFont"]),
                write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                    "_OBJC_CLASS_$_CATransaction"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", [
                    "_OBJC_CLASS_$_NSApplication", "_OBJC_CLASS_$_NSWindow", "_OBJC_CLASS_$_NSButton",
                    "_OBJC_CLASS_$_NSTextField", "_OBJC_CLASS_$_NSGraphicsContext"]),
            ]
        elif args.webkit:
            test_source = Path(__file__).resolve().parent / "guest" / "webkit_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_snprintf", "_fflush", "_strlen", "_strstr", "_bzero", "_memset",
                    "_socket", "_setsockopt", "_bind", "_listen", "_getsockname", "_accept",
                    "_read", "_write", "_close", "_pthread_create"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSURL"]),
                write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                    "_OBJC_CLASS_$_CATransaction"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", [
                    "_OBJC_CLASS_$_NSApplication", "_OBJC_CLASS_$_NSWindow"]),
                write_stub(root, "/System/Library/Frameworks/WebKit.framework/Versions/A/Frameworks/WebKitLegacy.framework/Versions/A/WebKitLegacy", [
                    "_OBJC_CLASS_$_WebView"]),
            ]
        elif args.pdfkit:
            test_source = Path(__file__).resolve().parent / "guest" / "pdfkit_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_fflush", "_strstr"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDataCreateMutable", "_CFDataGetLength", "_CFStringCreateWithCString",
                    "_CFDictionaryCreate", "_CFAttributedStringCreate", "_CFRelease",
                    "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGDataConsumerCreateWithCFData", "_CGDataConsumerRelease",
                    "_CGPDFContextCreate", "_CGPDFContextBeginPage", "_CGPDFContextEndPage",
                    "_CGPDFContextClose", "_CGContextRelease",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect", "_CGContextSetTextPosition"]),
                write_stub(root, "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText", [
                    "_CTFontCreateUIFontForLanguage", "_CTLineCreateWithAttributedString",
                    "_CTLineDraw", "_kCTFontAttributeName"]),
                write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                    "_OBJC_CLASS_$_CATransaction"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", [
                    "_OBJC_CLASS_$_NSApplication", "_OBJC_CLASS_$_NSWindow"]),
                write_stub(root, "/System/Library/Frameworks/PDFKit.framework/Versions/A/PDFKit", [
                    "_OBJC_CLASS_$_PDFDocument", "_OBJC_CLASS_$_PDFView"]),
            ]
        elif args.coreaudio:
            test_source = Path(__file__).resolve().parent / "guest" / "coreaudio_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_usleep", "_sinf", "_strcmp", "_memset", "_bzero"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringGetCString", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/CoreAudio.framework/Versions/A/CoreAudio", [
                    "_AudioObjectGetPropertyData", "_AudioObjectSetPropertyData", "_AudioDeviceCreateIOProcID",
                    "_AudioDeviceStart", "_AudioDeviceStop", "_AudioDeviceDestroyIOProcID"]),
            ]
        elif args.audioqueue:
            test_source = Path(__file__).resolve().parent / "guest" / "audioqueue_probe.c"
            compiler.append("-fblocks")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_malloc", "_free", "_memset", "_bzero", "_memcpy", "_usleep", "_sinf",
                    "_dispatch_get_global_queue", "__NSConcreteGlobalBlock"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFURLCreateFromFileSystemRepresentation", "_CFStringCreateWithCString", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/AudioToolbox.framework/Versions/A/AudioToolbox", [
                    "_AudioFileCreateWithURL", "_AudioFileWriteBytes", "_AudioFileClose",
                    "_AudioFileOpenURL", "_AudioFileReadBytes", "_AudioFileGetProperty",
                    "_AudioConverterNew", "_AudioConverterConvertBuffer", "_AudioConverterDispose",
                    "_AudioComponentRegister", "_AudioQueueNewOutputWithDispatchQueue",
                    "_AudioQueueAllocateBuffer", "_AudioQueueEnqueueBuffer",
                    "_AudioQueuePrime", "_AudioQueueStart", "_AudioQueueStop", "_AudioQueueDispose"]),
            ]
        elif args.coremidi:
            test_source = Path(__file__).resolve().parent / "guest" / "coremidi_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_usleep", "_mach_absolute_time", "_strcmp", "_memcmp", "_memset", "_bzero",
                    "___error", "_shm_open", "_shm_unlink", "_ftruncate", "_close", "_mmap", "_munmap",
                    "__NSConcreteGlobalBlock"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFDataCreate", "_CFDataGetLength", "_CFDataGetBytePtr",
                    "_CFDictionaryGetCount", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/CoreMIDI.framework/Versions/A/CoreMIDI", [
                    "_MIDIClientCreate", "_MIDIClientDispose",
                    "_MIDIGetNumberOfDevices", "_MIDIGetDevice",
                    "_MIDIDeviceGetNumberOfEntities", "_MIDIDeviceGetEntity",
                    "_MIDIGetNumberOfSources", "_MIDIGetSource",
                    "_MIDIGetNumberOfDestinations", "_MIDIGetDestination",
                    "_MIDIObjectGetStringProperty", "_MIDIObjectSetStringProperty",
                    "_MIDIObjectGetIntegerProperty", "_MIDIObjectSetIntegerProperty",
                    "_MIDIObjectGetDataProperty", "_MIDIObjectSetDataProperty",
                    "_MIDIObjectRemoveProperty", "_MIDIObjectGetProperties", "_MIDIObjectFindByUniqueID",
                    "_MIDIInputPortCreate", "_MIDIOutputPortCreate",
                    "_MIDIPortConnectSource", "_MIDIPortDisconnectSource",
                    "_MIDIDestinationCreate", "_MIDIDestinationCreateWithProtocol", "_MIDISourceCreate",
                    "_MIDISend", "_MIDIReceived", "_MIDISendEventList",
                    "_MIDIPortDispose", "_MIDIEndpointDispose",
                    "_MIDIPacketListInit", "_MIDIPacketListAdd",
                    "_MIDIEventListInit", "_MIDIEventListAdd"]),
            ]
        elif args.notify_sysconfig:
            test_source = Path(__file__).resolve().parent / "guest" / "notify_sysconfig_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_usleep", "_strcmp", "_memset", "_bzero",
                    "_dispatch_queue_create", "_mach_msg",
                    "_notify_register_check", "_notify_check", "_notify_post",
                    "_notify_set_state", "_notify_get_state",
                    "_notify_register_mach_port", "_notify_register_dispatch", "_notify_cancel",
                    "__NSConcreteGlobalBlock"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFArrayCreate", "_CFArrayGetCount", "_CFArrayGetValueAtIndex",
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFDictionaryGetValue", "_CFDictionaryGetCount",
                    "_CFNumberCreate", "_CFNumberGetValue", "_CFRelease",
                    "_kCFTypeArrayCallBacks", "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks",
                    "_CFNotificationCenterGetDarwinNotifyCenter", "_CFNotificationCenterAddObserver",
                    "_CFNotificationCenterPostNotification", "_CFNotificationCenterRemoveObserver",
                    "_CFRunLoopRunInMode", "_kCFRunLoopDefaultMode"]),
                write_stub(root, "/System/Library/Frameworks/SystemConfiguration.framework/Versions/A/SystemConfiguration", [
                    "_SCDynamicStoreCreate", "_SCDynamicStoreCopyComputerName", "_SCDynamicStoreCopyLocalHostName",
                    "_SCDynamicStoreCopyConsoleUser", "_SCDynamicStoreCopyProxies", "_SCDynamicStoreCopyKeyList",
                    "_SCDynamicStoreCopyValue", "_SCDynamicStoreAddValue", "_SCDynamicStoreAddTemporaryValue",
                    "_SCDynamicStoreSetValue", "_SCDynamicStoreRemoveValue",
                    "_SCDynamicStoreCopyMultiple", "_SCDynamicStoreSetMultiple",
                    "_SCDynamicStoreSetNotificationKeys", "_SCDynamicStoreSetDispatchQueue",
                    "_SCNetworkReachabilityCreateWithAddress", "_SCNetworkReachabilityGetFlags"]),
            ]
        elif args.fsevents_diskarb:
            test_source = Path(__file__).resolve().parent / "guest" / "fsevents_diskarb_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_strstr", "_memset", "_bzero",
                    "_open", "_write", "_close", "_mkdir", "_rmdir", "_unlink", "_rename",
                    "_dispatch_queue_create", "_dispatch_semaphore_create",
                    "_dispatch_semaphore_signal", "_dispatch_semaphore_wait", "_dispatch_time"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFArrayCreate", "_CFArrayGetCount", "_CFArrayGetValueAtIndex",
                    "_CFDictionaryGetValue", "_CFURLCreateWithFileSystemPath",
                    "_CFURLGetFileSystemRepresentation", "_CFUUIDCreateString",
                    "_CFNumberGetValue", "_CFBooleanGetValue", "_CFRelease",
                    "_CFRunLoopGetCurrent", "_CFRunLoopRunInMode",
                    "_kCFAllocatorDefault", "_kCFRunLoopDefaultMode", "_kCFTypeArrayCallBacks"]),
                write_stub(root, "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/FSEvents.framework/Versions/A/FSEvents", [
                    "_FSEventsCopyUUIDForDevice", "_FSEventsGetCurrentEventId",
                    "_FSEventStreamCreate", "_FSEventStreamSetExclusionPaths",
                    "_FSEventStreamSetDispatchQueue", "_FSEventStreamScheduleWithRunLoop",
                    "_FSEventStreamUnscheduleFromRunLoop", "_FSEventStreamStart",
                    "_FSEventStreamFlushSync", "_FSEventStreamStop",
                    "_FSEventStreamInvalidate", "_FSEventStreamRelease"]),
                write_stub(root, "/System/Library/Frameworks/DiskArbitration.framework/Versions/A/DiskArbitration", [
                    "_DASessionCreate", "_DASessionSetDispatchQueue",
                    "_DADiskCreateFromVolumePath", "_DADiskCreateFromBSDName",
                    "_DADiskCopyDescription", "_DACopyAllDiskDescriptions",
                    "_DARegisterDiskAppearedCallback", "_DAUnregisterCallback",
                    "_kDADiskDescriptionMatchVolumeMountable",
                    "_kDADiskDescriptionVolumeNameKey", "_kDADiskDescriptionVolumeKindKey",
                    "_kDADiskDescriptionVolumePathKey", "_kDADiskDescriptionVolumeUUIDKey",
                    "_kDADiskDescriptionMediaBSDNameKey", "_kDADiskDescriptionMediaUUIDKey",
                    "_kDADiskDescriptionMediaSizeKey", "_kDADiskDescriptionMediaBlockSizeKey",
                    "_kDADiskDescriptionMediaWholeKey"]),
            ]
        elif args.powerd_distnoted:
            test_source = Path(__file__).resolve().parent / "guest" / "powerd_distnoted_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_strcmp", "_memset", "_bzero"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSProcessInfo"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFArrayCreate", "_CFArrayGetCount", "_CFArrayGetValueAtIndex",
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFDictionaryGetValue", "_CFDictionaryGetCount",
                    "_CFNumberCreate", "_CFNumberGetValue", "_CFBooleanGetValue", "_CFRelease",
                    "_CFRunLoopRunInMode", "_kCFRunLoopDefaultMode",
                    "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks",
                    "_CFNotificationCenterGetDistributedCenter", "_CFNotificationCenterAddObserver",
                    "_CFNotificationCenterPostNotification", "_CFNotificationCenterRemoveObserver"]),
                write_stub(root, "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", [
                    "_IOPMAssertionCreateWithName", "_IOPMAssertionRetain", "_IOPMAssertionRelease",
                    "_IOPMAssertionCopyProperties", "_IOPMCopyAssertionsStatus", "_IOPMCopyAssertionsByProcess",
                    "_IOPMConnectionCreate", "_IOPMConnectionGetSystemCapabilities", "_IOPMConnectionRelease",
                    "_IOPMGetUUID", "_IOPSCopyPowerSourcesInfo", "_IOPSCopyPowerSourcesList",
                    "_IOPSGetPowerSourceDescription", "_IOPSGetTimeRemainingEstimate"]),
            ]
        elif args.cfprefs_userinfo:
            test_source = Path(__file__).resolve().parent / "guest" / "cfprefs_userinfo_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp",
                    "_getpwuid", "_getpwnam", "_getgrgid", "_getgrnam"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_NSUserName", "_NSFullUserName", "_NSHomeDirectory",
                    "_OBJC_CLASS_$_NSUserDefaults"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFArrayCreate", "_CFArrayGetCount", "_CFArrayGetValueAtIndex",
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFDictionaryGetValue",
                    "_CFNumberCreate", "_CFNumberGetValue", "_CFBooleanGetValue",
                    "_CFDataCreate", "_CFDataGetLength", "_CFDataGetBytePtr", "_CFRelease",
                    "_CFPreferencesSetValue", "_CFPreferencesCopyValue",
                    "_CFPreferencesSynchronize", "_CFPreferencesCopyKeyList",
                    "_kCFPreferencesAnyApplication", "_kCFPreferencesCurrentUser",
                    "_kCFPreferencesAnyHost", "_kCFBooleanTrue",
                    "_kCFTypeArrayCallBacks", "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
            ]
        elif args.opendirectory_logd:
            test_source = Path(__file__).resolve().parent / "guest" / "opendirectory_logd_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset",
                    "_mbr_uid_to_uuid", "_mbr_gid_to_uuid",
                    "_mbr_user_name_to_uuid", "_mbr_group_name_to_uuid",
                    "_mbr_uuid_to_id", "_mbr_check_membership", "_mbr_check_service_membership",
                    "_getpwuid", "_getpwnam", "_getpwuuid", "_setpwent", "_getpwent", "_endpwent",
                    "_getgrgid", "_getgrnam", "_getgruuid", "_setgrent", "_getgrent", "_endgrent",
                    "_getgrouplist", "_getservbyname", "_getservbyport",
                    "_os_log_create", "_os_log_type_enabled",
                    "__os_log_impl", "__os_log_error_impl", "__os_log_fault_impl", "__os_log_default",
                    "__os_activity_create", "__os_activity_current",
                    "_os_activity_scope_enter", "_os_activity_scope_leave",
                    "_os_signpost_id_generate", "__os_signpost_emit_with_name_impl",
                    "_os_release"]),
            ]
        elif args.xpc_nsxpc:
            test_source = Path(__file__).resolve().parent / "guest" / "xpc_nsxpc_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memset",
                    "_mach_task_self_", "_bootstrap_port",
                    "_mach_port_allocate", "_mach_port_deallocate", "_mach_msg",
                    "_bootstrap_register2", "_bootstrap_check_in", "_bootstrap_look_up",
                    "_dispatch_queue_create", "_dispatch_semaphore_create",
                    "_dispatch_semaphore_signal", "_dispatch_semaphore_wait",
                    "_dispatch_time", "_dispatch_release",
                    "__NSConcreteStackBlock", "__NSConcreteGlobalBlock",
                    "__Block_object_assign", "__Block_object_dispose",
                    "_xpc_connection_create_mach_service", "_xpc_connection_set_event_handler",
                    "_xpc_connection_resume", "_xpc_connection_cancel",
                    "_xpc_connection_send_message", "_xpc_connection_send_message_with_reply_sync",
                    "_xpc_dictionary_create", "_xpc_dictionary_create_reply",
                    "_xpc_dictionary_set_string", "_xpc_dictionary_set_int64",
                    "_xpc_dictionary_get_string", "_xpc_dictionary_get_int64",
                    "_xpc_get_type", "__xpc_type_connection", "__xpc_type_dictionary",
                    "_xpc_release"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_METACLASS_$_NSObject",
                    "__objc_empty_cache", "_objc_alloc", "_objc_alloc_init",
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend", "_objc_msgSendSuper2",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_retain", "_objc_release"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "___CFConstantStringClassReference"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString",
                    "_OBJC_CLASS_$_NSXPCListener",
                    "_OBJC_CLASS_$_NSXPCConnection",
                    "_OBJC_CLASS_$_NSXPCInterface"]),
            ]
        elif args.multiprocess_ipc:
            test_source = Path(__file__).resolve().parent / "guest" / "multiprocess_ipc_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memcpy", "_memset", "_strlen",
                    "_shm_open", "_shm_unlink", "_ftruncate", "_mmap", "_munmap", "_close",
                    "_notify_register_check", "_notify_check", "_notify_post",
                    "_notify_set_state", "_notify_get_state", "_notify_cancel",
                    "_getpwuid", "_mbr_uid_to_uuid",
                    "_os_log_create", "__os_log_impl", "_os_release"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_alloc", "_objc_alloc_init",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_release"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "___CFConstantStringClassReference",
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFDataCreate", "_CFDataGetLength", "_CFDataGetBytePtr",
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFRelease",
                    "_CFPreferencesSetValue", "_CFPreferencesCopyValue", "_CFPreferencesSynchronize",
                    "_kCFPreferencesCurrentUser", "_kCFPreferencesAnyHost", "_kCFBooleanTrue",
                    "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSArray",
                    "_OBJC_CLASS_$_NSPipe", "_OBJC_CLASS_$_NSTask", "_OBJC_CLASS_$_NSURL"]),
                write_stub(root, "/System/Library/Frameworks/Security.framework/Versions/A/Security", [
                    "_kSecClass", "_kSecClassGenericPassword", "_kSecAttrService",
                    "_kSecAttrAccount", "_kSecValueData", "_kSecReturnData",
                    "_kSecUseDataProtectionKeychain",
                    "_SecItemAdd", "_SecItemCopyMatching"]),
            ]
        elif args.fs_xattr_clone_lock:
            test_source = Path(__file__).resolve().parent / "guest" / "fs_xattr_clone_lock_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memcpy", "_memset", "_strlen",
                    "_open", "_read", "_write", "_close", "_mkdir", "_unlink", "_rename",
                    "_lseek", "_fcntl", "_flock", "_getpid", "_getppid", "___error",
                    "_getxattr", "_fgetxattr", "_setxattr", "_fsetxattr",
                    "_listxattr", "_flistxattr", "_removexattr", "_fremovexattr",
                    "_clonefile", "_clonefileat", "_fclonefileat", "_copyfile"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_alloc", "_objc_alloc_init",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_release"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "___CFConstantStringClassReference",
                    "_CFStringCreateWithCString", "_CFDataCreate",
                    "_CFDataGetLength", "_CFDataGetBytePtr", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSArray",
                    "_OBJC_CLASS_$_NSPipe", "_OBJC_CLASS_$_NSTask",
                    "_OBJC_CLASS_$_NSURL", "_OBJC_CLASS_$_NSFileManager"]),
                write_stub(root, "/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/HIServices.framework/Versions/A/HIServices", [
                    "_PasteboardCreate", "_PasteboardClear", "_PasteboardPutItemFlavor",
                    "_PasteboardSynchronize", "_PasteboardGetItemCount",
                    "_PasteboardGetItemIdentifier", "_PasteboardCopyItemFlavorData"]),
            ]
        elif args.kqueue_dispatch_ipc:
            test_source = Path(__file__).resolve().parent / "guest" / "kqueue_dispatch_ipc_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memcpy", "_memset", "_strlen", "_atoi",
                    "_open", "_read", "_write", "_close", "_mkdir", "_unlink", "_rename", "_link",
                    "_chmod", "_setxattr", "_kqueue", "_kevent", "_socketpair", "_sendmsg", "_recvmsg",
                    "_posix_spawn", "_waitid", "_waitpid", "___error",
                    "__NSConcreteStackBlock", "__NSConcreteGlobalBlock",
                    "__Block_object_assign", "__Block_object_dispose",
                    "_dispatch_queue_create", "_dispatch_semaphore_create",
                    "_dispatch_semaphore_signal", "_dispatch_semaphore_wait",
                    "_dispatch_time", "_dispatch_source_create",
                    "_dispatch_source_set_event_handler", "_dispatch_source_get_data",
                    "_dispatch_source_cancel", "_dispatch_resume", "_dispatch_release",
                    "__dispatch_source_type_vnode", "__dispatch_source_type_proc"]),
            ]
        elif args.mach_vm:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_vm_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memcmp", "_memcpy", "_memset",
                    "_mach_task_self_",
                    "_mach_vm_allocate", "_mach_vm_deallocate", "_mach_vm_protect",
                    "_mach_vm_inherit", "_mach_vm_read", "_mach_vm_read_overwrite",
                    "_mach_vm_write", "_mach_vm_copy", "_mach_vm_msync",
                    "_mach_vm_behavior_set", "_mach_vm_region", "_mach_vm_region_recurse",
                    "_mach_vm_page_range_query"]),
            ]
        elif args.fifo_sendfile_itimer:
            test_source = Path(__file__).resolve().parent / "guest" / "fifo_sendfile_itimer_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset",
                    "_mkdir", "_mkfifo", "_open", "_read", "_write", "_close", "_lseek",
                    "_stat", "_chmod", "_rename", "_unlink", "_opendir", "_readdir", "_closedir",
                    "_poll", "_socketpair", "_recv", "_sendfile",
                    "_posix_spawn", "_waitpid", "_sigaction", "_sigsuspend", "_sigprocmask",
                    "_setitimer", "_getitimer", "_ualarm", "___error"]),
            ]
        elif args.mach_thread:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_thread_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_sched_yield",
                    "_pthread_create", "_pthread_join",
                    "_mach_task_self_", "_mach_thread_self",
                    "_mach_port_deallocate", "_mach_vm_deallocate",
                    "_task_threads", "_thread_suspend", "_thread_resume",
                    "_thread_info", "_thread_get_state", "_thread_set_state"]),
            ]
        elif args.posix_sem_proc_info:
            test_source = Path(__file__).resolve().parent / "guest" / "posix_sem_proc_info_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memset", "_sched_yield",
                    "_getpid", "_mkdir", "_chdir", "_open", "_write", "_close", "_unlink",
                    "_pipe", "_socketpair", "_pthread_create", "_pthread_join",
                    "_posix_spawn", "_waitpid", "_sysctl", "_sysctlbyname",
                    "_sem_open", "_sem_close", "_sem_unlink",
                    "_sem_wait", "_sem_trywait", "_sem_post",
                    "_proc_listpids", "_proc_pidinfo", "_proc_pidfdinfo", "_proc_name",
                    "___error"]),
            ]
        elif args.sysv_ipc:
            test_source = Path(__file__).resolve().parent / "guest" / "sysv_ipc_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memcpy", "_memset", "_sched_yield",
                    "_mkdir", "_open", "_close", "_unlink", "_ftok",
                    "_pthread_create", "_pthread_join", "_posix_spawn", "_waitpid",
                    "_shmget", "_shmat", "_shmdt", "_shmctl",
                    "_semget", "_semop", "_semctl",
                    "_msgget", "_msgsnd", "_msgrcv", "_msgctl",
                    "___error"]),
            ]
        elif args.fileport_misc:
            test_source = Path(__file__).resolve().parent / "guest" / "fileport_misc_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset",
                    "_mkdir", "_open", "_read", "_write", "_close", "_lseek", "_fstat", "_unlink",
                    "_pipe", "_fcntl", "_mmap", "_munmap", "_mlock", "_munlock",
                    "_getrusage", "_getpriority", "_setpriority",
                    "_pthread_self", "_pthread_setname_np", "_pthread_getname_np",
                    "_mach_task_self_", "_mach_thread_self", "_mach_port_allocate",
                    "_mach_port_insert_right", "_mach_port_deallocate", "_mach_msg", "_thread_info",
                    "_fileport_makeport", "_fileport_makefd",
                    "_xpc_dictionary_create", "_xpc_dictionary_set_fd", "_xpc_dictionary_dup_fd", "_xpc_release",
                    "___error"]),
            ]
        elif args.mach_host_task_stats:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_host_task_stats_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memset",
                    "_mach_task_self_", "_mach_host_self",
                    "_mach_port_allocate", "_mach_port_insert_right", "_mach_port_deallocate",
                    "_mach_vm_allocate", "_mach_vm_deallocate", "_mach_vm_purgable_control",
                    "_host_statistics", "_host_statistics64", "_host_processor_info", "_host_get_boot_info",
                    "_task_info", "_task_get_special_port", "_task_set_special_port",
                    "_pid_for_task", "_task_for_pid", "_getpid"]),
            ]
        elif args.socket_peercred_timeo:
            test_source = Path(__file__).resolve().parent / "guest" / "socket_peercred_timeo_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memcpy", "_memset", "_strlen",
                    "_getpid", "_getppid", "_mkdir", "_unlink", "_close",
                    "_socket", "_socketpair", "_bind", "_listen", "_accept", "_connect",
                    "_send", "_recv", "_setsockopt", "_getsockopt", "_getpeereid",
                    "_getifaddrs", "_freeifaddrs", "_if_nametoindex", "_if_indextoname",
                    "_posix_spawn", "_waitpid", "___error"]),
            ]
        elif args.arm64e_proc_ioctl:
            test_source = Path(__file__).resolve().parent / "guest" / "arm64e_proc_ioctl_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_strncmp", "_strlen", "_memset", "_memcpy", "___error",
                    "_getpid", "_close", "_pipe", "_read", "_write", "_socket", "_ioctl",
                    "_proc_pidinfo", "_proc_pid_rusage",
                    "_posix_spawn_file_actions_init", "_posix_spawn_file_actions_destroy",
                    "_posix_spawn_file_actions_adddup2", "_posix_spawn_file_actions_addclose",
                    "_posix_spawn", "_waitpid"]),
            ]
        elif args.mach_vm_shmem_remap:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_vm_shmem_remap_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memcmp", "_memcpy", "_memset",
                    "_mach_task_self_", "_mach_port_deallocate",
                    "_mach_vm_allocate", "_mach_vm_deallocate",
                    "_mach_make_memory_entry_64", "_mach_vm_map", "_mach_vm_remap",
                    "_mach_vm_purgable_control", "_task_purgable_info",
                    "_xpc_shmem_create", "_xpc_shmem_map",
                    "_xpc_dictionary_create", "_xpc_dictionary_set_value",
                    "_xpc_dictionary_get_value", "_xpc_release"]),
            ]
        elif args.posix_spawn_nstask:
            test_source = Path(__file__).resolve().parent / "guest" / "posix_spawn_nstask_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_strncmp", "_strlen", "_mkdir",
                    "_pipe", "_close", "_read", "_write", "_getpid", "_getpgrp", "_getsid", "_getcwd",
                    "_fileport_makeport", "_mach_task_self_", "_mach_port_deallocate",
                    "_sigprocmask", "_sigaction",
                    "_posix_spawn_file_actions_init", "_posix_spawn_file_actions_destroy",
                    "_posix_spawn_file_actions_adddup2", "_posix_spawn_file_actions_addclose",
                    "_posix_spawn_file_actions_addchdir_np", "_posix_spawn_file_actions_add_fileportdup2_np",
                    "_posix_spawnattr_init", "_posix_spawnattr_destroy",
                    "_posix_spawnattr_setflags", "_posix_spawnattr_setpgroup",
                    "_posix_spawnattr_setsigmask", "_posix_spawnattr_setsigdefault",
                    "_posix_spawn", "_waitpid"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSTask", "_OBJC_CLASS_$_NSPipe", "_OBJC_CLASS_$_NSString",
                    "_OBJC_CLASS_$_NSURL", "_OBJC_CLASS_$_NSArray"]),
            ]
        elif args.vfs_creds_kdebug:
            test_source = Path(__file__).resolve().parent / "guest" / "vfs_creds_kdebug_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset", "___error",
                    "_mkdir", "_open", "_close", "_write", "_read",
                    "_utimensat", "_futimens", "_getattrlistat", "_openbyid_np",
                    "_getlogin_r", "_setuid", "_seteuid", "_setreuid",
                    "_setgid", "_setegid", "_setregid", "_sync",
                    "_minherit", "_mmap", "_munmap",
                    "_kdebug_trace", "_kdebug_trace_string"]),
            ]
        elif args.coreimage_crypto_audio:
            test_source = Path(__file__).resolve().parent / "guest" / "coreimage_crypto_audio_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset", "_memcpy", "_mkdir",
                    "_getpid", "_getppid", "_getpgrp", "_sysctl", "_sysctlbyname",
                    "_CC_SHA256", "_CCHmac", "_CCKeyDerivationPBKDF", "_CCCrypt"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/usr/lib/libcompression.dylib", [
                    "_compression_encode_buffer", "_compression_decode_buffer"]),
                write_stub(root, "/usr/lib/libz.1.dylib", [
                    "_compress2", "_uncompress"]),
                write_stub(root, "/usr/lib/libxml2.2.dylib", [
                    "_xmlReadMemory", "_xmlDocGetRootElement", "_xmlNodeGetContent", "_xmlFreeDoc"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFURLCreateWithFileSystemPath", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSNumber", "_OBJC_CLASS_$_NSDictionary",
                    "_OBJC_CLASS_$_NSNull", "_OBJC_CLASS_$_NSProcessInfo"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGColorSpaceCreateDeviceRGB", "_CGColorSpaceRelease",
                    "_CGBitmapContextCreate", "_CGContextRelease"]),
                write_stub(root, "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage", [
                    "_OBJC_CLASS_$_CIContext", "_OBJC_CLASS_$_CIFilter", "_OBJC_CLASS_$_CIImage",
                    "_OBJC_CLASS_$_CIColor", "_kCIContextUseSoftwareRenderer", "_kCIContextWorkingColorSpace",
                    "_kCIFormatRGBA8", "_kCIInputImageKey"]),
                write_stub(root, "/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore", [
                    "_ExtAudioFileCreateWithURL", "_ExtAudioFileOpenURL",
                    "_ExtAudioFileWrite", "_ExtAudioFileRead", "_ExtAudioFileDispose"]),
            ]
        elif args.procargs_cpu_fdinfo:
            test_source = Path(__file__).resolve().parent / "guest" / "procargs_cpu_fdinfo_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_strstr", "_strlen", "_memset", "_memcpy",
                    "_getpid", "_mkdir", "_open", "_close", "_pipe", "_kqueue", "_write",
                    "_sysctl", "_sysctlbyname", "_proc_pidinfo", "_proc_pidfdinfo",
                    "_fileport_makeport", "_mach_task_self_", "_mach_port_deallocate"]),
            ]
        elif args.jobcontrol_frameworks:
            test_source = Path(__file__).resolve().parent / "guest" / "jobcontrol_frameworks_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memset", "___error",
                    "_getpid", "_getpgrp", "_getpgid", "_getsid",
                    "_pipe", "_open", "_close", "_fcntl", "_writev", "_ioctl",
                    "_posix_openpt", "_grantpt", "_unlockpt", "_ptsname",
                    "_tcgetpgrp", "_tcsetpgrp", "_tcgetsid",
                    "_sigaction", "_kill",
                    "_posix_spawnattr_init", "_posix_spawnattr_destroy",
                    "_posix_spawnattr_setflags", "_posix_spawnattr_setpgroup",
                    "_posix_spawn", "_wait4", "_waitid"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSDictionary", "_OBJC_CLASS_$_NSArray"]),
                write_stub(root, "/System/Library/Frameworks/UniformTypeIdentifiers.framework/Versions/A/UniformTypeIdentifiers", [
                    "_UTTypePNG"]),
                write_stub(root, "/System/Library/Frameworks/NaturalLanguage.framework/Versions/A/NaturalLanguage", [
                    "_NLTagSchemeTokenType"]),
                write_stub(root, "/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore", [
                    "_AudioComponentFindNext", "_AudioFormatGetProperty"]),
            ]
        elif args.mach_notify_vm_iconv:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_notify_vm_iconv_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_strstr", "_memcmp", "_memset", "_memcpy", "_strlen", "_free",
                    "_mkdir", "_open", "_close", "_write", "_pread", "_fcntl",
                    "_mach_task_self_", "_mach_port_allocate", "_mach_port_insert_right",
                    "_mach_port_mod_refs", "_mach_port_deallocate", "_mach_port_type",
                    "_mach_port_request_notification", "_mach_msg",
                    "_mach_vm_allocate", "_mach_vm_deallocate", "_mach_vm_machine_attribute",
                    "_mach_vm_page_query", "_mach_vm_page_info", "_mach_vm_remap_new"]),
                write_stub(root, "/usr/lib/libicucore.A.dylib", [
                    "_ucnv_convert"]),
                write_stub(root, "/usr/lib/libexpat.1.dylib", [
                    "_XML_ParserCreate", "_XML_SetUserData", "_XML_SetElementHandler",
                    "_XML_Parse", "_XML_ParserFree"]),
                write_stub(root, "/usr/lib/libxml2.2.dylib", [
                    "_xmlReadMemory", "_xmlFreeDoc", "_xmlFree"]),
                write_stub(root, "/usr/lib/libxslt.1.dylib", [
                    "_xsltParseStylesheetDoc", "_xsltApplyStylesheet",
                    "_xsltSaveResultToString", "_xsltFreeStylesheet"]),
            ]
        elif args.sendmsgx_portinfo_pcap:
            test_source = Path(__file__).resolve().parent / "guest" / "sendmsgx_portinfo_pcap_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset", "_memcpy", "_strlen",
                    "_mkdir", "_pipe", "_close", "_write", "_read",
                    "_socket", "_socketpair", "_bind", "_getsockname",
                    "_sendmsg_x", "_recvmsg_x",
                    "_mach_task_self_", "_mach_port_allocate", "_mach_port_insert_right",
                    "_mach_port_destroy", "_mach_port_request_notification",
                    "_task_set_port_space", "_mach_port_get_srights",
                    "_mach_port_dnrequest_info", "_mach_port_space_basic_info",
                    "_mach_port_guard_with_flags", "_mach_port_swap_guard", "_mach_port_unguard"]),
                write_stub(root, "/usr/lib/libpcap.A.dylib", [
                    "_pcap_open_dead", "_pcap_compile", "_pcap_offline_filter",
                    "_pcap_freecode", "_pcap_close"]),
                write_stub(root, "/usr/lib/liblzma.5.dylib", [
                    "_lzma_easy_buffer_encode", "_lzma_stream_buffer_decode"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDictionaryCreate", "_CFNumberCreate", "_CFDataCreate",
                    "_CFURLCreateFromFileSystemRepresentation", "_CFRelease",
                    "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks",
                    "_kCFBooleanTrue", "_kCFBooleanFalse"]),
                write_stub(root, "/System/Library/Frameworks/Security.framework/Versions/A/Security", [
                    "_SecKeyCreateRandomKey", "_SecKeyCopyPublicKey",
                    "_SecKeyCreateSignature", "_SecKeyVerifySignature",
                    "_kSecAttrKeyType", "_kSecAttrKeyTypeECSECPrimeRandom",
                    "_kSecAttrKeySizeInBits", "_kSecAttrIsPermanent",
                    "_kSecUseDataProtectionKeychain",
                    "_kSecKeyAlgorithmECDSASignatureMessageX962SHA256"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGPDFContextCreateWithURL", "_CGPDFContextBeginPage",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect",
                    "_CGPDFContextEndPage", "_CGPDFContextClose", "_CGContextRelease",
                    "_CGPDFDocumentCreateWithURL", "_CGPDFDocumentGetNumberOfPages",
                    "_CGPDFDocumentGetPage", "_CGPDFPageGetBoxRect", "_CGPDFDocumentRelease"]),
            ]
        elif args.modern_bsd_applearchive:
            test_source = Path(__file__).resolve().parent / "guest" / "modern_bsd_applearchive_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset", "_strlen",
                    "___error", "_getpid", "_mkdir", "_open", "_close", "_read", "_write", "_symlink",
                    "_fstat", "_fstatat", "_statfs",
                    "_freadlink", "_mkfifoat", "_fsgetpath_ext",
                    "___thread_selfusage", "_thread_selfcounts",
                    "_memorystatus_get_level", "_os_proc_available_memory",
                    "_os_fault_with_payload",
                    "_mach_task_self_", "_task_inspect_for_pid", "_task_read_for_pid"]),
                write_stub(root, "/usr/lib/libAppleArchive.dylib", [
                    "_AAHeaderCreate", "_AAHeaderDestroy",
                    "_AAHeaderSetFieldString", "_AAHeaderGetFieldString",
                    "_AAHeaderSetFieldUInt", "_AAHeaderGetFieldUInt",
                    "_AAHeaderGetKeyIndex", "_AAHeaderGetEncodedSize",
                    "_AAHeaderGetEncodedData", "_AAHeaderCreateWithEncodedData",
                    "_AAFileStreamOpenWithPath", "_AACompressionOutputStreamOpen",
                    "_AADecompressionInputStreamOpen", "_AAByteStreamWrite",
                    "_AAByteStreamRead", "_AAByteStreamClose"]),
            ]
        elif args.aio_chdir_tidy_ffi:
            test_source = Path(__file__).resolve().parent / "guest" / "aio_chdir_tidy_ffi_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_snprintf", "_strcmp", "_strstr", "_memcmp", "_memset", "_strlen",
                    "___error", "_mkdir", "_open", "_close", "_read", "_write",
                    "_chdir", "_getcwd", "_sysctlbyname", "_kqueue", "_kevent64", "_sigaction",
                    "_aio_read", "_aio_write", "_aio_error", "_aio_return",
                    "_aio_suspend", "_aio_cancel", "_aio_fsync", "_lio_listio",
                    "_pthread_create", "_pthread_join", "_pthread_chdir_np", "_pthread_fchdir_np"]),
                write_stub(root, "/usr/lib/libtidy.A.dylib", [
                    "_tidyCreate", "_tidyRelease", "_tidyOptParseValue",
                    "_tidyParseString", "_tidyCleanAndRepair", "_tidySaveString"]),
                write_stub(root, "/usr/lib/libffi.dylib", [
                    "_ffi_type_sint32", "_ffi_type_sint64", "_ffi_type_double", "_ffi_type_pointer",
                    "_ffi_prep_cif", "_ffi_prep_cif_var", "_ffi_call"]),
            ]
        elif args.eventlink_persona_colorsync:
            test_source = Path(__file__).resolve().parent / "guest" / "eventlink_persona_colorsync_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset", "_strlen", "_getpid", "___error",
                    "_mach_task_self_", "_mach_thread_self",
                    "_mach_eventlink_create", "_mach_eventlink_destroy",
                    "_mach_eventlink_associate", "_mach_eventlink_disassociate",
                    "_mach_eventlink_signal", "_mach_eventlink_wait_until",
                    "_mach_eventlink_signal_wait_until",
                    "_pthread_create", "_pthread_join",
                    "_kpersona_get", "_kpersona_info", "_kpersona_pidinfo",
                    "_coalition_info_resource_usage", "_coalition_info_debug_info",
                    "_coalition_policy_get"]),
                write_stub(root, "/usr/lib/libbsm.0.dylib", [
                    "_au_to_text", "_au_to_arg32", "_au_fetch_tok"]),
                write_stub(root, "/usr/lib/libutil.dylib", [
                    "_humanize_number"]),
                write_stub(root, "/usr/lib/libpcre2-8.0.dylib", [
                    "_pcre2_compile_8", "_pcre2_match_data_create_from_pattern_8",
                    "_pcre2_match_8", "_pcre2_get_ovector_pointer_8",
                    "_pcre2_match_data_free_8", "_pcre2_code_free_8"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_kCFTypeArrayCallBacks", "_kCFTypeDictionaryKeyCallBacks",
                    "_kCFTypeDictionaryValueCallBacks", "_CFArrayCreate",
                    "_CFDictionaryCreate", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/ColorSync.framework/Versions/A/ColorSync", [
                    "_kColorSyncSRGBProfile", "_kColorSyncDisplayP3Profile",
                    "_kColorSyncProfile", "_kColorSyncRenderingIntent",
                    "_kColorSyncRenderingIntentPerceptual", "_kColorSyncTransformTag",
                    "_kColorSyncTransformDeviceToPCS", "_kColorSyncTransformPCSToDevice",
                    "_ColorSyncProfileCreateWithName", "_ColorSyncProfileCopyDescriptionString",
                    "_ColorSyncTransformCreate", "_ColorSyncTransformConvert"]),
            ]
        elif args.iopolicy_cancel_vdsp:
            test_source = Path(__file__).resolve().parent / "guest" / "iopolicy_cancel_vdsp_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memcmp", "_memset", "_strlen", "___error",
                    "_mkdir", "_open", "_close", "_write", "_read", "_fstatat",
                    "_open_dprotected_np", "_openat_dprotected_np", "_mknod", "_mknodat",
                    "_getiopolicy_np", "_setiopolicy_np", "_proc_rlimit_control",
                    "_pthread_create", "_pthread_join", "_pthread_cancel",
                    "_pthread_setcancelstate", "_pthread_testcancel", "_sched_yield"]),
                write_stub(root, "/usr/lib/libedit.3.dylib", [
                    "_history_init", "_history", "_history_end"]),
                write_stub(root, "/usr/lib/libsasl2.2.dylib", [
                    "_sasl_encode64", "_sasl_decode64"]),
                write_stub(root, "/usr/lib/libresolv.9.dylib", [
                    "_res_9_dn_comp", "_res_9_dn_expand"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libvDSP.dylib", [
                    "_vDSP_dotpr", "_vDSP_create_fftsetup", "_vDSP_fft_zrip", "_vDSP_destroy_fftsetup"]),
            ]
        elif args.policy_fsctl_network_tk:
            test_source = Path(__file__).resolve().parent / "guest" / "policy_fsctl_network_tk_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_getpid", "___error", "_mkdir", "_open", "_close",
                    "_strcmp", "_memset",
                    "_memorystatus_control", "___process_policy",
                    "_fsctl", "_ffsctl", "_vm_pressure_monitor",
                    "_proc_uuid_policy", "_vfs_purge"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSData"]),
                write_stub(root, "/System/Library/Frameworks/Network.framework/Versions/A/Network", [
                    "_nw_endpoint_create_host", "_nw_endpoint_get_hostname",
                    "_nw_endpoint_get_port", "_nw_endpoint_get_type",
                    "_nw_parameters_create", "_nw_parameters_set_include_peer_to_peer",
                    "_nw_parameters_get_include_peer_to_peer", "_nw_release"]),
                write_stub(root, "/System/Library/Frameworks/CryptoTokenKit.framework/Versions/A/CryptoTokenKit", [
                    "_OBJC_CLASS_$_TKTLVRecord", "_OBJC_CLASS_$_TKBERTLVRecord"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libvMisc.dylib", [
                    "_vvsinf", "_vvexpf"]),
            ]
        elif args.accessx_contacts_blas:
            test_source = Path(__file__).resolve().parent / "guest" / "accessx_contacts_blas_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memset", "_memcpy", "_getpid", "___error",
                    "_mkdir", "_open", "_close",
                    "_accessx_np", "___proc_info_extended_id", "_pid_shutdown_sockets",
                    "___mach_bridge_remote_time", "_getsgroups_np", "_proc_trace_log"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/System/Library/Frameworks/Contacts.framework/Versions/A/Contacts", [
                    "_OBJC_CLASS_$_CNContact", "_OBJC_CLASS_$_CNMutableContact",
                    "_OBJC_CLASS_$_CNContactFormatter"]),
                write_stub(root, "/System/Library/Frameworks/CoreSpotlight.framework/Versions/A/CoreSpotlight", [
                    "_OBJC_CLASS_$_CSSearchableItemAttributeSet", "_OBJC_CLASS_$_CSSearchableItem"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libBLAS.dylib", [
                    "_cblas_dgemm"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libLAPACK.dylib", [
                    "_dgesv_"]),
            ]
        elif args.ledger_ntp_gameplay_quartz:
            test_source = Path(__file__).resolve().parent / "guest" / "ledger_ntp_gameplay_quartz_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_memset", "_getpid", "___error",
                    "_ledger", "_ntp_gettime", "_ntp_adjtime", "_necp_match_policy"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSData"]),
                write_stub(root, "/System/Library/Frameworks/GameplayKit.framework/Versions/A/GameplayKit", [
                    "_OBJC_CLASS_$_GKARC4RandomSource", "_OBJC_CLASS_$_GKPerlinNoiseSource",
                    "_OBJC_CLASS_$_GKNoise"]),
                write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                    "_CATransform3DMakeRotation", "_CATransform3DConcat",
                    "_OBJC_CLASS_$_CAMediaTimingFunction"]),
            ]
        elif args.mach_migs_cfnet_eventkit_modelio:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_migs_cfnet_eventkit_modelio_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp",
                    "_mach_host_self", "_mach_task_self_", "_mach_thread_self",
                    "_host_get_clock_service", "_clock_get_attributes",
                    "_task_info", "_task_policy_set", "_task_policy_get", "_task_resume",
                    "_thread_abort", "_thread_abort_safely", "_thread_depress_abort",
                    "_thread_get_special_port"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFURLCreateWithString", "_CFDataCreate", "_CFDataGetLength",
                    "_CFDataGetBytePtr", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork", [
                    "_kCFHTTPVersion1_1", "_CFHTTPMessageCreateRequest",
                    "_CFHTTPMessageSetHeaderFieldValue", "_CFHTTPMessageSetBody",
                    "_CFHTTPMessageCopySerializedMessage", "_CFHTTPMessageCreateEmpty",
                    "_CFHTTPMessageAppendBytes", "_CFHTTPMessageIsHeaderComplete",
                    "_CFHTTPMessageCopyHeaderFieldValue"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSArray"]),
                write_stub(root, "/System/Library/Frameworks/EventKit.framework/Versions/A/EventKit", [
                    "_OBJC_CLASS_$_EKRecurrenceEnd", "_OBJC_CLASS_$_EKRecurrenceDayOfWeek",
                    "_OBJC_CLASS_$_EKRecurrenceRule"]),
                write_stub(root, "/System/Library/Frameworks/ModelIO.framework/Versions/A/ModelIO", [
                    "_OBJC_CLASS_$_MDLMeshBufferDataAllocator", "_OBJC_CLASS_$_MDLMesh"]),
            ]
        elif args.ptrace_sfi_mapkit_scenekit_pdf_xslt:
            test_source = Path(__file__).resolve().parent / "guest" / "ptrace_sfi_mapkit_scenekit_pdf_xslt_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_memcmp", "_strstr", "_strlen", "_getpid", "___error",
                    "_ptrace", "_setprivexec", "_audit_session_port", "_audit_session_join",
                    "_net_qos_guideline", "_kas_info", "_usrctl", "_system_override",
                    "_objc_bp_assist_cfg_np"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSData", "_OBJC_CLASS_$_NSArray"]),
                write_stub(root, "/System/Library/Frameworks/MapKit.framework/Versions/A/MapKit", [
                    "_MKMapPointForCoordinate", "_MKMetersBetweenMapPoints"]),
                write_stub(root, "/System/Library/Frameworks/SceneKit.framework/Versions/A/SceneKit", [
                    "_SCNMatrix4MakeRotation", "_OBJC_CLASS_$_SCNBox", "_OBJC_CLASS_$_SCNNode"]),
                write_stub(root, "/System/Library/Frameworks/PDFKit.framework/Versions/A/PDFKit", [
                    "_OBJC_CLASS_$_PDFDocument", "_OBJC_CLASS_$_PDFPage"]),
                write_stub(root, "/usr/lib/libxml2.2.dylib", [
                    "_xmlReadMemory", "_xmlFreeDoc", "_xmlFree"]),
                write_stub(root, "/usr/lib/libxslt.1.dylib", [
                    "_xsltParseStylesheetDoc", "_xsltApplyStylesheet",
                    "_xsltSaveResultToString", "_xsltFreeStylesheet"]),
            ]
        elif args.mac_necp_sprite_cloud_un_expat:
            test_source = Path(__file__).resolve().parent / "guest" / "mac_necp_sprite_cloud_un_expat_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp", "_strlen", "_getpid", "___error",
                    "___mac_get_proc", "___mac_set_proc", "___mac_get_pid", "___mac_get_file",
                    "_mremap_encrypted", "_netagent_trigger", "_necp_session_open", "_necp_session_action"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSArray"]),
                write_stub(root, "/System/Library/Frameworks/SpriteKit.framework/Versions/A/SpriteKit", [
                    "_OBJC_CLASS_$_SKAction", "_OBJC_CLASS_$_SKNode", "_OBJC_CLASS_$_SKScene"]),
                write_stub(root, "/System/Library/Frameworks/CloudKit.framework/Versions/A/CloudKit", [
                    "_OBJC_CLASS_$_CKRecordID", "_OBJC_CLASS_$_CKRecord"]),
                write_stub(root, "/System/Library/Frameworks/UserNotifications.framework/Versions/A/UserNotifications", [
                    "_OBJC_CLASS_$_UNMutableNotificationContent",
                    "_OBJC_CLASS_$_UNTimeIntervalNotificationTrigger",
                    "_OBJC_CLASS_$_UNNotificationRequest"]),
                write_stub(root, "/System/Library/Frameworks/NetworkExtension.framework/Versions/A/NetworkExtension", [
                    "_OBJC_CLASS_$_NEIPv4Settings", "_OBJC_CLASS_$_NEDNSSettings"]),
                write_stub(root, "/usr/lib/libexpat.1.dylib", [
                    "_XML_ParserCreate", "_XML_SetUserData", "_XML_SetElementHandler",
                    "_XML_Parse", "_XML_ParserFree"]),
            ]
        elif args.mach_traps_archive_bz2_lzma_vision:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_traps_archive_bz2_lzma_vision_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_memcmp", "_strcmp", "_strlen", "_getpid",
                    "_mach_task_self_", "_task_dyld_process_info_notify_get",
                    "_task_name_for_pid", "_pid_for_task", "_macx_swapon"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/usr/lib/libbz2.1.0.dylib", [
                    "_BZ2_bzBuffToBuffCompress", "_BZ2_bzBuffToBuffDecompress"]),
                write_stub(root, "/usr/lib/liblzma.5.dylib", [
                    "_lzma_easy_buffer_encode", "_lzma_stream_buffer_decode"]),
                write_stub(root, "/usr/lib/libarchive.2.dylib", [
                    "_archive_write_new", "_archive_write_set_format_pax_restricted",
                    "_archive_write_open_memory", "_archive_entry_new",
                    "_archive_entry_set_pathname", "_archive_entry_set_size",
                    "_archive_entry_set_filetype", "_archive_entry_set_perm",
                    "_archive_write_header", "_archive_write_data", "_archive_entry_free",
                    "_archive_write_close", "_archive_write_free", "_archive_read_new",
                    "_archive_read_support_format_tar", "_archive_read_open_memory",
                    "_archive_read_next_header", "_archive_entry_pathname",
                    "_archive_read_data", "_archive_read_free"]),
                write_stub(root, "/usr/lib/libncurses.5.4.dylib", ["_curses_version"]),
                write_stub(root, "/usr/lib/libcups.2.dylib", ["_httpAssembleURI"]),
                write_stub(root, "/System/Library/Frameworks/CoreBluetooth.framework/Versions/A/CoreBluetooth", [
                    "_OBJC_CLASS_$_CBUUID"]),
                write_stub(root, "/System/Library/Frameworks/AuthenticationServices.framework/Versions/A/AuthenticationServices", [
                    "_OBJC_CLASS_$_ASPasswordCredential"]),
                write_stub(root, "/System/Library/Frameworks/Vision.framework/Versions/A/Vision", [
                    "_OBJC_CLASS_$_VNDetectRectanglesRequest"]),
            ]
        elif args.sysv_compression_la_photos_storekit:
            test_source = Path(__file__).resolve().parent / "guest" / "sysv_compression_la_photos_storekit_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_memcmp", "_strcmp", "_strlen",
                    "_semsys", "_msgsys", "_shmsys"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/usr/lib/libcompression.dylib", [
                    "_compression_encode_buffer", "_compression_decode_buffer"]),
                write_stub(root, "/usr/lib/libexslt.0.dylib", ["_exsltRegisterAll"]),
                write_stub(root, "/System/Library/Frameworks/LocalAuthentication.framework/Versions/A/LocalAuthentication", [
                    "_OBJC_CLASS_$_LAContext"]),
                write_stub(root, "/System/Library/Frameworks/Photos.framework/Versions/A/Photos", [
                    "_OBJC_CLASS_$_PHFetchOptions"]),
                write_stub(root, "/System/Library/Frameworks/StoreKit.framework/Versions/A/StoreKit", [
                    "_OBJC_CLASS_$_SKMutablePayment"]),
                write_stub(root, "/System/Library/Frameworks/LinkPresentation.framework/Versions/A/LinkPresentation", [
                    "_OBJC_CLASS_$_LPLinkMetadata"]),
                write_stub(root, "/System/Library/Frameworks/GameController.framework/Versions/A/GameController", [
                    "_OBJC_CLASS_$_GCColor"]),
            ]
        elif args.vm_migs_fcntl_nghttp2_haptics_speech:
            test_source = Path(__file__).resolve().parent / "guest" / "vm_migs_fcntl_nghttp2_haptics_speech_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_memcmp", "_strcmp", "_fcntl", "_getpid", "___error",
                    "_mach_task_self_", "_mach_vm_read_list", "_mach_vm_deallocate"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString",
                    "_OBJC_CLASS_$_NSURL", "_OBJC_CLASS_$_NSArray"]),
                write_stub(root, "/usr/lib/libapple_nghttp2.dylib", [
                    "_nghttp2_version", "_nghttp2_session_callbacks_new",
                    "_nghttp2_session_callbacks_del", "_nghttp2_session_client_new",
                    "_nghttp2_session_del", "_nghttp2_submit_settings",
                    "_nghttp2_session_mem_send"]),
                write_stub(root, "/System/Library/Frameworks/FileProvider.framework/Versions/A/FileProvider", [
                    "_OBJC_CLASS_$_NSFileProviderDomain"]),
                write_stub(root, "/System/Library/Frameworks/CoreHaptics.framework/Versions/A/CoreHaptics", [
                    "_OBJC_CLASS_$_CHHapticEventParameter", "_OBJC_CLASS_$_CHHapticEvent"]),
                write_stub(root, "/System/Library/Frameworks/QuickLookThumbnailing.framework/Versions/A/QuickLookThumbnailing", [
                    "_OBJC_CLASS_$_QLThumbnailGenerationRequest"]),
                write_stub(root, "/System/Library/Frameworks/SoundAnalysis.framework/Versions/A/SoundAnalysis", [
                    "_OBJC_CLASS_$_SNTimeDurationConstraint"]),
                write_stub(root, "/System/Library/Frameworks/Speech.framework/Versions/A/Speech", [
                    "_OBJC_CLASS_$_SFSpeechURLRecognitionRequest"]),
            ]
        elif args.host_migs_callkit_metrickit_pam_menu:
            test_source = Path(__file__).resolve().parent / "guest" / "host_migs_callkit_metrickit_pam_menu_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp", "_strstr", "_ioctl", "_socket", "_close",
                    "_mach_host_self", "_mach_task_self_", "_host_kernel_version", "_host_info",
                    "_host_get_atm_diagnostic_flag", "_host_get_multiuser_config_flags",
                    "_host_check_multiuser_mode", "_mach_port_allocate",
                    "_mach_port_assert_attributes", "_mach_port_guard", "_mach_port_unguard", "_mach_port_destroy"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/usr/lib/libpam.2.dylib", ["_pam_strerror"]),
                write_stub(root, "/usr/lib/libmenu.5.4.dylib", ["_new_item", "_item_name", "_free_item"]),
                write_stub(root, "/System/Library/Frameworks/CallKit.framework/Versions/A/CallKit", [
                    "_OBJC_CLASS_$_CXHandle", "_OBJC_CLASS_$_CXCallUpdate"]),
                write_stub(root, "/System/Library/Frameworks/MediaPlayer.framework/Versions/A/MediaPlayer", [
                    "_OBJC_CLASS_$_MPMediaPropertyPredicate"]),
                write_stub(root, "/System/Library/Frameworks/MetricKit.framework/Versions/A/MetricKit", [
                    "_OBJC_CLASS_$_MXMetricManager"]),
                write_stub(root, "/System/Library/Frameworks/Automator.framework/Versions/A/Automator", [
                    "_OBJC_CLASS_$_AMWorkflow"]),
            ]
        elif args.sysctl_ext_form_exchandler_devicecheck:
            test_source = Path(__file__).resolve().parent / "guest" / "sysctl_ext_form_exchandler_devicecheck_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp", "_sysctlbyname", "_confstr", "_getloadavg"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/usr/lib/libform.5.4.dylib", ["_new_field", "_field_info", "_free_field"]),
                write_stub(root, "/System/Library/Frameworks/ExceptionHandling.framework/Versions/A/ExceptionHandling", [
                    "_OBJC_CLASS_$_NSExceptionHandler"]),
                write_stub(root, "/System/Library/Frameworks/OpenDirectory.framework/Versions/A/OpenDirectory", [
                    "_OBJC_CLASS_$_ODSession"]),
                write_stub(root, "/System/Library/Frameworks/ServiceManagement.framework/Versions/A/ServiceManagement", [
                    "_OBJC_CLASS_$_SMAppService"]),
                write_stub(root, "/System/Library/Frameworks/DeviceCheck.framework/Versions/A/DeviceCheck", [
                    "_OBJC_CLASS_$_DCDevice"]),
            ]
        elif args.procinfo_kerberos_gss_ldap_bt_wlan:
            test_source = Path(__file__).resolve().parent / "guest" / "procinfo_kerberos_gss_ldap_bt_wlan_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp", "_strstr", "_getpid", "_free",
                    "_proc_pidinfo", "_pthread_setname_np", "_pthread_threadid_np"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject"]),
                write_stub(root, "/System/Library/Frameworks/Kerberos.framework/Versions/A/Kerberos", [
                    "_krb5_init_context", "_krb5_parse_name", "_krb5_unparse_name",
                    "_krb5_free_principal", "_krb5_free_context"]),
                write_stub(root, "/System/Library/Frameworks/GSS.framework/Versions/A/GSS", [
                    "_gss_display_status", "_gss_release_buffer"]),
                write_stub(root, "/System/Library/Frameworks/LDAP.framework/Versions/A/LDAP", [
                    "_ldap_err2string"]),
                write_stub(root, "/System/Library/Frameworks/IOBluetooth.framework/Versions/A/IOBluetooth", [
                    "_OBJC_CLASS_$_IOBluetoothSDPUUID"]),
                write_stub(root, "/System/Library/Frameworks/CoreWLAN.framework/Versions/A/CoreWLAN", [
                    "_OBJC_CLASS_$_CWWiFiClient"]),
            ]
        elif args.sockopts_coremedia_collab_sb_zlib:
            test_source = Path(__file__).resolve().parent / "guest" / "sockopts_coremedia_collab_sb_zlib_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_memcmp", "_strlen",
                    "_socket", "_setsockopt", "_getsockopt", "_close"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject"]),
                write_stub(root, "/usr/lib/libz.1.dylib", ["_compress2", "_uncompress", "_crc32"]),
                write_stub(root, "/usr/lib/libcharset.1.dylib", ["_locale_charset"]),
                write_stub(root, "/usr/lib/libenergytrace.dylib", ["_entr_shouldtrace"]),
                write_stub(root, "/System/Library/Frameworks/CoreMedia.framework/Versions/A/CoreMedia", [
                    "_CMTimeMake", "_CMTimeAdd", "_CMTimeGetSeconds"]),
                write_stub(root, "/System/Library/Frameworks/ScriptingBridge.framework/Versions/A/ScriptingBridge", [
                    "_OBJC_CLASS_$_SBObject"]),
                write_stub(root, "/System/Library/Frameworks/Collaboration.framework/Versions/A/Collaboration", [
                    "_OBJC_CLASS_$_CBIdentityAuthority"]),
                write_stub(root, "/System/Library/Frameworks/DirectoryService.framework/Versions/A/DirectoryService", [
                    "_dsGetDataLength"]),
            ]
        elif args.kqueue_vm_fs_cv_imageio_ls_mecab:
            test_source = Path(__file__).resolve().parent / "guest" / "kqueue_vm_fs_cv_imageio_ls_mecab_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp", "_strlen", "_getpid",
                    "_kqueue", "_kevent64", "_close", "_socketpair", "_setsockopt", "_getsockopt"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFArrayGetCount", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/CoreVideo.framework/Versions/A/CoreVideo", [
                    "_CVPixelBufferCreate", "_CVPixelBufferGetWidth", "_CVPixelBufferGetHeight",
                    "_CVPixelBufferLockBaseAddress", "_CVPixelBufferGetBaseAddress",
                    "_CVPixelBufferUnlockBaseAddress", "_CVPixelBufferRelease"]),
                write_stub(root, "/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO", [
                    "_CGImageSourceCopyTypeIdentifiers", "_CGImageDestinationCopyTypeIdentifiers"]),
                write_stub(root, "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices", [
                    "_kUTTagClassFilenameExtension", "_kUTTypeData",
                    "_UTTypeCreatePreferredIdentifierForTag", "_UTTypeConformsTo"]),
                write_stub(root, "/usr/lib/libmecab.dylib", ["_mecab_version"]),
                write_stub(root, "/usr/lib/libxar.1.dylib", ["_xar_open"]),
            ]
        elif args.fdsocket_vimage_ate_shazam:
            test_source = Path(__file__).resolve().parent / "guest" / "fdsocket_vimage_ate_match_shazam_oslog_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_strcmp", "_getpid",
                    "_socket", "_socketpair", "_close", "_proc_pidfdinfo",
                    "_mach_thread_self", "_thread_info",
                    "__dispatch_source_type_memorypressure", "_dispatch_get_global_queue",
                    "_dispatch_source_create", "_dispatch_resume",
                    "_dispatch_source_cancel", "_dispatch_release"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/vImage", [
                    "_vImageBoxConvolve_Planar8"]),
                write_stub(root, "/usr/lib/libate.dylib", ["_at_encoder_get_version"]),
                write_stub(root, "/System/Library/Frameworks/PushKit.framework/Versions/A/PushKit", [
                    "_OBJC_CLASS_$_PKPushRegistry"]),
            ]
        elif args.commpage_neon_vimage_shazam_oslog:
            test_source = Path(__file__).resolve().parent / "guest" / "commpage_neon_vimage_shazam_oslog_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_memset", "_calloc", "_strcmp"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSDictionary"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/vImage", [
                    "_vImageBoxConvolve_Planar8"]),
                write_stub(root, "/System/Library/Frameworks/ShazamKit.framework/Versions/A/ShazamKit", [
                    "_OBJC_CLASS_$_SHMediaItem"]),
                write_stub(root, "/System/Library/Frameworks/OSLog.framework/Versions/A/OSLog", [
                    "_OBJC_CLASS_$_OSLogStore"]),
            ]
        elif args.arm_extensions:
            test_source = Path(__file__).resolve().parent / "guest" / "arm_extensions_probe.m"
            compiler.extend(["-march=armv8.5-a+fp16fml+rcpc+flagm", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_sysctlbyname", "_memcpy", "_memset"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", ["_objc_msgSend", "_objc_autoreleasePoolPush",
                    "_objc_autoreleasePoolPop", "_objc_alloc", "_objc_alloc_init", "_objc_release"]),
                write_stub(root, install_name, [symbol]),
                write_stub(root, "/System/Library/Frameworks/Virtualization.framework/Versions/A/Virtualization",
                           ["_OBJC_CLASS_$_VZVirtualMachineConfiguration"]),
                write_stub(root, "/System/Library/Frameworks/CoreMotion.framework/Versions/A/CoreMotion",
                           ["_OBJC_CLASS_$_CMMotionActivity"]),
            ]
        elif args.registered_ports:
            test_source = Path(__file__).resolve().parent / "guest" / "registered_ports_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_getpid", "_strcmp", "_snprintf", "_memset"]),
                write_stub(root, install_name, [symbol, "_mach_task_self_", "_mach_thread_self", "_mach_host_self",
                    "_mach_ports_register", "_mach_port_allocate_name", "_mach_port_allocate_qos", "_mach_port_allocate_full",
                    "__kernelrpc_mach_port_construct", "__kernelrpc_mach_port_insert_right", "_mach_port_get_context",
                    "_mach_port_insert_right", "_mach_port_get_refs", "_mach_port_deallocate", "_mach_port_destroy",
                    "_mach_port_kobject", "_mach_port_kernel_object", "_mach_port_kobject_description",
                    "_task_create_identity_token", "_mach_vm_deallocate"]),
            ]
        elif args.port_namespace:
            test_source = Path(__file__).resolve().parent / "guest" / "port_namespace_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_memset"]),
                write_stub(root, install_name, [symbol, "_mach_task_self_", "_mach_port_allocate", "_mach_port_rename",
                    "_mach_port_set_mscount", "_mach_port_set_seqno", "_mach_port_insert_member", "_mach_port_get_set_status",
                    "_mach_port_space_basic_info", "_mach_port_get_attributes", "__kernelrpc_mach_port_get_attributes",
                    "_mach_port_guard", "_mach_port_assert_attributes", "_mach_port_unguard", "_mach_vm_deallocate",
                    "_mach_port_get_service_port_info", "__kernelrpc_mach_port_special_reply_port_reset_link", "_mach_port_destroy"]),
            ]
        elif args.task_migs_linalg_quad_multipeer_pencil:
            test_source = Path(__file__).resolve().parent / "guest" / "task_migs_linalg_quad_multipeer_pencil_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_strcmp", "_mach_task_self_", "_mach_thread_self", "_mach_port_deallocate",
                    "_mach_task_is_self", "_task_inspect", "_task_get_exc_guard_behavior", "_task_set_exc_guard_behavior",
                    "_task_set_phys_footprint_limit", "_task_suspend2", "_task_resume2", "_task_purgable_info",
                    "_task_create_identity_token", "_task_identity_token_get_task_port",
                    "_task_get_mach_voucher", "_task_set_mach_voucher", "_task_swap_mach_voucher",
                    "_thread_get_mach_voucher", "_thread_set_mach_voucher", "_thread_swap_mach_voucher"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop",
                    "_objc_alloc", "_objc_alloc_init", "_objc_opt_new", "_objc_release", "_objc_retain"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSObject", "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSData"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libLinearAlgebra.dylib", [
                    "_la_matrix_from_double_buffer", "_la_matrix_product", "_la_matrix_to_double_buffer", "_la_release"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libQuadrature.dylib", [
                    "_quadrature_integrate"]),
                write_stub(root, "/System/Library/Frameworks/MultipeerConnectivity.framework/Versions/A/MultipeerConnectivity", [
                    "_OBJC_CLASS_$_MCPeerID"]),
                write_stub(root, "/System/Library/Frameworks/PencilKit.framework/Versions/A/PencilKit", [
                    "_OBJC_CLASS_$_PKDrawing"]),
                write_stub(root, "/System/Library/Frameworks/Symbols.framework/Versions/A/Symbols", [
                    "_OBJC_CLASS_$_NSSymbolPulseEffect"]),
            ]
        elif args.ml_frameworks:
            test_source = Path(__file__).resolve().parent / "guest" / "ml_frameworks_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_strcmp", "_memset", "_bzero"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSArray", "_OBJC_CLASS_$_NSNumber", "_OBJC_CLASS_$_NSURL"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libBLAS.dylib", [
                    "_cblas_sgemm"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libLAPACK.dylib", [
                    "_sgesv_"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vImage.framework/Versions/A/vImage", [
                    "_vImageScale_ARGB8888"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libBNNS.dylib", [
                    "_BNNSFilterCreateFullyConnectedLayer", "_BNNSFilterApply", "_BNNSFilterDestroy"]),
                write_stub(root, "/System/Library/Frameworks/CoreData.framework/Versions/A/CoreData", [
                    "_OBJC_CLASS_$_NSManagedObjectModel", "_OBJC_CLASS_$_NSEntityDescription",
                    "_OBJC_CLASS_$_NSAttributeDescription", "_OBJC_CLASS_$_NSPersistentStoreCoordinator",
                    "_OBJC_CLASS_$_NSManagedObjectContext", "_OBJC_CLASS_$_NSFetchRequest"]),
                write_stub(root, "/System/Library/Frameworks/CoreML.framework/Versions/A/CoreML", [
                    "_OBJC_CLASS_$_MLMultiArray"]),
                write_stub(root, "/System/Library/Frameworks/SceneKit.framework/Versions/A/SceneKit", [
                    "_OBJC_CLASS_$_SCNScene", "_OBJC_CLASS_$_SCNBox", "_OBJC_CLASS_$_SCNNode"]),
            ]
        elif args.avfoundation_media:
            test_source = Path(__file__).resolve().parent / "guest" / "avfoundation_media_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_usleep", "_memset", "_bzero", "__NSConcreteGlobalBlock"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDataCreateMutable", "_CFDataGetLength", "_CFStringCreateWithCString", "_CFRelease"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSURL",
                    "_OBJC_CLASS_$_NSNumber", "_OBJC_CLASS_$_NSDictionary"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGColorSpaceCreateDeviceRGB", "_CGBitmapContextCreate",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect",
                    "_CGBitmapContextCreateImage", "_CGImageGetWidth", "_CGImageGetHeight"]),
                write_stub(root, "/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO", [
                    "_CGImageDestinationCreateWithData", "_CGImageDestinationAddImage",
                    "_CGImageDestinationFinalize", "_CGImageSourceCreateWithData",
                    "_CGImageSourceCreateImageAtIndex"]),
                write_stub(root, "/System/Library/Frameworks/CoreVideo.framework/Versions/A/CoreVideo", [
                    "_CVPixelBufferCreate", "_CVPixelBufferLockBaseAddress",
                    "_CVPixelBufferUnlockBaseAddress", "_CVPixelBufferGetBaseAddress",
                    "_CVPixelBufferGetBytesPerRow"]),
                write_stub(root, "/System/Library/Frameworks/CoreMedia.framework/Versions/A/CoreMedia", [
                    "_CMSampleBufferGetImageBuffer"]),
                write_stub(root, "/System/Library/Frameworks/VideoToolbox.framework/Versions/A/VideoToolbox", [
                    "_VTApplyRestrictions", "_VTPixelTransferSessionCreate",
                    "_VTPixelTransferSessionTransferImage", "_VTPixelTransferSessionInvalidate"]),
                write_stub(root, "/System/Library/Frameworks/AVFAudio.framework/Versions/A/AVFAudio", [
                    "_OBJC_CLASS_$_AVAudioFormat", "_OBJC_CLASS_$_AVAudioPCMBuffer", "_OBJC_CLASS_$_AVAudioFile"]),
                write_stub(root, "/System/Library/Frameworks/AVFoundation.framework/Versions/A/AVFoundation", [
                    "_OBJC_CLASS_$_AVAssetWriter", "_OBJC_CLASS_$_AVAssetWriterInput",
                    "_OBJC_CLASS_$_AVAssetWriterInputPixelBufferAdaptor",
                    "_OBJC_CLASS_$_AVURLAsset", "_OBJC_CLASS_$_AVAssetReader",
                    "_OBJC_CLASS_$_AVAssetReaderTrackOutput"]),
            ]
        elif args.fault_recovery:
            test_source = Path(__file__).resolve().parent / "guest" / "fault_recovery_probe.c"
            stubs = [write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_sigaction", "_sigaltstack", "_mmap", "_mprotect", "_munmap", "_puts", "__exit"])]
        elif args.mach_exc:
            test_source = Path(__file__).resolve().parent / "guest" / "mach_exc_probe.c"
            stubs = [write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_mach_task_self_", "_mach_port_allocate", "_mach_port_insert_right",
                "_task_set_exception_ports", "_task_get_exception_ports", "_task_swap_exception_ports",
                "_mach_msg", "_pthread_create", "_pthread_join", "_sigaction",
                "_mmap", "_mprotect", "_munmap", "_puts"])]
        elif args.iokit_skylight:
            test_source = Path(__file__).resolve().parent / "guest" / "iokit_skylight_probe.c"
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFNumberCreate",
                    "_CFArrayGetCount", "_CFRelease",
                    "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                write_stub(root, "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface", [
                    "_IOSurfaceCreate", "_IOSurfaceLookup", "_IOSurfaceCreateMachPort", "_IOSurfaceLookupFromMachPort",
                    "_IOSurfaceGetID", "_IOSurfaceGetWidth", "_IOSurfaceGetHeight",
                    "_IOSurfaceGetBytesPerRow", "_IOSurfaceGetBaseAddress", "_IOSurfaceLock", "_IOSurfaceUnlock",
                    "_kIOSurfaceWidth", "_kIOSurfaceHeight", "_kIOSurfaceBytesPerElement", "_kIOSurfacePixelFormat"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGColorSpaceCreateDeviceRGB", "_CGBitmapContextCreate",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect"]),
                write_stub(root, "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/SkyLight", [
                    "_SLSNewConnection"]),
                write_stub(root, "/System/Library/Frameworks/Metal.framework/Versions/A/Metal", [
                    "_MTLCopyAllDevices"]),
            ]
        elif args.metal or args.metal_compute or args.metal_shaders or args.appkit_metal:
            test_source = Path(__file__).resolve().parent / "guest" / (
                "appkit_metal_probe.m" if args.appkit_metal else
                ("metal_compute_probe.m" if args.metal_compute else
                 ("metal_shaders_probe.m" if args.metal_shaders else "metal_probe.m")))
            compiler.extend(["-fno-objc-exceptions", "-fblocks"])
            # Compile the MacOSArmMetal.bundle ARM64 Metal driver plugin into /System/Library/Extensions!
            bundle_dir = root / "System" / "Library" / "Extensions" / "MacOSArmMetal.bundle" / "Contents"
            (bundle_dir / "MacOS").mkdir(parents=True, exist_ok=True)
            (bundle_dir / "Info.plist").write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                '<plist version="1.0"><dict>\n'
                '<key>CFBundleIdentifier</key><string>com.macosarm.MacOSArmMetal</string>\n'
                '<key>CFBundleName</key><string>MacOSArmMetal</string>\n'
                '<key>CFBundleExecutable</key><string>MacOSArmMetal</string>\n'
                '<key>CFBundlePackageType</key><string>BNDL</string>\n'
                '<key>NSPrincipalClass</key><string>MacOSArmMTLDevice</string>\n'
                '</dict></plist>\n',
                encoding="utf-8",
            )
            plugin_src = Path(__file__).resolve().parent / "guest" / "macosarm_metal_plugin.m"
            plugin_obj = root / "macosarm_metal_plugin.o"
            plugin_stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_mach_task_self_", "_malloc", "_realloc", "_free", "_memcpy", "_strlen", "_strstr",
                    "_open", "_read", "_close", "_dispatch_data_create_map", "_dispatch_release", "__Block_copy", "__Block_release"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_alloc", "_objc_alloc_init", "_objc_release", "_objc_retain", "_objc_autorelease",
                    "_objc_msgSend", "_objc_msgSendSuper2", "__objc_empty_cache",
                    "_OBJC_CLASS_$_NSObject", "_OBJC_METACLASS_$_NSObject"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit", [
                    "_IOServiceOpen", "_IOServiceClose", "_IOConnectCallMethod"]),
                write_stub(root, "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface", [
                    "_IOSurfaceGetID"]),
                write_stub(root, "/System/Library/Frameworks/Metal.framework/Versions/A/Metal", [
                    "_OBJC_CLASS_$__MTLDevice", "_OBJC_METACLASS_$__MTLDevice"]),
            ]
            # Compile a real LLVM bitcode compute kernel (air_blend) and package into Apple MTLB /shaders.metallib!
            air_src = root / "air_blend.c"
            air_bc = root / "air_blend.bc"
            air_src.write_text(
                "#include <stdint.h>\n"
                "void air_blend(const float *a, const float *b, float *out, const float *k, uint32_t tid) {\n"
                "    float x = a[tid]; float y = b[tid]; float s = k[0];\n"
                "    out[tid] = __builtin_sqrtf(x * x + y * y) * s + 1.0f;\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run([str(args.clang.resolve()), "-target", "arm64-apple-macos15", "-O2", "-ffreestanding",
                            "-emit-llvm", "-c", str(air_src), "-o", str(air_bc)], check=True, timeout=tool_timeout)
            bc_bytes = air_bc.read_bytes()
            def mtlb_tag(tag: bytes, payload: bytes) -> bytes:
                return tag + struct.pack("<H", len(payload)) + payload
            grp = (
                mtlb_tag(b"NAME", b"air_blend\x00")
                + mtlb_tag(b"TYPE", b"\x02")
                + mtlb_tag(b"MDSZ", struct.pack("<Q", len(bc_bytes)))
                + mtlb_tag(b"OFFT", struct.pack("<QQQ", 0, 0, 0))
                + b"ENDT"
            )
            flist = struct.pack("<I", 1) + struct.pack("<I", len(grp) + 4) + grp
            flist_off = 88
            bc_off = flist_off + len(flist)
            total_sz = bc_off + len(bc_bytes)
            hdr = bytearray(88)
            hdr[0:4] = b"MTLB"
            struct.pack_into("<HHHBBHH", hdr, 4, 0x8000, 2, 7, 0, 1, 15, 0)
            struct.pack_into("<QQQ", hdr, 16, total_sz, flist_off, len(flist))
            struct.pack_into("<QQ", hdr, 72, bc_off, len(bc_bytes))
            (root / "shaders.metallib").write_bytes(bytes(hdr) + flist + bc_bytes)
            # Also compile real LLVM/AIR Vertex + Fragment graphics shaders into /graphics.metallib!
            gfx_src = root / "air_gfx.c"
            gfx_bc = root / "air_gfx.bc"
            gfx_src.write_text(
                "void air_vs(const float *pos, const float *col, const float *uv, const float *mvp,\n"
                "            float *out_pos, float *out_col, float *out_uv) {\n"
                "    float x = pos[0], y = pos[1], z = pos[2], w = pos[3];\n"
                "    out_pos[0] = mvp[0]*x + mvp[4]*y + mvp[8]*z + mvp[12]*w;\n"
                "    out_pos[1] = mvp[1]*x + mvp[5]*y + mvp[9]*z + mvp[13]*w;\n"
                "    out_pos[2] = mvp[2]*x + mvp[6]*y + mvp[10]*z + mvp[14]*w;\n"
                "    out_pos[3] = mvp[3]*x + mvp[7]*y + mvp[11]*z + mvp[15]*w;\n"
                "    out_col[0] = col[0]; out_col[1] = col[1]; out_col[2] = col[2]; out_col[3] = col[3];\n"
                "    out_uv[0] = uv[0]; out_uv[1] = uv[1];\n"
                "}\n"
                "void air_fs(const float *col, const float *uv, const float *tint, float *out_col) {\n"
                "    out_col[0] = col[0] * tint[0];\n"
                "    out_col[1] = col[1] * tint[1];\n"
                "    out_col[2] = col[2] * tint[2];\n"
                "    out_col[3] = col[3] * tint[3];\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.run([str(args.clang.resolve()), "-target", "arm64-apple-macos15", "-O2",
                            "-emit-llvm", "-c", str(gfx_src), "-o", str(gfx_bc)], check=True, timeout=tool_timeout)
            gbc = gfx_bc.read_bytes()
            grp_vs = (
                mtlb_tag(b"NAME", b"air_vs\x00")
                + mtlb_tag(b"TYPE", b"\x00")
                + mtlb_tag(b"MDSZ", struct.pack("<Q", len(gbc)))
                + mtlb_tag(b"OFFT", struct.pack("<QQQ", 0, 0, 0))
                + b"ENDT"
            )
            grp_fs = (
                mtlb_tag(b"NAME", b"air_fs\x00")
                + mtlb_tag(b"TYPE", b"\x01")
                + mtlb_tag(b"MDSZ", struct.pack("<Q", len(gbc)))
                + mtlb_tag(b"OFFT", struct.pack("<QQQ", 0, 0, len(gbc)))
                + b"ENDT"
            )
            gflist = (
                struct.pack("<I", 2)
                + struct.pack("<I", len(grp_vs) + 4) + grp_vs
                + struct.pack("<I", len(grp_fs) + 4) + grp_fs
            )
            gblob = gbc + gbc
            g_flist_off = 88
            g_bc_off = g_flist_off + len(gflist)
            ghdr = bytearray(88)
            ghdr[0:4] = b"MTLB"
            struct.pack_into("<HHHBBHH", ghdr, 4, 0x8000, 2, 7, 0, 1, 15, 0)
            struct.pack_into("<QQQ", ghdr, 16, g_bc_off + len(gblob), g_flist_off, len(gflist))
            struct.pack_into("<QQ", ghdr, 72, g_bc_off, len(gblob))
            (root / "graphics.metallib").write_bytes(bytes(ghdr) + gflist + gblob)
            subprocess.run([*compiler, "-O2", "-fPIC", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(plugin_src), "-o", str(plugin_obj)], check=True, timeout=tool_timeout)
            linker = args.linker.resolve()
            flavor = [] if linker.name.startswith("ld64.lld") else ["-flavor", "darwin"]
            subprocess.run([
                str(linker), *flavor, "-dylib", "-arch", "arm64", "-platform_version", "macos", version, version,
                "-install_name", "/System/Library/Extensions/MacOSArmMetal.bundle/Contents/MacOS/MacOSArmMetal",
                "-fixup_chains", "-o", str(bundle_dir / "MacOS" / "MacOSArmMetal"),
                str(plugin_obj), *plugin_stubs,
            ], check=True, timeout=tool_timeout)
            if args.appkit_metal:
                if coretext_font is not None:
                    fonts_dir = root / "System" / "Library" / "Fonts"
                    fonts_dir.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(coretext_font, fonts_dir / "Arial.ttf")
                stubs = [
                    write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_fflush", "_memset", "_bzero", "__NSConcreteStackBlock"]),
                    write_stub(root, "/usr/lib/libobjc.A.dylib", [
                        "_objc_alloc", "_objc_alloc_init", "_objc_msgSend", "_objc_release", "__objc_empty_cache",
                        "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                    write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                        "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFNumberCreate", "_CFRelease",
                        "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                    write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                        "_OBJC_CLASS_$_NSString", "_OBJC_METACLASS_$_NSObject"]),
                    write_stub(root, "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface", [
                        "_IOSurfaceCreate", "_kIOSurfaceWidth", "_kIOSurfaceHeight",
                        "_kIOSurfaceBytesPerElement", "_kIOSurfacePixelFormat"]),
                    write_stub(root, "/System/Library/Frameworks/Metal.framework/Versions/A/Metal", [
                        "_MTLCreateSystemDefaultDevice",
                        "_OBJC_CLASS_$_MTLTextureDescriptor", "_OBJC_CLASS_$_MTLRenderPassDescriptor",
                        "_OBJC_CLASS_$_MTLRenderPipelineDescriptor"]),
                    write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                        "_OBJC_CLASS_$_CATransaction", "_OBJC_CLASS_$_CAMetalLayer"]),
                    write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", [
                        "_OBJC_CLASS_$_NSApplication", "_OBJC_CLASS_$_NSWindow", "_OBJC_CLASS_$_NSView", "_OBJC_METACLASS_$_NSView"]),
                ]
            else:
                stubs = [
                    write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "_strncmp", "__NSConcreteStackBlock", "__NSConcreteGlobalBlock"]),
                    write_stub(root, "/usr/lib/libobjc.A.dylib", [
                        "_objc_alloc_init", "_objc_msgSend", "_objc_release", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                    write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                        "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFNumberCreate", "_CFRelease",
                        "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                    write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                        "_OBJC_CLASS_$_NSString"]),
                    write_stub(root, "/System/Library/Frameworks/IOSurface.framework/Versions/A/IOSurface", [
                        "_IOSurfaceCreate", "_IOSurfaceGetBaseAddress", "_IOSurfaceLock", "_IOSurfaceUnlock",
                        "_kIOSurfaceWidth", "_kIOSurfaceHeight", "_kIOSurfaceBytesPerElement", "_kIOSurfacePixelFormat"]),
                    write_stub(root, "/System/Library/Frameworks/Metal.framework/Versions/A/Metal", [
                        "_MTLCreateSystemDefaultDevice",
                        "_OBJC_CLASS_$_MTLTextureDescriptor", "_OBJC_CLASS_$_MTLRenderPassDescriptor",
                        "_OBJC_CLASS_$_MTLRenderPipelineDescriptor", "_OBJC_CLASS_$_MTLSamplerDescriptor"]),
                ]
        elif args.fs_b7:
            test_source = Path(__file__).resolve().parent / "guest" / "fs_b7_probe.c"
            stubs = [write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_open", "_read", "_write", "_close", "_chmod", "_chown", "_chflags",
                "_renameatx_np", "_exchangedata", "_setattrlist", "_fsetattrlist",
                "_fsgetpath", "_stat", "_memcmp", "_strcmp", "_puts"])]
        elif args.pty:
            test_source = Path(__file__).resolve().parent / "guest" / "pty_probe.c"
            stubs = [write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_posix_openpt", "_grantpt", "_unlockpt", "_ptsname", "_ttyname", "_isatty",
                "_open", "_read", "_write", "_close", "_dup2", "_ioctl",
                "_tcgetattr", "_tcsetattr", "_tcsetpgrp", "_tcgetpgrp",
                "_setsid", "_setpgid", "_getpgid", "_getsid", "_getpid",
                "_fork", "_waitpid", "__exit", "_strcmp", "_memcmp", "_puts"])]
        elif args.audio_security:
            test_source = Path(__file__).resolve().parent / "guest" / "audio_security_probe.m"
            compiler.extend(["-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_bootstrap_port", "_mach_task_self_", "_bootstrap_look_up",
                    "_mach_port_allocate", "_mach_msg", "_sin", "_memcmp", "_strcmp", "_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue", "_CFDictionaryGetValue",
                    "_CFNumberCreate", "_CFDataCreate", "_CFDataGetBytePtr", "_CFDataGetLength",
                    "_CFStringCreateWithCString", "_CFStringGetCString",
                    "_CFURLCreateWithFileSystemPath", "_CFRelease",
                    "_kCFBooleanTrue", "_kCFBooleanFalse",
                    "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGColorSpaceCreateDeviceRGB", "_CGColorSpaceRelease",
                    "_CGBitmapContextCreate", "_CGContextRelease"]),
                write_stub(root, "/System/Library/Frameworks/Security.framework/Versions/A/Security", [
                    "_SecRandomCopyBytes", "_kSecRandomDefault", "_kSecAttrKeyType",
                    "_kSecAttrKeyTypeECSECPrimeRandom", "_kSecAttrKeySizeInBits",
                    "_kSecAttrIsPermanent", "_kSecUseDataProtectionKeychain",
                    "_kSecKeyAlgorithmECDSASignatureMessageX962SHA256",
                    "_kSecClass", "_kSecClassGenericPassword", "_kSecAttrService",
                    "_kSecAttrAccount", "_kSecValueData", "_kSecReturnData", "_kSecReturnAttributes",
                    "_SecKeyCreateRandomKey", "_SecKeyCopyPublicKey",
                    "_SecKeyCreateSignature", "_SecKeyVerifySignature",
                    "_SecItemAdd", "_SecItemCopyMatching", "_SecItemUpdate", "_SecItemDelete"]),
                write_stub(root, "/System/Library/Frameworks/CoreImage.framework/Versions/A/CoreImage", [
                    "_OBJC_CLASS_$_CIContext", "_OBJC_CLASS_$_CIImage",
                    "_OBJC_CLASS_$_CIFilter", "_OBJC_CLASS_$_CIColor",
                    "_kCIContextUseSoftwareRenderer"]),
                write_stub(root, "/System/Library/PrivateFrameworks/AudioToolboxCore.framework/Versions/A/AudioToolboxCore", [
                    "_AudioConverterNew", "_AudioConverterConvertBuffer", "_AudioConverterDispose",
                    "_AudioFileCreateWithURL", "_AudioFileOpenURL",
                    "_AudioFileWriteBytes", "_AudioFileReadBytes", "_AudioFileClose"]),
            ]
        elif args.http_net:
            test_source = Path(__file__).resolve().parent / "guest" / "network_http_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_socket", "_bind", "_listen", "_accept", "_getsockname", "_setsockopt",
                    "_recv", "_send", "_close", "_pthread_create", "_pthread_join",
                    "_dispatch_semaphore_create", "_dispatch_semaphore_signal",
                    "_dispatch_semaphore_wait", "_dispatch_time",
                    "__NSConcreteStackBlock", "__Block_object_assign", "__Block_object_dispose",
                    "_snprintf", "_strcmp", "_memcmp", "_memcpy", "_bzero", "_strlen", "_strstr", "_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_OBJC_CLASS_$_NSURL"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString"]),
                write_stub(root, "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork", [
                    "_OBJC_CLASS_$_NSURLSession", "_OBJC_CLASS_$_NSURLSessionConfiguration"]),
                write_stub(root, "/usr/lib/libcurl.4.dylib", [
                    "_curl_global_init", "_curl_easy_init", "_curl_easy_setopt",
                    "_curl_easy_perform", "_curl_easy_getinfo", "_curl_easy_cleanup",
                    "_curl_slist_append", "_curl_slist_free_all"]),
                write_stub(root, "/usr/lib/libarchive.2.dylib", [
                    "_archive_write_new", "_archive_write_set_format_ustar", "_archive_write_open_memory",
                    "_archive_entry_new", "_archive_entry_set_pathname", "_archive_entry_set_size",
                    "_archive_entry_set_filetype", "_archive_entry_set_perm",
                    "_archive_write_header", "_archive_write_data", "_archive_entry_free",
                    "_archive_write_close", "_archive_write_free",
                    "_archive_read_new", "_archive_read_support_format_tar", "_archive_read_open_memory",
                    "_archive_read_next_header", "_archive_entry_pathname", "_archive_read_data",
                    "_archive_read_free"]),
                write_stub(root, "/usr/lib/libbz2.1.0.dylib", [
                    "_BZ2_bzBuffToBuffCompress", "_BZ2_bzBuffToBuffDecompress"]),
            ]
        elif args.system_stack:
            test_source = Path(__file__).resolve().parent / "guest" / "system_stack_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_dispatch_queue_create", "_dispatch_semaphore_create", "_dispatch_semaphore_signal",
                    "_dispatch_semaphore_wait", "_dispatch_time",
                    "_dispatch_data_create", "_dispatch_data_create_map", "_dispatch_data_get_size",
                    "__NSConcreteStackBlock", "__NSConcreteGlobalBlock",
                    "__Block_object_assign", "__Block_object_dispose",
                    "_CC_SHA256", "_CCHmac", "_CCCrypt", "_CCKeyDerivationPBKDF",
                    "_snprintf", "_strcmp", "_memcmp", "_memcpy", "_bzero", "_strlen", "_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSDictionary",
                    "_OBJC_CLASS_$_NSRegularExpression", "_OBJC_CLASS_$_NSKeyedArchiver",
                    "_OBJC_CLASS_$_NSKeyedUnarchiver"]),
                write_stub(root, "/usr/lib/libcompression.dylib", [
                    "_compression_encode_buffer", "_compression_decode_buffer"]),
                write_stub(root, "/usr/lib/libxml2.2.dylib", [
                    "_xmlReadMemory", "_xmlFreeDoc", "_xmlXPathNewContext",
                    "_xmlXPathEvalExpression", "_xmlXPathFreeObject", "_xmlXPathFreeContext"]),
                write_stub(root, "/System/Library/Frameworks/Network.framework/Versions/A/Network", [
                    "__nw_parameters_configure_protocol_disable",
                    "__nw_parameters_configure_protocol_default_configuration",
                    "__nw_content_context_default_message",
                    "_nw_parameters_create_secure_tcp",
                    "_nw_listener_create", "_nw_listener_set_queue",
                    "_nw_listener_set_state_changed_handler", "_nw_listener_set_new_connection_handler",
                    "_nw_listener_start", "_nw_listener_cancel", "_nw_listener_get_port",
                    "_nw_endpoint_create_host", "_nw_connection_create", "_nw_connection_set_queue",
                    "_nw_connection_set_state_changed_handler", "_nw_connection_start",
                    "_nw_connection_cancel", "_nw_connection_send", "_nw_connection_receive"]),
            ]
        elif args.tls_https:
            test_source = Path(__file__).resolve().parent / "guest" / "tls_https_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_dispatch_queue_create", "_dispatch_semaphore_create", "_dispatch_semaphore_signal",
                    "_dispatch_semaphore_wait", "_dispatch_time",
                    "_dispatch_data_create", "_dispatch_data_create_map",
                    "__NSConcreteStackBlock", "__NSConcreteGlobalBlock",
                    "__Block_object_assign", "__Block_object_dispose",
                    "_open", "_write", "_close", "_snprintf", "_memcmp", "_memcpy", "_bzero", "_strlen", "_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDataCreate", "_CFArrayCreate", "_CFArrayGetCount",
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue",
                    "_CFNumberCreate", "_CFStringCreateWithCString", "_CFDateCreate", "_CFRelease",
                    "_kCFTypeArrayCallBacks", "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks",
                    "_OBJC_CLASS_$_NSURL"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSObject"]),
                write_stub(root, "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork", [
                    "_OBJC_CLASS_$_NSURLSession", "_OBJC_CLASS_$_NSURLSessionConfiguration",
                    "_OBJC_CLASS_$_NSURLCredential"]),
                write_stub(root, "/System/Library/Frameworks/Security.framework/Versions/A/Security", [
                    "_kSecAttrKeyType", "_kSecAttrKeyTypeECSECPrimeRandom", "_kSecAttrKeyClass",
                    "_kSecAttrKeyClassPrivate", "_kSecAttrKeySizeInBits",
                    "_SecCertificateCreateWithData", "_SecKeyCreateWithData", "_SecIdentityCreate",
                    "_SecPolicyCreateSSL", "_SecTrustCreateWithCertificates",
                    "_SecTrustSetAnchorCertificates", "_SecTrustSetAnchorCertificatesOnly",
                    "_SecTrustSetVerifyDate", "_SecTrustEvaluateWithError", "_SecTrustGetTrustResult",
                    "_SecTrustGetCertificateCount", "_SecTrustCopyCertificateChain",
                    "_sec_identity_create_with_certificates", "_sec_trust_copy_ref",
                    "_sec_protocol_options_set_local_identity",
                    "_sec_protocol_options_set_min_tls_protocol_version",
                    "_sec_protocol_options_set_verify_block",
                    "_sec_protocol_metadata_get_negotiated_tls_protocol_version"]),
                write_stub(root, "/System/Library/Frameworks/Network.framework/Versions/A/Network", [
                    "__nw_parameters_configure_protocol_default_configuration",
                    "__nw_content_context_default_message",
                    "_nw_parameters_create_secure_tcp", "_nw_tls_copy_sec_protocol_options",
                    "_nw_listener_create", "_nw_listener_set_queue",
                    "_nw_listener_set_state_changed_handler", "_nw_listener_set_new_connection_handler",
                    "_nw_listener_start", "_nw_listener_cancel", "_nw_listener_get_port",
                    "_nw_endpoint_create_host", "_nw_connection_create", "_nw_connection_set_queue",
                    "_nw_connection_set_state_changed_handler", "_nw_connection_start",
                    "_nw_connection_cancel", "_nw_connection_send", "_nw_connection_receive"]),
                write_stub(root, "/usr/lib/libcurl.4.dylib", [
                    "_curl_global_init", "_curl_easy_init", "_curl_easy_setopt",
                    "_curl_easy_perform", "_curl_easy_getinfo", "_curl_easy_cleanup"]),
            ]
        elif args.dns:
            test_source = Path(__file__).resolve().parent / "guest" / "dns_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_getaddrinfo", "_freeaddrinfo", "_getnameinfo",
                    "_DNSServiceCreateConnection", "_DNSServiceGetAddrInfo",
                    "_DNSServiceQueryRecord", "_DNSServiceProcessResult", "_DNSServiceRefDeallocate",
                    "_dispatch_queue_create", "_dispatch_semaphore_create", "_dispatch_semaphore_signal",
                    "_dispatch_semaphore_wait", "_dispatch_time",
                    "_dispatch_data_create", "_dispatch_data_create_map",
                    "__NSConcreteStackBlock", "__NSConcreteGlobalBlock",
                    "__Block_object_assign", "__Block_object_dispose",
                    "_open", "_write", "_close", "_snprintf", "_memcmp", "_memcpy", "_strcmp", "_strlen", "_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_getClass", "_objc_allocateClassPair", "_objc_registerClassPair", "_class_addMethod",
                    "_sel_registerName", "_objc_msgSend",
                    "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFDataCreate", "_CFArrayCreate",
                    "_CFDictionaryCreateMutable", "_CFDictionarySetValue",
                    "_CFNumberCreate", "_CFRelease",
                    "_kCFTypeArrayCallBacks", "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks",
                    "_OBJC_CLASS_$_NSURL"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSString", "_OBJC_CLASS_$_NSObject"]),
                write_stub(root, "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork", [
                    "_OBJC_CLASS_$_NSURLSession", "_OBJC_CLASS_$_NSURLSessionConfiguration",
                    "_OBJC_CLASS_$_NSURLCredential"]),
                write_stub(root, "/System/Library/Frameworks/Security.framework/Versions/A/Security", [
                    "_kSecAttrKeyType", "_kSecAttrKeyTypeECSECPrimeRandom", "_kSecAttrKeyClass",
                    "_kSecAttrKeyClassPrivate", "_kSecAttrKeySizeInBits",
                    "_SecCertificateCreateWithData", "_SecKeyCreateWithData", "_SecIdentityCreate",
                    "_SecTrustSetAnchorCertificates", "_SecTrustSetAnchorCertificatesOnly",
                    "_SecTrustEvaluateWithError",
                    "_sec_identity_create_with_certificates", "_sec_trust_copy_ref",
                    "_sec_protocol_options_set_local_identity",
                    "_sec_protocol_options_set_min_tls_protocol_version",
                    "_sec_protocol_options_set_verify_block",
                    "_sec_protocol_metadata_get_negotiated_tls_protocol_version"]),
                write_stub(root, "/System/Library/Frameworks/Network.framework/Versions/A/Network", [
                    "__nw_parameters_configure_protocol_default_configuration",
                    "__nw_content_context_default_message",
                    "_nw_parameters_create_secure_tcp", "_nw_tls_copy_sec_protocol_options",
                    "_nw_listener_create", "_nw_listener_set_queue",
                    "_nw_listener_set_state_changed_handler", "_nw_listener_set_new_connection_handler",
                    "_nw_listener_start", "_nw_listener_cancel", "_nw_listener_get_port",
                    "_nw_endpoint_create_host", "_nw_connection_create", "_nw_connection_set_queue",
                    "_nw_connection_set_state_changed_handler", "_nw_connection_start",
                    "_nw_connection_cancel", "_nw_connection_send", "_nw_connection_receive"]),
                write_stub(root, "/usr/lib/libcurl.4.dylib", [
                    "_curl_global_init", "_curl_easy_init", "_curl_easy_setopt",
                    "_curl_easy_perform", "_curl_easy_getinfo", "_curl_easy_cleanup"]),
            ]
        elif args.fork_exec:
            test_source = Path(__file__).resolve().parent / "guest" / "fork_exec_probe.c"
            dst = root / "usr" / "bin" / "sort"
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not link_only:
                shutil.copy(args.fork_exec / "usr" / "bin" / "sort", dst)
            # Keep sort-only sysroots usable. When both additional stock
            # tools exist, run a bounded three-process pipeline as well.
            pipeline = [args.fork_exec / "usr/bin" / name for name in ("cut", "tr")]
            if link_only or all(path.is_file() for path in pipeline):
                if not link_only:
                    for path in pipeline:
                        shutil.copy(path, dst.parent / path.name)
                compiler.append("-DPROBE_STOCK_PIPELINE=1")
                expected_stdout = b"stock fork execve cut tr sort pipeline\n"
            stubs = [write_stub(root, "/usr/lib/libSystem.B.dylib", [
                "_fork", "_execve", "_pipe", "_dup2", "_close", "_read", "_write",
                "_waitpid", "_waitid", "_getpid", "_getppid", "_memcmp", "_puts", "_memset", "__exit"])]
        elif args.cpp_eh:
            test_source = Path(__file__).resolve().parent / "guest" / "cpp_eh_probe.cpp"
            compiler.append("-fexceptions")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts", "__Unwind_Resume"]),
                write_stub(root, "/usr/lib/libc++abi.dylib", [
                    "___cxa_allocate_exception", "___cxa_throw", "___cxa_begin_catch",
                    "___cxa_end_catch", "___gxx_personality_v0", "__ZSt9terminatev",
                    "__ZTVN10__cxxabiv117__class_type_infoE"]),
            ]
        elif args.coretext:
            test_source = Path(__file__).resolve().parent / "guest" / "coretext_probe.c"
            shutil.copyfile(coretext_font, root / "font.ttf")
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "_CFStringCreateWithCString", "_CFDictionaryCreate", "_CFAttributedStringCreate",
                    "_CFURLCreateFromFileSystemRepresentation", "_CFArrayGetCount",
                    "_CFRelease", "_kCFTypeDictionaryKeyCallBacks", "_kCFTypeDictionaryValueCallBacks"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGDataProviderCreateWithFilename", "_CGDataProviderRelease",
                    "_CGFontCreateWithDataProvider", "_CGFontRelease",
                    "_CGColorSpaceCreateDeviceRGB", "_CGColorSpaceRelease",
                    "_CGColorCreate", "_CGColorRelease", "_CGBitmapContextCreate",
                    "_CGContextSetRGBFillColor", "_CGContextFillRect", "_CGContextSetTextPosition",
                    "_CGContextSetShouldSmoothFonts", "_CGContextSetAllowsFontSmoothing", "_CGContextRelease"]),
                write_stub(root, "/System/Library/Frameworks/CoreText.framework/Versions/A/CoreText", [
                    "_CTFontCreateWithGraphicsFont", "_CTFontCreateUIFontForLanguage",
                    "_CTFontCreateWithName", "_CTFontGetGlyphCount", "_CTFontGetGlyphsForCharacters",
                    "_CTFontManagerCreateFontDescriptorsFromURL",
                    "_CTLineCreateWithAttributedString", "_CTLineDraw",
                    "_CTLineGetTypographicBounds", "_kCTFontAttributeName", "_kCTForegroundColorAttributeName"]),
            ]
        elif args.frameworks:
            test_source = Path(__file__).resolve().parent / "guest" / "frameworks_probe.m"
            compiler.extend(["-fblocks", "-fno-objc-exceptions"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", [
                    "_puts", "_free", "_strstr", "_memcmp", "_CC_SHA256",
                    "__NSConcreteStackBlock", "__Block_object_assign", "__Block_object_dispose"]),
                write_stub(root, "/usr/lib/libz.1.dylib", ["_compress2", "_uncompress"]),
                write_stub(root, "/usr/lib/libcompression.dylib", [
                    "_compression_encode_buffer", "_compression_decode_buffer"]),
                write_stub(root, "/usr/lib/libxml2.2.dylib", [
                    "_xmlReadMemory", "_xmlDocGetRootElement", "_xmlFreeDoc"]),
                write_stub(root, "/System/Library/Frameworks/Accelerate.framework/Versions/A/Frameworks/vecLib.framework/Versions/A/libvDSP.dylib", [
                    "_vDSP_vadd", "_vDSP_dotpr"]),
                write_stub(root, "/usr/lib/swift/libswiftCore.dylib", ["_swift_demangle"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib", [
                    "_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation", [
                    "___CFConstantStringClassReference", "_CFRunLoopGetCurrent", "_CFRunLoopTimerCreate",
                    "_CFRunLoopAddTimer", "_CFRunLoopRunInMode", "_CFRunLoopStop", "_CFRelease",
                    "_CFAbsoluteTimeGetCurrent", "_kCFRunLoopDefaultMode",
                    "_CFDataCreateMutable", "_CFDataGetLength", "_CFStringCreateWithCString"]),
                write_stub(root, "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation", [
                    "_OBJC_CLASS_$_NSRegularExpression", "_OBJC_CLASS_$_NSCondition", "_OBJC_CLASS_$_NSThread"]),
                write_stub(root, "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics", [
                    "_CGColorSpaceCreateDeviceRGB", "_CGColorSpaceRelease",
                    "_CGBitmapContextCreate", "_CGBitmapContextCreateImage",
                    "_CGContextRelease", "_CGImageRelease", "_CGImageGetWidth", "_CGImageGetHeight",
                    "_CGColorCreate", "_CGColorRelease"]),
                write_stub(root, "/System/Library/Frameworks/ImageIO.framework/Versions/A/ImageIO", [
                    "_CGImageDestinationCreateWithData", "_CGImageDestinationAddImage",
                    "_CGImageDestinationFinalize", "_CGImageSourceCreateWithData",
                    "_CGImageSourceCreateImageAtIndex"]),
                write_stub(root, "/System/Library/Frameworks/QuartzCore.framework/Versions/A/QuartzCore", [
                    "_OBJC_CLASS_$_CALayer"]),
                write_stub(root, "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", [
                    "_OBJC_CLASS_$_NSApplication"]),
            ]
        elif args.signals:
            test_source = Path(__file__).resolve().parent / "guest" / "signal_probe.c"
            stubs = [write_stub(root, install_name, [symbol, "_sigprocmask", "_sigpending",
                                "_sigaltstack", "_sigwait", "_sigsuspend", "___error",
                                "_raise", "_kill", "_getpid",
                                "_pthread_create", "_pthread_join", "_pthread_kill",
                                "_pthread_sigmask", "_write"])]
        elif args.io_sockets:
            test_source = Path(__file__).resolve().parent / "guest" / "io_socket_probe.c"
            stubs = [write_stub(root, install_name, [symbol, "_pipe", "_read", "_write", "_close",
                                "_poll", "_select", "_kevent", "_socket", "_socketpair", "_bind",
                                "_listen", "_accept", "_connect", "_send", "_recv", "_sendto",
                                "_recvfrom", "_sendmsg", "_recvmsg", "_shutdown", "_getsockname",
                                "_getpeername", "_setsockopt", "_getsockopt",
                                "_pthread_create", "_pthread_join"])]
        elif args.graphics:
            test_source = Path(__file__).resolve().parent / "guest" / "offscreen.m"
            system_symbols = ["_write"]
            if args.graphics == "png":
                compiler.append("-DEXPORT_PNG")
                system_symbols.extend(["_memset", "_memcpy"])
            if args.graphics == "dispatch":
                compiler.append("-DUSE_DISPATCH")
                system_symbols.extend(["_pthread_self", "_dispatch_get_global_queue", "_dispatch_async_f",
                                       "_dispatch_semaphore_create", "_dispatch_semaphore_wait",
                                       "_dispatch_semaphore_signal", "_dispatch_release"])
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", system_symbols),
                write_stub(root, core_graphics, ["_CGColorSpaceCreateDeviceRGB", "_CGColorSpaceRelease",
                          "_CGBitmapContextCreate", "_CGContextSetRGBFillColor", "_CGContextFillRect",
                          "_CGContextFillEllipseInRect", "_CGContextFlush", "_CGContextRelease"]),
            ]
            if use_appkit:
                compiler.append("-DUSE_APPKIT")
                objc_symbols = ["_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]
                appkit_symbols = ["_OBJC_CLASS_$_NSBezierPath", "_OBJC_CLASS_$_NSGraphicsContext", "_OBJC_CLASS_$_NSColor"]
                if args.graphics == "png":
                    objc_symbols.extend(["_objc_alloc", "_objc_release"])
                    appkit_symbols.extend(["_OBJC_CLASS_$_NSBitmapImageRep", "_NSDeviceRGBColorSpace"])
                if args.graphics == "view":
                    compiler.append("-DUSE_VIEW")
                    objc_symbols.extend(["_objc_alloc", "_objc_release", "_objc_msgSendSuper2", "__objc_empty_cache"])
                    appkit_symbols.extend(["_OBJC_CLASS_$_NSView", "_OBJC_METACLASS_$_NSView"])
                stubs.extend([
                    write_stub(root, "/usr/lib/libobjc.A.dylib", objc_symbols),
                    write_stub(root, appkit, appkit_symbols),
                ])
        elif args.foundation:
            test_source = Path(__file__).resolve().parent / "guest" / "foundation.m"
            (root / "fixture.json").write_bytes(b'["stock", "Foundation", "\\u2713"]')
            stubs = [
                write_stub(root, "/usr/lib/libSystem.B.dylib", ["_puts"]),
                write_stub(root, "/usr/lib/libobjc.A.dylib",
                           ["_objc_msgSend", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"]),
                write_stub(root, install_name, [symbol, "_OBJC_CLASS_$_NSData", "_OBJC_CLASS_$_NSProcessInfo"]),
                write_stub(root, "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
                           ["___CFConstantStringClassReference"]),
            ]
        else:
            test_source = root / "probe.c"
            test_source.write_text(source, encoding="ascii")
            stubs = [write_stub(root, install_name, [symbol])]
        if args.objc:
            stubs.append(write_stub(root, "/usr/lib/libobjc.A.dylib",
                                    ["_objc_getClass", "_sel_registerName", "_objc_msgSend", "_objc_release"]))
        guest_object = root / "probe.o"
        subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                        str(test_source), "-o", str(guest_object)], check=True, timeout=tool_timeout)
        objects = [str(guest_object)]
        if kernel_probe:
            syscalls = Path(__file__).resolve().parent / "guest" / "darwin_syscalls.S"
            syscall_object = root / "syscalls.o"
            subprocess.run([*compiler, "-c", str(syscalls), "-o", str(syscall_object)], check=True, timeout=tool_timeout)
            objects.append(str(syscall_object))
        image = root / "stock-probe.arm64"
        linker = args.linker.resolve()
        flavor = [] if linker.name.startswith("ld64.lld") else ["-flavor", "darwin"]
        subprocess.run(
            [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
             "-fixup_chains", "-e", "_main", "-o", str(image), *objects, *stubs],
            check=True, timeout=tool_timeout,
        )
        if args.posix_sem_proc_info:
            helper_src = Path(__file__).resolve().parent / "guest" / "posix_sem_helper.c"
            helper_obj = root / "sem_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_sem_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=tool_timeout)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=tool_timeout,
            )
        if link_only:
            executables = [(test_source, image)]
            if args.posix_sem_proc_info:
                executables.append((helper_src, helper_bin))
            for source, binary in executables:
                with binary.open("rb") as stream:
                    header = stream.read(16)
                magic, cpu, _, filetype = struct.unpack("<4I", header)
                if (magic, cpu, filetype) != (0xfeedfacf, 0x0100000c, 2):
                    raise AssertionError(f"{source.name} did not link as an ARM64 Mach-O executable")
            return
        if args.multiprocess_ipc:
            helper_src = Path(__file__).resolve().parent / "guest" / "multiprocess_helper.m"
            helper_obj = root / "helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=30,
            )
        if args.fs_xattr_clone_lock:
            helper_src = Path(__file__).resolve().parent / "guest" / "fs_xattr_clone_lock_helper.m"
            helper_obj = root / "fs_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_fs_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=30,
            )
        if args.kqueue_dispatch_ipc:
            helper_src = Path(__file__).resolve().parent / "guest" / "kqueue_dispatch_ipc_helper.m"
            helper_obj = root / "kq_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_kq_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=30,
            )
        if args.fifo_sendfile_itimer:
            helper_src = Path(__file__).resolve().parent / "guest" / "fifo_sendfile_helper.c"
            helper_obj = root / "fifo_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_fifo_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=30,
            )
        if args.sysv_ipc:
            helper_src = Path(__file__).resolve().parent / "guest" / "sysv_ipc_helper.c"
            helper_obj = root / "sysv_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_sysv_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=30,
            )
        if args.socket_peercred_timeo:
            helper_src = Path(__file__).resolve().parent / "guest" / "socket_peercred_helper.c"
            helper_obj = root / "peercred_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_peercred_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run([*compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), *stubs],
                check=True, timeout=30,
            )
        if args.posix_spawn_nstask:
            helper_src = Path(__file__).resolve().parent / "guest" / "posix_spawn_attrs_helper.c"
            helper_obj = root / "spawn_attrs_helper.o"
            helper_bin = root / "usr" / "local" / "bin" / "macosarm_spawn_attrs_helper"
            helper_bin.parent.mkdir(parents=True, exist_ok=True)
            c_compiler = [a for a in compiler if a != "-fno-objc-exceptions"]
            subprocess.run([*c_compiler, "-O2", "-ffreestanding", "-fno-stack-protector", "-c",
                            str(helper_src), "-o", str(helper_obj)], check=True, timeout=30)
            subprocess.run(
                [str(linker), *flavor, "-arch", "arm64", "-platform_version", "macos", version, version,
                 "-fixup_chains", "-e", "_main", "-o", str(helper_bin), str(helper_obj), stubs[0]],
                check=True, timeout=30,
            )
        if args.dylinker and (args.arm64e_proc_ioctl or args.posix_spawn_nstask or args.jobcontrol_frameworks):
            src_usr_bin = args.dylinker.resolve().parent.parent / "bin"
            dst_usr_bin = root / "usr" / "bin"
            dst_usr_bin.mkdir(parents=True, exist_ok=True)
            for tool in (("true",) if args.jobcontrol_frameworks else ("true", "uname", "id")):
                src_tool = src_usr_bin / tool
                if src_tool.is_file():
                    shutil.copy(src_tool, dst_usr_bin / tool)
        runner = [str(args.runner.resolve()), "--shared-cache", str(args.cache.resolve())]
        if kernel_probe:  # Only the kernel export check below consumes the syscall trace.
            runner.append("--trace-syscalls")
        guest_image = str(image)
        if args.dylinker:
            dylinker = root / "usr" / "lib" / "dyld"
            dylinker.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(args.dylinker, dylinker)
            if args.view:
                trampoline = "usr/lib/libobjc-trampolines.dylib"
                shutil.copyfile(args.view / trampoline, root / trampoline)
                bundle = Path("System/Library/CoreServices/SystemAppearance.bundle/Contents")
                (root / bundle / "Resources").mkdir(parents=True)
                shutil.copyfile(args.view / bundle / "Info.plist", root / bundle / "Info.plist")
                for name in ("SystemAppearance", "Aqua", "FauxVibrantLight", "VibrantLight"):
                    asset = bundle / "Resources" / (name + ".car")
                    if (args.view / asset).is_file():
                        shutil.copyfile(args.view / asset, root / asset)
            elif args.frameworks or args.nswindow or args.unmodified_appkit or args.multiwindow_appkit or args.appkit_controls or args.appkit_metal or args.webkit or args.pdfkit or args.ml_frameworks or args.avfoundation_media:
                src_root = (
                    args.frameworks if args.frameworks else
                    args.nswindow if args.nswindow else
                    args.unmodified_appkit if args.unmodified_appkit else
                    args.multiwindow_appkit if args.multiwindow_appkit else
                    args.appkit_controls if args.appkit_controls else
                    args.appkit_metal if args.appkit_metal else
                    args.webkit if args.webkit else
                    args.pdfkit if args.pdfkit else
                    args.ml_frameworks if args.ml_frameworks else
                    args.avfoundation_media
                )
                trampoline = "usr/lib/libobjc-trampolines.dylib"
                if (src_root / trampoline).is_file():
                    shutil.copyfile(src_root / trampoline, root / trampoline)
                bundle = Path("System/Library/CoreServices/SystemAppearance.bundle/Contents")
                if (src_root / bundle / "Info.plist").is_file():
                    (root / bundle / "Resources").mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src_root / bundle / "Info.plist", root / bundle / "Info.plist")
                    for name in ("SystemAppearance", "Aqua", "FauxVibrantLight", "VibrantLight"):
                        asset = bundle / "Resources" / (name + ".car")
                        if (src_root / asset).is_file():
                            shutil.copyfile(src_root / asset, root / asset)
            budget = 50000000 if args.graphics else 20000000
            if args.psynch or args.dispatch_source or args.sqlite or args.map_jit or args.dlopen or args.fault_recovery or args.mach_exc or args.arm64e_proc_ioctl or args.mach_vm_shmem_remap or args.vfs_creds_kdebug or args.procargs_cpu_fdinfo or args.mach_notify_vm_iconv or args.modern_bsd_applearchive or args.aio_chdir_tidy_ffi or args.eventlink_persona_colorsync or args.iopolicy_cancel_vdsp or args.policy_fsctl_network_tk or args.accessx_contacts_blas or args.ledger_ntp_gameplay_quartz or args.mach_migs_cfnet_eventkit_modelio or args.ptrace_sfi_mapkit_scenekit_pdf_xslt or args.mac_necp_sprite_cloud_un_expat or args.mach_traps_archive_bz2_lzma_vision or args.sysv_compression_la_photos_storekit or args.vm_migs_fcntl_nghttp2_haptics_speech or args.host_migs_callkit_metrickit_pam_menu or args.sysctl_ext_form_exchandler_devicecheck or args.procinfo_kerberos_gss_ldap_bt_wlan or args.kqueue_vm_fs_cv_imageio_ls_mecab or args.fdsocket_vimage_ate_shazam or args.commpage_neon_vimage_shazam_oslog or args.task_migs_linalg_quad_multipeer_pencil:
                budget = 100000000
            if args.arm_extensions or args.registered_ports or args.port_namespace:
                budget = 100000000
            elif args.sockopts_coremedia_collab_sb_zlib:
                budget = 300000000
            elif args.spawn or args.fork_exec or args.coretext or args.frameworks or args.iokit_skylight or args.metal or args.metal_compute or args.metal_shaders or args.audio_security or args.coreaudio or args.http_net or args.system_stack or args.posix_spawn_nstask:
                budget = 200000000
            elif args.jsc or args.tls_https or args.dns or args.coremidi or args.notify_sysconfig or args.fsevents_diskarb or args.powerd_distnoted or args.cfprefs_userinfo or args.opendirectory_logd or args.xpc_nsxpc:
                budget = 400000000
            elif args.audioqueue or args.ml_frameworks or args.avfoundation_media or args.multiprocess_ipc or args.fs_xattr_clone_lock or args.kqueue_dispatch_ipc or args.coreimage_crypto_audio or args.jobcontrol_frameworks or args.sendmsgx_portinfo_pcap:
                budget = 600000000
            elif args.jsc_jit or args.nswindow:
                budget = 800000000
            elif args.multiwindow_appkit or args.appkit_controls:
                budget = 1600000000
            elif args.webkit:
                budget = 2200000000
            elif args.pdfkit:
                budget = 1400000000
            elif args.unmodified_appkit or args.appkit_metal:
                budget = 900000000
            elif args.view:
                budget = 160000000
            runner.extend(["--native-dyld", "--sysroot", str(root), "--budget", str(budget)])
            if args.sqlite or args.fs_b7 or args.tls_https or args.dns or args.audio_security or args.audioqueue or args.ml_frameworks or args.avfoundation_media or args.fsevents_diskarb or args.fs_xattr_clone_lock or args.kqueue_dispatch_ipc or args.fifo_sendfile_itimer or args.posix_sem_proc_info or args.sysv_ipc or args.fileport_misc or args.socket_peercred_timeo or args.arm64e_proc_ioctl or args.posix_spawn_nstask or args.vfs_creds_kdebug or args.coreimage_crypto_audio or args.procargs_cpu_fdinfo or args.jobcontrol_frameworks or args.mach_notify_vm_iconv or args.sendmsgx_portinfo_pcap or args.modern_bsd_applearchive or args.aio_chdir_tidy_ffi or args.iopolicy_cancel_vdsp or args.policy_fsctl_network_tk or args.accessx_contacts_blas:
                runner.append("--writable-files")
            if args.tls_https or args.dns or args.coremidi or args.notify_sysconfig or args.fsevents_diskarb or args.powerd_distnoted or args.cfprefs_userinfo or args.opendirectory_logd or args.xpc_nsxpc or args.multiprocess_ipc or args.fs_xattr_clone_lock or args.kqueue_dispatch_ipc or args.fifo_sendfile_itimer or args.posix_sem_proc_info or args.sysv_ipc or args.socket_peercred_timeo or args.arm64e_proc_ioctl or args.posix_spawn_nstask or args.coreimage_crypto_audio or args.jobcontrol_frameworks or args.sendmsgx_portinfo_pcap or args.ml_frameworks or args.avfoundation_media:
                runner.append("--host-bootstrap")
            if args.avfoundation_media or args.coremidi or args.notify_sysconfig or args.fsevents_diskarb or args.powerd_distnoted or args.cfprefs_userinfo or args.opendirectory_logd or args.xpc_nsxpc or args.multiprocess_ipc or args.fs_xattr_clone_lock or args.kqueue_dispatch_ipc or args.fifo_sendfile_itimer or args.posix_sem_proc_info or args.sysv_ipc or args.socket_peercred_timeo or args.arm64e_proc_ioctl or args.posix_spawn_nstask or args.coreimage_crypto_audio or args.jobcontrol_frameworks:
                runner.extend(["--wait-budget-ms", "5000"])
            if args.opendirectory_logd:
                runner.append("--trace-oslog")
                subsys_dir = root / "Library" / "Preferences" / "Logging" / "Subsystems"
                subsys_dir.mkdir(parents=True, exist_ok=True)
                (subsys_dir / "com.macosarm.probe.plist").write_text(
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
                    '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
                    '<plist version="1.0"><dict>\n'
                    '  <key>DEFAULT-OPTIONS</key><dict>\n'
                    '    <key>Enable-Oversize-Messages</key><true/>\n'
                    '  </dict>\n'
                    '</dict></plist>\n',
                    encoding="utf-8",
                )
            if args.dns:
                (root / "etc").mkdir(parents=True, exist_ok=True)
                (root / "etc" / "hosts").write_text(
                    "127.0.0.1\tlocalhost api.macosarm.test\n::1\t\tlocalhost api.macosarm.test\n",
                    encoding="ascii",
                )
            if args.iokit_skylight:
                runner.append("--host-windowserver")
            audio_wav = None
            if args.audio_security:
                audio_wav = root / "audio_output.wav"
                runner.extend(["--host-bootstrap", "--save-wav", str(audio_wav)])
            coreaudio_wav = None
            if args.coreaudio:
                coreaudio_wav = root / "coreaudio_output.wav"
                runner.extend(["--wait-budget-ms", "5000", "--host-bootstrap", "--save-wav", str(coreaudio_wav)])
            audioqueue_wav = None
            if args.audioqueue:
                audioqueue_wav = root / "audioqueue_output.wav"
                runner.extend(["--wait-budget-ms", "5000", "--host-bootstrap", "--save-wav", str(audioqueue_wav)])
            metal_png = None
            if args.appkit_metal:
                appkit_metal_png = root / "appkit_metal.png"
                runner.extend([
                    "--wait-budget-ms", "15000",
                    "--host-bootstrap", "--host-windowserver", "--host-gpu",
                    "--save-png", str(appkit_metal_png),
                    "--inject-text", "rrrq",
                ])
            if args.metal:
                metal_png = root / "metal_presented.png"
                runner.extend(["--host-gpu", "--save-png", str(metal_png)])
            if args.metal_compute or args.metal_shaders:
                runner.extend(["--host-gpu", "--host-bootstrap"])
            if args.jsc:
                runner.extend(["--env", "JSC_useJIT=0"])
            if args.jsc_jit:
                runner.extend([
                    "--env", "JSC_useJIT=1",
                    "--env", "JSC_useConcurrentJIT=0",
                    "--env", "JSC_crashIfCantAllocateJITMemory=1",
                    "--env", "JSC_thresholdForJITAfterWarmUp=10",
                    "--env", "JSC_thresholdForOptimizeAfterWarmUp=50",
                    "--env", "JSC_reportCompileTimes=1",
                ])
            nswindow_png = None
            if args.nswindow:
                nswindow_png = root / "nswindow_presented.png"
                runner.extend([
                    "--save-png", str(nswindow_png),
                    "--inject-click", "210,149",
                    "--inject-click", "60,101",
                    "--inject-close",
                ])
            controls_png = None
            if args.appkit_controls:
                controls_png = root / "appkit_controls.png"
                runner.extend([
                    "--wait-budget-ms", "15000",
                    "--host-bootstrap", "--host-windowserver", "--host-gpu",
                    "--save-png", str(controls_png),
                    "--inject-drag", "68,58,212,58",   # Drag NSSlider in NSEventTrackingRunLoopMode!
                    "--inject-click", "310,58",        # Toggle NSButton checkbox!
                    "--inject-click", "100,140",       # Focus multi-line NSTextView!
                    "--inject-text", "hi\nok",         # Multi-line keyboard input with newline!
                    "--inject-scroll", "100,140,-5",   # Scroll NSScrollView contentView!
                    "--inject-click", "100,295",       # Select row in NSTableView!
                    "--inject-close",                  # Cmd+Q -> live NSWindow resize + clean exit!
                ])
            multiwin_png = None
            if args.multiwindow_appkit:
                multiwin_png = root / "multiwindow_appkit.png"
                runner.extend([
                    "--wait-budget-ms", "15000",
                    "--host-bootstrap", "--host-windowserver", "--host-gpu",
                    "--save-png", str(multiwin_png),
                    "--inject-click", "220,382",   # Window A button (screen x=60+160=220, y=172+210=382)
                    "--inject-click", "600,382",   # Window B button (screen x=440+160=600, y=172+210=382)
                    "--inject-text", "ok",         # Direct NSTextField typing into Window B via NSTextInputContext/TSM!
                    "--inject-cmd-key", "a",       # Genuine NSMenu Edit -> Select All (Cmd+A)!
                    "--inject-cmd-key", "c",       # Genuine NSMenu Edit -> Copy (Cmd+C) -> NSPasteboard -> com.apple.pasteboard.1!
                    "--inject-click", "220,353",   # Click inside Window A's NSTextField to focus it!
                    "--inject-cmd-key", "v",       # Genuine NSMenu Edit -> Paste (Cmd+V) <- NSPasteboard <- com.apple.pasteboard.1!
                    "--inject-cmd-key", "1",       # Genuine NSMenu Cmd+1 shortcut via HIToolbox UCKeyTranslate!
                    "--inject-close",              # Genuine NSMenu Cmd+Q shortcut -> menuQuit: -> exits [NSApp run]!
                ])
            unmod_png = None
            if args.unmodified_appkit:
                unmod_png = root / "unmodified_appkit.png"
                runner.extend([
                    "--wait-budget-ms", "15000",
                    "--host-bootstrap", "--host-windowserver", "--host-gpu",
                    "--save-png", str(unmod_png),
                    "--inject-text", "Hi!+_?7",
                    "--inject-scroll", "210,80,3",
                    "--inject-click", "210,170",
                ])
            webkit_png = None
            if args.webkit:
                webkit_png = root / "webkit.png"
                runner.extend([
                    "--wait-budget-ms", "15000",
                    "--host-bootstrap", "--host-windowserver",
                    "--save-png", str(webkit_png),
                    "--inject-click", "90,120",   # Activate window into WebHTMLView
                    "--inject-click", "90,120",   # Click HTML <button id="btn"> -> JS XHR + DOM + Canvas redraw!
                    "--inject-cmd-key", "q",      # Genuine NSMenu Cmd+Q -> exits [NSApp run] cleanly!
                ])
            pdfkit_png = None
            if args.pdfkit:
                pdfkit_png = root / "pdfkit.png"
                runner.extend([
                    "--wait-budget-ms", "12000",
                    "--host-bootstrap", "--host-windowserver",
                    "--save-png", str(pdfkit_png),
                ])
            guest_image = "/" + image.name
        result = subprocess.run(
            [*runner, guest_image], capture_output=True, timeout=args.runner_timeout, check=False,
        )
        if args.jsc_jit and result.returncode == 43:
            stderr_text = result.stderr.decode(errors="replace")
            if "using Baseline" not in stderr_text or "using DFG" not in stderr_text:
                raise AssertionError(f"JSC JIT did not report Baseline + DFG ARM64 compilation:\n{stderr_text[-2048:]}")
        if args.nswindow and result.returncode == 43:
            if not nswindow_png.is_file() or nswindow_png.stat().st_size == 0:
                raise AssertionError("NSWindow guest did not present PNG via Mach display service")
            with Image.open(nswindow_png, formats=["PNG"]) as img:
                if img.size != (420, 248) or img.mode != "RGBA":
                    raise AssertionError(f"unexpected NSWindow PNG geometry/mode: {img.size}, {img.mode}")
                img.verify()
            with Image.open(nswindow_png, formats=["PNG"]) as img:
                raw = img.tobytes()
                distinct = len({raw[i:i+4] for i in range(0, len(raw), 16)})
                if distinct < 12:
                    raise AssertionError(f"NSWindow PNG looks blank (only {distinct} sampled RGBA colors)")
        if args.appkit_controls and result.returncode == 43:
            if not controls_png.is_file() or controls_png.stat().st_size == 0:
                raise AssertionError("AppKit controls guest did not present resized PNG via CARenderServer")
            if args.save_png:
                shutil.copyfile(controls_png, args.save_png)
            with Image.open(controls_png, formats=["PNG"]) as img:
                if img.size != (560, 420) or img.mode != "RGBA":
                    raise AssertionError(f"unexpected resized AppKit controls PNG size/mode: {img.size}, {img.mode}")
                img.verify()
        if args.multiwindow_appkit and result.returncode == 43:
            if not multiwin_png.is_file() or multiwin_png.stat().st_size == 0:
                raise AssertionError("Multi-window AppKit guest did not present desktop PNG via CARenderServer")
            if args.save_png:
                shutil.copyfile(multiwin_png, args.save_png)
            with Image.open(multiwin_png, formats=["PNG"]) as img:
                if img.mode != "RGBA" or img.size[0] < 780 or img.size[1] < 440:
                    raise AssertionError(f"unexpected multi-window desktop PNG size/mode: {img.size}, {img.mode}")
                px_a = img.getpixel((140, 260))   # Window A banner (orange after click A)
                px_gap = img.getpixel((410, 260)) # Desktop backdrop between Window A & Window B
                px_b = img.getpixel((520, 260))   # Window B banner (emerald green after click B)
                if not (px_a[0] > 200 and px_a[1] > 80 and px_a[2] < 70):
                    raise AssertionError(f"Window A did not redraw orange after click: pixel={px_a} gap={px_gap} b={px_b} size={img.size}")
                if not (px_b[0] < 70 and px_b[1] > 150 and px_b[2] > 60):
                    raise AssertionError(f"Window B did not redraw emerald green after click: pixel={px_b}")
                if not (195 <= px_gap[0] <= 230 and 205 <= px_gap[1] <= 235 and 215 <= px_gap[2] <= 245):
                    raise AssertionError(f"Expected macOS desktop backdrop between windows: pixel={px_gap}")
        if args.unmodified_appkit and result.returncode == 43:
            if not unmod_png.is_file() or unmod_png.stat().st_size == 0:
                raise AssertionError("Unmodified AppKit guest did not present PNG via SkyLight/CARenderServer")
            with Image.open(unmod_png, formats=["PNG"]) as img:
                if img.size != (420, 288) or img.mode != "RGBA":
                    raise AssertionError(f"unexpected unmodified AppKit PNG geometry/mode: {img.size}, {img.mode}")
                img.verify()
            with Image.open(unmod_png, formats=["PNG"]) as img:
                banner_px = img.getpixel((100, 80))
                stripe_px = img.getpixel((100, 116))
                if not (banner_px[1] > 160 and banner_px[0] < 60 and stripe_px[1] > 100):
                    raise AssertionError(
                        f"unmodified AppKit PNG did not reflect post-click emerald drawRect banner: "
                        f"banner={banner_px}, stripe={stripe_px}"
                    )
            if args.save_png and unmod_png.is_file():
                shutil.copyfile(unmod_png, args.save_png)
        if args.appkit_metal and result.returncode == 43:
            if not appkit_metal_png.is_file() or appkit_metal_png.stat().st_size == 0:
                raise AssertionError("AppKit+Metal guest did not present composited PNG")
            with Image.open(appkit_metal_png, formats=["PNG"]) as img:
                if img.width < 400 or img.height < 250 or img.mode != "RGBA":
                    raise AssertionError(f"unexpected AppKit+Metal PNG geometry/mode: {img.size}, {img.mode}")
                img.verify()
            with Image.open(appkit_metal_png, formats=["PNG"]) as img:
                # The guest checks each drawable. Verify the final orientation in the compositor output too.
                px = img.load()
                saw_red_bottom = saw_green = saw_blue = False
                for y in range(28, img.height):
                    for x in range(100, min(img.width, 320)):
                        r, g, b, a = px[x, y]
                        if r > 180 and g < 80 and b < 80 and y >= 168:
                            saw_red_bottom = True
                        if g > 180 and r < 80 and b < 90:
                            saw_green = True
                        if b > 180 and r < 80 and g < 110:
                            saw_blue = True
                if not (saw_red_bottom and saw_green and saw_blue):
                    raise AssertionError(
                        f"AppKit+Metal PNG missing the fourth frame's rotated triangle colors "
                        f"(red_bottom={saw_red_bottom}, green={saw_green}, blue={saw_blue})")
            if args.save_png:
                shutil.copyfile(appkit_metal_png, args.save_png)
        if args.webkit and result.returncode == 43:
            if not webkit_png.is_file() or webkit_png.stat().st_size == 0:
                raise AssertionError("WebKit guest did not present rendered PNG")
            with Image.open(webkit_png, formats=["PNG"]) as img:
                if img.width < 580 or img.height < 340 or img.mode != "RGBA":
                    raise AssertionError(f"unexpected WebKit PNG geometry/mode: {img.size}, {img.mode}")
                img.verify()
            with Image.open(webkit_png, formats=["PNG"]) as img:
                px = img.load()
                saw_navy = saw_cyan = saw_btn_green = saw_canvas_green = False
                for y in range(28, img.height):
                    for x in range(0, img.width):
                        r, g, b, a = px[x, y]
                        if b > 60 and r < 40 and g < 60:
                            saw_navy = True
                        if g > 150 and b > 200 and r < 90:
                            saw_cyan = True
                        if 90 <= y <= 160 and g > 140 and r < 90 and b < 130:
                            saw_btn_green = True
                        if y >= 180 and g > 140 and r < 90 and b < 150:
                            saw_canvas_green = True
                if not (saw_navy and saw_cyan and saw_btn_green and saw_canvas_green):
                    raise AssertionError(
                        f"WebKit PNG missing expected post-click rendered colors "
                        f"(navy={saw_navy}, cyan={saw_cyan}, btn_green={saw_btn_green}, canvas_green={saw_canvas_green})")
            if args.save_png:
                shutil.copyfile(webkit_png, args.save_png)
        if args.pdfkit and result.returncode == 43:
            if not pdfkit_png.is_file() or pdfkit_png.stat().st_size == 0:
                raise AssertionError("PDFKit guest did not present rendered PNG")
            with Image.open(pdfkit_png, formats=["PNG"]) as img:
                if img.width < 440 or img.height < 320 or img.mode != "RGBA":
                    raise AssertionError(f"unexpected PDFKit PNG geometry/mode: {img.size}, {img.mode}")
                img.verify()
            with Image.open(pdfkit_png, formats=["PNG"]) as img:
                px = img.load()
                blue_px = green_px = dark_text_px = 0
                for y in range(40, img.height - 10):
                    for x in range(15, img.width - 15):
                        r, g, b, a = px[x, y]
                        if y < 140 and b > 180 and r < 80 and g < 130:
                            blue_px += 1
                        if y > 220 and g > 140 and r < 80 and b < 120:
                            green_px += 1
                        if 140 <= y <= 220 and r < 60 and g < 60 and b < 70:
                            dark_text_px += 1
                if blue_px < 1000 or green_px < 1000 or dark_text_px < 150:
                    raise AssertionError(
                        f"PDFKit PNG missing rendered vector+text IOSurface tile pixels "
                        f"(blue={blue_px}, green={green_px}, dark_text={dark_text_px})")
            if args.save_png:
                shutil.copyfile(pdfkit_png, args.save_png)
        if args.audio_security and result.returncode == 43:
            import wave
            if not audio_wav.is_file() or audio_wav.stat().st_size < 44:
                raise AssertionError("audio_security guest did not produce output WAV")
            with wave.open(str(audio_wav), "rb") as wf:
                if wf.getnchannels() != 2 or wf.getsampwidth() != 2 or wf.getframerate() != 44100 or wf.getnframes() != 2048:
                    raise AssertionError(
                        f"unexpected WAV params: ch={wf.getnchannels()} sw={wf.getsampwidth()} "
                        f"rate={wf.getframerate()} frames={wf.getnframes()}")
                raw_pcm = wf.readframes(2048)
                samples = struct.unpack(f"<{2048 * 2}h", raw_pcm)
                peak = max(abs(s) for s in samples)
                if peak < 10000:
                    raise AssertionError(f"WAV audio looks silent (peak={peak})")
            with wave.open(str(root / "audiofile_probe.wav"), "rb") as original:
                if original.getnframes() != 2048 or original.readframes(2048) != raw_pcm:
                    raise AssertionError("PCM16/24/32 capture differs from the stock AudioFile sample stream")
        if args.coreaudio and result.returncode == 43:
            import wave
            if not coreaudio_wav.is_file() or coreaudio_wav.stat().st_size < 44:
                raise AssertionError("coreaudio guest did not produce output WAV")
            with wave.open(str(coreaudio_wav), "rb") as wf:
                nframes = wf.getnframes()
                if wf.getnchannels() != 2 or wf.getsampwidth() != 2 or wf.getframerate() != 44100 or nframes < 1024:
                    raise AssertionError(
                        f"unexpected CoreAudio WAV params: ch={wf.getnchannels()} sw={wf.getsampwidth()} "
                        f"rate={wf.getframerate()} frames={nframes}")
                raw_pcm = wf.readframes(nframes)
                samples = struct.unpack(f"<{nframes * 2}h", raw_pcm)
                smin, smax = min(samples), max(samples)
                if smax < 8000 or smin > -8000:
                    raise AssertionError(f"CoreAudio WAV sine wave looks silent/flat (min={smin}, max={smax})")
                if nframes < 3 * (512 + 256) or nframes % 256 or samples[::2] != samples[1::2]:
                    raise AssertionError(f"CoreAudio restart lost frames or stereo alignment ({nframes} frames)")
        if args.ml_frameworks and result.returncode == 43:
            db_path = root / "cd_wal_test.sqlite"
            if not db_path.is_file() or db_path.stat().st_size < 4096:
                raise AssertionError("CoreData SQLite WAL probe did not persist /cd_wal_test.sqlite")
        if args.avfoundation_media and result.returncode == 43:
            mov_path = root / "media_probe.mov"
            caf_path = root / "av_probe.caf"
            if not mov_path.is_file() or mov_path.stat().st_size < 1024 or b"moov" not in mov_path.read_bytes():
                raise AssertionError("AVFoundation probe did not persist valid QuickTime .mov with moov atom")
            if not caf_path.is_file() or not caf_path.read_bytes().startswith(b"caff"):
                raise AssertionError("AVFAudio probe did not persist valid CAF audio file")
        if args.audioqueue and result.returncode == 43:
            import wave
            if not audioqueue_wav.is_file() or audioqueue_wav.stat().st_size < 44:
                raise AssertionError("audioqueue guest did not produce output WAV")
            with wave.open(str(audioqueue_wav), "rb") as wf:
                nframes = wf.getnframes()
                if wf.getnchannels() != 2 or wf.getsampwidth() != 2 or wf.getframerate() != 44100 or nframes < 1024:
                    raise AssertionError(
                        f"unexpected AudioQueue WAV params: ch={wf.getnchannels()} sw={wf.getsampwidth()} "
                        f"rate={wf.getframerate()} frames={nframes}")
                raw_pcm = wf.readframes(nframes)
                samples = struct.unpack(f"<{nframes * 2}h", raw_pcm)
                smin, smax = min(samples), max(samples)
                if smax < 8000 or smin > -8000:
                    raise AssertionError(f"AudioQueue WAV sine wave looks silent/flat (min={smin}, max={smax})")
        if args.metal and result.returncode == 43:
            if not metal_png.is_file() or metal_png.stat().st_size == 0:
                raise AssertionError("Metal GPU guest did not present rendered PNG")
            with Image.open(metal_png, formats=["PNG"]) as img:
                if img.size != (128, 128) or img.mode != "RGBA":
                    raise AssertionError(f"unexpected Metal PNG geometry/mode: {img.size}, {img.mode}")
                img.verify()
            with Image.open(metal_png, formats=["PNG"]) as img:
                raw = img.tobytes()
                distinct = len({raw[i:i+4] for i in range(0, len(raw), 16)})
                if distinct < 20:
                    raise AssertionError(f"Metal PNG looks blank (only {distinct} sampled RGBA colors)")
        if args.sqlite and result.returncode == 43:
            import sqlite3
            db_path = root / "probe.db"
            if not db_path.is_file() or db_path.stat().st_size == 0:
                raise AssertionError("stock sqlite3 did not persist /probe.db on disk")
            con = sqlite3.connect(str(db_path))
            rows = con.execute("SELECT id, name, val FROM kv ORDER BY id").fetchall()
            con.close()
            if rows != [(1, "alpha", 20), (2, "beta", 23)]:
                raise AssertionError(f"host sqlite3 read unexpected rows: {rows!r}")
    if args.graphics:
        if result.returncode != 43:
            raise AssertionError(f"{args.graphics} exited with {result.returncode}\n"
                                 f"{result.stderr[-4096:].decode(errors='replace')}")
        if args.graphics == "png":
            with Image.open(io.BytesIO(result.stdout), formats=["PNG"]) as image:
                if image.size != (32, 32) or image.mode != "RGBA":
                    raise AssertionError(f"unexpected guest PNG geometry or format: {image.size}, {image.mode}")
                image.verify()
            with Image.open(io.BytesIO(result.stdout), formats=["PNG"]) as image:
                check_bitmap(image.tobytes())
            if args.save_png:
                with args.save_png.open("xb") as output:
                    output.write(result.stdout)
        else:
            check_bitmap(result.stdout)
        print(f"Passed stock {args.graphics} drawing (1024 pixels, exit 43)")
        return
    strict_stderr = (
        args.arm_extensions or args.registered_ports or args.port_namespace or args.mach_vm_shmem_remap
        or args.spawn or args.posix_spawn_nstask or args.posix_sem_proc_info or args.procargs_cpu_fdinfo
        or args.mach_host_task_stats or args.fork_exec or args.host_migs_callkit_metrickit_pam_menu or args.dlopen
    )
    if result.returncode != 43 or result.stdout != expected_stdout or (strict_stderr and result.stderr):
        raise AssertionError(f"stock guest failed with status {result.returncode} and stdout {result.stdout!r}\n"
                             f"{result.stderr[-4096:].decode(errors='replace')}")
    if kernel_probe:
        syscall_pc = re.search(rb"pc=0x([0-9a-f]+) syscall=20 ", result.stderr)
        if not syscall_pc or not 0 <= int(syscall_pc[1], 16) - export_address < 64:
            raise AssertionError(f"getpid syscall did not originate from the stock export: {result.stderr!r}")
    if args.opendirectory_logd:
        m = re.search(
            rb"oslog: registers=(\d+) push_sync=(\d+) push_async=(\d+) chunks=(\d+) tracepoints=(\d+) oversize=(\d+) sections=(\d+)",
            result.stderr,
        )
        if not m:
            raise AssertionError(f"missing --trace-oslog summary on stderr: {result.stderr[-1024:]!r}")
        regs, psync, pasync, chunks, tps, oversize, sections = (int(m.group(i)) for i in range(1, 8))
        if regs < 1 or (psync + pasync) < 1 or chunks < 1 or tps < 1 or oversize < 1:
            raise AssertionError(
                f"expected live logd firehose + oversize traffic, got: "
                f"registers={regs} push_sync={psync} push_async={pasync} "
                f"chunks={chunks} tracepoints={tps} oversize={oversize} sections={sections}")
    label = "stock Foundation" if args.foundation else expected_stdout.decode().strip()
    print(f"Passed stock cache probe for {label} (exit 43)")


if __name__ == "__main__":
    main()
