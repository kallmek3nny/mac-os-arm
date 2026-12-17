"""Run a macOS 27 system guest on x64 using the Reims build of QEMU and Ambrosia."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shlex
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile


RELEASE = "2026-12-14.9260837"
PACKAGE = f"reims-vgpu-{RELEASE}-windows-x86_64"
PACKAGE_SHA256 = "3685605facc2454cbd69d47d1e7eb67708bb978b1e8a586bfc08bc903e8de147"
FIRMWARE = "ambrosia-0.1.3"
FIRMWARE_SHA256 = "617ac54c841c8f2a7342ae064d58c9b9f306fba89760dabb39cd1b8ce775985b"
DEFAULT_HOME = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local/share")) / "macosarm"


def download(url, output, digest):
    sha = hashlib.sha256()
    with urllib.request.urlopen(url, timeout=120) as response, output.open("xb") as dest:
        while block := response.read(1024 * 1024):
            sha.update(block)
            dest.write(block)
    if sha.hexdigest() != digest:
        raise ValueError(f"SHA-256 mismatch for {output.name}")


def prepare(home):
    if sys.platform != "win32" or platform.machine().lower() not in ("amd64", "x86_64"):
        raise ValueError("Automatic setup requires Windows x64. Supply --engine for an existing Reims distribution.")
    home.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=home) as tmp:
        stage = Path(tmp)
        if not (home / PACKAGE).exists():
            archive = stage / (PACKAGE + ".zip")
            download(f"https://github.com/steelbrain/reims-vgpu/releases/download/{RELEASE}/{archive.name}",
                     archive, PACKAGE_SHA256)
            with zipfile.ZipFile(archive) as z:
                z.extractall(stage)
            (stage / PACKAGE).rename(home / PACKAGE)
        firmware = home / "data/ambrosia" / (FIRMWARE + ".bin")
        if not firmware.exists():
            archive = stage / (FIRMWARE + ".zip")
            download(f"https://github.com/steelbrain/ambrosia/releases/download/v0.1.3/{archive.name}",
                     archive, "72e5d354e295e86652b7bdd799b389625aa6e3fdbf704fd43cf4d2dd4865ef55")
            with zipfile.ZipFile(archive) as z:
                image = z.read(FIRMWARE + "/ambrosia.bin")
            if hashlib.sha256(image).hexdigest() != FIRMWARE_SHA256:
                raise ValueError("Invalid Ambrosia firmware digest")
            firmware.parent.mkdir(parents=True, exist_ok=True)
            with firmware.open("xb") as out:
                out.write(image)
        if hashlib.sha256(firmware.read_bytes()).hexdigest() != FIRMWARE_SHA256:
            raise ValueError(f"Unexpected firmware in {firmware}")


def check_ipsw(path):
    with zipfile.ZipFile(path) as z:
        entry = z.getinfo("BuildManifest.plist")
        if entry.file_size > 128 * 1024 * 1024:
            raise ValueError("Oversized restore manifest")
        data = plistlib.loads(z.read(entry))
    version, build = data["ProductVersion"], data["ProductBuildVersion"]
    if version.split(".")[0] != "27" or not build.startswith("26"):
        raise ValueError(f"Expected macOS 27, got {version} ({build})")
    variants = [item["Info"].get("Variant") for item in data["BuildIdentities"]
                if item.get("Info", {}).get("DeviceClass") == "vma2macosap"]
    if any(variants.count(v) != 1 for v in ("macOS Customer", "Customer Erase Install (IPSW)")):
        raise ValueError("Missing or ambiguous VirtualMac2,1 install identities")
    return version, build


def first_boot(directory):
    markers = [(directory / name).is_file() for name in ("isc.pre-eacs", "aux.pre-eacs")]
    if any(markers) and not all(markers):
        raise ValueError(f"Incomplete first-boot metadata in {directory}")
    return all(markers)


def color_frame(path):
    # The early console and the progress bar are monochrome. A color change
    # is useful for taking a screenshot but says nothing about a login.
    try:
        from PIL import Image
    except ImportError as error:
        raise ValueError("Use Pillow for --wait-color, or capture the current frame without that flag") from error
    with Image.open(path, formats=["PNG"]) as image:
        sample = image.convert("RGB").resize((64, 40), Image.Resampling.NEAREST)
        colors = sample.getcolors(64 * 40)
        return len(colors) > 32 and sum(n for n, rgb in colors if max(rgb) - min(rgb) > 12) >= 32


def boot_report(directory):
    """Only report milestones observable in the last launch's own logs."""
    def read_log(name):
        try:
            with (directory / name).open("rb") as log:
                return log.read(128 * 1024).decode("utf-8", errors="replace")
        except FileNotFoundError:
            return ""

    report = {"first_boot": first_boot(directory)}
    restored = re.search(r"macOS (27[.\d]*) \((26[A-Za-z0-9]+)\)", read_log("restore.log"))
    if restored:
        report.update(macos=restored[1], build=restored[2])
    header, _, runtime = read_log("logs/qemu.log").partition("----")
    if "vmapple,uuid=" in header and "tcg,thread=multi" in header:
        report["machine"] = "vmapple-arm64 (TCG)"
    if "reims-vgpu: window shown: display 0" in runtime:
        report["host_window_shown"] = True
    serial = read_log("logs/serial.log")
    # A firmware handoff is earlier than the first macOS userspace frame.
    handoff = re.search(r"^ambrosia: entering the kernel at (0x[0-9a-fA-F]+)", serial, re.MULTILINE)
    if handoff:
        report["kernel_entry"] = handoff[1]
    for line in (serial + "\n" + runtime).splitlines():
        if line.startswith(("ambrosia: boot failed:", "panic(cpu", "reims-vgpu: fatal:")):
            report["boot_error"] = line[:320]
    return report


def monitor_path(directory):
    # Reims chooses a short socket outside the VM directory on Windows. Read
    # the exact path it passed to this instance without executing the log.
    with (directory / "logs/qemu.log").open(encoding="utf-8", errors="replace") as log:
        for line in log:
            if line.strip() == "----":
                break
            if line.lstrip().startswith("-qmp "):
                parts = shlex.split(line.rstrip().removesuffix("\\"))
                if len(parts) != 2:
                    break
                address = parts[1]
                if address.startswith("unix:") and address.endswith(",server=on,wait=off"):
                    return address[5:].removesuffix(",server=on,wait=off").replace(",,", ",")
    raise ValueError("No local QEMU monitor in the current VM log")


def connect_local(sock, path):
    if os.name != "nt":
        sock.connect(path)
        return
    # Windows supports sockaddr_un but CPython on Windows does not expose
    # AF_UNIX or accept a Unix pathname in socket.connect().
    import ctypes
    encoded = os.fsencode(path)
    if len(encoded) >= 108:
        raise ValueError("VM monitor socket path exceeds the WinSock limit")
    address = struct.pack("H108s", 1, encoded)
    winsock = ctypes.windll.ws2_32
    if winsock.connect(ctypes.c_size_t(sock.fileno()), address, len(address)):
        raise ctypes.WinError(winsock.WSAGetLastError())


class Monitor:
    def __init__(self, sock, reader):
        self.sock = sock
        self.reader = reader
        self.events = []

    def read(self):
        line = self.reader.readline(1024 * 1024)
        if not line:
            raise ConnectionError("QEMU monitor closed before the requested event")
        return json.loads(line)

    def execute(self, command, **arguments):
        payload = json.dumps({"execute": command, "arguments": arguments})
        self.sock.sendall(payload.encode() + b"\r\n")
        while True:
            message = self.read()
            if "event" in message:
                self.events.append(message)
            elif "error" in message:
                raise ValueError(f"QEMU {command} failed: {message['error']['desc']}")
            else:
                return message["return"]

    def wait_for_reset(self, timeout):
        end = time.monotonic() + timeout
        while True:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError("First boot has not reset yet. Use boot to reconnect.")
            self.sock.settimeout(left)
            try:
                message = self.events.pop(0) if self.events else self.read()
            except TimeoutError as error:
                raise TimeoutError("First boot has not reset yet. Use boot to reconnect.") from error
            event = message.get("event")
            if event == "SHUTDOWN":
                if message["data"].get("reason") == "guest-reset":
                    return
                raise ValueError(f"Unexpected first-boot shutdown: {message['data']}")
            if event in ("GUEST_PANICKED", "BLOCK_IO_ERROR", "RESET"):
                raise ValueError(f"First boot interrupted: {event} {message.get('data', {})}")


@contextmanager
def monitor(directory, name):
    with socket.socket(getattr(socket, "AF_UNIX", 1), socket.SOCK_STREAM) as sock:
        connect_local(sock, monitor_path(directory))
        sock.settimeout(25)
        with sock.makefile("rb") as reader:
            connection = Monitor(sock, reader)
            if "QMP" not in connection.read():
                raise ValueError("Invalid QEMU monitor greeting")
            connection.execute("qmp_capabilities")
            if connection.execute("query-name").get("name") != name:
                raise ValueError("The monitor belongs to another VM")
            yield connection


class Machine:
    def __init__(self, home, engine, name):
        self.home = home.resolve()
        self.name = name
        self.engine = engine.resolve()
        self.env = dict(os.environ, REIMS_CTL_DATA_DIR=str(self.home / "data"),
                        REIMS_CTL_CONFIG_DIR=str(self.home / "config"), XDG_CACHE_HOME=str(self.home / "cache"))

    def tool(self, name):
        path = self.engine / "bin" / (name + (".exe" if os.name == "nt" else ""))
        if not path.is_file():
            raise FileNotFoundError(f"Missing {path}. Run the setup command or specify --engine.")
        return path

    def ctl(self, *args, capture=False):
        return subprocess.run([self.tool("reims-ctl"), *args], env=self.env, check=True,
                              stdout=subprocess.PIPE if capture else None, text=True, encoding="utf-8").stdout

    def status(self):
        machines = json.loads(self.ctl("list", "--json", capture=True))
        return next((m for m in machines if m["name"] == self.name), None)

    def restore(self, path, cpus, memory, disk):
        if self.status():
            raise ValueError(f"{self.name} already exists. Use boot to run it.")
        if not 1 <= cpus <= 256 or memory < 2 or disk < 32:
            raise ValueError("Restore requires 1 to 256 CPUs, at least 2 GiB RAM and a disk of at least 32 GiB")
        if path is None:
            result = subprocess.run([self.tool("reims-restore"), "download", "latest", "--cache",
                                     self.home / "data/installers"], env=self.env, check=True,
                                    stdout=subprocess.PIPE, text=True, encoding="utf-8")
            if not result.stdout.strip():
                raise ValueError("The restore tool did not return an IPSW path")
            path = Path(result.stdout.strip().splitlines()[-1])
        version, build = check_ipsw(path)
        print(f"Restoring macOS {version} ({build}) for VirtualMac2,1", flush=True)
        self.ctl("create", self.name, "--ipsw", path.resolve(), "--cpus", str(cpus), "--memory", f"{memory}G",
                 "--disk-size", f"{disk}G", "--resolution", "1280x800", "--logs", "true",
                 "--network", "false", "--audio", "false")

    def require_vm(self):
        vm = self.status()
        if not vm:
            raise ValueError(f"No {self.name} VM. Use restore with a macOS 27 IPSW first.")
        if vm["state"] not in ("running", "stopped"):
            raise ValueError(f"{self.name} is {vm['state']}. {vm.get('why', '')}")
        return vm

    def finish(self):
        info = self.require_vm()
        directory = Path(info["dir"])
        if info["state"] != "stopped" or not first_boot(directory):
            raise ValueError("Finishing requires a stopped VM with pending first-boot metadata")
        result = subprocess.run([self.tool("reims-restore"), "finish-eacs", directory], env=self.env,
                                text=True, encoding="utf-8", stderr=subprocess.PIPE)
        if result.returncode:
            if "boot it once more" in result.stderr and first_boot(directory):
                print(result.stderr, file=sys.stderr)
                return False
            raise ValueError(result.stderr.strip() or "Failed to finalize the Data volume")
        if first_boot(directory):
            raise ValueError("Restore still pending after finish-eacs")
        return True

    def boot(self, headless, timeout):
        if timeout <= 0:
            raise ValueError("First-boot timeout must be positive")
        info = self.require_vm()
        directory = Path(info["dir"])
        # Only the initial Data-volume pass uses -no-reboot. A normal boot
        # must allow macOS to handle a restart on its own.
        for _ in range(3):
            if not first_boot(directory):
                break
            if info["state"] == "stopped":
                self.ctl("start", self.name, "--headless", "--extra-args=-no-reboot")
            print("Waiting for macOS to create the Data volume and request a reset", flush=True)
            with monitor(directory, self.name) as qmp:
                qmp.wait_for_reset(timeout)
            # QMP announces shutdown before QEMU flushes and closes the disks.
            deadline = time.monotonic() + 90
            while (directory / "qemu.pid").exists() and time.monotonic() < deadline:
                time.sleep(0.5)
            if self.finish():
                break
            info = self.require_vm()
        else:
            raise ValueError("macOS did not finish creating the Data volume after three attempts")
        if self.require_vm()["state"] == "stopped":
            self.ctl("start", self.name, *(["--headless"] if headless else []))
        print(f"VM running. Serial log: {directory / 'logs/serial.log'}")

    def capture(self, output, wait_color=0):
        if wait_color < 0:
            raise ValueError("Display timeout must be nonnegative")
        if output.exists():
            raise FileExistsError(f"Choose a new output path. {output} already exists")
        info = self.require_vm()
        if info["state"] != "running":
            raise ValueError("The VM must be running to capture its screen")
        directory = Path(info["dir"])
        deadline = time.monotonic() + wait_color
        with tempfile.TemporaryDirectory(dir=self.home) as tmp:
            image = Path(tmp) / "display.png"
            while True:
                # Release QMP between frames so the viewer and shutdown command
                # can still use the VM's single monitor connection.
                with monitor(directory, self.name) as qmp:
                    state = qmp.execute("query-status")
                    if not state["running"]:
                        raise ValueError(f"VM stopped displaying frames ({state['status']})")
                    qmp.execute("screendump", filename=str(image), format="png", device="gfx", head=0)
                if not wait_color or color_frame(image):
                    break
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("The display stayed monochrome. Use capture without --wait-color for the current frame.")
                time.sleep(min(10, left))
            data = image.read_bytes()
            if data[:8] != b"\x89PNG\r\n\x1a\n" or len(data) < 32:
                raise ValueError("No PNG frame from QEMU")
            with output.open("xb") as f:
                f.write(data)
            width, height = struct.unpack_from(">II", data, 16)
            print(f"{width}x{height} guest screen saved to {output.resolve()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--home", type=Path, default=DEFAULT_HOME, help="Private VM directory and registry")
    parser.add_argument("--engine", type=Path, help="Unpacked Reims distribution containing bin and qemu")
    parser.add_argument("--name", default="macos27")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("setup", help="Download and verify the Windows x64 VM engine and boot firmware")
    create = commands.add_parser("restore", help="Create a new ARM64 VM from Apple's restore image")
    create.add_argument("--ipsw", type=Path, help="Local IPSW, otherwise download Apple's current release")
    create.add_argument("--cpus", type=int, default=4)
    create.add_argument("--memory", type=int, default=4, help="RAM in GiB")
    create.add_argument("--disk", type=int, default=64, help="Virtual disk size in GiB")
    boot = commands.add_parser("boot", help="Initialize the Data volume if necessary, then launch macOS")
    boot.add_argument("--headless", action="store_true", help="Run without opening the host display window")
    boot.add_argument("--timeout", type=int, default=1800, help="Seconds allowed for each initial Data-volume boot")
    commands.add_parser("finish", help="Resume an interrupted first boot after macOS has reset and QEMU exited")
    capture = commands.add_parser("capture", help="Save a live guest display frame to a new PNG file")
    capture.add_argument("output", type=Path)
    capture.add_argument("--wait-color", type=int, default=0, metavar="SECONDS",
                         help="Wait for color graphics after the early console (requires Pillow)")
    commands.add_parser("status", help="Show the VM state and whether its Data volume needs initialization")
    commands.add_parser("view", help="Connect to the running VM from an interactive terminal")
    commands.add_parser("stop", help="Request a guest shutdown")
    args = parser.parse_args()
    vm = Machine(args.home, args.engine or args.home / PACKAGE, args.name)
    if args.action == "setup":
        prepare(vm.home)
        vm.ctl("--version")
        vm.ctl("gpus")
    elif args.action == "restore":
        vm.restore(args.ipsw, args.cpus, args.memory, args.disk)
    elif args.action == "boot":
        vm.boot(args.headless, args.timeout)
    elif args.action == "finish":
        if not vm.finish():
            sys.exit(1)
    elif args.action == "capture":
        vm.capture(args.output, args.wait_color)
    elif args.action == "view":
        vm.ctl("view", args.name)
    elif args.action == "status":
        info = vm.status()
        if info:
            info.update(boot_report(Path(info["dir"])))
        print(json.dumps(info or {"state": "absent"}, indent=2))
    elif args.action == "stop":
        vm.ctl("stop", args.name, "--timeout", "0")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile, plistlib.InvalidFileException) as error:
        sys.exit(f"macos-boot: {error}")
