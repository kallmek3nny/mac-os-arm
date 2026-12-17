"""Check the full-system boot boundary without downloading a macOS image."""

import io
import json
from pathlib import Path
import plistlib
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import macos_boot as boot


class BootTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def test_virtual_mac_required(self):
        variants = ["macOS Customer", "Customer Erase Install (IPSW)"]

        def make(name, version, identities):
            path = self.home / name
            data = {"ProductVersion": version, "ProductBuildVersion": "26C62",
                    "BuildIdentities": [{"Info": {"Variant": v, "DeviceClass": "vma2macosap"}}
                                        for v in identities]}
            with zipfile.ZipFile(path, "x") as z:
                z.writestr("BuildManifest.plist", plistlib.dumps(data))
            return path

        self.assertEqual(boot.check_ipsw(make("vm.ipsw", "27.3", variants)), ("27.3", "26C62"))
        for path in (make("other.ipsw", "26.0", variants), make("missing.ipsw", "27.3", variants[:1]),
                     make("duplicate.ipsw", "27.3", variants * 2)):
            with self.assertRaises(ValueError):
                boot.check_ipsw(path)

    def test_local_monitor(self):
        (self.home / "logs").mkdir()
        path = r"C:\Users\test user\vm,1.qmp"
        (self.home / "logs/qemu.log").write_text(
            "exec qemu-system-aarch64 \\\n  -qmp 'unix:" + path.replace(",", ",,") + ",server=on,wait=off' \\\n"
            "  -name macos27\n----\n", encoding="utf-8")
        self.assertEqual(boot.monitor_path(self.home), path)

    def test_report_distinguishes_firmware_and_display(self):
        (self.home / "logs").mkdir()
        (self.home / "restore.log").write_text("[ 0.5] macOS 27.3 (26C62)\n")
        (self.home / "logs/serial.log").write_text("ambrosia: entering the kernel at 0x104674480\n")
        (self.home / "logs/qemu.log").write_text(
            "-machine vmapple,uuid=1 -accel 'tcg,thread=multi'\n----\nreims-vgpu: fatal: failed to start\n")
        report = boot.boot_report(self.home)
        self.assertEqual(report["macos"], "27.3")
        self.assertEqual(report["build"], "26C62")
        self.assertEqual(report["kernel_entry"], "0x104674480")
        self.assertIn("failed to start", report["boot_error"])
        self.assertNotIn("host_window_shown", report)

    def test_capture_distinguishes_color_from_grayscale(self):
        try:
            from PIL import Image
        except ImportError:
            self.skipTest("optional Pillow is absent")
        image = Image.new("RGB", (64, 40))
        image.putdata([(i % 256,) * 3 for i in range(64 * 40)])
        image.save(self.home / "gray.png")
        self.assertFalse(boot.color_frame(self.home / "gray.png"))
        image.putdata([(i % 256, i % 95, 240) for i in range(64 * 40)])
        image.save(self.home / "color.png")
        self.assertTrue(boot.color_frame(self.home / "color.png"))

    def test_reset_before_command_reply(self):
        stream = io.BytesIO(b'{"event":"SHUTDOWN","data":{"reason":"guest-reset"}}\r\n'
                            b'{"return":{"name":"macos27"}}\r\n')
        qmp = boot.Monitor(Mock(), stream)
        self.assertEqual(qmp.execute("query-name")["name"], "macos27")
        qmp.wait_for_reset(1)

    def test_first_boot_never_finalizes_an_unexpected_exit(self):
        for name in ("aux.pre-eacs", "isc.pre-eacs"):
            (self.home / name).touch()
        for event in ({"event": "SHUTDOWN", "data": {"reason": "host-ui"}},
                      {"event": "GUEST_PANICKED"}, {"event": "BLOCK_IO_ERROR"}):
            machine = boot.Machine(self.home, self.home, "macos27")
            machine.status = Mock(return_value={"state": "running", "dir": str(self.home)})
            machine.finish = Mock()
            with patch.object(boot, "monitor") as monitor, self.assertRaises(ValueError):
                monitor.return_value.__enter__.return_value = boot.Monitor(Mock(), io.BytesIO(json.dumps(event).encode()))
                machine.boot(True, 1)
            machine.finish.assert_not_called()

    def test_running_or_incomplete_restore_cannot_be_finalized(self):
        vm = boot.Machine(self.home, self.home, "macos27")
        (self.home / "aux.pre-eacs").touch()
        with self.assertRaises(ValueError):
            boot.first_boot(self.home)
        (self.home / "isc.pre-eacs").touch()
        vm.status = Mock(return_value={"state": "running", "dir": str(self.home)})
        with self.assertRaises(ValueError):
            vm.finish()

    def test_guest_reset_and_second_data_volume_pass(self):
        vm = boot.Machine(self.home, self.home, "macos27")
        vm.status = Mock(return_value={"state": "stopped", "dir": str(self.home)})
        vm.ctl = Mock()
        vm.finish = Mock(side_effect=[False, True])
        for name in ("aux.pre-eacs", "isc.pre-eacs"):
            (self.home / name).touch()
        with patch.object(boot, "monitor") as connect:
            vm.boot(False, 12)
        self.assertEqual(connect.return_value.__enter__.return_value.wait_for_reset.call_count, 2)
        self.assertEqual(vm.finish.call_count, 2)
        self.assertEqual([inv.args for inv in vm.ctl.call_args_list], [
            ("start", "macos27", "--headless", "--extra-args=-no-reboot"),
            ("start", "macos27", "--headless", "--extra-args=-no-reboot"),
            ("start", "macos27"),
        ])

    def test_subsequent_boot_keeps_the_guest_disk(self):
        vm = boot.Machine(self.home, self.home, "macos27")
        vm.status = Mock(return_value={"state": "stopped", "dir": str(self.home)})
        vm.finish = Mock()
        vm.ctl = Mock()
        vm.boot(True, 10)
        vm.ctl.assert_called_once_with("start", "macos27", "--headless")
        vm.finish.assert_not_called()


def run_reset_guest(qemu):
    """Exercise the real TCG to QMP reset path without touching a VM disk."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        program = root / "reset.bin"
        # PSCI SYSTEM_RESET. mov w0, #9 / movk w0, #0x8400, lsl #16 / hvc #0 / b .
        program.write_bytes(struct.pack("<4I", 0x52800120, 0x72b08000, 0xd4000002, 0x14000000))
        endpoint = "unix:" + str(root / "test.qmp").replace(",", ",,") + ",server=on,wait=off"
        (root / "logs").mkdir()
        (root / "logs/qemu.log").write_text("  -qmp " + shlex.quote(endpoint) + "\n----\n", encoding="utf-8")
        command = [qemu, "-name", "test-reset", "-machine", "virt", "-accel", "tcg", "-cpu", "max",
                   "-nodefaults", "-display", "none", "-no-reboot", "-kernel", program, "-S",
                   "-qmp", endpoint.removesuffix("off") + "on"]
        with subprocess.Popen(command, stderr=subprocess.PIPE) as process:
            try:
                for line in process.stderr:
                    if b"waiting for connection" in line:
                        break
                    sys.stderr.buffer.write(line)
                else:
                    raise RuntimeError("QEMU exited before opening the monitor")
                with boot.monitor(root, "test-reset") as qmp:
                    if qmp.execute("query-target")["arch"] != "aarch64":
                        raise RuntimeError("AArch64 system emulation required")
                    qmp.execute("cont")
                    qmp.wait_for_reset(15)
                if process.wait(timeout=10):
                    raise RuntimeError("QEMU failed after the guest reset")
            finally:
                if process.poll() is None:
                    process.kill()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--qemu":
        run_reset_guest(sys.argv[2])
    else:
        unittest.main()
