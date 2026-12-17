"""Coverage regressions: identities come from the SDK reference, never from runtime names."""
import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import measure_coverage as coverage


def digest(symbols):
    return hashlib.sha256(("\n".join(symbols) + "\n").encode()).hexdigest()


def rows(*pairs):
    return [{"name": name, "value": value, "line": line} for line, (name, value) in enumerate(pairs, 1)]


MACH_PORT_ROUTINES = {
    "mach_port_type": 3201,
    "mach_port_destroy": 3205,
    "mach_port_get_refs": 3207,
    "mach_port_names": 3200,
    "mach_port_allocate": 3204,
    "mach_port_deallocate": 3206,
    "mach_port_mod_refs": 3208,
    "mach_port_peek": 3209,
    "mach_port_set_mscount": 3210,
    "mach_port_get_set_status": 3211,
    "mach_port_move_member": 3212,
    "mach_port_extract_right": 3215,
    "mach_port_set_seqno": 3216,
    "mach_port_get_attributes": 3217,
    "mach_port_set_attributes": 3218,
    "mach_port_insert_member": 3226,
    "mach_port_extract_member": 3227,
    "mach_port_get_context": 3228,
    "mach_port_set_context": 3229,
    "mach_port_destruct": 3232,
}


def reference():
    runtime = coverage.constants("include/macosarm/darwin_syscall.hpp", "kDarwinSys")
    syscalls = [("SYS_" + name, str(value)) for name, value in sorted(runtime.items(), key=lambda item: item[1])]
    syscalls += [("SYS_unmodeled_fixture", "9999"), ("SYS_alias_fixture", "9999"), ("SYS_MAXSYSCALL", "10000")]
    return {
        "schema": 1, "sdk_version": "27.0", "xcode": "Xcode 27.0",
        "libraries": [{"install_name": "/usr/lib/libFixture.dylib", "defined_symbols": 2,
                       "symbols_sha256": digest(["_a", "_b"])}],
        "total_defined_symbols": 2,
        "mig_routines": [
            {"subsystem": "mach_host", "name": "host_info", "number": 200, "source": "usr/include/mach/mach_host.h"},
            {"subsystem": "mach_host", "name": "_host_page_size", "number": 202, "source": "usr/include/mach/mach_host.h"},
            {"subsystem": "mach_host", "name": "host_get_clock_service", "number": 206, "source": "usr/include/mach/mach_host.h"},
            {"subsystem": "clock", "name": "clock_get_time", "number": 1000, "source": "usr/include/mach/clock.h"},
            {"subsystem": "clock", "name": "clock_alarm", "number": 1002, "source": "usr/include/mach/clock.h"},
            {"subsystem": "task", "name": "semaphore_create", "number": 3418, "source": "usr/include/mach/task.h"},
            {"subsystem": "task", "name": "semaphore_destroy", "number": 3419, "source": "usr/include/mach/task.h"},
            *({"subsystem": "mach_port", "name": name, "number": number, "source": "usr/include/mach/mach_port.h"}
              for name, number in MACH_PORT_ROUTINES.items())],
        "definitions": {
            "usr/include/sys/syscall.h": {"definitions": rows(*syscalls)},
            "usr/include/mach-o/loader.h": {"definitions": rows(
                ("LC_REQ_DYLD", "0x80000000"), ("LC_SYMTAB", "0x2"), ("LC_SYMSEG", "0x3"), ("LC_SEGMENT_64", "0x19"),
                ("LC_MAIN", "(0x28|LC_REQ_DYLD)"))},
            "usr/include/mach-o/fixup-chains.h": {"definitions": rows(
                ("DYLD_CHAINED_PTR_ARM64E", "1"), ("DYLD_CHAINED_PTR_64", "2"), ("DYLD_CHAINED_PTR_32", "3"),
                ("DYLD_CHAINED_PTR_64_OFFSET", "6"), ("DYLD_CHAINED_PTR_START_NONE", "0xFFFF"))}},
    }


class MeasureCoverageTests(unittest.TestCase):
    def test_runtime_paths_are_classified_against_reference_identities(self):
        metrics = {item["id"]: item for item in coverage.validate_reference(reference())}
        status = {key: {row["name"]: row["status"] for row in item["entries"]} for key, item in metrics.items()}
        self.assertEqual(status["bsd"]["SYS_kDarwinSysBsdthreadCreate"], "modeled")
        self.assertEqual(status["bsd"]["SYS_kDarwinSysBsdthreadRegister"], "modeled")
        self.assertEqual(status["bsd"]["SYS_unmodeled_fixture"], "missing")
        self.assertNotIn("SYS_MAXSYSCALL", status["bsd"])
        self.assertEqual(metrics["bsd"]["mapped"], metrics["bsd"]["total"] - 1)
        alias = next(row for row in metrics["bsd"]["entries"] if row["id"] == 9999)
        self.assertEqual(alias["aliases"], ["SYS_alias_fixture"])
        self.assertEqual(status["loader"], {"LC_SYMTAB": "modeled", "LC_SYMSEG": "missing",
                                            "LC_SEGMENT_64": "modeled", "LC_MAIN": "modeled"})
        self.assertEqual(status["fixups"], {"DYLD_CHAINED_PTR_ARM64E": "modeled", "DYLD_CHAINED_PTR_64": "modeled",
                                            "DYLD_CHAINED_PTR_32": "missing", "DYLD_CHAINED_PTR_64_OFFSET": "modeled"})
        self.assertEqual(status["mig"], {"host_info": "modeled", "_host_page_size": "modeled", "host_get_clock_service": "modeled",
                                         "clock_get_time": "modeled", "clock_alarm": "missing",
                                         "semaphore_create": "modeled", "semaphore_destroy": "modeled",
                                         **dict.fromkeys(MACH_PORT_ROUTINES, "modeled")})

    def test_page_size_routine_alias_is_classified_by_subsystem_and_number(self):
        ref = reference()
        ref["mig_routines"][1]["name"] = "host_page_size"
        metrics = {item["id"]: item for item in coverage.validate_reference(ref)}
        self.assertEqual(metrics["mig"]["mapped"], 6 + len(MACH_PORT_ROUTINES))
        ref["mig_routines"][1]["subsystem"] = "unrelated"
        with self.assertRaisesRegex(ValueError, "host_page_size"):
            coverage.validate_reference(ref)

    def test_incomplete_or_foreign_references_are_rejected(self):
        def duplicate(ref):
            ref["libraries"].append(dict(ref["libraries"][0]))
            ref["total_defined_symbols"] = 4
        cases = [
            (lambda ref: ref.update(sdk_version="26.4"), "macOS 27"),
            (lambda ref: ref.update(total_defined_symbols=3), "totals"),
            (duplicate, "deduplicated"),
            (lambda ref: ref["libraries"][0].update(symbols_sha256="absent"), "fingerprint"),
            (lambda ref: ref["definitions"]["usr/include/sys/syscall.h"]["definitions"].pop(0), "Runtime syscalls"),
            (lambda ref: ref["mig_routines"].pop(0), "host_info"),
            (lambda ref: ref["mig_routines"].pop(1), "host_page_size"),
            (lambda ref: ref["mig_routines"].pop(2), "host_get_clock_service"),
            (lambda ref: ref["mig_routines"][3].update(number=1001), "clock_get_time"),
            (lambda ref: ref["mig_routines"].pop(5), "semaphore_create"),
            (lambda ref: ref["mig_routines"][6].update(subsystem="wrong_task"), "semaphore_destroy"),
            (lambda ref: ref["mig_routines"][7].update(number=3202), "mach_port_type"),
            (lambda ref: ref["mig_routines"][8].update(subsystem="task"), "mach_port_destroy"),
            (lambda ref: ref["mig_routines"][9].update(number=3210), "mach_port_get_refs"),
            (lambda ref: ref["definitions"]["usr/include/mach-o/fixup-chains.h"].update(definitions=[]), "empty"),
        ]
        for change, message in cases:
            ref = reference()
            change(ref)
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                coverage.validate_reference(ref)
        with self.assertRaisesRegex(ValueError, "sdk-inventory"):
            coverage.validate_reference({"architecture": "arm64", "sdks": []})

    def test_symbol_manifest_fingerprints_are_verified(self):
        ref = reference()
        raw = (json.dumps([{"install_name": "/usr/lib/libFixture.dylib", "symbols": ["_a", "_b"]}],
                          separators=(",", ":")) + "\n").encode()
        compressed = gzip.compress(raw, mtime=0)
        ref["symbol_manifest"] = {"file": "sdk-symbols.json.gz", "sha256": hashlib.sha256(compressed).hexdigest(),
                                  "uncompressed_sha256": hashlib.sha256(raw).hexdigest()}
        with tempfile.TemporaryDirectory() as folder:
            archive = Path(folder) / "sdk-symbols.json.gz"
            archive.write_bytes(compressed)
            self.assertEqual(coverage.verify_symbol_manifest(ref, Path(folder)), 2)
            ref["libraries"][0]["symbols_sha256"] = digest(["_a"])
            with self.assertRaisesRegex(ValueError, "Per-library"):
                coverage.verify_symbol_manifest(ref, Path(folder))
            archive.write_bytes(gzip.compress(b"[]\n", mtime=0))
            with self.assertRaisesRegex(ValueError, "archive"):
                coverage.verify_symbol_manifest(ref, Path(folder))

    def test_report_records_reference_provenance_and_every_metric(self):
        result = coverage.report(reference())
        self.assertEqual((result["schema"], result["sdk_version"], result["xcode"]), (1, "27.0", "Xcode 27.0"))
        self.assertEqual([item["id"] for item in result["metrics"]], ["bsd", "mig", "loader", "fixups"])


if __name__ == "__main__":
    unittest.main()
