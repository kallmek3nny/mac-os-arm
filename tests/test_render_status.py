import json
from pathlib import Path
import sys
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import render_status as status


class StatusTests(unittest.TestCase):
    def test_suite_tiles_fit_and_match_the_report(self):
        data = json.loads(status.DATA.read_text(encoding="utf-8"))
        status.validate(data)
        svg = ET.fromstring(status.render_svg(data))
        report = status.render_report(data)
        tiles = [g for g in svg.findall(".//{*}g") if g.get("id", "").startswith("suite-")]
        self.assertEqual(len(tiles), len(data["tests"]))
        by_id = {g.get("id"): g for g in tiles}
        for i, name in enumerate(data["tests"], 1):
            with self.subTest(suite=name):
                tile = by_id[f"suite-{i}"]
                self.assertEqual(tile.findtext("{*}title"), f"PASS: {name}")
                rect = tile.find("{*}rect")
                label = tile.find("{*}text")
                self.assertEqual(label.text, f"{i:02d}")
                size = float(label.get("font-size"))
                self.assertGreaterEqual(float(rect.get("height")), size)
                self.assertGreaterEqual(float(rect.get("width")), 0.6 * size * len(label.text))
                self.assertIn(f"| {i:02d} | `{name}` | {status.test_group(name)} | Pass |", report)


if __name__ == "__main__":
    unittest.main()
