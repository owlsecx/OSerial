"""Regression checks for inert training fixtures. Never deserialize samples."""

import json
import pickletools
import tempfile
import unittest
from pathlib import Path

from oserial import demo_selftest as demo


class DemoSafetyTests(unittest.TestCase):
    def test_pickle_references_only(self):
        for build in (demo._craft_pickle, demo._craft_pickle_proto2):
            data = build()
            ops = list(pickletools.genops(data))
            self.assertIn("GLOBAL", [op.name for op, _, _ in ops])
            self.assertTrue(all(op.name in {"PROTO", "GLOBAL", "STOP"} for op, _, _ in ops))
            self.assertEqual(ops[-1][2], len(data) - 1)

    def test_text_markers(self):
        self.assertEqual(demo._craft_yaml(), b'---\nmarker: "!!python/object/apply:os.system"\n')
        self.assertEqual(json.loads(demo._craft_node()),
                         {"note": "Static indicator: _$$ND_FUNC$$_ (no function body)"})

    def test_source_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            demo._write_vuln_tree(root)
            self.assertNotIn(b"<?", (root / "public/index.php").read_bytes())
            self.assertEqual((root / "config/payload.yml").read_bytes(), demo._craft_yaml())


if __name__ == "__main__":
    unittest.main()
