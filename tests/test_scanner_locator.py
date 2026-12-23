# SPDX-License-Identifier: MIT
"""Unit tests for Box64 scanner, prefix normalizer, locator, and optional live repo test."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from box64_matrix.locator import locate_opcode
from box64_matrix.scanner import normalize_prefix, scan_box64


class TestScannerAndLocator(unittest.TestCase):
    def test_normalize_prefix(self) -> None:
        self.assertEqual(normalize_prefix("660F38"), "0x66_0x0F_0x38")
        self.assertEqual(normalize_prefix("0x66_0x0F_0x38"), "0x66_0x0F_0x38")
        self.assertEqual(normalize_prefix("avx_66_0f38"), "VEX_0x66_0x0F_0x38")
        self.assertEqual(normalize_prefix("VEX_0xF3_0x0F"), "VEX_0xF3_0x0F")
        self.assertEqual(normalize_prefix("00"), "0x00")
        with self.assertRaises(ValueError):
            normalize_prefix("not_a_prefix")

    def test_synthetic_repo_scan_and_locate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src" / "emu").mkdir(parents=True)
            (root / "src" / "dynarec" / "arm64").mkdir(parents=True)
            (root / "src" / "dynarec" / "rv64").mkdir(parents=True)

            (root / "src" / "emu" / "x64run660f.c").write_text(
                """\
void run660f(uint8_t opcode) {
    switch (opcode) {
        case 0x38:
            opcode = F8;
            switch (opcode) {
                case 0x2A: /* MOVNTDQA Gx, Ex */
                    do_interp();
                    break;
                case 0x2B: /* PACKUSDW Gx, Ex */
                    do_pack();
                    break;
            }
            break;
    }
}
""",
                encoding="utf-8",
            )
            (root / "src" / "dynarec" / "arm64" / "dynarec_arm64_660f.c").write_text(
                """\
void dyn_arm64(uint8_t opcode) {
    switch (opcode) {
        case 0x38:
            nextop = F8;
            switch (nextop) {
                case 0x2A:
                    INST_NAME("MOVNTDQA Gx, Ex");
                    VLD128();
                    break;
            }
            break;
    }
}
""",
                encoding="utf-8",
            )
            (root / "src" / "dynarec" / "rv64" / "dynarec_rv64_660f38.c").write_text(
                """\
void dyn_rv64(uint8_t opcode) {
    switch (opcode) {
        case 0x38:
            nextop = F8;
            switch (nextop) {
                case 0x29:
                    INST_NAME("PCMPEQQ Gx, Ex");
                    do_cmp();
                    break;
                case 0x2C:
                    INST_NAME("OTHER");
                    do_other();
                    break;
                default:
                    DEFAULT;
            }
            break;
    }
}
""",
                encoding="utf-8",
            )

            scan = scan_box64(root)
            e = scan.entries["0x66_0x0F_0x38_0x2A"]
            self.assertTrue(e.interpreter)
            self.assertTrue(e.dynarec["arm64"])
            self.assertFalse(e.dynarec["rv64"])
            self.assertEqual(e.mnemonic, "MOVNTDQA")

            loc = locate_opcode(scan, "0x66_0x0F_0x38", 0x2A, arch="rv64")
            rv_info = loc["targets"]["rv64"]
            self.assertFalse(rv_info["implemented"])
            pts = rv_info["insertion_points"]
            self.assertEqual(len(pts), 1)
            self.assertEqual(pts[0]["after_case"]["opcode"], "0x29")
            self.assertEqual(pts[0]["before_case"]["opcode"], "0x2C")
            self.assertIn("interpreter", loc["references"])
            self.assertIn("arm64", loc["references"])

    @unittest.skipUnless(
        os.environ.get("BOX64_REPO") and Path(os.environ["BOX64_REPO"]).is_dir(),
        "Set BOX64_REPO to a Box64 checkout to run live repository validation",
    )
    def test_live_box64_checkout(self) -> None:
        scan = scan_box64(Path(os.environ["BOX64_REPO"]))
        summary = scan.summary()
        self.assertGreater(summary["interpreter_opcodes"], 1500)
        self.assertGreater(summary["dynarec"]["arm64"]["implemented"], 1500)
        self.assertIn("0x66_0x0F_0x38_0x2A", scan.entries)
        self.assertEqual(scan.entries["0x66_0x0F_0x38_0x2A"].mnemonic, "MOVNTDQA")


if __name__ == "__main__":
    unittest.main()
