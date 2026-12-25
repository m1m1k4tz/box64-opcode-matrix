# SPDX-License-Identifier: MIT
"""Unit tests for the C switch(opcode) parser."""

from __future__ import annotations

import unittest

from box64_matrix.c_parser import parse_opcode_file, strip_c_comments

SAMPLE_SWITCH = """\
void test_fn(uint8_t opcode) {
    // switch (opcode) { case 0xFF: } should be ignored
    switch (opcode) {
        GOCOND(0x40, "CMOV", "Gd, Ed");
        case 0x00:
        case 0x01:
            INST_NAME("ADD Eb, Gb");
            emit_add();
            break;
        case 0x02 ... 0x04:
            INST_NAME("RANGE_OP");
            emit_range();
            break;
        case 0x05:
            DEFAULT;
        case 0x06:
            return 0;
        case 0x38:
            nextop = F8;
            switch (nextop) {
                case 0x2A:
                    INST_NAME("MOVNTDQA Gx, Ex");
                    do_movntdqa();
                    break;
                case 0x2B:
                    DEFAULT_VECTOR;
            }
            break;
        case 0x80:
            INST_NAME("GRP1 Eb, Ib");
            nextop = F8;
            switch ((nextop >> 3) & 7) {
                case 0:
                    do_add();
                    break;
                case 4:
                    do_and();
                    break;
                case 7:
                    DEFAULT;
            }
            break;
        default:
            DEFAULT;
    }
}
"""


class TestCParser(unittest.TestCase):
    def test_strip_comments_preserves_length_and_crlf(self) -> None:
        src = "int a = 1; // comment\r\n/* multi\r\nline */ const char* s = \"// keep\";\r\n"
        clean = strip_c_comments(src)
        self.assertEqual(len(clean), len(src))
        self.assertEqual(clean.splitlines(), ["int a = 1;           ", "        ", '        const char* s = "// keep";'])

    def test_parse_switch_features(self) -> None:
        cases, locs = parse_opcode_file(
            SAMPLE_SWITCH,
            prefix="0x66_0x0F",
            rel_file="src/dynarec/arm64/dynarec_arm64_660f.c",
            allow_nested_38_3a=True,
        )
        by_key = {(c.prefix, c.opcode): c for c in cases}

        # GOCOND expanded 16 opcodes 0x40..0x4F
        for op in range(0x40, 0x50):
            self.assertIn(("0x66_0x0F", op), by_key)
            self.assertTrue(by_key[("0x66_0x0F", op)].implemented)
        self.assertEqual(by_key[("0x66_0x0F", 0x40)].mnemonic, "CMOVO")
        self.assertEqual(by_key[("0x66_0x0F", 0x44)].mnemonic, "CMOVZ")

        # Grouped fallthrough cases 0x00 and 0x01
        self.assertTrue(by_key[("0x66_0x0F", 0x00)].implemented)
        self.assertTrue(by_key[("0x66_0x0F", 0x01)].implemented)
        self.assertEqual(by_key[("0x66_0x0F", 0x00)].mnemonic, "ADD")

        # GNU case range 0x02 ... 0x04
        for op in (0x02, 0x03, 0x04):
            self.assertTrue(by_key[("0x66_0x0F", op)].implemented)

        # DEFAULT and return 0 marked unimplemented
        self.assertFalse(by_key[("0x66_0x0F", 0x05)].implemented)
        self.assertFalse(by_key[("0x66_0x0F", 0x06)].implemented)

        # Nested 0x38 promoted to 0x66_0x0F_0x38
        self.assertIn(("0x66_0x0F_0x38", 0x2A), by_key)
        self.assertTrue(by_key[("0x66_0x0F_0x38", 0x2A)].implemented)
        self.assertEqual(by_key[("0x66_0x0F_0x38", 0x2A)].mnemonic, "MOVNTDQA")
        self.assertFalse(by_key[("0x66_0x0F_0x38", 0x2B)].implemented)

        # ModR/M extensions on 0x80
        self.assertEqual(by_key[("0x66_0x0F", 0x80)].modrm_extensions, [0, 4])

        # Switch locations captured for both parent and nested 0x38
        prefixes = {loc.prefix for loc in locs}
        self.assertEqual(prefixes, {"0x66_0x0F", "0x66_0x0F_0x38"})

    def test_extract_extension_gates_and_xtheadvector_exclusion(self) -> None:
        src = """\
void test_ext(uint8_t opcode) {
    switch (opcode) {
        case 0x38:
            nextop = F8;
            switch (nextop) {
                case 0xDC:
                    INST_NAME("AESENC Gx, Ex");
                    if (cpuext.zvkned && cpuext.vlen >= 128) {
                        emit_aes();
                    }
                    break;
                case 0x41:
                    INST_NAME("PHMINPOSUW Gx, Ex");
                    if (cpuext.xtheadvector) DEFAULT_VECTOR;
                    if (cpuext.zfa) emit_zfa();
                    break;
            }
            break;
    }
}
"""
        cases, _ = parse_opcode_file(
            src,
            prefix="0x66_0x0F",
            rel_file="src/dynarec/rv64/dynarec_rv64_660f_vector.c",
            variant="vector",
            allow_nested_38_3a=True,
        )
        by_op = {c.opcode: c for c in cases}
        self.assertEqual(by_op[0xDC].extension_gates, ["zvkned"])
        self.assertFalse(by_op[0xDC].xtheadvector_excluded)
        self.assertEqual(by_op[0x41].extension_gates, ["xtheadvector", "zfa"])
        self.assertTrue(by_op[0x41].xtheadvector_excluded)


if __name__ == "__main__":
    unittest.main()
