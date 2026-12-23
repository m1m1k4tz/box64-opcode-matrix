# box64-opcode-matrix

Machine-readable x86_64 opcode coverage matrix and read-only target/reference locator for [Box64](https://github.com/ptitSeb/box64)'s interpreter (`src/emu/x64run*.c`) and DynaRec backends (`src/dynarec/{arm64,rv64,la64,ppc64le}/`).

Zero third-party dependencies (Python 3.10+ stdlib only) and **100% read-only**—it never mutates your Box64 checkout.

Pairs naturally with [box64-dynarec-oracle](https://github.com/m1m1k4tz/box64-dynarec-oracle):
1. Use **`box64-opcode-matrix`** to find missing opcodes, exact target `switch` insertion lines, and reference `src/emu/` + `arm64` implementations.
2. Implement the opcode in your Box64 checkout.
3. Use **`box64-dynarec-oracle`** to verify the emitted host instructions and register/EFLAGS parity under `BOX64_DYNAREC_TEST`.

## Features

- **Brace- & comment-aware C switch parser** handling:
  - Nested 3-byte opcode sub-tables (`0x38`, `0x3A`) across `0F`, `660F`, `F20F`, `F30F` (including RV64's split `dynarec_rv64_660f38.c`)
  - Split range-router files (`dynarec_rv64_00_{0..3}.c`, `dynarec_rv64_0f_{0..3}.c`, `dynarec_la64_00_{0..3}.c`) and RV64 RVV `*_vector.c` siblings
  - `GOCOND(BASE, ...)` 16-opcode condition-code expansions (`CMOVcc`, `Jcc`, `SETcc`)
  - GNU C case ranges (`case 0x50 ... 0x57:`) and fallthrough case chains
  - `DEFAULT` / `DEFAULT_VECTOR` / `return 0;` fallback filtering (prevents false-positive "implemented" counts)
  - Automatic mnemonic extraction from `INST_NAME("...")` and interpreter comments, plus ModR/M `/0`–`/7` extension detection

## Quick Start

```bash
# 1. Print a Markdown coverage summary across all prefixes & backends
./scripts/box64_matrix.py --repo /path/to/box64 scan --format markdown

# 2. Export the full machine-readable opcode coverage JSON
./scripts/box64_matrix.py --repo /path/to/box64 scan -o opcode_matrix.json

# 3. List AVX/AVX2 opcodes implemented on ARM64 but missing on RV64
./scripts/box64_matrix.py --repo /path/to/box64 gaps --arch rv64 --vs arm64 --prefix VEX

# 4. Locate exact RV64 switch insertion lines + interpreter & ARM64 reference code
./scripts/box64_matrix.py --repo /path/to/box64 locate --key VEX_0xF3_0x0F_0x52 --arch rv64
# Or by prefix + opcode byte:
./scripts/box64_matrix.py --repo /path/to/box64 locate --prefix 660F38 --opcode 2A
```

Or install as a CLI command:

```bash
pip install -e .
box64-matrix --help
```

## Example `scan` JSON Entry

```json
{
  "0x66_0x0F_0x38_0x2A": {
    "mnemonic": "MOVNTDQA",
    "instruction": "MOVNTDQA Gx, Ex",
    "prefix": "0x66_0x0F_0x38",
    "opcode": "0x2A",
    "interpreter": true,
    "dynarec": {
      "arm64": true,
      "rv64": true,
      "la64": true,
      "ppc64le": false
    }
  }
}
```

Pass `--include-locations` to also include exact `{file, line, end_line, variant, modrm_extensions}` coordinates for every target.

## Example `locate` Output (Missing Opcode)

```json
{
  "key": "VEX_0xF3_0x0F_0x52",
  "mnemonic": "VRSQRTSS",
  "interpreter": true,
  "dynarec": { "arm64": true, "rv64": false, "la64": true, "ppc64le": false },
  "targets": {
    "rv64": {
      "implemented": false,
      "insertion_points": [
        {
          "file": "src/dynarec/rv64/dynarec_rv64_avx_f3_0f.c",
          "variant": "scalar",
          "switch_line": 49,
          "after_case": { "opcode": "0x2D", "line": 250 },
          "before_case": { "opcode": "0x58", "line": 279 }
        },
        {
          "file": "src/dynarec/rv64/dynarec_rv64_avx_f3_0f_vector.c",
          "variant": "vector",
          "switch_line": 46,
          "after_case": { "opcode": "0x51", "line": 265 },
          "before_case": { "opcode": "0x58", "line": 272 }
        }
      ]
    }
  },
  "references": {
    "interpreter": [ { "file": "src/emu/x64runavxf30f.c", "start_line": 234, "end_line": 253 } ],
    "arm64": [ { "file": "src/dynarec/arm64/dynarec_arm64_avx_f3_0f.c", "start_line": 164, "end_line": 185 } ]
  }
}
```

## Running Tests

```bash
# Unit tests (standalone)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Include live validation against a local Box64 checkout
BOX64_REPO=/path/to/box64 PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
