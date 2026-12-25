# SPDX-License-Identifier: MIT
"""Discover and scan Box64 interpreter and DynaRec backend opcode files."""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .c_parser import ParsedCase, SwitchLocation, parse_opcode_file

BACKENDS: Tuple[str, ...] = ("arm64", "rv64", "la64", "ppc64le")

# Canonical prefix mapping from filename suffix -> (canonical_prefix, allow_nested_38_3a)
PREFIX_SPECS: Dict[str, Tuple[str, bool]] = {
    "00": ("0x00", False),
    "0f": ("0x0F", True),
    "66": ("0x66", False),
    "660f": ("0x66_0x0F", True),
    "660f38": ("0x66_0x0F", True),  # rv64 split file contains switch(opcode){case 0x38:...}
    "66f0": ("0x66_0xF0", False),
    "66f20f": ("0x66_0xF2_0x0F", True),
    "66f30f": ("0x66_0xF3_0x0F", True),
    "66d9": ("0x66_0xD9", False),
    "66dd": ("0x66_0xDD", False),
    "f0": ("0xF0", False),
    "f20f": ("0xF2_0x0F", True),
    "f30f": ("0xF3_0x0F", True),
    "d8": ("0xD8", False),
    "d9": ("0xD9", False),
    "da": ("0xDA", False),
    "db": ("0xDB", False),
    "dc": ("0xDC", False),
    "dd": ("0xDD", False),
    "de": ("0xDE", False),
    "df": ("0xDF", False),
    "avx_0f": ("VEX_0x0F", False),
    "avx_0f38": ("VEX_0x0F_0x38", False),
    "avx_0f3a": ("VEX_0x0F_0x3A", False),
    "avx_66_0f": ("VEX_0x66_0x0F", False),
    "avx_66_0f38": ("VEX_0x66_0x0F_0x38", False),
    "avx_66_0f3a": ("VEX_0x66_0x0F_0x3A", False),
    "avx_f2_0f": ("VEX_0xF2_0x0F", False),
    "avx_f2_0f38": ("VEX_0xF2_0x0F_0x38", False),
    "avx_f2_0f3a": ("VEX_0xF2_0x0F_0x3A", False),
    "avx_f3_0f": ("VEX_0xF3_0x0F", False),
    "avx_f3_0f38": ("VEX_0xF3_0x0F_0x38", False),
    "avx_f3_0f3a": ("VEX_0xF3_0x0F_0x3A", False),
}

# Interpreter filename stem -> suffix key in PREFIX_SPECS
EMU_FILE_MAP: Dict[str, str] = {
    "x64run": "00",
    "x64run0f": "0f",
    "x64run66": "66",
    "x64run660f": "660f",
    "x64run66f0": "66f0",
    "x64run66f20f": "66f20f",
    "x64run66f30f": "66f30f",
    "x64run66d9": "66d9",
    "x64run66dd": "66dd",
    "x64runf0": "f0",
    "x64runf20f": "f20f",
    "x64runf30f": "f30f",
    "x64rund8": "d8",
    "x64rund9": "d9",
    "x64runda": "da",
    "x64rundb": "db",
    "x64rundc": "dc",
    "x64rundd": "dd",
    "x64runde": "de",
    "x64rundf": "df",
    "x64runavx0f": "avx_0f",
    "x64runavx0f38": "avx_0f38",
    "x64runavx0f3a": "avx_0f3a",
    "x64runavx660f": "avx_66_0f",
    "x64runavx660f38": "avx_66_0f38",
    "x64runavx660f3a": "avx_66_0f3a",
    "x64runavxf20f": "avx_f2_0f",
    "x64runavxf20f38": "avx_f2_0f38",
    "x64runavxf20f3a": "avx_f2_0f3a",
    "x64runavxf30f": "avx_f3_0f",
    "x64runavxf30f38": "avx_f3_0f38",
    "x64runavxf30f3a": "avx_f3_0f3a",
}


@dataclasses.dataclass
class OpcodeSourceFile:
    target: str  # "interpreter" or backend name
    prefix: str
    allow_nested_38_3a: bool
    path: Path
    rel_path: str
    variant: str = "default"  # "default" | "scalar" | "vector"


@dataclasses.dataclass
class OpcodeEntry:
    key: str
    prefix: str
    opcode: int
    mnemonic: Optional[str] = None
    instruction: Optional[str] = None
    interpreter: bool = False
    dynarec: Dict[str, bool] = dataclasses.field(
        default_factory=lambda: {b: False for b in BACKENDS}
    )
    dynarec_variants: Dict[str, List[str]] = dataclasses.field(
        default_factory=lambda: {b: [] for b in BACKENDS}
    )
    extension_gates: Dict[str, List[str]] = dataclasses.field(default_factory=dict)
    locations: Dict[str, List[Dict[str, object]]] = dataclasses.field(default_factory=dict)

    def to_dict(self, include_locations: bool = False) -> Dict[str, object]:
        out: Dict[str, object] = {
            "mnemonic": self.mnemonic,
            "instruction": self.instruction,
            "prefix": self.prefix,
            "opcode": f"0x{self.opcode:02X}",
            "interpreter": self.interpreter,
            "dynarec": dict(self.dynarec),
            "dynarec_variants": {b: list(v) for b, v in self.dynarec_variants.items() if v},
        }
        if self.extension_gates:
            out["extension_gates"] = {k: list(v) for k, v in sorted(self.extension_gates.items())}
        if include_locations:
            out["locations"] = self.locations
        return out


@dataclasses.dataclass
class ScanResult:
    repo_root: Path
    entries: Dict[str, OpcodeEntry]
    switch_locations: Dict[str, List[SwitchLocation]]  # target -> list of SwitchLocation
    files_scanned: Dict[str, int]

    def summary(self) -> Dict[str, object]:
        total = len(self.entries)
        interp_count = sum(1 for e in self.entries.values() if e.interpreter)
        by_arch: Dict[str, Dict[str, object]] = {}
        for arch in BACKENDS:
            impl = sum(1 for e in self.entries.values() if e.dynarec[arch])
            pct = round((impl / interp_count) * 100.0, 2) if interp_count else 0.0
            by_arch[arch] = {
                "implemented": impl,
                "vs_interpreter_pct": pct,
                "missing_vs_interpreter": sum(
                    1 for e in self.entries.values() if e.interpreter and not e.dynarec[arch]
                ),
            }

        by_prefix: Dict[str, Dict[str, int]] = {}
        for e in self.entries.values():
            bucket = by_prefix.setdefault(
                e.prefix,
                {"total": 0, "interpreter": 0, **{b: 0 for b in BACKENDS}},
            )
            bucket["total"] += 1
            if e.interpreter:
                bucket["interpreter"] += 1
            for b in BACKENDS:
                if e.dynarec[b]:
                    bucket[b] += 1

        return {
            "total_opcodes": total,
            "interpreter_opcodes": interp_count,
            "files_scanned": dict(self.files_scanned),
            "dynarec": by_arch,
            "by_prefix": dict(sorted(by_prefix.items())),
        }

    def to_matrix_dict(self, include_locations: bool = False) -> Dict[str, Dict[str, object]]:
        return {
            key: self.entries[key].to_dict(include_locations=include_locations)
            for key in sorted(self.entries.keys())
        }


def make_canonical_key(prefix: str, opcode: int) -> str:
    return f"{prefix}_0x{opcode:02X}"


def normalize_prefix(user_prefix: str) -> str:
    """Normalize flexible user prefix strings (e.g. '660F38', '0x66_0x0F_0x38', 'avx_66_0f38')."""
    raw = user_prefix.strip().upper().replace("-", "_")
    # Direct match against canonical prefixes
    canonical_all = {
        "0x00", "0x0F", "0x0F_0x38", "0x0F_0x3A",
        "0x66", "0x66_0x0F", "0x66_0x0F_0x38", "0x66_0x0F_0x3A",
        "0x66_0xF0", "0x66_0xF2_0x0F", "0x66_0xF2_0x0F_0x38",
        "0x66_0xF3_0x0F", "0x66_0xD9", "0x66_0xDD",
        "0xF0", "0xF2_0x0F", "0xF2_0x0F_0x38", "0xF2_0x0F_0x3A",
        "0xF3_0x0F", "0xF3_0x0F_0x38", "0xF3_0x0F_0x3A",
        "0xD8", "0xD9", "0xDA", "0xDB", "0xDC", "0xDD", "0xDE", "0xDF",
        "VEX_0x0F", "VEX_0x0F_0x38", "VEX_0x0F_0x3A",
        "VEX_0x66_0x0F", "VEX_0x66_0x0F_0x38", "VEX_0x66_0x0F_0x3A",
        "VEX_0xF2_0x0F", "VEX_0xF2_0x0F_0x38", "VEX_0xF2_0x0F_0x3A",
        "VEX_0xF3_0x0F", "VEX_0xF3_0x0F_0x38", "VEX_0xF3_0x0F_0x3A",
    }
    for c in canonical_all:
        if raw == c.upper():
            return c

    compact = raw.replace("0X", "").replace("_", "")
    is_vex = False
    for vex_tag in ("VEX", "AVX"):
        if compact.startswith(vex_tag):
            is_vex = True
            compact = compact[len(vex_tag) :]
            break

    if not compact or len(compact) % 2 != 0:
        raise ValueError(f"Unrecognized prefix: {user_prefix!r}")

    parts = [f"0x{compact[i:i+2]}" for i in range(0, len(compact), 2)]
    candidate = ("VEX_" if is_vex else "") + "_".join(parts)
    if candidate not in canonical_all:
        raise ValueError(
            f"Unsupported prefix {user_prefix!r} (normalized to {candidate!r})"
        )
    return candidate


def discover_opcode_files(repo_root: Path) -> List[OpcodeSourceFile]:
    """Discover all interpreter and DynaRec opcode C files in a Box64 checkout."""
    found: List[OpcodeSourceFile] = []

    emu_dir = repo_root / "src" / "emu"
    if emu_dir.is_dir():
        for path in sorted(emu_dir.glob("x64run*.c")):
            stem = path.stem
            if stem not in EMU_FILE_MAP:
                continue
            spec_key = EMU_FILE_MAP[stem]
            prefix, nested = PREFIX_SPECS[spec_key]
            found.append(
                OpcodeSourceFile(
                    target="interpreter",
                    prefix=prefix,
                    allow_nested_38_3a=nested,
                    path=path,
                    rel_path=path.relative_to(repo_root).as_posix(),
                    variant="default",
                )
            )

    for arch in BACKENDS:
        arch_dir = repo_root / "src" / "dynarec" / arch
        if not arch_dir.is_dir():
            continue
        file_prefix = f"dynarec_{arch}_"
        all_stems = {p.stem for p in arch_dir.glob(f"{file_prefix}*.c")}

        # Precompute canonical prefixes that have a _vector file for this arch so split
        # non-vector files sharing that prefix (e.g. dynarec_rv64_660f38.c -> 0x66_0x0F)
        # are labeled "scalar" consistently alongside dynarec_rv64_660f.c.
        vector_prefixes = set()
        for stem in all_stems:
            raw_sfx = stem[len(file_prefix) :]
            if raw_sfx.endswith("_vector"):
                base_sfx = raw_sfx[: -len("_vector")]
                if base_sfx in PREFIX_SPECS:
                    vector_prefixes.add(PREFIX_SPECS[base_sfx][0])

        for path in sorted(arch_dir.glob(f"{file_prefix}*.c")):
            suffix = path.stem[len(file_prefix) :]
            variant = "default"

            # Handle RV64/LA64 split files (_0.._3) and skip their pure router parent file.
            if f"{file_prefix}{suffix}_0" in all_stems:
                continue

            if suffix.endswith("_vector"):
                variant = "vector"
                suffix = suffix[: -len("_vector")]
            elif len(suffix) > 2 and suffix[-2] == "_" and suffix[-1] in "0123":
                suffix = suffix[:-2]

            if suffix not in PREFIX_SPECS:
                continue

            prefix, nested = PREFIX_SPECS[suffix]

            # If a _vector sibling exists for this suffix or canonical prefix, label "scalar".
            if variant == "default" and (
                f"{file_prefix}{suffix}_vector" in all_stems or prefix in vector_prefixes
            ):
                variant = "scalar"

            found.append(
                OpcodeSourceFile(
                    target=arch,
                    prefix=prefix,
                    allow_nested_38_3a=nested,
                    path=path,
                    rel_path=path.relative_to(repo_root).as_posix(),
                    variant=variant,
                )
            )

    return found


def scan_box64(repo_root: Path) -> ScanResult:
    """Scan a Box64 repository checkout and build the unified opcode coverage matrix."""
    repo_root = repo_root.resolve()
    if not (repo_root / "src" / "emu").is_dir():
        raise FileNotFoundError(
            f"{repo_root} does not look like a Box64 checkout (missing src/emu/)"
        )

    source_files = discover_opcode_files(repo_root)
    entries: Dict[str, OpcodeEntry] = {}
    switch_locations: Dict[str, List[SwitchLocation]] = {
        "interpreter": [],
        **{b: [] for b in BACKENDS},
    }
    files_scanned: Dict[str, int] = {"interpreter": 0, **{b: 0 for b in BACKENDS}}

    for sf in source_files:
        text = sf.path.read_text(encoding="utf-8", errors="replace")
        cases, locs = parse_opcode_file(
            text,
            sf.prefix,
            sf.rel_path,
            variant=sf.variant,
            allow_nested_38_3a=sf.allow_nested_38_3a,
        )
        files_scanned[sf.target] += 1
        switch_locations[sf.target].extend(locs)

        for c in cases:
            key = make_canonical_key(c.prefix, c.opcode)
            entry = entries.get(key)
            if entry is None:
                entry = OpcodeEntry(key=key, prefix=c.prefix, opcode=c.opcode)
                entries[key] = entry

            # Prefer explicit dynarec INST_NAME over interpreter comment for readability
            if c.mnemonic:
                if entry.mnemonic is None or (sf.target == "arm64" and c.instruction):
                    entry.mnemonic = c.mnemonic
                    entry.instruction = c.instruction
            elif c.instruction and entry.instruction is None:
                entry.instruction = c.instruction

            if c.implemented:
                if sf.target == "interpreter":
                    entry.interpreter = True
                else:
                    entry.dynarec[sf.target] = True
                    vlist = entry.dynarec_variants[sf.target]
                    if c.variant not in vlist:
                        vlist.append(c.variant)
                    if c.extension_gates:
                        existing_gates = entry.extension_gates.setdefault(sf.target, [])
                        for g in c.extension_gates:
                            if g not in existing_gates:
                                existing_gates.append(g)
                        existing_gates.sort()

                loc_info: Dict[str, object] = {
                    "file": c.file,
                    "line": c.line,
                    "end_line": c.end_line,
                    "variant": c.variant,
                }
                if c.modrm_extensions is not None:
                    loc_info["modrm_extensions"] = c.modrm_extensions
                if c.extension_gates:
                    loc_info["extension_gates"] = list(c.extension_gates)
                if c.xtheadvector_excluded:
                    loc_info["xtheadvector_excluded"] = True
                entry.locations.setdefault(sf.target, []).append(loc_info)

    return ScanResult(
        repo_root=repo_root,
        entries=entries,
        switch_locations=switch_locations,
        files_scanned=files_scanned,
    )
