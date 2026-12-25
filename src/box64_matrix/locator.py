# SPDX-License-Identifier: MIT
"""Read-only target switch locator and reference implementation lookup."""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .c_parser import SwitchLocation
from .scanner import BACKENDS, ScanResult, make_canonical_key


def _read_snippet(repo_root: Path, rel_file: str, start_line: int, end_line: int, max_lines: int) -> Dict[str, object]:
    path = repo_root / rel_file
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    s = max(1, start_line)
    e = min(len(lines), end_line)
    truncated = False
    if e - s + 1 > max_lines:
        e = s + max_lines - 1
        truncated = True
    numbered = [f"{ln}: {lines[ln - 1]}" for ln in range(s, e + 1)]
    return {
        "file": rel_file,
        "start_line": s,
        "end_line": e,
        "truncated": truncated,
        "code": "\n".join(numbered),
    }


def _select_switch_for_opcode(locs: Sequence[SwitchLocation], opcode: int) -> List[SwitchLocation]:
    """Select the most appropriate SwitchLocation(s) for an opcode (handling split _0.._3 files)."""
    if len(locs) <= 1:
        return list(locs)

    # Group by variant (e.g. scalar vs vector on RV64)
    by_variant: Dict[str, List[SwitchLocation]] = {}
    for loc in locs:
        by_variant.setdefault(loc.variant, []).append(loc)

    chosen: List[SwitchLocation] = []
    for _variant, vlocs in sorted(by_variant.items()):
        if len(vlocs) == 1:
            chosen.append(vlocs[0])
            continue
        # For split range files (e.g. _0.._3), pick the file whose min..max cases bracket opcode.
        best: Optional[SwitchLocation] = None
        best_dist = 10**9
        for loc in vlocs:
            if not loc.cases:
                continue
            lo, hi = min(loc.cases), max(loc.cases)
            if lo <= opcode <= hi:
                best = loc
                break
            dist = min(abs(opcode - lo), abs(opcode - hi))
            if dist < best_dist:
                best_dist = dist
                best = loc
        if best is not None:
            chosen.append(best)
    return chosen


def _insertion_hint(loc: SwitchLocation, opcode: int) -> Dict[str, object]:
    """Compute exact sorted insertion point inside a SwitchLocation."""
    sorted_ops = sorted(loc.cases.keys())
    prev_op: Optional[int] = None
    next_op: Optional[int] = None
    for op in sorted_ops:
        if op < opcode:
            prev_op = op
        elif op > opcode:
            next_op = op
            break

    hint: Dict[str, object] = {
        "file": loc.file,
        "variant": loc.variant,
        "switch_line": loc.switch_line,
        "default_line": loc.default_line,
        "close_line": loc.close_line,
    }
    if prev_op is not None:
        hint["after_case"] = {"opcode": f"0x{prev_op:02X}", "line": loc.cases[prev_op]}
    if next_op is not None:
        hint["before_case"] = {"opcode": f"0x{next_op:02X}", "line": loc.cases[next_op]}
    return hint


def locate_opcode(
    scan: ScanResult,
    prefix: str,
    opcode: int,
    *,
    arch: Optional[str] = None,
    include_snippets: bool = True,
    max_snippet_lines: int = 60,
) -> Dict[str, object]:
    """Locate existing implementations and missing target insertion points for an opcode."""
    key = make_canonical_key(prefix, opcode)
    entry = scan.entries.get(key)

    target_arches = [arch] if arch else list(BACKENDS)
    targets_info: Dict[str, object] = {}

    for target in target_arches:
        existing = entry.locations.get(target, []) if entry else []
        if existing:
            variants_present = list(entry.dynarec_variants.get(target, [])) if entry else []
            t_info: Dict[str, object] = {
                "implemented": True,
                "variants": variants_present,
                "locations": existing,
            }
            if entry and target in entry.extension_gates:
                t_info["extension_gates"] = list(entry.extension_gates[target])
            if "scalar" in variants_present and "vector" not in variants_present:
                vec_switches = [
                    loc
                    for loc in scan.switch_locations.get(target, [])
                    if loc.prefix == prefix and loc.variant == "vector"
                ]
                if vec_switches:
                    t_info["vector_insertion_points"] = [
                        _insertion_hint(loc, opcode)
                        for loc in _select_switch_for_opcode(vec_switches, opcode)
                    ]
            targets_info[target] = t_info
            continue

        matching_switches = [
            loc for loc in scan.switch_locations.get(target, []) if loc.prefix == prefix
        ]
        selected = _select_switch_for_opcode(matching_switches, opcode)
        if selected:
            targets_info[target] = {
                "implemented": False,
                "insertion_points": [_insertion_hint(loc, opcode) for loc in selected],
            }
        else:
            # Check parent prefix (e.g. 0x66_0x0F if 0x66_0x0F_0x38 isn't split out yet)
            parent_prefix = prefix.rsplit("_0x", 1)[0] if "_0x" in prefix else None
            parent_switches = [
                loc
                for loc in scan.switch_locations.get(target, [])
                if parent_prefix and loc.prefix == parent_prefix
            ]
            targets_info[target] = {
                "implemented": False,
                "insertion_points": [],
                "note": (
                    f"No switch table for prefix {prefix} found in src/dynarec/{target}/"
                    + (
                        f" (parent prefix {parent_prefix} exists in "
                        f"{', '.join(sorted({s.file for s in parent_switches}))})"
                        if parent_switches
                        else ""
                    )
                ),
            }

    references: Dict[str, List[Dict[str, object]]] = {}
    if entry and include_snippets:
        for ref_target in ("interpreter", *BACKENDS):
            locs = entry.locations.get(ref_target, [])
            if not locs:
                continue
            # Only include snippets for interpreter and implemented reference backends
            # (or the requested target if already implemented).
            if arch and ref_target not in ("interpreter", "arm64", arch):
                continue
            ref_snips: List[Dict[str, object]] = []
            for loc in locs:
                ref_snips.append(
                    _read_snippet(
                        scan.repo_root,
                        str(loc["file"]),
                        int(loc["line"]),
                        int(loc["end_line"]),
                        max_snippet_lines,
                    )
                )
            references[ref_target] = ref_snips

    return {
        "key": key,
        "prefix": prefix,
        "opcode": f"0x{opcode:02X}",
        "mnemonic": entry.mnemonic if entry else None,
        "instruction": entry.instruction if entry else None,
        "interpreter": entry.interpreter if entry else False,
        "dynarec": dict(entry.dynarec) if entry else {b: False for b in BACKENDS},
        "dynarec_variants": (
            {b: list(v) for b, v in entry.dynarec_variants.items() if v} if entry else {}
        ),
        "extension_gates": (
            {k: list(v) for k, v in sorted(entry.extension_gates.items())} if entry else {}
        ),
        "targets": targets_info,
        "references": references,
    }


def find_vector_gaps(
    scan: ScanResult,
    arch: str = "rv64",
    *,
    prefix: Optional[str] = None,
    vex_only: bool = False,
) -> List[Dict[str, object]]:
    """List opcodes implemented in scalar dynarec for a vectorized prefix but missing from *_vector.c."""
    vector_switches_by_prefix: Dict[str, List[SwitchLocation]] = {}
    for loc in scan.switch_locations.get(arch, []):
        if loc.variant == "vector":
            vector_switches_by_prefix.setdefault(loc.prefix, []).append(loc)

    gaps: List[Dict[str, object]] = []
    for key in sorted(scan.entries.keys()):
        entry = scan.entries[key]
        if vex_only and not entry.prefix.startswith("VEX_"):
            continue
        if prefix and entry.prefix != prefix:
            continue
        if entry.prefix not in vector_switches_by_prefix:
            continue
        variants = entry.dynarec_variants.get(arch, [])
        if not entry.dynarec.get(arch):
            continue
        if "vector" in variants:
            continue

        vec_locs = _select_switch_for_opcode(vector_switches_by_prefix[entry.prefix], entry.opcode)
        scalar_locs = [
            loc for loc in entry.locations.get(arch, []) if loc.get("variant") != "vector"
        ]
        gaps.append(
            {
                "key": entry.key,
                "mnemonic": entry.mnemonic,
                "instruction": entry.instruction,
                "prefix": entry.prefix,
                "opcode": f"0x{entry.opcode:02X}",
                "variants_present": list(variants),
                "extension_gates": list(entry.extension_gates.get(arch, [])),
                "scalar_locations": scalar_locs,
                "vector_insertion_points": [_insertion_hint(loc, entry.opcode) for loc in vec_locs],
            }
        )
    return gaps


def find_modrm_gaps(
    scan: ScanResult,
    arch: str,
    *,
    vs: str = "interpreter",
    prefix: Optional[str] = None,
    vex_only: bool = False,
) -> List[Dict[str, object]]:
    """List ModR/M /0../7 sub-opcode extensions present in `vs` but missing in `arch`."""
    gaps: List[Dict[str, object]] = []
    for key in sorted(scan.entries.keys()):
        entry = scan.entries[key]
        if vex_only and not entry.prefix.startswith("VEX_"):
            continue
        if prefix and entry.prefix != prefix:
            continue
        ref_has = entry.interpreter if vs == "interpreter" else entry.dynarec.get(vs, False)
        if not (ref_has and entry.dynarec.get(arch, False)):
            continue

        ref_locs = entry.locations.get(vs, [])
        arch_locs = entry.locations.get(arch, [])
        ref_exts = sorted(
            {
                int(ext)
                for loc in ref_locs
                for ext in (loc.get("modrm_extensions") or [])  # type: ignore[union-attr]
            }
        )
        arch_exts = sorted(
            {
                int(ext)
                for loc in arch_locs
                for ext in (loc.get("modrm_extensions") or [])  # type: ignore[union-attr]
            }
        )
        if not ref_exts or not arch_exts:
            continue
        missing_exts = sorted(set(ref_exts) - set(arch_exts))
        if missing_exts:
            gaps.append(
                {
                    "key": entry.key,
                    "mnemonic": entry.mnemonic,
                    "instruction": entry.instruction,
                    "prefix": entry.prefix,
                    "opcode": f"0x{entry.opcode:02X}",
                    "reference_extensions": ref_exts,
                    "arch_extensions": arch_exts,
                    "missing_extensions": missing_exts,
                    "arch_locations": arch_locs,
                    "reference_locations": ref_locs,
                }
            )
    return gaps
