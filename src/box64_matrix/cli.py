# SPDX-License-Identifier: MIT
"""CLI for scanning Box64 opcode coverage, listing parity gaps, and locating targets."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .locator import find_modrm_gaps, find_vector_gaps, locate_opcode
from .scanner import BACKENDS, ScanResult, normalize_prefix, scan_box64


def _parse_opcode_byte(raw: str) -> int:
    s = raw.strip()
    if s.lower().startswith("0x"):
        val = int(s, 16)
    else:
        val = int(s, 16)
    if not (0 <= val <= 0xFF):
        raise ValueError(f"Opcode byte out of range 0x00..0xFF: {raw!r}")
    return val


def _parse_key_or_prefix_opcode(
    key: Optional[str], prefix: Optional[str], opcode: Optional[str]
) -> Tuple[str, int]:
    if key:
        parts = key.strip().rsplit("_", 1)
        if len(parts) != 2:
            raise ValueError(f"Expected canonical key like '0x66_0x0F_0x38_0x2A', got {key!r}")
        return normalize_prefix(parts[0]), _parse_opcode_byte(parts[1])
    if prefix is None or opcode is None:
        raise ValueError("Provide either --key or both --prefix and --opcode")
    return normalize_prefix(prefix), _parse_opcode_byte(opcode)


def _format_markdown_summary(scan: ScanResult) -> str:
    s = scan.summary()
    lines: List[str] = [
        "# Box64 Opcode Coverage Matrix",
        "",
        f"- **Total distinct opcodes indexed:** {s['total_opcodes']}",
        f"- **Interpreter (`src/emu/`) opcodes:** {s['interpreter_opcodes']}",
        "",
        "## Backend Summary",
        "",
        "| Backend | Implemented | Coverage vs Interpreter | Missing vs Interpreter |",
        "|---|---:|---:|---:|",
    ]
    dyn = s["dynarec"]
    assert isinstance(dyn, dict)
    for arch in BACKENDS:
        info = dyn[arch]
        lines.append(
            f"| `{arch}` | {info['implemented']} | {info['vs_interpreter_pct']}% | {info['missing_vs_interpreter']} |"
        )

    lines.extend([
        "",
        "## Coverage by Prefix",
        "",
        "| Prefix | Interpreter | arm64 | rv64 | la64 | ppc64le |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    by_prefix = s["by_prefix"]
    assert isinstance(by_prefix, dict)
    for pref, counts in by_prefix.items():
        lines.append(
            f"| `{pref}` | {counts['interpreter']} | {counts['arm64']} | "
            f"{counts['rv64']} | {counts['la64']} | {counts['ppc64le']} |"
        )
    return "\n".join(lines)


def _emit_json(data: object, output_path: Optional[str], compact: bool) -> None:
    text = (
        json.dumps(data, separators=(",", ":"))
        if compact
        else json.dumps(data, indent=2)
    )
    if output_path:
        Path(output_path).write_text(text + "\n", encoding="utf-8")
    else:
        print(text)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="box64-matrix",
        description=(
            "Generate a machine-readable x86_64 opcode coverage matrix across Box64's "
            "interpreter and ARM64/RV64/LA64/PPC64LE DynaRec backends, list parity gaps, "
            "and locate exact switch insertion points + reference implementations."
        ),
    )
    p.add_argument(
        "--repo",
        default=os.environ.get("BOX64_REPO", "."),
        help="Path to a Box64 repository checkout (default: $BOX64_REPO or '.').",
    )

    sub = p.add_subparsers(dest="command", required=True)

    # scan
    p_scan = sub.add_parser("scan", help="Generate the full opcode coverage matrix or summary.")
    p_scan.add_argument(
        "--format",
        choices=("json", "summary-json", "markdown"),
        default="json",
        help="Output format (default: json).",
    )
    p_scan.add_argument(
        "--include-locations",
        action="store_true",
        help="Include file/line locations for every implemented target in JSON output.",
    )
    p_scan.add_argument(
        "--prefix",
        default=None,
        help="Filter matrix entries to a single prefix (e.g. 660F38, VEX_0x66_0x0F_0x38).",
    )
    p_scan.add_argument(
        "--output",
        "-o",
        default=None,
        help="Write output to a file path instead of stdout.",
    )
    p_scan.add_argument("--compact", action="store_true", help="Emit compact JSON.")

    # gaps
    p_gaps = sub.add_parser(
        "gaps",
        help="List opcodes missing in a target backend relative to interpreter or another backend.",
    )
    p_gaps.add_argument(
        "--arch",
        required=True,
        choices=BACKENDS,
        help="Target DynaRec backend to check for missing opcodes.",
    )
    p_gaps.add_argument(
        "--vs",
        default="interpreter",
        choices=("interpreter", *BACKENDS),
        help="Reference target that must have the opcode implemented (default: interpreter).",
    )
    p_gaps.add_argument(
        "--prefix",
        default=None,
        help="Optional prefix filter (e.g. VEX_0x66_0x0F_0x38, 660F38, or 'VEX' for all AVX).",
    )
    p_gaps.add_argument(
        "--variant",
        default="any",
        choices=("any", "vector"),
        help="Check overall coverage ('any') or RVV/vector table gaps ('vector').",
    )
    p_gaps.add_argument(
        "--include-modrm",
        action="store_true",
        help="Also diff ModR/M /0../7 sub-opcode extensions for opcodes present in both targets.",
    )
    p_gaps.add_argument("--limit", type=int, default=0, help="Limit number of results (0 = all).")
    p_gaps.add_argument("--compact", action="store_true", help="Emit compact JSON.")

    # vector-gaps
    p_vgaps = sub.add_parser(
        "vector-gaps",
        help="List opcodes implemented in scalar dynarec for a vectorized prefix but missing from *_vector.c.",
    )
    p_vgaps.add_argument(
        "--arch",
        default="rv64",
        choices=BACKENDS,
        help="Target DynaRec backend with *_vector.c tables (default: rv64).",
    )
    p_vgaps.add_argument(
        "--prefix",
        default=None,
        help="Optional prefix filter (e.g. 660F3A, 660F38, VEX_0x66_0x0F_0x38, or 'VEX').",
    )
    p_vgaps.add_argument("--limit", type=int, default=0, help="Limit number of results (0 = all).")
    p_vgaps.add_argument("--compact", action="store_true", help="Emit compact JSON.")

    # locate
    p_loc = sub.add_parser(
        "locate",
        help="Read-only lookup of exact target switch insertion points and reference C implementations.",
    )
    p_loc.add_argument("--key", default=None, help="Canonical key (e.g. 0x66_0x0F_0x38_0x2A).")
    p_loc.add_argument("--prefix", default=None, help="Opcode prefix (e.g. 660F38, avx_66_0f38).")
    p_loc.add_argument("--opcode", default=None, help="Opcode byte in hex (e.g. 2A or 0x2A).")
    p_loc.add_argument(
        "--arch",
        default=None,
        choices=BACKENDS,
        help="Focus target location on one backend (default: all 4 backends).",
    )
    p_loc.add_argument(
        "--no-snippets",
        action="store_true",
        help="Omit verbatim reference C snippets from output.",
    )
    p_loc.add_argument(
        "--max-lines",
        type=int,
        default=60,
        help="Maximum lines per reference code snippet (default: 60).",
    )
    p_loc.add_argument("--compact", action="store_true", help="Emit compact JSON.")

    return p


def _parse_prefix_filter(raw_prefix: Optional[str]) -> Tuple[Optional[str], bool]:
    if not raw_prefix:
        return None, False
    if raw_prefix.strip().upper() in ("VEX", "AVX"):
        return None, True
    return normalize_prefix(raw_prefix), False


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        scan = scan_box64(Path(args.repo))
    except (FileNotFoundError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.command == "scan":
        if args.format == "markdown":
            md = _format_markdown_summary(scan)
            if args.output:
                Path(args.output).write_text(md + "\n", encoding="utf-8")
            else:
                print(md)
            return 0
        if args.format == "summary-json":
            _emit_json(scan.summary(), args.output, args.compact)
            return 0

        matrix = scan.to_matrix_dict(include_locations=args.include_locations)
        if args.prefix:
            try:
                norm = normalize_prefix(args.prefix)
            except ValueError as exc:
                print(json.dumps({"error": str(exc)}), file=sys.stderr)
                return 2
            matrix = {k: v for k, v in matrix.items() if v["prefix"] == norm}
        _emit_json(matrix, args.output, args.compact)
        return 0

    if args.command == "vector-gaps" or (
        args.command == "gaps" and getattr(args, "variant", "any") == "vector"
    ):
        try:
            prefix_filter, vex_only = _parse_prefix_filter(args.prefix)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
            return 2

        vgaps = find_vector_gaps(
            scan,
            args.arch,
            prefix=prefix_filter,
            vex_only=vex_only,
        )
        total_vgaps = len(vgaps)
        if args.limit > 0:
            vgaps = vgaps[: args.limit]
        _emit_json(
            {
                "arch": args.arch,
                "variant": "vector",
                "prefix_filter": "VEX_*" if vex_only else prefix_filter,
                "total_missing": total_vgaps,
                "returned": len(vgaps),
                "missing": vgaps,
            },
            None,
            args.compact,
        )
        return 0

    if args.command == "gaps":
        try:
            prefix_filter, vex_only = _parse_prefix_filter(args.prefix)
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
            return 2

        gaps: List[Dict[str, object]] = []
        for key in sorted(scan.entries.keys()):
            e = scan.entries[key]
            if vex_only and not e.prefix.startswith("VEX_"):
                continue
            if prefix_filter and e.prefix != prefix_filter:
                continue
            ref_has = e.interpreter if args.vs == "interpreter" else e.dynarec[args.vs]
            if ref_has and not e.dynarec[args.arch]:
                gaps.append({
                    "key": e.key,
                    "mnemonic": e.mnemonic,
                    "instruction": e.instruction,
                    "prefix": e.prefix,
                    "opcode": f"0x{e.opcode:02X}",
                    "reference_locations": e.locations.get(args.vs, []),
                })

        total_gaps = len(gaps)
        if args.limit > 0:
            gaps = gaps[: args.limit]

        payload: Dict[str, object] = {
            "arch": args.arch,
            "vs": args.vs,
            "prefix_filter": "VEX_*" if vex_only else prefix_filter,
            "total_missing": total_gaps,
            "returned": len(gaps),
            "missing": gaps,
        }
        if args.include_modrm:
            modrm_gaps = find_modrm_gaps(
                scan,
                args.arch,
                vs=args.vs,
                prefix=prefix_filter,
                vex_only=vex_only,
            )
            payload["total_modrm_gaps"] = len(modrm_gaps)
            payload["modrm_gaps"] = (
                modrm_gaps[: args.limit] if args.limit > 0 else modrm_gaps
            )

        _emit_json(payload, None, args.compact)
        return 0

    if args.command == "locate":
        try:
            norm_prefix, op_byte = _parse_key_or_prefix_opcode(
                args.key, args.prefix, args.opcode
            )
        except ValueError as exc:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
            return 2

        result = locate_opcode(
            scan,
            norm_prefix,
            op_byte,
            arch=args.arch,
            include_snippets=not args.no_snippets,
            max_snippet_lines=args.max_lines,
        )
        _emit_json(result, None, args.compact)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
