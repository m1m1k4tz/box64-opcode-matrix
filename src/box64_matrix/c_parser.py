# SPDX-License-Identifier: MIT
"""Comment- and brace-aware C switch(opcode) parser for Box64 opcode tables."""

from __future__ import annotations

import dataclasses
import re
from typing import Dict, List, Optional, Tuple

INST_NAME_RE = re.compile(r'\bINST_NAME\s*\(\s*"([^"]+)"\s*\)')
CASE_RANGE_RE = re.compile(
    r"^\s*case\s+(0[xX][0-9a-fA-F]+|\d+)\s*\.\.\.\s*(0[xX][0-9a-fA-F]+|\d+)\s*:"
)
CASE_SINGLE_RE = re.compile(r"^\s*case\s+(0[xX][0-9a-fA-F]+|\d+)\s*:")
DEFAULT_LABEL_RE = re.compile(r"^\s*default\s*:")
SWITCH_RE = re.compile(r"\bswitch\s*\(((?:[^()]|\([^()]*\))*)\)\s*\{")
MODRM_EXT_COND_RE = re.compile(r"nextop\s*>>\s*3\s*\)\s*&\s*7")
DELEGATE_CALL_RE = re.compile(
    r"^\s*(?:return\s+|addr\s*=\s*)?dynarec(?:64|32)?_[A-Za-z0-9_]+\s*\([^;]*\)\s*;\s*(?:break\s*;\s*)?$"
)
INLINE_COMMENT_RE = re.compile(r"(?:/\*\s*([^*]+?)\s*\*/|//\s*(.+))$")
CPUEXT_RE = re.compile(r"\bcpuext\.([a-zA-Z0-9_]+)")
XTHEAD_SKIP_RE = re.compile(
    r"\bif\s*\(\s*cpuext\.xtheadvector\s*\)\s*(?:\{\s*)?(?:DEFAULT(?:_VECTOR)?|return\s+0)\s*;"
)


@dataclasses.dataclass
class ParsedCase:
    prefix: str
    opcode: int
    file: str
    line: int
    end_line: int
    implemented: bool
    instruction: Optional[str] = None
    mnemonic: Optional[str] = None
    modrm_extensions: Optional[List[int]] = None
    variant: str = "default"  # "default" | "scalar" | "vector"
    extension_gates: Optional[List[str]] = None
    xtheadvector_excluded: bool = False


@dataclasses.dataclass
class SwitchLocation:
    prefix: str
    file: str
    switch_line: int
    close_line: int
    default_line: Optional[int]
    cases: Dict[int, int]  # opcode -> line number
    variant: str = "default"


def strip_c_comments(source: str) -> str:
    """Replace C comments with spaces while preserving line counts and string literals."""
    out: List[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == '"' or ch == "'":
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(source[i])
                    i += 1
                elif c == quote:
                    break
        elif ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append("\r" if source[i] == "\r" else " ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append(source[i] if source[i] in "\r\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _find_matching_brace(code: str, open_idx: int) -> int:
    """Return index of matching '}' for '{' at open_idx (code must be comment-stripped)."""
    depth = 0
    i = open_idx
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == '"' or ch == "'":
            quote = ch
            i += 1
            while i < n:
                c = code[i]
                i += 1
                if c == "\\" and i < n:
                    i += 1
                elif c == quote:
                    break
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _line_number_at(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _extract_short_mnemonic(instruction: Optional[str]) -> Optional[str]:
    if not instruction:
        return None
    s = instruction.strip()
    # Skip leading hex opcode prefixes in comments like "0x2A: MOVNTDQA ..."
    s = re.sub(r"^(?:0[xX][0-9a-fA-F]{2}\s*[:\-]\s*)+", "", s)
    # Match first uppercase/alphanumeric mnemonic token (e.g. MOVNTDQA, VFMADD213PS, VFMADD213PS/D)
    m = re.match(r"^([A-Za-z][A-Za-z0-9_/]{1,24})", s)
    if not m:
        return None
    tok = m.group(1)
    # Ignore English comment words that are clearly prose, not mnemonics
    lower = tok.lower()
    if lower in {
        "sse", "sse2", "sse3", "ssse3", "sse4", "avx", "avx2", "mmx", "x87",
        "prefix", "todo", "not", "no", "reserved", "unused", "invalid",
        "same", "see", "the", "for", "and", "or", "if", "when", "group",
        "extension", "opcodes", "opcode", "unimplemented", "fallback",
    }:
        return None
    return tok.upper()


def _extract_instruction_text(raw_arm: str, label_line_raw: str) -> Tuple[Optional[str], Optional[str]]:
    """Extract (full_instruction, short_mnemonic) from INST_NAME or case-line comment."""
    m = INST_NAME_RE.search(raw_arm)
    if m:
        full = m.group(1).strip()
        return full, _extract_short_mnemonic(full)

    mc = INLINE_COMMENT_RE.search(label_line_raw.strip())
    if mc:
        comment = (mc.group(1) or mc.group(2) or "").strip()
        short = _extract_short_mnemonic(comment)
        if short:
            return comment, short
    return None, None


GOCOND_RE = re.compile(r"^\s*GOCOND\s*\(\s*(0[xX][0-9a-fA-F]+|\d+)(?:\s*,\s*\"([^\"]*)\"\s*,\s*\"([^\"]*)\")?")
COND_SUFFIXES: Tuple[str, ...] = (
    "O", "NO", "B", "NB", "Z", "NZ", "BE", "NBE",
    "S", "NS", "P", "NP", "L", "GE", "LE", "G",
)


def _is_default_fallback_only(clean_body: str) -> bool:
    """Return True if a case arm only delegates to DEFAULT/DEFAULT_VECTOR/return 0."""
    stripped = re.sub(r"^\s*#.*$", "", clean_body, flags=re.M).strip()
    if not stripped:
        return True
    compact = re.sub(r"\s+", " ", stripped)
    if compact in (
        "DEFAULT;",
        "DEFAULT",
        "DEFAULT; break;",
        "DEFAULT_VECTOR;",
        "DEFAULT_VECTOR",
        "DEFAULT_VECTOR; break;",
        "return 0;",
        "return 0; break;",
        "break;",
        "{ DEFAULT; }",
        "{ DEFAULT; break; }",
        "{ DEFAULT_VECTOR; }",
        "{ return 0; }",
    ):
        return True
    return False


def _is_router_delegation(clean_body: str) -> bool:
    stripped = re.sub(r"^\s*#.*$", "", clean_body, flags=re.M).strip()
    return bool(DELEGATE_CALL_RE.match(stripped))


def _split_switch_arms(
    raw_body: str,
    clean_body: str,
    base_offset: int,
    full_raw: str,
) -> Tuple[List[Tuple[List[Tuple[int, int]], int, int]], Optional[int]]:
    """
    Split a switch body (between '{' and '}') into top-level case groups.

    Returns:
        (arms, default_line)
        where each arm is (labels, body_start_rel, body_end_rel),
        and each label is (opcode_int, absolute_line_number).
    """
    # Track brace depth across lines so nested switches are NOT split here.
    clean_lines = clean_body.splitlines(keepends=True)
    raw_lines = raw_body.splitlines(keepends=True)
    assert len(clean_lines) == len(raw_lines)

    depth = 0
    rel_pos = 0
    events: List[Tuple[str, object, int, int]] = []  # (kind, data, rel_start, abs_line)

    for cl, _rl in zip(clean_lines, raw_lines):
        abs_line = _line_number_at(full_raw, base_offset + rel_pos)
        if depth == 0:
            mr = CASE_RANGE_RE.match(cl)
            if mr:
                lo = int(mr.group(1), 0)
                hi = int(mr.group(2), 0)
                if 0 <= lo <= hi <= 0xFF:
                    events.append(("case", list(range(lo, hi + 1)), rel_pos, abs_line))
            else:
                ms = CASE_SINGLE_RE.match(cl)
                if ms:
                    val = int(ms.group(1), 0)
                    if 0 <= val <= 0xFF:
                        events.append(("case", [val], rel_pos, abs_line))
                elif DEFAULT_LABEL_RE.match(cl):
                    events.append(("default", None, rel_pos, abs_line))

        # Update brace depth ignoring string literals (comments already stripped in cl)
        j = 0
        ln = len(cl)
        while j < ln:
            c = cl[j]
            if c == '"' or c == "'":
                q = c
                j += 1
                while j < ln:
                    cc = cl[j]
                    j += 1
                    if cc == "\\" and j < ln:
                        j += 1
                    elif cc == q:
                        break
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth = max(0, depth - 1)
            j += 1

        rel_pos += len(cl)

    default_line: Optional[int] = None
    arms: List[Tuple[List[Tuple[int, int]], int, int]] = []

    idx = 0
    nev = len(events)
    while idx < nev:
        kind, data, start_rel, abs_line = events[idx]
        if kind == "default":
            if default_line is None:
                default_line = abs_line
            idx += 1
            continue

        # Collect consecutive fallthrough case labels whose body before next label is empty.
        grouped_labels: List[Tuple[int, int]] = []
        assert isinstance(data, list)
        for op in data:
            grouped_labels.append((op, abs_line))

        cur_idx = idx
        while cur_idx + 1 < nev:
            next_kind, next_data, next_rel, next_line = events[cur_idx + 1]
            # Find colon ending current case label
            colon_pos = clean_body.find(":", events[cur_idx][2], next_rel)
            between = clean_body[colon_pos + 1 : next_rel] if colon_pos != -1 else ""
            between_code = re.sub(r"^\s*#.*$", "", between, flags=re.M).strip()
            if between_code == "":
                if next_kind == "case":
                    assert isinstance(next_data, list)
                    for op in next_data:
                        grouped_labels.append((op, next_line))
                    cur_idx += 1
                    continue
                if next_kind == "default":
                    # Falls straight into default: (unimplemented fallback!)
                    if default_line is None:
                        default_line = next_line
                    arms.append((grouped_labels, next_rel, next_rel))
                    cur_idx += 1
                    grouped_labels = []
                    break
            break

        if grouped_labels:
            last_rel = events[cur_idx][2]
            body_start = clean_body.find(":", last_rel) + 1
            body_end = events[cur_idx + 1][2] if cur_idx + 1 < nev else len(clean_body)
            arms.append((grouped_labels, body_start, body_end))
        idx = cur_idx + 1

    return arms, default_line


def _extract_modrm_extensions(raw_arm: str, clean_arm: str, base_offset: int, full_raw: str) -> Optional[List[int]]:
    """Detect switch((nextop>>3)&7) inside a case arm and return implemented /0../7 digits."""
    for m in SWITCH_RE.finditer(clean_arm):
        cond = m.group(1)
        if not MODRM_EXT_COND_RE.search(cond):
            continue
        open_idx = m.end() - 1
        close_idx = _find_matching_brace(clean_arm, open_idx)
        if close_idx == -1:
            continue
        sub_raw = raw_arm[open_idx + 1 : close_idx]
        sub_clean = clean_arm[open_idx + 1 : close_idx]
        sub_arms, _ = _split_switch_arms(sub_raw, sub_clean, base_offset + open_idx + 1, full_raw)
        exts: List[int] = []
        for labels, b_start, b_end in sub_arms:
            if not _is_default_fallback_only(sub_clean[b_start:b_end]):
                for val, _ln in labels:
                    if 0 <= val <= 7 and val not in exts:
                        exts.append(val)
        return sorted(exts)
    return None


def _parse_switch_block(
    full_raw: str,
    full_clean: str,
    open_brace_idx: int,
    prefix: str,
    rel_file: str,
    variant: str,
    allow_nested_38_3a: bool,
) -> Tuple[List[ParsedCase], List[SwitchLocation]]:
    close_brace_idx = _find_matching_brace(full_clean, open_brace_idx)
    if close_brace_idx == -1:
        return [], []

    switch_line = _line_number_at(full_raw, open_brace_idx)
    close_line = _line_number_at(full_raw, close_brace_idx)
    raw_body = full_raw[open_brace_idx + 1 : close_brace_idx]
    clean_body = full_clean[open_brace_idx + 1 : close_brace_idx]
    base_offset = open_brace_idx + 1

    arms, default_line = _split_switch_arms(raw_body, clean_body, base_offset, full_raw)
    cases_out: List[ParsedCase] = []
    locations_out: List[SwitchLocation] = []
    case_line_map: Dict[int, int] = {}

    full_raw_lines = full_raw.splitlines()

    # Expand top-level GOCOND(BASE, ...) macros (16 condition-code opcodes: BASE..BASE+15)
    g_depth = 0
    g_rel = 0
    for cl in clean_body.splitlines(keepends=True):
        if g_depth == 0:
            mg = GOCOND_RE.match(cl)
            if mg:
                base_op = int(mg.group(1), 0)
                t1 = mg.group(2)
                t2 = mg.group(3)
                g_line = _line_number_at(full_raw, base_offset + g_rel)
                if not t1:
                    if base_op == 0x40:
                        t1, t2 = "CMOV", "Gv, Ev"
                    elif base_op in (0x70, 0x80):
                        t1, t2 = "J", "ib" if base_op == 0x70 else "Id"
                    elif base_op == 0x90:
                        t1, t2 = "SET", "Eb"
                if 0 <= base_op <= 0xF0:
                    for offset, cond in enumerate(COND_SUFFIXES):
                        op = base_op + offset
                        case_line_map[op] = g_line
                        mnem = f"{t1}{cond}".upper() if t1 else None
                        inst = f"{t1}{cond} {t2}".strip() if t1 else None
                        cases_out.append(
                            ParsedCase(
                                prefix=prefix,
                                opcode=op,
                                file=rel_file,
                                line=g_line,
                                end_line=g_line,
                                implemented=True,
                                instruction=inst,
                                mnemonic=mnem,
                                variant=variant,
                            )
                        )
        for ch in cl:
            if ch == "{":
                g_depth += 1
            elif ch == "}":
                g_depth = max(0, g_depth - 1)
        g_rel += len(cl)

    for labels, b_start, b_end in arms:
        arm_raw = raw_body[b_start:b_end]
        arm_clean = clean_body[b_start:b_end]
        trimmed_end = base_offset + b_end
        while trimmed_end > base_offset + b_start and full_raw[trimmed_end - 1] in " \t\r\n":
            trimmed_end -= 1
        end_line = _line_number_at(full_raw, max(base_offset + b_start, trimmed_end - 1))

        # Check for nested 3-byte opcode switch under 0x38 or 0x3A
        if allow_nested_38_3a and len(labels) == 1 and labels[0][0] in (0x38, 0x3A):
            sub_op, sub_ln = labels[0]
            case_line_map[sub_op] = sub_ln
            if _is_router_delegation(arm_clean):
                # Handled in a separate file (e.g. dynarec_rv64_660f38.c)
                continue
            nested_match = None
            for m in SWITCH_RE.finditer(arm_clean):
                cond = m.group(1).strip()
                if "opcode" in cond or "nextop" in cond:
                    nested_match = m
                    break
            if nested_match is not None and "F8" in arm_clean[: nested_match.start()]:
                sub_prefix = f"{prefix}_0x{sub_op:02X}"
                nested_open = base_offset + b_start + nested_match.end() - 1
                sub_cases, sub_locs = _parse_switch_block(
                    full_raw,
                    full_clean,
                    nested_open,
                    sub_prefix,
                    rel_file,
                    variant,
                    allow_nested_38_3a=False,
                )
                cases_out.extend(sub_cases)
                locations_out.extend(sub_locs)
                continue

        if _is_router_delegation(arm_clean):
            for op, ln in labels:
                case_line_map[op] = ln
            continue

        implemented = not _is_default_fallback_only(arm_clean)
        modrm_exts = (
            _extract_modrm_extensions(arm_raw, arm_clean, base_offset + b_start, full_raw)
            if implemented
            else None
        )
        ext_gates: Optional[List[str]] = None
        xthead_excl = False
        if implemented:
            raw_exts = sorted(
                {m.group(1) for m in CPUEXT_RE.finditer(arm_clean) if m.group(1) != "vlen"}
            )
            if raw_exts:
                ext_gates = raw_exts
            xthead_excl = bool(XTHEAD_SKIP_RE.search(arm_clean))

        for op, ln in labels:
            case_line_map[op] = ln
            label_raw_line = full_raw_lines[ln - 1] if 1 <= ln <= len(full_raw_lines) else ""
            inst_text, short_mnem = _extract_instruction_text(arm_raw, label_raw_line)
            cases_out.append(
                ParsedCase(
                    prefix=prefix,
                    opcode=op,
                    file=rel_file,
                    line=ln,
                    end_line=end_line,
                    implemented=implemented,
                    instruction=inst_text,
                    mnemonic=short_mnem,
                    modrm_extensions=modrm_exts,
                    variant=variant,
                    extension_gates=ext_gates,
                    xtheadvector_excluded=xthead_excl,
                )
            )

    locations_out.insert(
        0,
        SwitchLocation(
            prefix=prefix,
            file=rel_file,
            switch_line=switch_line,
            close_line=close_line,
            default_line=default_line,
            cases=case_line_map,
            variant=variant,
        ),
    )
    return cases_out, locations_out


def parse_opcode_file(
    source: str,
    prefix: str,
    rel_file: str,
    *,
    variant: str = "default",
    allow_nested_38_3a: bool = False,
) -> Tuple[List[ParsedCase], List[SwitchLocation]]:
    """Parse the primary opcode switch(es) in a Box64 interpreter or dynarec C file."""
    clean = strip_c_comments(source)

    # Prefer the largest top-level switch(opcode) (or switch(nextop) for x87 D8-DF files).
    candidates: List[Tuple[int, int]] = []  # (span_len, open_brace_idx)
    is_x87 = prefix in ("0xD8", "0xD9", "0xDA", "0xDB", "0xDC", "0xDD", "0xDE", "0xDF", "0x66_0xD9", "0x66_0xDD")

    for m in SWITCH_RE.finditer(clean):
        cond = m.group(1).strip()
        if "opcode" in cond or (is_x87 and "nextop" in cond and ">>" not in cond):
            open_idx = m.end() - 1
            close_idx = _find_matching_brace(clean, open_idx)
            if close_idx != -1:
                candidates.append((close_idx - open_idx, open_idx))

    if not candidates:
        return [], []

    # Pick the largest switch block (avoids tiny helper switches before main dispatch).
    candidates.sort(key=lambda t: t[0], reverse=True)
    _, best_open = candidates[0]

    return _parse_switch_block(
        source,
        clean,
        best_open,
        prefix,
        rel_file,
        variant,
        allow_nested_38_3a=allow_nested_38_3a,
    )
