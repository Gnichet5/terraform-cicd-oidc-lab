#!/usr/bin/env python3
"""Zero-dependency DevSecOps Policy-as-Code Scanner for Terraform HCL & GitHub Actions.

Validates 11 deterministic security, reliability, and FinOps guardrails (POL-001..POL-011)
using only the Python 3 standard library. Designed to run locally without requiring
Terraform CLI or live AWS credentials, and as Stage 1 of CI/CD before `terraform plan`.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

POLICY_CATALOG: dict[str, str] = {
    "POL-001": "Balanced HCL braces/quotes/heredocs and valid top-level block syntax",
    "POL-002": "No hardcoded AWS access keys or secret keys anywhere in IaC/workflows",
    "POL-003": "Security groups must never open SSH (22) or RDP (3389) to 0.0.0.0/0 or ::/0",
    "POL-004": "Every aws_instance / launch template must enforce IMDSv2 (http_tokens = \"required\")",
    "POL-005": "Root/EBS volumes must enforce encrypted = true and prefer gp3 over legacy gp2",
    "POL-006": "GitHub OIDC IAM trust policy must validate both aud (sts.amazonaws.com) and scoped sub",
    "POL-007": "IAM Allow policies must not grant wildcard admin (Action = \"*\" with Resource = \"*\")",
    "POL-008": "AWS provider must define FinOps default_tags and constrain instance_type via validation",
    "POL-009": "S3 remote state backend must enable encryption (encrypt = true) and use_lockfile = true",
    "POL-010": "GitHub Actions workflows must use keyless OIDC (id-token: write + role-to-assume) without static AWS keys",
    "POL-011": "Apply OIDC trust policy must be strictly pinned to an environment subject and never permit pull_request",
}

VALID_HCL_TOP_LEVEL_BLOCKS: frozenset[str] = frozenset(
    {
        "terraform",
        "provider",
        "resource",
        "data",
        "module",
        "variable",
        "output",
        "locals",
        "moved",
        "import",
        "check",
        "removed",
    }
)

REQUIRED_FINOPS_TAGS: tuple[str, ...] = (
    "Project",
    "Environment",
    "ManagedBy",
    "AutoTeardown",
)

ALLOWED_LAB_INSTANCE_DEFAULTS: frozenset[str] = frozenset(
    {"t3.micro", "t3.small", "t3a.micro", "t3a.small", "t4g.micro", "t4g.small"}
)

PUBLIC_CIDRS: frozenset[str] = frozenset({"0.0.0.0/0", "::/0"})
RESTRICTED_ADMIN_PORTS: tuple[int, ...] = (22, 3389)

AWS_KEY_ID_RE = re.compile(
    r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"
)
HARDCODED_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:aws_secret_access_key|aws_access_key_id|secret_key)\b\s*[:=]\s*[\"']([^\"'$]{12,})[\"']"
)


@dataclass(frozen=True)
class Violation:
    policy_id: str
    file: str
    line: int
    message: str

    def format_text(self) -> str:
        return f"[{self.policy_id}] {self.file}:{self.line} - {self.message}"


@dataclass
class HclBlock:
    block_type: str
    labels: list[str]
    start_line: int
    end_line: int
    body: str
    structural_body: str
    file: str


@dataclass
class ScanReport:
    root: str
    tf_files: list[str] = field(default_factory=list)
    workflow_files: list[str] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return len(self.violations) == 0

    def policy_summary(self) -> dict[str, dict[str, object]]:
        by_policy: dict[str, list[Violation]] = {pid: [] for pid in POLICY_CATALOG}
        for v in self.violations:
            by_policy.setdefault(v.policy_id, []).append(v)
        return {
            pid: {
                "description": POLICY_CATALOG[pid],
                "status": "PASS" if not by_policy[pid] else "FAIL",
                "violations": len(by_policy[pid]),
            }
            for pid in POLICY_CATALOG
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "passed": self.passed,
            "files_scanned": {
                "terraform": self.tf_files,
                "workflows": self.workflow_files,
            },
            "policies": self.policy_summary(),
            "violations": [asdict(v) for v in self.violations],
        }


# ---------------------------------------------------------------------------
# HCL Lexical Sanitizer, Brace Checker, and Structural Block Parser
# ---------------------------------------------------------------------------

def _line_number_at(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def lex_hcl(text: str, rel_path: str) -> tuple[str, str, list[Violation]]:
    """Strip comments and heredoc contents while verifying HCL syntax balance (POL-001).

    Returns:
        clean_text: Same line structure as input; comments and heredoc bodies replaced with spaces.
        structural_text: Same as clean_text, with string literal interiors also replaced with spaces
            so brace/bracket matching cannot be confused by punctuation inside strings.
        violations: Any POL-001 syntax violations discovered.
    """
    n = len(text)
    i = 0
    line = 1
    clean_chars: list[str] = []
    struct_chars: list[str] = []
    stack: list[tuple[str, int]] = []
    violations: list[Violation] = []

    matching = {"}": "{", "]": "[", ")": "("}

    while i < n:
        ch = text[i]

        # Track newlines
        if ch == "\n":
            clean_chars.append("\n")
            struct_chars.append("\n")
            line += 1
            i += 1
            continue

        # Single-line comments: `#` or `//`
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] != "\n":
                clean_chars.append(" ")
                struct_chars.append(" ")
                i += 1
            continue

        # Multi-line block comment: `/* ... */`
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            start_line = line
            clean_chars.extend([" ", " "])
            struct_chars.extend([" ", " "])
            i += 2
            closed = False
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    clean_chars.extend([" ", " "])
                    struct_chars.extend([" ", " "])
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    clean_chars.append("\n")
                    struct_chars.append("\n")
                    line += 1
                else:
                    clean_chars.append(" ")
                    struct_chars.append(" ")
                i += 1
            if not closed:
                violations.append(
                    Violation("POL-001", rel_path, start_line, "Unterminated HCL block comment /* ... */")
                )
            continue

        # Heredoc literal: `<<EOF` or `<<-EOF`
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            m = re.match(r"<<(-?)([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n", text[i:])
            if m:
                start_line = line
                indented = m.group(1) == "-"
                marker = m.group(2)
                header_len = m.end()
                header = text[i : i + header_len]
                # Replace heredoc marker line with a neutral placeholder string token
                clean_chars.append('"')
                struct_chars.append('"')
                for hc in header[1:-1]:
                    clean_chars.append(" ")
                    struct_chars.append(" ")
                clean_chars.append('"')
                struct_chars.append('"')
                clean_chars.append("\n")
                struct_chars.append("\n")
                line += 1
                i += header_len

                closed = False
                while i < n:
                    nl_idx = text.find("\n", i)
                    if nl_idx == -1:
                        raw_line = text[i:]
                        next_i = n
                        has_nl = False
                    else:
                        raw_line = text[i:nl_idx]
                        next_i = nl_idx + 1
                        has_nl = True

                    candidate = raw_line.rstrip("\r")
                    matched = (candidate.lstrip(" \t") == marker) if indented else (candidate == marker)

                    clean_chars.extend(" " * len(raw_line))
                    struct_chars.extend(" " * len(raw_line))
                    if has_nl:
                        clean_chars.append("\n")
                        struct_chars.append("\n")
                        line += 1
                    i = next_i
                    if matched:
                        closed = True
                        break

                if not closed:
                    violations.append(
                        Violation(
                            "POL-001",
                            rel_path,
                            start_line,
                            f"Unterminated HCL heredoc literal (expected closing marker '{marker}')",
                        )
                    )
                continue

        # Quoted string literal with HCL `${...}` interpolation support
        if ch == '"':
            start_line = line
            clean_chars.append('"')
            struct_chars.append('"')
            i += 1
            interp_depth = 0
            closed = False
            while i < n:
                c = text[i]
                if c == "\n":
                    violations.append(
                        Violation("POL-001", rel_path, start_line, "Unterminated HCL quoted string literal")
                    )
                    clean_chars.append("\n")
                    struct_chars.append("\n")
                    line += 1
                    i += 1
                    closed = True
                    break
                if c == "\\" and i + 1 < n:
                    clean_chars.append(c)
                    clean_chars.append(text[i + 1])
                    struct_chars.extend([" ", " "])
                    i += 2
                    continue
                if c == "$" and i + 1 < n and text[i + 1] == "{":
                    interp_depth += 1
                    clean_chars.extend(["$", "{"])
                    struct_chars.extend([" ", " "])
                    i += 2
                    continue
                if interp_depth > 0:
                    if c == "{":
                        interp_depth += 1
                    elif c == "}":
                        interp_depth -= 1
                    clean_chars.append(c)
                    struct_chars.append(" ")
                    i += 1
                    continue
                if c == '"':
                    clean_chars.append('"')
                    struct_chars.append('"')
                    i += 1
                    closed = True
                    break
                clean_chars.append(c)
                struct_chars.append(" ")
                i += 1

            if not closed:
                violations.append(
                    Violation("POL-001", rel_path, start_line, "Unterminated HCL quoted string literal at EOF")
                )
            continue

        # Track structural delimiters
        if ch in "{[(":
            stack.append((ch, line))
        elif ch in "}])":
            expected = matching[ch]
            if not stack or stack[-1][0] != expected:
                violations.append(
                    Violation("POL-001", rel_path, line, f"Unexpected closing delimiter '{ch}' in HCL")
                )
            else:
                stack.pop()

        clean_chars.append(ch)
        struct_chars.append(ch)
        i += 1

    for unclosed_ch, open_line in stack:
        violations.append(
            Violation("POL-001", rel_path, open_line, f"Unclosed HCL delimiter '{unclosed_ch}'")
        )

    return "".join(clean_chars), "".join(struct_chars), violations


def _find_matching_brace(structural: str, open_idx: int) -> int:
    depth = 0
    for idx in range(open_idx, len(structural)):
        ch = structural[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def parse_blocks(
    clean_text: str,
    structural_text: str,
    rel_path: str,
    base_line: int = 1,
    top_level: bool = False,
) -> tuple[list[HclBlock], list[Violation]]:
    """Parse HCL blocks at the current nesting depth."""
    blocks: list[HclBlock] = []
    violations: list[Violation] = []
    n = len(structural_text)
    i = 0

    header_re = re.compile(
        r"([A-Za-z_][A-Za-z0-9_-]*)((?:[ \t]+(?:\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_-]*))*)[ \t]*\{"
    )

    while i < n:
        # Skip whitespace
        while i < n and structural_text[i].isspace():
            i += 1
        if i >= n:
            break

        # If we're at an attribute assignment inside a block (not top_level), skip the assignment
        if not top_level:
            # Check if this line starts with `ident =`
            assign_m = re.match(r"[A-Za-z0-9_\"-]+[ \t]*=", structural_text[i:])
            if assign_m:
                i += assign_m.end()
                depth = 0
                while i < n:
                    c = structural_text[i]
                    if c in "{[(":
                        depth += 1
                    elif c in "}])":
                        depth = max(0, depth - 1)
                    elif c == "\n" and depth == 0:
                        i += 1
                        break
                    i += 1
                continue

        m = header_re.match(structural_text, i)
        if not m:
            line_no = base_line + structural_text.count("\n", 0, i)
            if top_level:
                snippet = clean_text[i : min(n, i + 40)].splitlines()[0].strip()
                violations.append(
                    Violation(
                        "POL-001",
                        rel_path,
                        line_no,
                        f"Invalid top-level HCL statement near '{snippet}'",
                    )
                )
            # Advance past current line to keep scanning
            nl = structural_text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue

        block_type = m.group(1)
        open_brace = m.end() - 1
        close_brace = _find_matching_brace(structural_text, open_brace)
        start_line = base_line + structural_text.count("\n", 0, m.start())

        if close_brace == -1:
            # Already reported by lex_hcl, stop safely
            break

        # Extract actual label values from clean_text (structural_text blanks out quote interiors)
        raw_labels = clean_text[m.start(2) : m.end(2)]
        labels = [
            tok.strip('"')
            for tok in re.findall(r"\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_-]*", raw_labels)
        ]

        if top_level and block_type not in VALID_HCL_TOP_LEVEL_BLOCKS:
            violations.append(
                Violation(
                    "POL-001",
                    rel_path,
                    start_line,
                    f"Unknown top-level HCL block type '{block_type}'",
                )
            )

        end_line = base_line + structural_text.count("\n", 0, close_brace)
        body = clean_text[open_brace + 1 : close_brace]
        struct_body = structural_text[open_brace + 1 : close_brace]
        blocks.append(
            HclBlock(
                block_type=block_type,
                labels=labels,
                start_line=start_line,
                end_line=end_line,
                body=body,
                structural_body=struct_body,
                file=rel_path,
            )
        )
        i = close_brace + 1

    return blocks, violations


def get_subblocks(block: HclBlock, block_type: str | None = None) -> list[HclBlock]:
    subblocks, _ = parse_blocks(
        block.body,
        block.structural_body,
        block.file,
        base_line=block.start_line,
        top_level=False,
    )
    if block_type is None:
        return subblocks
    return [b for b in subblocks if b.block_type == block_type]


def extract_attributes(block: HclBlock) -> dict[str, tuple[str, int]]:
    """Extract direct (non-nested) `key = value` attributes from an HCL block."""
    attrs: dict[str, tuple[str, int]] = {}
    body = block.body
    struct = block.structural_body
    n = len(struct)
    i = 0

    while i < n:
        while i < n and struct[i].isspace():
            i += 1
        if i >= n:
            break

        # Check for direct attribute `key = expr`
        m = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=(?!=)", struct[i:])
        if m:
            key = m.group(1)
            line_no = block.start_line + struct.count("\n", 0, i)
            val_start = i + m.end()
            j = val_start
            depth = 0
            while j < n:
                c = struct[j]
                if c in "{[(":
                    depth += 1
                elif c in "}])":
                    depth = max(0, depth - 1)
                elif c == "\n" and depth == 0:
                    break
                j += 1
            attrs[key] = (body[val_start:j].strip(), line_no)
            i = j + 1
            continue

        # Otherwise skip a nested sub-block cleanly
        bm = re.match(
            r"[A-Za-z_][A-Za-z0-9_-]*(?:[ \t]+(?:\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_-]*))*[ \t]*\{",
            struct[i:],
        )
        if bm:
            open_b = i + bm.end() - 1
            close_b = _find_matching_brace(struct, open_b)
            i = n if close_b == -1 else close_b + 1
            continue

        nl = struct.find("\n", i)
        i = n if nl == -1 else nl + 1

    return attrs


def parse_string_values(expr: str) -> list[str]:
    return re.findall(r"\"([^\"]*)\"", expr)


def parse_single_string(expr: str) -> str | None:
    stripped = expr.strip()
    m = re.fullmatch(r"\"([^\"]*)\"", stripped)
    return m.group(1) if m else None


def parse_bool(expr: str) -> bool | None:
    stripped = expr.strip().lower()
    if stripped == "true":
        return True
    if stripped == "false":
        return False
    return None


def parse_int(expr: str) -> int | None:
    stripped = expr.strip()
    if re.fullmatch(r"-?\d+", stripped):
        return int(stripped)
    return None


# ---------------------------------------------------------------------------
# Policy Evaluators (POL-002 .. POL-010)
# ---------------------------------------------------------------------------

def check_pol002_hardcoded_secrets(root: Path, files: Iterable[Path]) -> list[Violation]:
    violations: list[Violation] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if stripped.startswith("#") or stripped.startswith("//"):
                continue
            if AWS_KEY_ID_RE.search(raw_line):
                violations.append(
                    Violation(
                        "POL-002",
                        rel,
                        line_no,
                        "Hardcoded AWS access key identifier detected",
                    )
                )
            m = HARDCODED_SECRET_ASSIGN_RE.search(raw_line)
            if m:
                val = m.group(1)
                if not val.startswith(("replace-with", "example", "<", "${")):
                    violations.append(
                        Violation(
                            "POL-002",
                            rel,
                            line_no,
                            "Hardcoded AWS credential assignment detected",
                        )
                    )
    return violations


def _port_range_exposes_admin(from_port: int | None, to_port: int | None, protocol: str | None) -> list[int]:
    if protocol in ("-1", "all"):
        return list(RESTRICTED_ADMIN_PORTS)
    if from_port is None and to_port is None:
        return []
    lo = from_port if from_port is not None else to_port
    hi = to_port if to_port is not None else from_port
    assert lo is not None and hi is not None
    if lo > hi:
        lo, hi = hi, lo
    return [port for port in RESTRICTED_ADMIN_PORTS if lo <= port <= hi]


def check_pol003_security_groups(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []
    for blk in blocks:
        if blk.block_type != "resource" or not blk.labels:
            continue
        res_type = blk.labels[0]

        if res_type == "aws_security_group":
            for ing in get_subblocks(blk, "ingress"):
                attrs = extract_attributes(ing)
                from_p = parse_int(attrs["from_port"][0]) if "from_port" in attrs else None
                to_p = parse_int(attrs["to_port"][0]) if "to_port" in attrs else None
                proto = parse_single_string(attrs["protocol"][0]) if "protocol" in attrs else None
                cidrs: list[str] = []
                if "cidr_blocks" in attrs:
                    cidrs.extend(parse_string_values(attrs["cidr_blocks"][0]))
                if "ipv6_cidr_blocks" in attrs:
                    cidrs.extend(parse_string_values(attrs["ipv6_cidr_blocks"][0]))
                exposed_ports = _port_range_exposes_admin(from_p, to_p, proto)
                bad_cidrs = [c for c in cidrs if c in PUBLIC_CIDRS]
                if exposed_ports and bad_cidrs:
                    violations.append(
                        Violation(
                            "POL-003",
                            ing.file,
                            ing.start_line,
                            f"Security group opens admin port(s) {exposed_ports} to public CIDR(s) {bad_cidrs}",
                        )
                    )

        elif res_type == "aws_vpc_security_group_ingress_rule":
            attrs = extract_attributes(blk)
            from_p = parse_int(attrs["from_port"][0]) if "from_port" in attrs else None
            to_p = parse_int(attrs["to_port"][0]) if "to_port" in attrs else None
            proto = parse_single_string(attrs["ip_protocol"][0]) if "ip_protocol" in attrs else None
            cidrs = []
            if "cidr_ipv4" in attrs:
                val = parse_single_string(attrs["cidr_ipv4"][0])
                if val:
                    cidrs.append(val)
            if "cidr_ipv6" in attrs:
                val = parse_single_string(attrs["cidr_ipv6"][0])
                if val:
                    cidrs.append(val)
            exposed_ports = _port_range_exposes_admin(from_p, to_p, proto)
            bad_cidrs = [c for c in cidrs if c in PUBLIC_CIDRS]
            if exposed_ports and bad_cidrs:
                violations.append(
                    Violation(
                        "POL-003",
                        blk.file,
                        blk.start_line,
                        f"VPC SG ingress rule opens admin port(s) {exposed_ports} to public CIDR(s) {bad_cidrs}",
                    )
                )

        elif res_type == "aws_security_group_rule":
            attrs = extract_attributes(blk)
            rule_type = parse_single_string(attrs["type"][0]) if "type" in attrs else None
            if rule_type != "ingress":
                continue
            from_p = parse_int(attrs["from_port"][0]) if "from_port" in attrs else None
            to_p = parse_int(attrs["to_port"][0]) if "to_port" in attrs else None
            proto = parse_single_string(attrs["protocol"][0]) if "protocol" in attrs else None
            cidrs = []
            if "cidr_blocks" in attrs:
                cidrs.extend(parse_string_values(attrs["cidr_blocks"][0]))
            if "ipv6_cidr_blocks" in attrs:
                cidrs.extend(parse_string_values(attrs["ipv6_cidr_blocks"][0]))
            exposed_ports = _port_range_exposes_admin(from_p, to_p, proto)
            bad_cidrs = [c for c in cidrs if c in PUBLIC_CIDRS]
            if exposed_ports and bad_cidrs:
                violations.append(
                    Violation(
                        "POL-003",
                        blk.file,
                        blk.start_line,
                        f"Security group rule opens admin port(s) {exposed_ports} to public CIDR(s) {bad_cidrs}",
                    )
                )

    return violations


def check_pol004_imdsv2(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []
    for blk in blocks:
        if blk.block_type != "resource" or not blk.labels:
            continue
        res_type = blk.labels[0]
        if res_type not in ("aws_instance", "aws_launch_template"):
            continue
        res_name = blk.labels[1] if len(blk.labels) > 1 else "unnamed"
        meta_blocks = get_subblocks(blk, "metadata_options")
        if not meta_blocks:
            violations.append(
                Violation(
                    "POL-004",
                    blk.file,
                    blk.start_line,
                    f"{res_type}.{res_name} is missing metadata_options enforcing IMDSv2 (http_tokens = \"required\")",
                )
            )
            continue
        meta_attrs = extract_attributes(meta_blocks[0])
        tokens = parse_single_string(meta_attrs["http_tokens"][0]) if "http_tokens" in meta_attrs else None
        if tokens != "required":
            line_no = meta_attrs["http_tokens"][1] if "http_tokens" in meta_attrs else meta_blocks[0].start_line
            violations.append(
                Violation(
                    "POL-004",
                    blk.file,
                    line_no,
                    f"{res_type}.{res_name} must set metadata_options.http_tokens = \"required\" (found {tokens!r})",
                )
            )
    return violations


def _validate_ebs_attrs(blk: HclBlock, label: str) -> list[Violation]:
    violations: list[Violation] = []
    attrs = extract_attributes(blk)
    encrypted = parse_bool(attrs["encrypted"][0]) if "encrypted" in attrs else None
    if encrypted is not True:
        line_no = attrs["encrypted"][1] if "encrypted" in attrs else blk.start_line
        violations.append(
            Violation(
                "POL-005",
                blk.file,
                line_no,
                f"{label} must explicitly set encrypted = true",
            )
        )
    vol_type = parse_single_string(attrs["volume_type"][0]) if "volume_type" in attrs else None
    if vol_type == "gp2" or vol_type is None:
        line_no = attrs["volume_type"][1] if "volume_type" in attrs else blk.start_line
        violations.append(
            Violation(
                "POL-005",
                blk.file,
                line_no,
                f"{label} must specify modern EBS volume_type = \"gp3\" instead of legacy gp2/default (found {vol_type!r})",
            )
        )
    return violations


def check_pol005_ebs_encryption_and_gp3(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []
    for blk in blocks:
        if blk.block_type != "resource" or not blk.labels:
            continue
        res_type = blk.labels[0]
        res_name = blk.labels[1] if len(blk.labels) > 1 else "unnamed"

        if res_type == "aws_instance":
            roots = get_subblocks(blk, "root_block_device")
            if not roots:
                violations.append(
                    Violation(
                        "POL-005",
                        blk.file,
                        blk.start_line,
                        f"aws_instance.{res_name} must define root_block_device with encrypted = true and volume_type = \"gp3\"",
                    )
                )
            for rb in roots:
                violations.extend(_validate_ebs_attrs(rb, f"aws_instance.{res_name}.root_block_device"))
            for eb in get_subblocks(blk, "ebs_block_device"):
                violations.extend(_validate_ebs_attrs(eb, f"aws_instance.{res_name}.ebs_block_device"))

        elif res_type == "aws_launch_template":
            for bdm in get_subblocks(blk, "block_device_mappings"):
                for ebs in get_subblocks(bdm, "ebs"):
                    violations.extend(_validate_ebs_attrs(ebs, f"aws_launch_template.{res_name}.ebs"))

        elif res_type == "aws_ebs_volume":
            attrs = extract_attributes(blk)
            encrypted = parse_bool(attrs["encrypted"][0]) if "encrypted" in attrs else None
            if encrypted is not True:
                violations.append(
                    Violation("POL-005", blk.file, blk.start_line, f"aws_ebs_volume.{res_name} must set encrypted = true")
                )
            vol_type = parse_single_string(attrs["type"][0]) if "type" in attrs else None
            if vol_type == "gp2" or vol_type is None:
                violations.append(
                    Violation("POL-005", blk.file, blk.start_line, f"aws_ebs_volume.{res_name} must use type = \"gp3\"")
                )
    return violations


def _collect_locals_by_dir(blocks: list[HclBlock]) -> dict[str, dict[str, list[str]]]:
    locals_map: dict[str, dict[str, list[str]]] = {}
    for blk in blocks:
        if blk.block_type != "locals":
            continue
        dir_key = str(Path(blk.file).parent)
        attrs = extract_attributes(blk)
        for k, (expr, _) in attrs.items():
            locals_map.setdefault(dir_key, {})[k] = parse_string_values(expr)
    return locals_map


def _resolve_condition_values(expr: str, dir_locals: dict[str, list[str]]) -> list[str]:
    stripped = expr.strip()
    m = re.fullmatch(r"local\.([A-Za-z_][A-Za-z0-9_-]*)", stripped)
    if m and m.group(1) in dir_locals:
        return dir_locals[m.group(1)]
    return parse_string_values(expr)


def _is_overly_broad_oidc_sub(value: str) -> bool:
    v = value.strip()
    return v in {"*", "repo:*", "repo:*/*", "repo:*:*", "repo:*/*:*"}


def check_pol006_oidc_trust(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []
    locals_by_dir = _collect_locals_by_dir(blocks)

    has_github_oidc_provider = any(
        blk.block_type == "resource"
        and blk.labels
        and blk.labels[0] == "aws_iam_openid_connect_provider"
        and "token.actions.githubusercontent.com" in blk.body
        for blk in blocks
    )

    oidc_trust_docs_checked = 0

    for blk in blocks:
        if blk.block_type == "data" and len(blk.labels) >= 2 and blk.labels[0] == "aws_iam_policy_document":
            if "AssumeRoleWithWebIdentity" not in blk.body and "token.actions.githubusercontent.com" not in blk.body:
                continue
            oidc_trust_docs_checked += 1
            dir_locals = locals_by_dir.get(str(Path(blk.file).parent), {})
            for stmt in get_subblocks(blk, "statement"):
                if "AssumeRoleWithWebIdentity" not in stmt.body and "token.actions.githubusercontent.com" not in stmt.body:
                    continue
                aud_ok = False
                sub_ok = False
                sub_broad = False
                for cond in get_subblocks(stmt, "condition"):
                    cattrs = extract_attributes(cond)
                    test = parse_single_string(cattrs["test"][0]) if "test" in cattrs else ""
                    var = parse_single_string(cattrs["variable"][0]) if "variable" in cattrs else ""
                    vals = _resolve_condition_values(cattrs["values"][0], dir_locals) if "values" in cattrs else []

                    if var == "token.actions.githubusercontent.com:aud" and test == "StringEquals":
                        if "sts.amazonaws.com" in vals:
                            aud_ok = True
                    elif var == "token.actions.githubusercontent.com:sub" and test in ("StringEquals", "StringLike"):
                        if vals:
                            if any(_is_overly_broad_oidc_sub(v) for v in vals):
                                sub_broad = True
                            else:
                                sub_ok = True

                if not aud_ok:
                    violations.append(
                        Violation(
                            "POL-006",
                            stmt.file,
                            stmt.start_line,
                            "GitHub OIDC trust policy must enforce StringEquals on token.actions.githubusercontent.com:aud = \"sts.amazonaws.com\"",
                        )
                    )
                if sub_broad or not sub_ok:
                    reason = (
                        "uses overly broad wildcard subject claim"
                        if sub_broad
                        else "is missing scoped token.actions.githubusercontent.com:sub condition (Confused Deputy risk)"
                    )
                    violations.append(
                        Violation(
                            "POL-006",
                            stmt.file,
                            stmt.start_line,
                            f"GitHub OIDC trust policy {reason}",
                        )
                    )

        # Also inspect inline JSON assume_role_policy on aws_iam_role
        elif blk.block_type == "resource" and blk.labels and blk.labels[0] == "aws_iam_role":
            if "AssumeRoleWithWebIdentity" not in blk.body and "token.actions.githubusercontent.com" not in blk.body:
                continue
            oidc_trust_docs_checked += 1
            if "token.actions.githubusercontent.com:aud" not in blk.body or "sts.amazonaws.com" not in blk.body:
                violations.append(
                    Violation(
                        "POL-006",
                        blk.file,
                        blk.start_line,
                        "Inline GitHub OIDC assume_role_policy must validate token.actions.githubusercontent.com:aud = sts.amazonaws.com",
                    )
                )
            if "token.actions.githubusercontent.com:sub" not in blk.body:
                violations.append(
                    Violation(
                        "POL-006",
                        blk.file,
                        blk.start_line,
                        "Inline GitHub OIDC assume_role_policy is missing token.actions.githubusercontent.com:sub claim",
                    )
                )

    if has_github_oidc_provider and oidc_trust_docs_checked == 0:
        violations.append(
            Violation(
                "POL-006",
                "infra/",
                1,
                "GitHub OIDC provider defined without an AssumeRoleWithWebIdentity trust policy",
            )
        )

    return violations


def check_pol007_no_wildcard_admin_iam(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []
    for blk in blocks:
        if blk.block_type == "data" and blk.labels and blk.labels[0] == "aws_iam_policy_document":
            for stmt in get_subblocks(blk, "statement"):
                attrs = extract_attributes(stmt)
                effect = parse_single_string(attrs["effect"][0]) if "effect" in attrs else "Allow"
                if (effect or "Allow").lower() != "allow":
                    continue
                actions = parse_string_values(attrs["actions"][0]) if "actions" in attrs else []
                resources = parse_string_values(attrs["resources"][0]) if "resources" in attrs else []
                if "*" in actions and "*" in resources:
                    violations.append(
                        Violation(
                            "POL-007",
                            stmt.file,
                            stmt.start_line,
                            "IAM Allow statement grants wildcard admin (actions = [\"*\"] with resources = [\"*\"])",
                        )
                    )

        elif blk.block_type == "resource" and blk.labels and blk.labels[0] in ("aws_iam_policy", "aws_iam_role_policy"):
            # Inspect inline jsonencode(...) blocks if present
            if "jsonencode" in blk.body:
                allow_wild = re.search(
                    r"Effect\s*=\s*\"Allow\"[\s\S]*?(?:Action\s*=\s*(?:\"\*\"|\[\s*\"\*\"\s*\])[\s\S]*?Resource\s*=\s*(?:\"\*\"|\[\s*\"\*\"\s*\])|Resource\s*=\s*(?:\"\*\"|\[\s*\"\*\"\s*\])[\s\S]*?Action\s*=\s*(?:\"\*\"|\[\s*\"\*\"\s*\]))",
                    blk.body,
                )
                if allow_wild:
                    violations.append(
                        Violation(
                            "POL-007",
                            blk.file,
                            blk.start_line,
                            f"{blk.labels[0]} contains inline wildcard admin policy (Action = \"*\" with Resource = \"*\")",
                        )
                    )
    return violations


def check_pol008_finops_tags_and_instance_guardrail(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []

    for blk in blocks:
        if blk.block_type == "provider" and blk.labels and blk.labels[0] == "aws":
            default_tag_blocks = get_subblocks(blk, "default_tags")
            if not default_tag_blocks:
                violations.append(
                    Violation(
                        "POL-008",
                        blk.file,
                        blk.start_line,
                        "provider \"aws\" must configure FinOps default_tags",
                    )
                )
                continue
            dt_attrs = extract_attributes(default_tag_blocks[0])
            tags_expr = dt_attrs["tags"][0] if "tags" in dt_attrs else ""
            missing = [
                tag
                for tag in REQUIRED_FINOPS_TAGS
                if not re.search(rf"\b{re.escape(tag)}\b\s*=", tags_expr)
            ]
            if missing:
                violations.append(
                    Violation(
                        "POL-008",
                        blk.file,
                        default_tag_blocks[0].start_line,
                        f"provider \"aws\" default_tags missing mandatory FinOps tag(s): {', '.join(missing)}",
                    )
                )

        elif blk.block_type == "variable" and blk.labels and blk.labels[0] == "instance_type":
            validations = get_subblocks(blk, "validation")
            if not validations:
                violations.append(
                    Violation(
                        "POL-008",
                        blk.file,
                        blk.start_line,
                        "variable \"instance_type\" must define a FinOps validation block restricting allowed instance sizes",
                    )
                )
            else:
                v_attrs = extract_attributes(validations[0])
                if "condition" not in v_attrs or "contains" not in v_attrs["condition"][0]:
                    violations.append(
                        Violation(
                            "POL-008",
                            blk.file,
                            validations[0].start_line,
                            "variable \"instance_type\" validation must constrain values with an explicit allowlist (contains(...))",
                        )
                    )
            attrs = extract_attributes(blk)
            if "default" in attrs:
                default_val = parse_single_string(attrs["default"][0])
                if default_val and default_val not in ALLOWED_LAB_INSTANCE_DEFAULTS:
                    violations.append(
                        Violation(
                            "POL-008",
                            blk.file,
                            attrs["default"][1],
                            f"variable \"instance_type\" default '{default_val}' exceeds FinOps lab tier allowlist",
                        )
                    )

    return violations


def check_pol009_s3_backend(blocks: list[HclBlock]) -> list[Violation]:
    violations: list[Violation] = []
    for blk in blocks:
        if blk.block_type != "terraform":
            continue
        for backend in get_subblocks(blk, "backend"):
            if not backend.labels or backend.labels[0] != "s3":
                continue
            attrs = extract_attributes(backend)
            encrypt = parse_bool(attrs["encrypt"][0]) if "encrypt" in attrs else None
            lockfile = parse_bool(attrs["use_lockfile"][0]) if "use_lockfile" in attrs else None
            if encrypt is not True:
                violations.append(
                    Violation(
                        "POL-009",
                        backend.file,
                        backend.start_line,
                        "S3 remote state backend must set encrypt = true",
                    )
                )
            if lockfile is not True:
                violations.append(
                    Violation(
                        "POL-009",
                        backend.file,
                        backend.start_line,
                        "S3 remote state backend must enable native Terraform 1.10+ locking (use_lockfile = true)",
                    )
                )
    return violations


def check_pol010_workflows(root: Path, workflow_files: list[Path]) -> list[Violation]:
    violations: list[Violation] = []
    for wf_path in workflow_files:
        rel = wf_path.relative_to(root).as_posix()
        text = wf_path.read_text(encoding="utf-8")
        non_comment_lines: list[tuple[int, str]] = []
        for line_no, raw_line in enumerate(text.splitlines(), start=1):
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                continue
            # Strip trailing inline comments outside simple quotes
            code_part = re.sub(r"\s+#.*$", "", raw_line)
            non_comment_lines.append((line_no, code_part))

            if re.search(
                r"\b(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|aws-access-key-id|aws-secret-access-key)\b",
                code_part,
            ):
                violations.append(
                    Violation(
                        "POL-010",
                        rel,
                        line_no,
                        "Workflow references static AWS IAM keys (use keyless OIDC role-to-assume instead)",
                    )
                )
            if re.search(r"^\s*permissions\s*:\s*write-all\b", code_part):
                violations.append(
                    Violation(
                        "POL-010",
                        rel,
                        line_no,
                        "Workflow uses overly permissive 'permissions: write-all'",
                    )
                )

        joined = "\n".join(line for _, line in non_comment_lines)

        if not re.search(r"^permissions\s*:", joined, flags=re.MULTILINE):
            violations.append(
                Violation(
                    "POL-010",
                    rel,
                    1,
                    "Workflow must explicitly declare top-level least-privilege 'permissions:'",
                )
            )
        if not re.search(r"id-token\s*:\s*write\b", joined):
            violations.append(
                Violation(
                    "POL-010",
                    rel,
                    1,
                    "Workflow must request 'id-token: write' permission for GitHub OIDC authentication",
                )
            )
        if "aws-actions/configure-aws-credentials" not in joined or not re.search(
            r"role-to-assume\s*:", joined
        ):
            violations.append(
                Violation(
                    "POL-010",
                    rel,
                    1,
                    "Workflow must authenticate with aws-actions/configure-aws-credentials using 'role-to-assume'",
                )
            )

    return violations


def check_pol011_apply_oidc_separation(blocks: list[HclBlock]) -> list[Violation]:
    """Enforce that any apply-scoped OIDC trust policy is pinned strictly to :environment: subjects."""
    violations: list[Violation] = []
    locals_by_dir = _collect_locals_by_dir(blocks)

    for blk in blocks:
        if blk.block_type != "data" or len(blk.labels) < 2 or blk.labels[0] != "aws_iam_policy_document":
            continue
        doc_name = blk.labels[1].lower()
        if "apply" not in doc_name:
            continue
        if "AssumeRoleWithWebIdentity" not in blk.body and "token.actions.githubusercontent.com" not in blk.body:
            continue

        dir_locals = locals_by_dir.get(str(Path(blk.file).parent), {})
        for stmt in get_subblocks(blk, "statement"):
            if "AssumeRoleWithWebIdentity" not in stmt.body and "token.actions.githubusercontent.com" not in stmt.body:
                continue
            sub_vals: list[str] = []
            for cond in get_subblocks(stmt, "condition"):
                cattrs = extract_attributes(cond)
                var = parse_single_string(cattrs["variable"][0]) if "variable" in cattrs else ""
                if var == "token.actions.githubusercontent.com:sub" and "values" in cattrs:
                    sub_vals.extend(_resolve_condition_values(cattrs["values"][0], dir_locals))

            if any(":pull_request" in v for v in sub_vals):
                violations.append(
                    Violation(
                        "POL-011",
                        stmt.file,
                        stmt.start_line,
                        f"Apply OIDC trust policy '{blk.labels[1]}' must never allow ':pull_request' subject claims",
                    )
                )
            if sub_vals and not all(":environment:" in v for v in sub_vals):
                violations.append(
                    Violation(
                        "POL-011",
                        stmt.file,
                        stmt.start_line,
                        f"Apply OIDC trust policy '{blk.labels[1]}' must pin every subject strictly to ':environment:'",
                    )
                )

    return violations


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

def discover_files(root: Path) -> tuple[list[Path], list[Path], list[Path]]:
    skip_dirs = {".git", ".terraform", "__pycache__", "tests", ".venv", "venv"}
    tf_files: list[Path] = []
    workflow_files: list[Path] = []
    secret_scan_files: list[Path] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = set(path.relative_to(root).parts[:-1])
        if rel_parts & skip_dirs:
            continue

        suffix = path.suffix.lower()
        rel_posix = path.relative_to(root).as_posix()

        if suffix == ".tf":
            tf_files.append(path)
            secret_scan_files.append(path)
        elif (
            (rel_posix.startswith("workflows/") or rel_posix.startswith(".github/workflows/"))
            and suffix in (".yml", ".yaml")
        ):
            workflow_files.append(path)
            secret_scan_files.append(path)
        elif suffix in (".tfvars", ".example", ".json", ".sh", ".yml", ".yaml"):
            secret_scan_files.append(path)

    return tf_files, workflow_files, secret_scan_files


def scan_directory(root: Path) -> ScanReport:
    root = root.resolve()
    tf_files, workflow_files, secret_scan_files = discover_files(root)
    report = ScanReport(
        root=str(root),
        tf_files=[p.relative_to(root).as_posix() for p in tf_files],
        workflow_files=[p.relative_to(root).as_posix() for p in workflow_files],
    )

    all_blocks: list[HclBlock] = []
    for tf_path in tf_files:
        rel = tf_path.relative_to(root).as_posix()
        text = tf_path.read_text(encoding="utf-8")
        clean_text, struct_text, lex_violations = lex_hcl(text, rel)
        report.violations.extend(lex_violations)
        blocks, parse_violations = parse_blocks(
            clean_text, struct_text, rel, base_line=1, top_level=True
        )
        report.violations.extend(parse_violations)
        all_blocks.extend(blocks)

    report.violations.extend(check_pol002_hardcoded_secrets(root, secret_scan_files))
    report.violations.extend(check_pol003_security_groups(all_blocks))
    report.violations.extend(check_pol004_imdsv2(all_blocks))
    report.violations.extend(check_pol005_ebs_encryption_and_gp3(all_blocks))
    report.violations.extend(check_pol006_oidc_trust(all_blocks))
    report.violations.extend(check_pol007_no_wildcard_admin_iam(all_blocks))
    report.violations.extend(check_pol008_finops_tags_and_instance_guardrail(all_blocks))
    report.violations.extend(check_pol009_s3_backend(all_blocks))
    report.violations.extend(check_pol010_workflows(root, workflow_files))
    report.violations.extend(check_pol011_apply_oidc_separation(all_blocks))

    report.violations.sort(key=lambda v: (v.policy_id, v.file, v.line, v.message))
    return report


def format_text_report(report: ScanReport) -> str:
    lines: list[str] = [
        "=== DevSecOps IaC Policy-as-Code Scanner (POL-001..POL-011) ===",
        f"Root: {report.root}",
        f"Files scanned: {len(report.tf_files)} Terraform (.tf) | {len(report.workflow_files)} Workflow (.yml/.yaml)",
        "",
        "Policy Summary:",
    ]
    summary = report.policy_summary()
    for pid, meta in summary.items():
        status = meta["status"]
        desc = meta["description"]
        lines.append(f"  [{status}] {pid}: {desc}")

    lines.append("")
    if report.passed:
        lines.append("RESULT: PASS (0 policy violations)")
    else:
        lines.append(f"RESULT: FAIL ({len(report.violations)} violation(s) found)")
        lines.append("")
        lines.append("Diagnostics:")
        for v in report.violations:
            lines.append(f"  - {v.format_text()}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Static DevSecOps Policy-as-Code scanner for Terraform HCL and GitHub Actions."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=default_root,
        help="Target laboratory root directory to scan (default: parent of scripts/).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    args = parser.parse_args(argv)

    report = scan_directory(args.root)
    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_text_report(report))

    return 0 if report.passed else 1


if __name__ == "__main__":
    sys.exit(main())
