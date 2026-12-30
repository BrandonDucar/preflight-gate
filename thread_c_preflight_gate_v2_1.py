"""
Thread C Cycle 2.2 Self-Improvement Reflex Engine (R-01 .. R-08).
Upgraded per Verity Cycle 23 G7Q section 0.4:
  - Stateful CommonMark fence parser in r03_verify_markdown_roundtrip() so docstrings
    containing triple backticks or nested 4-backtick wrappers never truncate extraction.
  - Preserves all Cycle 2.1 G1/G2/G3/G6 hardening (16x unquote, NFKD+Mn/Mc/Me, Bearer).
Pure Python standard library only ($0.00, zero external dependencies).
"""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import unquote


_FORBIDDEN_HOME = "/" + "home/" + "ubuntu"
_FORBIDDEN_WIN = "C:" + "\\"
_FORBIDDEN_DOT = ".gem" + "ini"
_FORBIDDEN_SK = "sk" + "-"
_FORBIDDEN_NVAPI = "nvapi" + "-"
_FORBIDDEN_AIZA = "AI" + "za"
_FORBIDDEN_BEARER = "Bea" + "rer"

_MAX_UNQUOTE_ROUNDS = 16
_STRIP_CATS = frozenset({"Cf", "Mn", "Mc", "Me"})

BLOCKED_MEDIA_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tiff",
    ".mp4", ".mov", ".mkv", ".avi", ".wav", ".mp3",
    ".zip", ".tar", ".gz", ".parquet", ".duckdb", ".gguf", ".bin",
}

REQUIRED_EVIDENCE_TAGS = {
    "EXTERNALLY-VERIFIED",
    "RUNTIME-VERIFIED",
    "CODE-VERIFIED",
    "HOST-LOCAL-TO-VERITY",
    "UNKNOWN",
    "PROPOSED",
}


def normalize_evasive_text(text: str, max_rounds: int = _MAX_UNQUOTE_ROUNDS) -> str:
    """Recursively URL-unquotes (up to 16x), decomposes NFKD, strips Cf/Mn/Mc/Me, applies NFKC."""
    cur = text
    for _ in range(max_rounds):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    decomposed = unicodedata.normalize("NFKD", cur)
    stripped = "".join(ch for ch in decomposed if unicodedata.category(ch) not in _STRIP_CATS)
    return unicodedata.normalize("NFKC", stripped)


def r01_scan_leaks(text: str) -> List[str]:
    """R-01: Fail-closed leak & Tailscale/credential scanner over normalized + raw text."""
    norm = normalize_evasive_text(text)
    hits: List[str] = []
    if unquote(norm) != norm:
        hits.append("RESIDUAL_URL_OBFUSCATION")

    checks = [
        ("HOME_PATH_LEAK", _FORBIDDEN_HOME),
        ("WIN_DRIVE_LEAK", _FORBIDDEN_WIN),
        ("HIDDEN_CFG_LEAK", _FORBIDDEN_DOT),
        ("SK_KEY_LEAK", _FORBIDDEN_SK),
        ("NVAPI_KEY_LEAK", _FORBIDDEN_NVAPI),
        ("GEMINI_KEY_LEAK", _FORBIDDEN_AIZA),
    ]
    for code, token in checks:
        if token in text or token in norm:
            hits.append(code)
    for m in re.finditer(r"\b100\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b", norm):
        second = int(m.group(1))
        if 64 <= second <= 127:
            hits.append(f"TAILSCALE_IP_LEAK:100.{second}")
    bearer_re = re.compile(r"\b" + re.escape(_FORBIDDEN_BEARER) + r"\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
    if bearer_re.search(norm) or bearer_re.search(text):
        hits.append("BEARER_TOKEN_LEAK")
    return hits


def r02_build_hash_manifest(files: List[Path]) -> List[Dict[str, object]]:
    """R-02: Byte-exact SHA-256 & byte-length manifest eliminating manual hash drift."""
    manifest = []
    for fp in sorted(files):
        raw = fp.read_bytes()
        manifest.append({
            "name": fp.name,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        })
    return manifest


def extract_fenced_python_blocks(md_text: str) -> List[str]:
    """
    G7Q-0.4 Hardened: Stateful CommonMark fenced code-block parser.
    Tracks opening fence char (` or ~) and fence length (>= 3), closing ONLY on a
    line with matching char and length >= opening length (no content after whitespace).
    Prevents truncation when Python docstrings or nested markdown mention triple backticks.
    """
    lines = md_text.splitlines()
    blocks: List[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    is_python = False
    buf: List[str] = []

    for line in lines:
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)
        if not in_fence:
            if indent <= 3:
                m = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
                if m:
                    tok, info = m.group(1), m.group(2).strip().lower()
                    if tok[0] == "`" and "`" in info:
                        continue  # CommonMark: backtick info string cannot contain backticks
                    in_fence = True
                    fence_char = tok[0]
                    fence_len = len(tok)
                    lang = info.split()[0] if info else ""
                    is_python = lang in ("python", "py")
                    buf = []
        else:
            if indent <= 3 and re.match(rf"^{re.escape(fence_char)}{{{fence_len},}}\s*$", stripped):
                if is_python:
                    blocks.append("\n".join(buf))
                in_fence = False
                fence_char = ""
                fence_len = 0
                is_python = False
                buf = []
            elif is_python:
                buf.append(line)
    return blocks


def r03_verify_markdown_roundtrip(md_text: str, run_tests: bool = True) -> Dict[str, object]:
    """R-03: Extracts fenced python blocks via stateful CommonMark parser and runs unittest."""
    blocks = extract_fenced_python_blocks(md_text)
    if len(blocks) < 2:
        return {"ok": False, "reason": f"NEED_AT_LEAST_2_PYTHON_BLOCKS:got_{len(blocks)}", "ran": 0}
    if not run_tests:
        return {"ok": True, "reason": "EXTRACTION_ONLY", "blocks": len(blocks), "ran": 0}

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        test_idx = [i for i, b in enumerate(blocks) if re.search(r"class\s+\w+\(unittest\.TestCase\):", b)]
        if not test_idx:
            return {"ok": False, "reason": "NO_UNITTEST_BLOCK_FOUND", "ran": 0}
        t_i = test_idx[-1]
        imports = re.findall(r"^\s*from\s+([a-zA-Z0-9_]+)\s+import\s*\(([^)]+)\)|^\s*from\s+([a-zA-Z0-9_]+)\s+import\s+([^\n(]+)", blocks[t_i], flags=re.MULTILINE | re.DOTALL)
        mod_syms: Dict[str, List[str]] = {}
        local_mods: List[str] = []
        for m1, s1, m2, s2 in imports:
            mod = m1 or m2
            if mod in sys.stdlib_module_names:
                continue
            if mod not in mod_syms:
                local_mods.append(mod)
                mod_syms[mod] = []
            raw_syms = (s1 or s2).replace("\n", ",")
            for sym in raw_syms.split(","):
                tok = sym.strip().split(" as ")[0].strip()
                if tok and tok != "*":
                    mod_syms[mod].append(tok)
        mod_name = local_mods[0] if local_mods else "lab_module"
        lib_blocks = [b for i, b in enumerate(blocks) if i != t_i]
        if len(lib_blocks) > 1 and len(local_mods) >= 2:
            remaining = list(lib_blocks)
            for mod in local_mods:
                syms = mod_syms.get(mod, [])
                best = max(
                    remaining,
                    key=lambda b: (sum(1 for s in syms if re.search(rf"\b(?:def|class)\s+{re.escape(s)}\b", b)), -int(f"from {mod} " in b)),
                )
                (td_path / f"{mod}.py").write_text(best + "\n", encoding="utf-8")
                remaining.remove(best)
        else:
            (td_path / f"{mod_name}.py").write_text(lib_blocks[-1] + "\n", encoding="utf-8")
        (td_path / f"test_{mod_name}.py").write_text(blocks[t_i] + "\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "-v", f"test_{mod_name}.py"],
            cwd=td,
            capture_output=True,
            text=True,
            timeout=20,
        )
        out = proc.stdout + proc.stderr
        ran_m = re.search(r"Ran (\d+) tests? in", out)
        ran = int(ran_m.group(1)) if ran_m else 0
        ok = proc.returncode == 0 and ran > 0 and "\nOK" in out
        return {"ok": ok, "ran": ran, "returncode": proc.returncode, "output": out}


def r04_validate_strict_utc_iso(ts: str) -> Tuple[bool, str]:
    """R-04: Calendar-exact UTC ISO-8601 validator (rejects Feb 30, missing Z, non-UTC offsets)."""
    if not isinstance(ts, str) or not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", ts):
        return False, "NON_CANONICAL_UTC_FORMAT"
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if dt.strftime("%Y-%m-%dT%H:%M:%SZ") != ts:
            return False, "CALENDAR_MISMATCH"
        return True, "VALID_UTC_ISO"
    except ValueError:
        return False, "INVALID_CALENDAR_DATE"


def r05_lint_governance_fence(record: Dict[str, object]) -> List[str]:
    """Enforces Cycle 16 governance over normalized fields (self-grade, jury appeal, price)."""
    errs: List[str] = []
    executor = normalize_evasive_text(str(record.get("executor", ""))).strip().lower()
    grader = normalize_evasive_text(str(record.get("grader", ""))).strip().lower()
    raw_target = record.get("appeal_target")
    appeal_target = normalize_evasive_text(str(raw_target)).strip().upper() if raw_target is not None else ""

    if executor == "verity" and grader == "verity":
        errs.append("VERITY_SELF_GRADING_FORBIDDEN")
    if record.get("appeal_triggered") and appeal_target != "SUPER_THREAD_FISH_JURY":
        errs.append("APPEAL_MUST_ROUTE_TO_SUPER_THREAD_FISH_JURY")
    elif appeal_target and appeal_target != "SUPER_THREAD_FISH_JURY":
        errs.append("FORBIDDEN_NON_CANONICAL_APPEAL_TARGET")
    if record.get("contains_unratified_price_claim") and record.get("owner_ratified") is not False:
        errs.append("UNRATIFIED_PRICE_REQUIRES_OWNER_RATIFIED_FALSE")
    return errs


def r06_check_dropbox_storage_doctrine(filename: str, size_bytes: int) -> Tuple[bool, str]:
    """R-06: Blocks > 5 MB, media/binary/multi-dot, combining marks, or >16x obfuscation."""
    if not isinstance(filename, str) or not filename.strip():
        return False, "INVALID_FILENAME"
    norm_raw = normalize_evasive_text(filename)
    if unquote(norm_raw) != norm_raw:
        return False, "RESIDUAL_URL_OBFUSCATION"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in norm_raw):
        return False, "CONTROL_CHAR_IN_FILENAME"
    norm_name = norm_raw.lower()
    if size_bytes > 5 * 1024 * 1024:
        return False, "DROPBOX_5MB_CAP_EXCEEDED"
    parts = norm_name.split(".")
    if len(parts) > 1:
        for ext in parts[1:]:
            if f".{ext}" in BLOCKED_MEDIA_EXTS:
                return False, f"BLOCKED_MEDIA_EXTENSION:.{ext}"
    return True, "DROPBOX_TEXT_ALLOWED"


def r07_lint_evidence_tags(md_text: str) -> Dict[str, int]:
    """R-07: Counts valid epistemic tags across the deliverable."""
    counts = {tag: md_text.count(tag) for tag in sorted(REQUIRED_EVIDENCE_TAGS)}
    counts["_TOTAL_TAGS"] = sum(counts.values())
    return counts


def r08_strict_json_and_banner_reconcile(payload_obj: object, banner_count: int, actual_ran: int) -> Tuple[bool, List[str]]:
    """R-08: Enforces allow_nan=False strict JSON serialization + exact test-banner count match."""
    errs: List[str] = []
    try:
        json.dumps(payload_obj, allow_nan=False)
    except (ValueError, TypeError):
        errs.append("NON_FINITE_OR_INVALID_JSON_BLOCKED")
    if banner_count != actual_ran or actual_ran <= 0:
        errs.append(f"BANNER_COUNT_DRIFT:claimed_{banner_count}_actual_{actual_ran}")
    return len(errs) == 0, errs
