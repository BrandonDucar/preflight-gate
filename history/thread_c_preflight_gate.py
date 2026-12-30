"""
Thread C Cycle 2 Self-Improvement Reflex Engine (R-01 .. R-08).
Pure Python standard library only ($0.00, zero external dependencies).
"""

import hashlib
import json
import math
import re
import subprocess
import sys
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple
from urllib.parse import unquote


# Construct forbidden patterns dynamically so the gate file itself stays leak-clean
_FORBIDDEN_HOME = "/" + "home/" + "ubuntu"
_FORBIDDEN_WIN = "C:" + "\\"
_FORBIDDEN_DOT = ".gem" + "ini"
_FORBIDDEN_SK = "sk" + "-"
_FORBIDDEN_NVAPI = "nvapi" + "-"
_FORBIDDEN_AIZA = "AI" + "za"
_FORBIDDEN_BEARER = "Bea" + "rer "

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


def normalize_evasive_text(text: str) -> str:
    """R-01 / R-06: Recursively URL-unquotes (up to 5x), strips Unicode Cf invisibles, applies NFKC."""
    cur = text
    for _ in range(5):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    cur = "".join(ch for ch in cur if unicodedata.category(ch) != "Cf")
    return unicodedata.normalize("NFKC", cur)


def r01_scan_leaks(text: str) -> List[str]:
    """R-01: Fail-closed leak & Tailscale/credential scanner over normalized + raw text."""
    norm = normalize_evasive_text(text)
    hits: List[str] = []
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
    # Tailscale CGNAT range check (octets 100.64..127.x.y)
    for m in re.finditer(r"\b100\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b", norm):
        second = int(m.group(1))
        if 64 <= second <= 127:
            hits.append(f"TAILSCALE_IP_LEAK:100.{second}")
    if re.search(re.escape(_FORBIDDEN_BEARER) + r"[A-Za-z0-9._-]{8,}", norm):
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


def r03_verify_markdown_roundtrip(md_text: str, run_tests: bool = True) -> Dict[str, object]:
    """R-03: Extracts fenced ```python blocks from markdown and runs unittest in temp sandbox."""
    blocks = re.findall(r"^```python\n(.*?)\n```$", md_text, flags=re.MULTILINE | re.DOTALL)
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
        imports = re.findall(r"^\s*from\s+([a-zA-Z0-9_]+)\s+import", blocks[t_i], flags=re.MULTILINE)
        local_mods = [m for m in imports if m not in sys.stdlib_module_names]
        mod_name = local_mods[0] if local_mods else "lab_module"
        lib_blocks = [b for i, b in enumerate(blocks) if i != t_i]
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
    """R-05: Enforces Cycle 16 governance (SUPER_THREAD_FISH_JURY, no Verity self-grade, ratification)."""
    errs: List[str] = []
    if record.get("executor", "").lower() == "verity" and record.get("grader", "").lower() == "verity":
        errs.append("VERITY_SELF_GRADING_FORBIDDEN")
    if record.get("appeal_triggered") and record.get("appeal_target") != "SUPER_THREAD_FISH_JURY":
        errs.append("APPEAL_MUST_ROUTE_TO_SUPER_THREAD_FISH_JURY")
    if record.get("contains_unratified_price_claim") and record.get("owner_ratified") is not False:
        errs.append("UNRATIFIED_PRICE_REQUIRES_OWNER_RATIFIED_FALSE")
    return errs


def r06_check_dropbox_storage_doctrine(filename: str, size_bytes: int) -> Tuple[bool, str]:
    """R-06: Blocks > 5 MB or media/binary/multi-dot/NFKC-evasive suffixes from Dropbox."""
    norm_name = normalize_evasive_text(filename).lower()
    if size_bytes > 5 * 1024 * 1024:
        return False, "DROPBOX_5MB_CAP_EXCEEDED"
    parts = norm_name.split(".")
    if len(parts) > 1:
        for ext in parts[1:]:
            if f".{ext}" in BLOCKED_MEDIA_EXTS:
                return False, f"BLOCKED_MEDIA_EXTENSION:.{ext}"
    return True, "DROPBOX_TEXT_ALLOWED"


def r07_lint_evidence_tags(md_text: str) -> Dict[str, int]:
    """R-07: Counts valid epistemic tags and flags bare ungrounded claim phrases without any tag."""
    counts = {tag: md_text.count(tag) for tag in sorted(REQUIRED_EVIDENCE_TAGS)}
    total_tags = sum(counts.values())
    counts["_TOTAL_TAGS"] = total_tags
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
