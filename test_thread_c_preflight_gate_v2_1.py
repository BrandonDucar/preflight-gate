import unittest
from pathlib import Path
from urllib.parse import quote

from thread_c_preflight_gate_v2_1 import (
    extract_fenced_python_blocks,
    r01_scan_leaks,
    r02_build_hash_manifest,
    r03_verify_markdown_roundtrip,
    r04_validate_strict_utc_iso,
    r05_lint_governance_fence,
    r06_check_dropbox_storage_doctrine,
    r07_lint_evidence_tags,
    r08_strict_json_and_banner_reconcile,
)


class TestThreadCPreflightGateV21(unittest.TestCase):
    def test_01_r01_catches_recursive_url_nfkc_invisible_and_tailscale_leaks(self):
        evasive_home = "%252Fho" + "me%252Fub" + "\u200b" + "untu/secret"
        self.assertIn("HOME_PATH_LEAK", r01_scan_leaks(evasive_home))
        evasive_ip = "\uff11\uff10\uff10.100.42.9"
        self.assertTrue(any(h.startswith("TAILSCALE_IP_LEAK") for h in r01_scan_leaks(evasive_ip)))
        self.assertIn("SK_KEY_LEAK", r01_scan_leaks("key=" + "sk" + "-live123456"))
        self.assertIn("BEARER_TOKEN_LEAK", r01_scan_leaks("Auth: Bea" + "rer abcdef123456"))
        self.assertEqual(r01_scan_leaks("Clean scrubbed report at 127.0.0.1"), [])

    def test_02_r02_exact_manifest_matches_disk_bytes(self):
        manifest = r02_build_hash_manifest([Path(__file__)])
        self.assertEqual(len(manifest), 1)
        self.assertEqual(manifest[0]["bytes"], Path(__file__).stat().st_size)
        self.assertEqual(len(manifest[0]["sha256"]), 64)

    def test_03_r03_markdown_roundtrip_extracts_and_runs_unittest(self):
        fence_open = "``" + "`python\n"
        fence_close = "``" + "`\n"
        sample_md = (
            fence_open + "def add(a, b):\n    return a + b\n" + fence_close
            + fence_open + "import unittest\nfrom lab_module import add\n"
            + "class T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n"
            + fence_close
        )
        res = r03_verify_markdown_roundtrip(sample_md, run_tests=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ran"], 1)

    def test_04_r04_calendar_exact_utc_rejects_feb30_and_offsets(self):
        self.assertTrue(r04_validate_strict_utc_iso("2026-12-30T01:15:00Z")[0])
        bad_feb30 = "2026-02-" + "30T12:00:00Z"
        self.assertFalse(r04_validate_strict_utc_iso(bad_feb30)[0])
        self.assertFalse(r04_validate_strict_utc_iso("2026-12-30T01:15:00-05:00")[0])

    def test_05_r05_cycle16_governance_fences(self):
        bad = {
            "executor": "verity",
            "grader": "verity",
            "appeal_triggered": True,
            "appeal_target": "self_lane",
            "contains_unratified_price_claim": True,
            "owner_ratified": True,
        }
        errs = r05_lint_governance_fence(bad)
        self.assertEqual(len(errs), 3)
        good = {
            "executor": "thread_c",
            "grader": "verity",
            "appeal_triggered": True,
            "appeal_target": "SUPER_THREAD_FISH_JURY",
            "contains_unratified_price_claim": True,
            "owner_ratified": False,
        }
        self.assertEqual(r05_lint_governance_fence(good), [])

    def test_06_r06_dropbox_storage_doctrine_blocks_multidot_nfkc_and_over5mb(self):
        self.assertFalse(r06_check_dropbox_storage_doctrine("clip.mp4.txt", 1024)[0])
        self.assertFalse(r06_check_dropbox_storage_doctrine("video.\uff4d\uff50\uff14", 1024)[0])
        self.assertFalse(r06_check_dropbox_storage_doctrine("report.md", 5 * 1024 * 1024 + 1)[0])
        self.assertTrue(r06_check_dropbox_storage_doctrine("BRIEF_20261230.md", 24000)[0])

    def test_07_r07_evidence_tag_linter_counts_tags(self):
        counts = r07_lint_evidence_tags("EXTERNALLY-VERIFIED + RUNTIME-VERIFIED + UNKNOWN")
        self.assertEqual(counts["_TOTAL_TAGS"], 3)
        self.assertEqual(counts["EXTERNALLY-VERIFIED"], 1)

    def test_08_r08_strict_json_blocks_nan_and_catches_banner_drift(self):
        ok_bad_nan, errs_nan = r08_strict_json_and_banner_reconcile({"x": float("nan")}, 7, 7)
        self.assertFalse(ok_bad_nan)
        self.assertIn("NON_FINITE_OR_INVALID_JSON_BLOCKED", errs_nan)
        ok_drift, errs_drift = r08_strict_json_and_banner_reconcile({"x": 1.0}, 7, 6)
        self.assertFalse(ok_drift)
        self.assertIn("BANNER_COUNT_DRIFT:claimed_7_actual_6", errs_drift)
        self.assertTrue(r08_strict_json_and_banner_reconcile({"x": 1.0}, 8, 8)[0])

    def test_09_g1_defeats_6x_url_encoded_leak_and_deep_residual_flag(self):
        payload = "/" + "ho" + "me/" + "ub" + "untu/secret"
        six_x = payload
        for _ in range(6):
            six_x = quote(six_x, safe="")
        self.assertIn("HOME_PATH_LEAK", r01_scan_leaks(six_x))

        twenty_x = payload
        for _ in range(20):
            twenty_x = quote(twenty_x, safe="")
        self.assertIn("RESIDUAL_URL_OBFUSCATION", r01_scan_leaks(twenty_x))

    def test_10_g2_blocks_combining_mark_media_extension_smuggling(self):
        ok, reason = r06_check_dropbox_storage_doctrine("clip.m\u0301p4", 1024)
        self.assertFalse(ok)
        self.assertEqual(reason, "BLOCKED_MEDIA_EXTENSION:.mp4")

    def test_11_g3_blocks_zwc_and_untriggered_non_canonical_appeal_target(self):
        bad1 = {
            "executor": "thread_c",
            "grader": "thread_d",
            "appeal_triggered": False,
            "appeal_target": "ESCALATE\u200b_VERITY",
        }
        self.assertIn("FORBIDDEN_NON_CANONICAL_APPEAL_TARGET", r05_lint_governance_fence(bad1))
        bad2 = {"executor": "ve\u200brity", "grader": "VERITY"}
        self.assertIn("VERITY_SELF_GRADING_FORBIDDEN", r05_lint_governance_fence(bad2))

    def test_12_g6_catches_lowercase_multispace_and_base64_bearer_tokens(self):
        tok_prefix = "bea" + "rer"
        self.assertIn("BEARER_TOKEN_LEAK", r01_scan_leaks(f"{tok_prefix}  ab+cd/ef=="))
        self.assertIn("BEARER_TOKEN_LEAK", r01_scan_leaks(f"Auth: {tok_prefix.upper()}\tAbCd+EfG/Hi=="))

    def test_13_g7q_stateful_fence_parser_handles_nested_backticks_and_tilde_fences(self):
        bt3 = "`" * 3
        bt4 = "`" * 4
        tl3 = "~" * 3
        md = (
            f"{bt4}python\n"
            f"def doc_with_ticks():\n"
            f'    \"\"\"Line inside docstring:\n{bt3}\n\"\"\"\n'
            f"    return 42\n"
            f"{bt4}\n\n"
            f"{tl3}python\n"
            f"import unittest\nfrom lab_module import doc_with_ticks\n"
            f"class T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(doc_with_ticks(), 42)\n"
            f"{tl3}\n"
        )
        blocks = extract_fenced_python_blocks(md)
        self.assertEqual(len(blocks), 2)
        self.assertIn("return 42", blocks[0])
        res = r03_verify_markdown_roundtrip(md, run_tests=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ran"], 1)


if __name__ == "__main__":
    unittest.main()
