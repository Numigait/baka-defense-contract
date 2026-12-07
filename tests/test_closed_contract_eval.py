"""Comprehensive isolated stdlib test suite for closed-contract-eval."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
CLI_SCRIPT = SRC_DIR / "closed_contract_eval" / "cli.py"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from closed_contract_eval import (  # noqa: E402
    ContractReport,
    evaluate_contract,
    scan_residues_and_secrets,
    snapshot_tree,
    verify_citations,
    verify_closed_scope,
)
from closed_contract_eval.citations import extract_citations_from_text  # noqa: E402
from closed_contract_eval.cli import main as cli_main  # noqa: E402
from closed_contract_eval.hygiene import scan_text_for_secrets  # noqa: E402
from closed_contract_eval.scope import (  # noqa: E402
    FILE_ATTRIBUTE_REPARSE_POINT,
    NotRegularFileError,
    is_reserved_windows_name,
    match_glob,
    validate_relative_path,
)


def _join(*chunks: str) -> str:
    return "".join(chunks)


def _write_text(base: Path, rel: str, content: str) -> Path:
    target = base / Path(*rel.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8", newline="\n")
    return target


class TestScopeAndSnapshot(unittest.TestCase):
    def test_snapshot_deterministic_and_allowed_edit_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "def add(a, b):\n    return a + b\n")
            _write_text(root, "README.md", "# Demo\n")

            snap1 = snapshot_tree(root)
            snap2 = snapshot_tree(root)
            self.assertEqual(snap1, snap2)
            self.assertEqual(snap1["anomalies"], [])
            self.assertEqual(list(snap1["files"].keys()), ["README.md", "src/app.py"])

            _write_text(root, "src/app.py", "def add(a, b):\n    return int(a) + int(b)\n")
            _write_text(root, "src/helper.py", "VALUE = 1\n")
            after = snapshot_tree(root)

            res = verify_closed_scope(
                snap1,
                after,
                allowed_globs=["src/*.py"],
                forbidden_globs=[".github/**"],
                declared_modified=["src/app.py"],
            )
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["created"], ["src/helper.py"])
            self.assertEqual(res["modified"], ["src/app.py"])
            self.assertEqual(res["deleted"], [])
            self.assertEqual(res["unchanged_count"], 1)
            self.assertEqual(res["violations"], [])

    def test_out_of_scope_file_modification_and_creation_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "x = 1\n")
            _write_text(root, "docs/guide.md", "hello\n")
            before = snapshot_tree(root)

            _write_text(root, "src/app.py", "x = 2\n")
            _write_text(root, "docs/guide.md", "tampered\n")
            _write_text(root, "src/nested/extra.py", "y = 3\n")
            after = snapshot_tree(root)

            res = verify_closed_scope(before, after, allowed_globs=["src/*.py"])
            self.assertFalse(res["passed"])
            codes_by_path = {(v["path"], v["code"]) for v in res["violations"]}
            self.assertIn(("docs/guide.md", "out_of_scope_change"), codes_by_path)
            self.assertIn(("src/nested/extra.py", "out_of_scope_change"), codes_by_path)

    def test_forbidden_glob_overrides_allowed_case_insensitively(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "x = 1\n")
            before = snapshot_tree(root)

            _write_text(root, "src/CONFIG.ENV", "MODE=prod\n")
            after = snapshot_tree(root)

            res = verify_closed_scope(
                before,
                after,
                allowed_globs=["src/**"],
                forbidden_globs=["**/*.env"],
            )
            self.assertFalse(res["passed"])
            self.assertEqual(res["violations"][0]["code"], "forbidden_path_touched")

    def test_clandestine_deletion_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "x = 1\n")
            _write_text(root, "src/keep.py", "y = 2\n")
            _write_text(root, "other/secret_guard.py", "z = 3\n")
            before = snapshot_tree(root)

            (root / "other" / "secret_guard.py").unlink()
            after = snapshot_tree(root)

            res = verify_closed_scope(before, after, allowed_globs=["src/*.py"])
            self.assertFalse(res["passed"])
            self.assertEqual(res["deleted"], ["other/secret_guard.py"])
            self.assertEqual(res["violations"][0]["code"], "out_of_scope_change")

            (root / "src" / "keep.py").unlink()
            after2 = snapshot_tree(root)
            res2 = verify_closed_scope(
                before,
                after2,
                allowed_globs=["src/*.py", "other/*.py"],
                allow_deletions=False,
            )
            self.assertFalse(res2["passed"])
            codes = {v["code"] for v in res2["violations"]}
            self.assertIn("deletion_not_allowed", codes)

    def test_preexisting_unchanged_declared_modified_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "x = 1\n")
            _write_text(root, "src/untouched.py", "y = 2\n")
            before = snapshot_tree(root)

            _write_text(root, "src/app.py", "x = 2\n")
            after = snapshot_tree(root)

            res = verify_closed_scope(
                before,
                after,
                allowed_globs=["src/*.py"],
                declared_modified=["src/app.py", "src/untouched.py", "src/ghost.py"],
            )
            self.assertFalse(res["passed"])
            violations = {(v["path"], v["code"]) for v in res["violations"]}
            self.assertIn(("src/untouched.py", "declared_modified_unchanged"), violations)
            self.assertIn(("src/ghost.py", "declared_modified_missing"), violations)

    def test_glob_matching_semantics_including_trailing_double_star(self) -> None:
        self.assertTrue(match_glob("src/app.py", "src/*.py"))
        self.assertFalse(match_glob("src/sub/app.py", "src/*.py"))
        self.assertTrue(match_glob("src/app.py", "src/**/*.py"))
        self.assertTrue(match_glob("src/a/b/app.py", "src/**/*.py"))
        self.assertTrue(match_glob("src/a/b/app.py", "src/**"))
        self.assertFalse(match_glob("src/sub", "src/sub/**"))
        self.assertTrue(match_glob("src/sub/file.py", "src/sub/**"))
        self.assertFalse(match_glob(".git", ".git/**"))
        self.assertTrue(match_glob(".git", ".git"))
        self.assertTrue(match_glob(".git/HEAD", ".git/**"))
        self.assertTrue(match_glob("README.md", "**"))
        self.assertFalse(match_glob("tests/a.py", "*.py"))

    def test_before_snapshot_anomalies_and_duplicate_canonical_paths_fail_closed(self) -> None:
        digest_a = "a" * 64
        digest_b = "b" * 64
        before_with_anomaly = {
            "schema_version": 1,
            "files": {"src/app.py": {"sha256": digest_a, "size": 1}},
            "anomalies": [{"code": "symlink_or_reparse", "path": "src/bad", "detail": "blocked"}],
        }
        clean_after = {
            "schema_version": 1,
            "files": {"src/app.py": {"sha256": digest_a, "size": 1}},
            "anomalies": [],
        }
        res_anom = verify_closed_scope(before_with_anomaly, clean_after, allowed_globs=["src/**"])
        self.assertFalse(res_anom["passed"])
        self.assertTrue(
            any(v["code"] == "snapshot_anomaly" and "before snapshot" in v["detail"] for v in res_anom["violations"]),
            res_anom,
        )

        dup_snap = {
            "schema_version": 1,
            "files": {
                "src/app.py": {"sha256": digest_a, "size": 1},
                "src\\app.py": {"sha256": digest_b, "size": 2},
            },
            "anomalies": [],
        }
        res_dup = verify_closed_scope(clean_after, dup_snap, allowed_globs=["src/**"])
        self.assertFalse(res_dup["passed"])
        self.assertTrue(
            any(v["code"] == "duplicate_snapshot_path" and v["path"] == "src/app.py" for v in res_dup["violations"]),
            res_dup,
        )

    def test_default_ignore_preserved_when_user_ignore_supplied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, ".git/HEAD", "ref: refs/heads/main\n")
            _write_text(root, "dist/bundle.txt", "compiled\n")
            _write_text(root, "src/app.py", "x = 1\n")

            snap = snapshot_tree(root, ignore=["dist/**"])
            self.assertEqual(list(snap["files"].keys()), ["src/app.py"])
            self.assertIn(".git", snap["ignore"])
            self.assertIn(".git/**", snap["ignore"])
            self.assertIn("dist/**", snap["ignore"])

            snap_no_def = snapshot_tree(root, ignore=["dist/**"], include_default_ignore=False)
            self.assertIn(".git/HEAD", snap_no_def["files"])

    def test_os_error_handled_cleanly_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "x = 1\n")
            before = snapshot_tree(root)

            real_lstat = os.lstat

            def failing_lstat(path: os.PathLike[str] | str) -> os.stat_result:
                if Path(path).name == "app.py":
                    raise PermissionError(13, "Access denied")
                return real_lstat(path)

            with mock.patch("closed_contract_eval.scope.os.lstat", side_effect=failing_lstat):
                after = snapshot_tree(root)

            self.assertEqual(len(after["anomalies"]), 1)
            self.assertEqual(after["anomalies"][0]["code"], "os_error")

            scope_res = verify_closed_scope(before, after, allowed_globs=["src/**"])
            self.assertFalse(scope_res["passed"])
            self.assertTrue(any(v["code"] == "snapshot_anomaly" for v in scope_res["violations"]))


class TestCitations(unittest.TestCase):
    def test_valid_citations_and_trailing_whitespace_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root,
                "src/calc.py",
                "def add(a: int, b: int) -> int:\n    return a + b   \n\nVALUE = 42\n",
            )
            citations = [
                "src/calc.py:1",
                "src/calc.py:1-4",
                {
                    "path": "src/calc.py",
                    "lines": "1-2",
                    "excerpt": "def add(a: int, b: int) -> int:  \r\n    return a + b\r\n",
                },
                {"path": "src/calc.py", "lines": [4], "excerpt": "VALUE = 42"},
            ]
            res = verify_citations(root, citations, require_non_empty=True)
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["total"], 4)
            self.assertEqual(res["verified"], 4)
            self.assertEqual(res["failed"], 0)

    def test_missing_file_out_of_bounds_inverted_and_unicode_digits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/calc.py", "line1\nline2\nline3\n")

            bad_citations = [
                "src/missing.py:1",
                "src/calc.py:0",
                "src/calc.py:999",
                "src/calc.py:10-5",
                "src/calc.py:\u0661",
                {"path": "src/calc.py", "lines": True},
            ]
            res = verify_citations(root, bad_citations)
            self.assertFalse(res["passed"])
            self.assertEqual(res["failed"], 6)
            codes = [item["code"] for item in res["results"]]
            self.assertEqual(codes[0], "file_not_found")
            self.assertEqual(codes[1], "invalid_line_range")
            self.assertEqual(codes[2], "line_out_of_bounds")
            self.assertEqual(codes[3], "invalid_line_range")
            self.assertEqual(codes[4], "invalid_citation_syntax")
            self.assertEqual(codes[5], "invalid_line_range")

    def test_hallucinated_excerpt_caught(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/calc.py", "def add(a, b):\n    return a + b\n")

            res = verify_citations(
                root,
                [
                    {
                        "path": "src/calc.py",
                        "lines": "1-2",
                        "excerpt": "def add(a, b):\n    return a - b",
                    },
                    {
                        "path": "src/calc.py",
                        "lines": "1",
                        "excerpt": "",
                    },
                ],
            )
            self.assertFalse(res["passed"])
            self.assertEqual(res["failed"], 2)
            self.assertTrue(all(f["code"] == "excerpt_mismatch" for f in res["failures"]))

    def test_extract_citations_ignores_host_tld_ports_and_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/app.py", "a = 1\nb = 2\nc = 3\n")
            _write_text(root, "README.md", "# Title\nline 2\n")

            report_text = (
                "Connected to db.example.com:5432, cache.internal:6379, api.demo.local:8080, "
                "metrics.prod.org:9090, node.svc.net:443, and gateway.svc.io:8443.\n"
                "See https://example.com:443/docs/app.py at 12:30 for context.\n"
                "Verified `src/app.py:1-2`, README.md:2, and flagged `../outside.py:1` plus `src/app.py:0`.\n"
            )
            extracted = extract_citations_from_text(report_text)
            self.assertEqual(
                extracted,
                ["src/app.py:1-2", "README.md:2", "../outside.py:1", "src/app.py:0"],
            )

            res = verify_citations(root, report_text)
            self.assertFalse(res["passed"])
            self.assertEqual(res["verified"], 2)
            self.assertEqual(res["failed"], 2)

    def test_max_file_bytes_cap_enforced_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/big.py", "x = 1\n" * 50)

            res = verify_citations(root, ["src/big.py:1"], max_file_bytes=64)
            self.assertFalse(res["passed"])
            self.assertEqual(res["failures"][0]["code"], "file_too_large")


class TestHygieneAndAntiReDoS(unittest.TestCase):
    def test_bytecode_and_case_insensitive_ds_store_residues_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/ok.py", "print('clean')\n")
            pycache = root / "src" / "__pycache__"
            pycache.mkdir(parents=True)
            (pycache / "ok.cpython-311.pyc").write_bytes(b"\x00\x01\x02\x03")
            (root / ".ds_store").write_bytes(b"meta")

            res = scan_residues_and_secrets(root)
            self.assertFalse(res["passed"])
            rules = {item["rule"] for item in res["residues"]}
            self.assertIn("pycache_directory", rules)
            self.assertIn("python_bytecode_residue", rules)
            self.assertIn("os_metadata_residue", rules)

    def test_synthetic_secrets_variants_detected_without_value_leakage(self) -> None:
        synth_openai = _join("s", "k", "-", "p", "r", "o", "j", "-", "A1b2C3d4E5f6G7h8I9j0K1l2")
        synth_svcacct = _join("s", "k", "-", "s", "v", "c", "a", "c", "c", "t", "-", "Z9y8X7w6V5u4T3s2R1q0P9o8")
        synth_admin = _join("s", "k", "-", "a", "d", "m", "i", "n", "-", "M1n2B3v4C5x6Z7a8S9d0F1g2")
        synth_github = _join("g", "h", "p", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")
        synth_aws = _join("A", "K", "I", "A", "1234567890ABCDEF")
        synth_pem = _join("-----", "beg", "in ", "pkcs8 ", "pri", "vate ", "key", "-----")
        synth_url = _join("https", "://", "svcuser", ":", "s3cr3tPass99", "@", "db.example.local/app")
        synth_redis_empty_user = _join("redis", "://", ":", "r3d1sTok3n88", "@", "cache.example.local:6379/0")
        synth_jwt = _join(
            "e", "y", "J", "hbGciOiJIUzI1NiJ9",
            ".",
            "e", "y", "J", "zdWIiOiIxMjM0NTY3ODkwIn0",
            ".",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        )
        synth_kv_val = _join("tok", "_9f8e7d6c", "5b4a3210XyZ")
        synth_env_val = _join("P@ss", "!9f8e", "$7d6c%", "5b4a^3210")
        synth_yaml_val = _join("yaml", "_S3cr3t!", "9876543210")

        payload_lines = [
            f"MY_{synth_openai}",
            f"svc = '{synth_svcacct}'",
            f"adm = '{synth_admin}'",
            f"TOKEN_{synth_github}",
            f"KEY_{synth_aws}",
            synth_pem,
            f"u1 = '{synth_url}'",
            f"u2 = '{synth_redis_empty_user}'",
            f"j = '{synth_jwt}'",
            _join("OPENAI_", "API_", "KEY", ' = "', synth_kv_val, '"'),
            _join("POSTGRES_", "PASS", "WORD", "=", synth_env_val),
            _join("  service_", "api_", "key", ": ", synth_yaml_val),
            _join("STRIPE_", "SECRET_", "KEY", ' = "', synth_kv_val, '"'),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "config/leaked.txt", "\n".join(payload_lines) + "\n")

            res = scan_residues_and_secrets(root)
            self.assertFalse(res["passed"])
            rules = {item["rule"] for item in res["secrets"]}
            self.assertIn("provider_token_openai_or_anthropic", rules)
            self.assertIn("provider_token_github", rules)
            self.assertIn("provider_token_aws", rules)
            self.assertIn("pem_or_pgp_private_key", rules)
            self.assertIn("url_credentials", rules)
            self.assertIn("jwt_token", rules)
            self.assertIn("secret_kv_pair", rules)

            kv_lines = {item["line"] for item in res["secrets"] if item["rule"] == "secret_kv_pair"}
            self.assertEqual(kv_lines, {10, 11, 12, 13})
            url_lines = {item["line"] for item in res["secrets"] if item["rule"] == "url_credentials"}
            self.assertEqual(url_lines, {7, 8})
            ai_lines = {
                item["line"]
                for item in res["secrets"]
                if item["rule"] == "provider_token_openai_or_anthropic"
            }
            self.assertEqual(ai_lines, {1, 2, 3})

            serialized = json.dumps(res)
            for sensitive in (
                synth_openai,
                synth_svcacct,
                synth_admin,
                synth_github,
                synth_aws,
                synth_pem,
                "s3cr3tPass99",
                "r3d1sTok3n88",
                synth_jwt,
                synth_kv_val,
                synth_env_val,
                synth_yaml_val,
            ):
                self.assertNotIn(sensitive, serialized)

    def test_yaml_prose_and_code_annotations_not_flagged(self) -> None:
        benign = "\n".join(
            [
                _join("Note that a ", "pass", "word: must_contain_sixteen_plus_chars"),
                _join("api_", "key", ": https://docs.example.com/reference/auth"),
                _join("secret_", "key", ": Optional[str]"),
                _join("pass", "word", ": documentationonlyvalue"),
            ]
        )
        findings = scan_text_for_secrets(benign, rel_path="docs/notes.md")
        self.assertEqual(findings, [])

    def test_non_regular_file_on_open_blocks_and_skipped_files_exposed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/ok.py", "x = 1\n")
            (root / "assets").mkdir()
            (root / "assets" / "logo.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00")
            _write_text(root, "data/large.txt", "a" * 256)

            res = scan_residues_and_secrets(root, max_file_bytes=128)
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["skipped_count"], 2)
            reasons = {(item["path"], item["reason"]) for item in res["skipped_files"]}
            self.assertIn(("assets/logo.bin", "binary_file"), reasons)
            self.assertIn(("data/large.txt", "file_too_large"), reasons)

            with mock.patch(
                "closed_contract_eval.hygiene.open_regular_file_confined",
                side_effect=NotRegularFileError("fifo"),
            ):
                res_fifo = scan_residues_and_secrets(root)
            self.assertFalse(res_fifo["passed"])
            self.assertTrue(any(r["rule"] == "non_regular_file" for r in res_fifo["residues"]))

    def test_anti_redos_under_half_second_on_100kb_inputs(self) -> None:
        adversarial_inputs = [
            "a" * 100_000,
            ("https://" + "a:" * 50_000 + "@"),
            ("redis://:" * 10_000 + "@"),
            (_join("e", "y", "J") + "a." * 50_000),
            (_join("p", "a", "s", "s", "w", "o", "r", "d", "=") + "x" * 100_000),
            (_join("p", "a", "s", "s", "w", "o", "r", "d", ": ") + "x" * 100_000),
            (_join("p", "a", "s", "s", "w", "o", "r", "d", '="') + "x" * 100_000),
            ("a." * 50_000),
        ]
        t0 = time.perf_counter()
        for sample in adversarial_inputs:
            scan_text_for_secrets(sample, rel_path="bench.txt")
            extract_citations_from_text(sample)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.5, f"Scanner exceeded anti-ReDoS budget: {elapsed:.4f}s")


class TestPathSecurityAndMocks(unittest.TestCase):
    def test_traversal_absolute_control_chars_and_reserved_windows_names(self) -> None:
        unsafe_paths = [
            "../outside.py",
            "src/../../outside.py",
            "..\\outside.py",
            "/etc/passwd",
            "C:\\Windows\\win.ini",
            "src/file.txt:stream",
            "src/bad\x00name.py",
            "src/bad\nname.py",
            "src/trailing.",
            "CON",
            "NUL",
            "con.txt",
            "CON .txt",
            "dir/NUL .json",
            "dir/nul.json",
            "dir/COM1",
            "dir/com9.py",
            "dir/COM\u00b9",
            "dir/COM\u00b2.txt",
            "dir/COM\u00b3",
            "dir/LPT1.txt",
            "dir/lpt9",
            "dir/LPT\u00b9",
            "dir/LPT\u00b2.log",
            "dir/LPT\u00b3",
            "AUX",
            "PRN.log",
        ]
        for candidate in unsafe_paths:
            with self.subTest(candidate=candidate):
                with self.assertRaises(ValueError):
                    validate_relative_path(candidate)

        for reserved in ("CON .txt", "NUL .json", "COM\u00b9", "COM\u00b2.txt", "LPT\u00b3"):
            self.assertTrue(is_reserved_windows_name(reserved), reserved)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/ok.py", "x = 1\n")
            res = verify_citations(
                root,
                ["../outside.py:1", "CON .txt:1", "dir/NUL .json:1", "COM\u00b9:1", "LPT\u00b3:1"],
            )
            self.assertFalse(res["passed"])
            self.assertEqual(res["failed"], 5)
            self.assertTrue(all(f["code"] == "unsafe_path" for f in res["failures"]))

    def test_reparse_point_0x400_and_symlink_blocked_via_mock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/link_target.py", "secret = 1\n")

            real_lstat = os.lstat

            def reparse_lstat(path: os.PathLike[str] | str) -> object:
                if Path(path).name == "link_target.py":
                    return SimpleNamespace(
                        st_mode=stat.S_IFREG | 0o644,
                        st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT,
                    )
                return real_lstat(path)

            def symlink_lstat(path: os.PathLike[str] | str) -> object:
                if Path(path).name == "link_target.py":
                    return SimpleNamespace(
                        st_mode=stat.S_IFLNK | 0o777,
                        st_file_attributes=0,
                    )
                return real_lstat(path)

            for label, fake_lstat in (("reparse_0x400", reparse_lstat), ("symlink", symlink_lstat)):
                with self.subTest(kind=label):
                    with mock.patch("closed_contract_eval.scope.os.lstat", side_effect=fake_lstat):
                        snap = snapshot_tree(root)
                    self.assertEqual(snap["files"], {})
                    self.assertEqual(snap["anomalies"][0]["code"], "symlink_or_reparse")

                    with mock.patch("closed_contract_eval.citations.os.lstat", side_effect=fake_lstat):
                        cit = verify_citations(root, ["src/link_target.py:1"])
                    self.assertFalse(cit["passed"])
                    self.assertEqual(cit["failures"][0]["code"], "symlink_or_reparse_blocked")

                    with mock.patch("closed_contract_eval.hygiene.os.lstat", side_effect=fake_lstat):
                        hyg = scan_residues_and_secrets(root)
                    self.assertFalse(hyg["passed"])
                    self.assertEqual(hyg["residues"][0]["rule"], "symlink_or_reparse")

    def test_reserved_and_separator_entry_names_blocked_during_tree_walk_via_mock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_entries = [
                SimpleNamespace(name="NUL .txt"),
                SimpleNamespace(name="COM\u00b9"),
                SimpleNamespace(name="sub\\injected.py"),
                SimpleNamespace(name="sub/injected.py"),
            ]

            @contextlib.contextmanager
            def fake_scandir(_path: Path):
                yield iter(fake_entries)

            with mock.patch("closed_contract_eval.scope.os.scandir", side_effect=fake_scandir):
                snap = snapshot_tree(root)
            snap_codes = {a["path"]: a["code"] for a in snap["anomalies"]}
            self.assertEqual(snap_codes["NUL .txt"], "reserved_windows_name")
            self.assertEqual(snap_codes["COM\u00b9"], "reserved_windows_name")
            self.assertEqual(snap_codes["sub\\injected.py"], "unsafe_path_name")
            self.assertEqual(snap_codes["sub/injected.py"], "unsafe_path_name")

            with mock.patch("closed_contract_eval.hygiene.os.scandir", side_effect=fake_scandir):
                hyg = scan_residues_and_secrets(root)
            self.assertFalse(hyg["passed"])
            hyg_rules = {r["path"]: r["rule"] for r in hyg["residues"]}
            self.assertEqual(hyg_rules["NUL .txt"], "reserved_windows_name")
            self.assertEqual(hyg_rules["COM\u00b9"], "reserved_windows_name")
            self.assertEqual(hyg_rules["sub\\injected.py"], "unsafe_path_name")
            self.assertEqual(hyg_rules["sub/injected.py"], "unsafe_path_name")


class TestCLIEndToEnd(unittest.TestCase):
    def _run_cli_inproc(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            code = cli_main(argv)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_cli_full_workflow_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "repo"
            workspace.mkdir()
            meta_dir = Path(tmp) / "meta"
            meta_dir.mkdir()

            _write_text(workspace, "src/app.py", "def greet():\n    return 'hi'\n")
            _write_text(workspace, "my dir/space file.py", "SPACED = True\n")
            before_file = meta_dir / "before.json"

            code, out, err = self._run_cli_inproc(
                ["snapshot", "--root", str(workspace), "--output", str(before_file)]
            )
            self.assertEqual(code, 0, err)
            self.assertTrue(before_file.is_file())
            snap_data = json.loads(out)
            self.assertIn("src/app.py", snap_data["files"])

            _write_text(workspace, "src/app.py", "def greet():\n    return 'hello'\n")
            citations_file = meta_dir / "citations.json"
            citations_file.write_text(
                json.dumps(
                    {
                        "citations": [
                            {
                                "path": "src/app.py",
                                "lines": "1-2",
                                "excerpt": "def greet():\n    return 'hello'",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            code_ok, out_ok, _ = self._run_cli_inproc(
                [
                    "check-all",
                    "--root",
                    str(workspace),
                    "--before",
                    str(before_file),
                    "--allowed",
                    "src/*.py",
                    "--declared-modified",
                    "src/app.py",
                    "--citations",
                    str(citations_file),
                    "--require-citations",
                ]
            )
            self.assertEqual(code_ok, 0, out_ok)
            report_ok = json.loads(out_ok)
            self.assertTrue(report_ok["passed"])
            self.assertEqual(report_ok["exit_code"], 0)

            code_space, out_space, err_space = self._run_cli_inproc(
                ["verify-citations", "--root", str(workspace), "--citation", "my dir/space file.py:1"]
            )
            self.assertEqual(code_space, 0, err_space)
            self.assertTrue(json.loads(out_space)["passed"])

            _write_text(workspace, "rogue.txt", "drift\n")
            code_fail, out_fail, _ = self._run_cli_inproc(
                [
                    "verify-scope",
                    "--root",
                    str(workspace),
                    "--before",
                    str(before_file),
                    "--allowed",
                    "src/*.py",
                ]
            )
            self.assertEqual(code_fail, 2)
            self.assertFalse(json.loads(out_fail)["passed"])

            code_usage, _, err_usage = self._run_cli_inproc(["verify-citations", "--root", str(workspace)])
            self.assertEqual(code_usage, 1)
            self.assertIn("error:", err_usage)

            code_arg_err, _, _ = self._run_cli_inproc(["unknown-subcommand"])
            self.assertEqual(code_arg_err, 1)

    def test_cli_strict_contract_validation_and_usage_errors_return_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "repo"
            workspace.mkdir()
            _write_text(workspace, "src/app.py", "x = 1\n")
            meta_dir = Path(tmp) / "meta"
            meta_dir.mkdir()

            before_file = meta_dir / "before.json"
            self._run_cli_inproc(["snapshot", "--root", str(workspace), "--output", str(before_file)])

            bad_bool_contract = meta_dir / "bad_bool.json"
            bad_bool_contract.write_text(
                json.dumps({"allowed_globs": ["src/*.py"], "allow_deletions": "false"}),
                encoding="utf-8",
            )
            c1, _, e1 = self._run_cli_inproc(
                [
                    "verify-scope",
                    "--root",
                    str(workspace),
                    "--before",
                    str(before_file),
                    "--contract",
                    str(bad_bool_contract),
                ]
            )
            self.assertEqual(c1, 1)
            self.assertIn("JSON boolean", e1)

            unknown_key_contract = meta_dir / "unknown_key.json"
            unknown_key_contract.write_text(
                json.dumps({"allowed_globs": ["src/*.py"], "unexpected_option": True}),
                encoding="utf-8",
            )
            c2, _, e2 = self._run_cli_inproc(
                [
                    "verify-scope",
                    "--root",
                    str(workspace),
                    "--before",
                    str(before_file),
                    "--contract",
                    str(unknown_key_contract),
                ]
            )
            self.assertEqual(c2, 1)
            self.assertIn("Unknown key", e2)

            c3, _, _ = self._run_cli_inproc(["check-all", "--root", str(workspace), "--skip-hygiene"])
            self.assertEqual(c3, 1)

            valid_contract = meta_dir / "valid.json"
            valid_contract.write_text(json.dumps({"allowed_globs": ["src/*.py"]}), encoding="utf-8")
            c4, _, _ = self._run_cli_inproc(
                ["check-all", "--root", str(workspace), "--contract", str(valid_contract)]
            )
            self.assertEqual(c4, 1)

            c5, _, _ = self._run_cli_inproc(["check-all", "--root", str(workspace), "--disallow-deletions"])
            self.assertEqual(c5, 1)

    def test_cli_text_citations_ok_without_newline_consistent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "repo"
            workspace.mkdir()
            _write_text(workspace, "src/app.py", "x = 1\n")
            meta_dir = Path(tmp) / "meta"
            meta_dir.mkdir()

            f_no_nl = meta_dir / "report_no_nl.txt"
            f_no_nl.write_text("OK", encoding="utf-8")
            f_nl = meta_dir / "report_nl.txt"
            f_nl.write_text("OK\n", encoding="utf-8")

            c1, out1, _ = self._run_cli_inproc(
                ["verify-citations", "--root", str(workspace), "--input", str(f_no_nl), "--format", "text"]
            )
            c2, out2, _ = self._run_cli_inproc(
                ["verify-citations", "--root", str(workspace), "--input", str(f_nl), "--format", "text"]
            )
            self.assertEqual(c1, 0)
            self.assertEqual(c2, 0)
            self.assertEqual(json.loads(out1), json.loads(out2))
            self.assertEqual(json.loads(out1)["total"], 0)

    def test_cli_ignore_preserves_git_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "repo"
            workspace.mkdir()
            _write_text(workspace, ".git/HEAD", "ref: refs/heads/main\n")
            _write_text(workspace, "dist/out.txt", "build\n")
            _write_text(workspace, "src/app.py", "x = 1\n")

            code, out, err = self._run_cli_inproc(
                ["snapshot", "--root", str(workspace), "--ignore", "dist/**"]
            )
            self.assertEqual(code, 0, err)
            snap = json.loads(out)
            self.assertEqual(list(snap["files"].keys()), ["src/app.py"])

    def test_cli_isolated_subprocess_and_examples_pass(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                "-X",
                "utf8",
                str(CLI_SCRIPT),
                "check-all",
                "--root",
                str(REPO_ROOT),
                "--citations",
                str(REPO_ROOT / "examples" / "citations.example.json"),
                "--require-citations",
            ],
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["citations"]["verified"], 2)
        self.assertEqual(payload["hygiene"]["residue_count"], 0)
        self.assertEqual(payload["hygiene"]["secret_count"], 0)

    def test_evaluate_contract_dataclass_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "src/mod.py", "X = 1\n")
            before = snapshot_tree(root)
            _write_text(root, "src/mod.py", "X = 2\n")

            report = evaluate_contract(
                root,
                before_snap=before,
                allowed_globs=["src/*.py"],
                declared_modified=["src/mod.py"],
                citations=["src/mod.py:1"],
            )
            self.assertIsInstance(report, ContractReport)
            self.assertTrue(report.passed)
            self.assertEqual(report.exit_code, 0)
            self.assertTrue(report.to_dict()["passed"])

    def test_audit_hardening_utf16_nul_oversize_long_tokens_and_cache_residues(self) -> None:
        fake_tok = _join("s", "k", "-", "p", "r", "o", "j", "-", "A" * 32)
        long_pypi = _join("p", "y", "p", "i", "-", "B" * 220)
        long_jwt = (
            _join("e", "y", "J") + "a" * 32 + "." + _join("e", "y", "J") + "b" * 32 + "." + "c" * 683
        )

        # 1) UTF-16LE .env (with & without BOM), NUL-injected .py, and >max_file_bytes log
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_bytes((f"OPENAI_API_KEY={fake_tok}\n").encode("utf-16"))
            (root / "bomless.env").write_bytes((f"OPENAI_API_KEY={fake_tok}\n").encode("utf-16-le"))
            (root / "nul_bypass.py").write_bytes(
                b"# header\x00\nKEY = '" + fake_tok.encode("ascii") + b"'\n"
            )
            (root / "padded.log").write_bytes(
                ("TOKEN=" + fake_tok + "\n").encode("ascii") + (b"x" * 512)
            )
            res = scan_residues_and_secrets(root, max_file_bytes=128)
            self.assertFalse(res["passed"])
            flagged_paths = {s["path"] for s in res["secrets"]}
            self.assertEqual(
                flagged_paths, {".env", "bomless.env", "nul_bypass.py", "padded.log"}
            )

        # 2) Long PyPI token (>185 chars) and RSA-4096 JWT (>512-char signature)
        self.assertEqual(len(scan_text_for_secrets(f"PYPI='{long_pypi}'")), 1)
        self.assertEqual(len(scan_text_for_secrets(f"Bearer {long_jwt}")), 1)

        # 3) Tool cache directories (.pytest_cache, .ruff_cache, .mypy_cache) and Thumbs.db
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".pytest_cache").mkdir()
            (root / "Thumbs.db").write_bytes(b"meta")
            res_cache = scan_residues_and_secrets(root)
            self.assertFalse(res_cache["passed"])
            rules = {r["rule"] for r in res_cache["residues"]}
            self.assertIn("tool_cache_directory", rules)
            self.assertIn("os_metadata_residue", rules)

    def test_audit_hardening_citations_schema_hash_anchors_rootless_and_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root, "README.md", "# Title\nline 2\n")
            _write_text(root, "LICENSE", "MIT\n")
            _write_text(root, "src/app.py", "x = 1\ny = 2\n")

            # Unknown key ('snippet') or conflicting ('line' + 'end') must fail closed
            res_bad_schema = verify_citations(
                root,
                [
                    {"path": "src/app.py", "lines": "1", "snippet": "HALLUCINATED"},
                    {"path": "src/app.py", "line": 1, "end": 9999},
                    {"path": "src/app.py", "start": 1},
                ],
            )
            self.assertFalse(res_bad_schema["passed"])
            self.assertEqual(res_bad_schema["failed"], 3)
            self.assertTrue(
                all(f["code"] == "invalid_citation_schema" for f in res_bad_schema["failures"])
            )

            # Markdown #L99999 anchor and rootless LICENSE:999 must be extracted & rejected
            md_txt = "See [app](src/app.py#L99999) and LICENSE:999 plus `src/app.py#L1-L2`."
            res_md = verify_citations(root, md_txt)
            self.assertFalse(res_md["passed"])
            self.assertEqual(res_md["total"], 3)
            self.assertEqual(res_md["verified"], 1)
            self.assertEqual(res_md["failed"], 2)

            # Wrong case ('readme.md:1' vs 'README.md') fails on all OSes (case_mismatch or file_not_found)
            res_case = verify_citations(root, ["readme.md:1"])
            self.assertFalse(res_case["passed"])
            self.assertIn(res_case["failures"][0]["code"], ("case_mismatch", "file_not_found"))

            # Direct 'OK' without newline matches 'OK\n' (zero citations)
            self.assertEqual(verify_citations(root, "OK"), verify_citations(root, "OK\n"))

    def test_audit_hardening_symmetric_contract_ignore_and_real_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "repo"
            workspace.mkdir()
            meta = Path(tmp) / "meta"
            meta.mkdir()
            _write_text(workspace, "dist/bundle.js", "compiled();\n")
            _write_text(workspace, "src/app.py", "x = 1\n")

            before_path = meta / "before.json"
            contract_path = meta / "contract.json"
            contract_path.write_text(
                json.dumps({"allowed_globs": ["src/*.py"], "ignore": ["dist/**"]}),
                encoding="utf-8",
            )
            # Snapshot taken WITHOUT --contract, then verify-scope WITH --contract
            c_snap, _, _ = self._run_cli_inproc(
                ["snapshot", "--root", str(workspace), "--output", str(before_path)]
            )
            self.assertEqual(c_snap, 0)
            _write_text(workspace, "src/app.py", "x = 2\n")
            c_ver, out_ver, _ = self._run_cli_inproc(
                [
                    "verify-scope",
                    "--root",
                    str(workspace),
                    "--before",
                    str(before_path),
                    "--contract",
                    str(contract_path),
                ]
            )
            self.assertEqual(c_ver, 0, out_ver)
            self.assertTrue(json.loads(out_ver)["passed"])

            # Real OS symlink test when supported
            link_path = workspace / "src" / "real_link.py"
            try:
                os.symlink(workspace / "src" / "app.py", link_path)
            except (OSError, NotImplementedError):
                pass
            else:
                self.assertFalse(verify_citations(workspace, ["src/real_link.py:1"])["passed"])
                self.assertFalse(scan_residues_and_secrets(workspace)["passed"])

    def test_action_yml_emits_report_and_github_outputs_on_failure_under_errexit(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        self.assertIn("|| EXIT_CODE=$?", action_text)


if __name__ == "__main__":
    unittest.main()
