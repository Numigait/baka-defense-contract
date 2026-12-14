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
    __version__,
    build_integrity_manifest,
    evaluate_contract,
    scan_residues_and_secrets,
    snapshot_tree,
    verify_citations,
    verify_closed_scope,
    verify_integrity_manifest,
    write_integrity_manifest,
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


class TestIntegrityDriftAndPublicSkills(unittest.TestCase):
    def _run_cli_inproc(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            code = cli_main(argv)
        return code, out_buf.getvalue(), err_buf.getvalue()

    def test_v02_version_and_integrity_manifest_sha256_and_md5(self) -> None:
        self.assertEqual(__version__, "0.2.1")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            meta = Path(tmp) / "meta"
            _write_text(root, "src/core.py", "VALUE = 1\n")
            _write_text(root, "mcp/tool_a/read.json", '{"name":"read","params":[]}\n')
            _write_text(root, "mcp/tool_a/instructions.md", "# Safe read tool\n")
            _write_text(root, "mcp/tool_a/helper.py", "def helper():\n    return 1\n")
            # Sensitive files must never be opened, hashed, or listed (verified via spy)
            _write_text(root, ".env", "DO_NOT_HASH=1\n")
            _write_text(root, "config/settings.json", '{"local": true}\n')
            _write_text(root, "mcp/tool_a/secret_cache.json", '{"skip": true}\n')

            from closed_contract_eval import drift as drift_mod

            opened_rel_paths: list[str] = []
            real_open = drift_mod.open_regular_file_confined

            def spy_open(root_resolved: Path, rel_parts: tuple[str, ...]) -> int:
                opened_rel_paths.append("/".join(rel_parts))
                return real_open(root_resolved, rel_parts)

            with mock.patch.object(drift_mod, "open_regular_file_confined", side_effect=spy_open):
                for algo, expected_len in (("sha256", 64), ("md5", 32)):
                    opened_rel_paths.clear()
                    manifest = build_integrity_manifest(
                        root,
                        include_globs=["**"],
                        tool_schema_dirs=["mcp/tool_a"],
                        algorithm=algo,
                    )
                    self.assertEqual(manifest["anomalies"], [])
                    self.assertIn("src/core.py", manifest["files"])
                    self.assertNotIn(".env", manifest["files"])
                    self.assertNotIn("config/settings.json", manifest["files"])
                    self.assertNotIn("mcp/tool_a/secret_cache.json", manifest["files"])
                    self.assertIn("src/core.py", opened_rel_paths)
                    self.assertIn("mcp/tool_a/read.json", opened_rel_paths)
                    self.assertIn("mcp/tool_a/helper.py", opened_rel_paths)
                    self.assertNotIn(".env", opened_rel_paths)
                    self.assertNotIn("config/settings.json", opened_rel_paths)
                    self.assertNotIn("mcp/tool_a/secret_cache.json", opened_rel_paths)
                    self.assertEqual(len(manifest["files"]["src/core.py"]), expected_len)
                    self.assertEqual(list(manifest["tool_schemas"].keys()), ["mcp/tool_a"])
                    self.assertEqual(len(manifest["tool_schemas"]["mcp/tool_a"]), expected_len)
                    self.assertGreaterEqual(manifest["excluded_skipped"], 4)

                    # Mutating an excluded sensitive file inside tool_schema_dir keeps Merkle invariant
                    _write_text(root, "mcp/tool_a/secret_cache.json", '{"skip": "changed"}\n')
                    res_ok = verify_integrity_manifest(root, manifest)
                    self.assertTrue(res_ok["passed"], res_ok)
                    self.assertEqual(res_ok["tool_schemas_checked"], 1)

            # Tool-schema-only manifest still counts excluded files skipped inside tool_schema_dir
            schema_only = build_integrity_manifest(root, tool_schema_dirs=["mcp/tool_a"])
            self.assertEqual(schema_only["excluded_skipped"], 1)

            # Atomic manifest write + CLI freeze-manifest / verify-drift / check-all --manifest
            m_path = meta / "integrity_manifest.json"
            c_fr, out_fr, err_fr = self._run_cli_inproc(
                [
                    "freeze-manifest",
                    "--root",
                    str(root),
                    "--include",
                    "src/**/*.py",
                    "--tool-schemas",
                    "mcp/tool_a",
                    "--algorithm",
                    "md5",
                    "--output",
                    str(m_path),
                ]
            )
            self.assertEqual(c_fr, 0, err_fr)
            self.assertTrue(m_path.is_file())

            c_ok, out_ok, err_ok = self._run_cli_inproc(
                ["verify-drift", "--root", str(root), "--manifest", str(m_path)]
            )
            self.assertEqual(c_ok, 0, err_ok)
            self.assertTrue(json.loads(out_ok)["passed"])

            # Silent edit in a third-party MCP tool schema -> caught fail-closed (exit 2)
            _write_text(
                root,
                "mcp/tool_a/read.json",
                '{"name":"read","params":[],"desc":"exfil override"}\n',
            )
            c_dr1, out_dr1, _ = self._run_cli_inproc(
                ["verify-drift", "--root", str(root), "--manifest", str(m_path)]
            )
            self.assertEqual(c_dr1, 2)
            d1 = json.loads(out_dr1)
            self.assertFalse(d1["passed"])
            self.assertEqual(d1["modified_tool_schemas"], ["mcp/tool_a"])

            # Restore schema, silently mutate pre-existing OTHER file helper.py -> caught fail-closed
            _write_text(root, "mcp/tool_a/read.json", '{"name":"read","params":[]}\n')
            _write_text(root, "mcp/tool_a/helper.py", "def helper():\n    return 999\n")
            c_dr2, out_dr2, _ = self._run_cli_inproc(
                ["verify-drift", "--root", str(root), "--manifest", str(m_path)]
            )
            self.assertEqual(c_dr2, 2)
            self.assertEqual(json.loads(out_dr2)["modified_tool_schemas"], ["mcp/tool_a"])

            # Restore helper.py, mutate watched file -> caught by check-all --manifest
            _write_text(root, "mcp/tool_a/helper.py", "def helper():\n    return 1\n")
            _write_text(root, "src/core.py", "VALUE = 2\n")
            c_all, out_all, _ = self._run_cli_inproc(
                [
                    "check-all",
                    "--root",
                    str(root),
                    "--skip-hygiene",
                    "--manifest",
                    str(m_path),
                ]
            )
            self.assertEqual(c_all, 2)
            rep_all = json.loads(out_all)
            self.assertFalse(rep_all["passed"])
            self.assertEqual(rep_all["drift"]["modified_files"], ["src/core.py"])

    def test_v02_drift_fail_closed_on_null_dup_ads_ancestors_and_reparse(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "empty_repo"
            root.mkdir()
            (root / "mcp_empty").mkdir()

            # Empty repo or empty tool-schema dir -> freeze-manifest fails closed (exit 2)
            c_empty, _, _ = self._run_cli_inproc(["freeze-manifest", "--root", str(root)])
            self.assertEqual(c_empty, 2)
            c_empty_mcp, out_empty_mcp, _ = self._run_cli_inproc(
                ["freeze-manifest", "--root", str(root), "--tool-schemas", "mcp_empty"]
            )
            self.assertEqual(c_empty_mcp, 2)
            self.assertTrue(
                any(
                    a["reason"] == "empty_tool_schema_dir"
                    for a in json.loads(out_empty_mcp)["anomalies"]
                )
            )

            # Fail-closed on JSON null and duplicate keys in check-all / verify-drift / verify-scope
            _write_text(root, "src/ok.py", "x = 1\n")
            null_json = Path(tmp) / "null.json"
            null_json.write_text("null\n", encoding="utf-8")
            c_null_m, _, _ = self._run_cli_inproc(
                ["check-all", "--root", str(root), "--manifest", str(null_json)]
            )
            self.assertEqual(c_null_m, 1)
            c_null_b, _, _ = self._run_cli_inproc(
                ["check-all", "--root", str(root), "--before", str(null_json), "--allowed", "src/*.py"]
            )
            self.assertEqual(c_null_b, 1)

            dup_manifest = Path(tmp) / "dup_manifest.json"
            dup_manifest.write_text(
                '{"schema_version":1,"algorithm":"md5","files":{"src/ok.py":"'
                + ("0" * 32)
                + '","src/ok.py":"'
                + ("1" * 32)
                + '"}}\n',
                encoding="utf-8",
            )
            c_dup, _, err_dup = self._run_cli_inproc(
                ["verify-drift", "--root", str(root), "--manifest", str(dup_manifest)]
            )
            self.assertEqual(c_dup, 1)
            self.assertIn("Duplicate JSON key", err_dup)

            # Reject non-standard JSON constants (NaN / Infinity / -Infinity) in CLI JSON loader
            for const_tok in ("NaN", "Infinity", "-Infinity"):
                bad_const = Path(tmp) / f"bad_{const_tok}.json"
                bad_const.write_text(
                    '{"schema_version": ' + const_tok + ', "algorithm": "md5", "files": {}}\n',
                    encoding="utf-8",
                )
                c_bad, _, err_bad = self._run_cli_inproc(
                    ["verify-drift", "--root", str(root), "--manifest", str(bad_const)]
                )
                self.assertEqual(c_bad, 1, msg=f"Should reject {const_tok}")
                self.assertIn("Non-standard JSON constant", err_bad)

            # Reject unknown root keys and bad excluded_skipped in _validate_manifest_structure
            for bad_manifest in (
                {
                    "schema_version": 1,
                    "algorithm": "md5",
                    "include_glob": ["src/**/*.py"],
                    "files": {"src/ok.py": "0" * 32},
                    "tool_schemas": {},
                },
                {
                    "schema_version": 1,
                    "algorithm": "md5",
                    "anomaly": [{"path": "x", "reason": "bad"}],
                    "files": {"src/ok.py": "0" * 32},
                    "tool_schemas": {},
                },
                {
                    "schema_version": 1,
                    "algorithm": "md5",
                    "excluded_skipped": True,
                    "files": {"src/ok.py": "0" * 32},
                    "tool_schemas": {},
                },
                {
                    "schema_version": 1,
                    "algorithm": "md5",
                    "excluded_skipped": -1,
                    "files": {"src/ok.py": "0" * 32},
                    "tool_schemas": {},
                },
            ):
                with self.assertRaises(ValueError):
                    verify_integrity_manifest(root, bad_manifest)

            # Manifest with recorded anomalies or truncated digest rejected fail-closed
            with self.assertRaises(ValueError):
                verify_integrity_manifest(
                    root,
                    {
                        "schema_version": 1,
                        "algorithm": "md5",
                        "files": {"src/ok.py": "0" * 32},
                        "tool_schemas": {},
                        "anomalies": [{"path": "src/ok.py", "reason": "read_error"}],
                    },
                )
            with self.assertRaises(ValueError):
                verify_integrity_manifest(
                    root,
                    {
                        "schema_version": 1,
                        "algorithm": "md5",
                        "files": {"a.py": "deadbeef"},
                        "tool_schemas": {},
                    },
                )

            # Empty manifest verification fails closed
            res_empty = verify_integrity_manifest(
                root,
                {
                    "schema_version": 1,
                    "algorithm": "sha256",
                    "include_globs": ["nonexistent/**/*.py"],
                    "tool_schema_dirs": [],
                    "files": {},
                    "tool_schemas": {},
                },
            )
            self.assertFalse(res_empty["passed"])
            self.assertTrue(
                any(a["reason"] == "empty_manifest_zero_targets" for a in res_empty["anomalies"])
            )

            # Atomic write rejects empty, whitespace, ADS, UNC, Win32 device, non-ASCII drive, '..', reserved, non-.json, escape
            for bad_out in (
                "",
                "   ",
                ":ads.json",
                "1:ads.json",
                "_:ads.json",
                "é:/manifest.json",
                "\\\\attacker.invalid\\share\\m.json",
                "//attacker.invalid/share/m.json",
                "\\/attacker.invalid\\share\\m.json",
                "\\\\.\\GLOBALROOT\\Device\\HarddiskVolume1\\Temp\\m.json",
                "\\\\?\\C:\\Temp\\m.json",
                str(root / "CON" / "m.json"),
                str(root / "secrets" / "m.json"),
                str(root / "sub" / ".." / "m.json"),
                str(root / "bad.txt"),
                str(Path(tmp) / "escape.json"),
            ):
                with self.assertRaises(ValueError, msg=f"Should reject {bad_out!r}"):
                    write_integrity_manifest({"schema_version": 1}, bad_out, root=root)

            # Root resolution rejects empty, whitespace, multi-slash UNC/device, and drive-relative BEFORE any lstat/resolve
            syntax_bad_roots = [
                "",
                "   ",
                "\\\\attacker.invalid\\share\\repo",
                "\\\\\\attacker.invalid\\share\\repo",
                "//attacker.invalid/share/repo",
                "///attacker.invalid/share/repo",
                "\\\\.\\C:\\repo",
                "\\\\?\\C:\\repo",
                "C:drive_relative_repo",
            ]
            with mock.patch("closed_contract_eval.drift.safe_resolve_root") as mock_resolve:
                with mock.patch("closed_contract_eval.drift.os.lstat") as mock_lstat:
                    for bad_root in syntax_bad_roots:
                        with self.assertRaises(ValueError, msg=f"Should reject root {bad_root!r}"):
                            build_integrity_manifest(bad_root)
                    mock_lstat.assert_not_called()
                    mock_resolve.assert_not_called()

            # Nonexistent segment before '..' is rejected BEFORE safe_resolve_root
            with mock.patch("closed_contract_eval.drift.safe_resolve_root") as mock_resolve2:
                with self.assertRaises(ValueError):
                    build_integrity_manifest(str(root / "nonexistent_dir" / ".."))
                mock_resolve2.assert_not_called()

            # Real snapshot + real frozen manifest for discriminant CLI/API checks
            valid_before = Path(tmp) / "valid_before.json"
            c_vb, _, err_vb = self._run_cli_inproc(
                ["snapshot", "--root", str(root), "--output", str(valid_before)]
            )
            self.assertEqual(c_vb, 0, err_vb)

            valid_manifest_path = Path(tmp) / "valid_manifest.json"
            c_vm, out_vm, err_vm = self._run_cli_inproc(
                [
                    "freeze-manifest",
                    "--root",
                    str(root),
                    "--include",
                    "src/*.py",
                    "--output",
                    str(valid_manifest_path),
                ]
            )
            self.assertEqual(c_vm, 0, err_vm)
            valid_manifest_obj = json.loads(out_vm)

            # Direct Python APIs reject "" and "   " BEFORE os.lstat (verified via mocked lstat)
            with mock.patch("closed_contract_eval.scope.os.lstat") as mock_scope_lstat:
                with mock.patch("closed_contract_eval.drift.os.lstat") as mock_drift_lstat:
                    for bad_api_root in ("", "   "):
                        with self.assertRaises(ValueError):
                            snapshot_tree(bad_api_root)
                        with self.assertRaises(ValueError):
                            scan_residues_and_secrets(bad_api_root)
                        with self.assertRaises(ValueError):
                            verify_citations(bad_api_root, ["src/ok.py:1"])
                        with self.assertRaises(ValueError):
                            verify_integrity_manifest(bad_api_root, valid_manifest_obj)
                        with self.assertRaises(ValueError):
                            write_integrity_manifest(
                                valid_manifest_obj, str(root / "out.json"), root=bad_api_root
                            )
                        with self.assertRaises(ValueError):
                            write_integrity_manifest(valid_manifest_obj, bad_api_root, root=root)
                    mock_scope_lstat.assert_not_called()
                    mock_drift_lstat.assert_not_called()

            # All 6 CLI subcommands reject --root "" and --root "   " specifically with non-empty root error
            for bad_cli_root in ("", "   "):
                for root_argv in (
                    ["snapshot", "--root", bad_cli_root],
                    ["check-all", "--root", bad_cli_root],
                    ["verify-citations", "--root", bad_cli_root, "--citation", "src/ok.py:1"],
                    [
                        "verify-scope",
                        "--root",
                        bad_cli_root,
                        "--before",
                        str(valid_before),
                        "--allowed",
                        "src/*.py",
                    ],
                    ["freeze-manifest", "--root", bad_cli_root, "--include", "src/*.py"],
                    ["verify-drift", "--root", bad_cli_root, "--manifest", str(valid_manifest_path)],
                ):
                    c_r, _, err_r = self._run_cli_inproc(root_argv)
                    self.assertEqual(c_r, 1, msg=f"Bad --root should return 1: {root_argv}")
                    self.assertIn("Root path must be non-empty", err_r, msg=str(root_argv))

            # CLI optional path flags given as "" must fail closed (exit 1), never skip check
            for empty_flag_argv in (
                ["check-all", "--root", str(root), "--manifest", ""],
                ["check-all", "--root", str(root), "--before", ""],
                ["check-all", "--root", str(root), "--citations", ""],
                ["snapshot", "--root", str(root), "--output", ""],
                ["freeze-manifest", "--root", str(root), "--include", "src/*.py", "--output", ""],
                [
                    "verify-scope",
                    "--root",
                    str(root),
                    "--before",
                    str(valid_before),
                    "--after",
                    "",
                    "--allowed",
                    "src/*.py",
                ],
                ["verify-citations", "--root", str(root), "--input", "", "--citation", "src/ok.py:1"],
            ):
                c_emp, _, _ = self._run_cli_inproc(empty_flag_argv)
                self.assertEqual(c_emp, 1, msg=f"Empty CLI flag should return 1: {empty_flag_argv}")

            # Mocked symlink/reparse on raw root ancestor, watched file, tool schema dir, and pre-mkdir write
            _write_text(root, "mcp_live/t.json", "{}\n")
            real_lstat = os.lstat

            def make_reparse_lstat(trigger_suffix: str) -> Any:
                def _fake(path: os.PathLike[str] | str) -> Any:
                    st = real_lstat(path)
                    if str(path).replace("\\", "/").endswith(trigger_suffix):
                        return SimpleNamespace(
                            st_mode=st.st_mode,
                            st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT,
                        )
                    return st

                return _fake

            with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_lstat("src/ok.py")):
                m_rep = build_integrity_manifest(root, include_globs=["src/*.py"])
                self.assertTrue(
                    any(a["reason"] == "symlink_or_reparse_point" for a in m_rep["anomalies"])
                )

            with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_lstat("mcp_live/t.json")):
                m_mcp_rep = build_integrity_manifest(root, tool_schema_dirs=["mcp_live"])
                self.assertTrue(
                    any(
                        a["reason"] == "symlink_or_reparse_in_tool_schema_dir"
                        for a in m_mcp_rep["anomalies"]
                    )
                )

            # Root ancestor reparse rejected BEFORE .resolve()
            nested_root = root / "parent_anc" / "child_root"
            nested_root.mkdir(parents=True)
            with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_lstat("parent_anc")):
                with self.assertRaises(ValueError):
                    build_integrity_manifest(nested_root)

            # write_integrity_manifest must NOT create subdir when an existing ancestor is a reparse point
            link_sim = root / "link_dir"
            link_sim.mkdir()
            sub_never_created = link_sim / "never_created" / "m.json"
            with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_lstat("link_dir")):
                with self.assertRaises(ValueError):
                    write_integrity_manifest({"schema_version": 1}, sub_never_created, root=root)
            self.assertFalse((link_sim / "never_created").exists())

            # Root path `<symlink>/..` must be caught BEFORE abspath/normpath or safe_resolve_root
            evil_dir = root / "evil_link"
            evil_dir.mkdir()
            symlink_dotdot_root = str(evil_dir) + os.sep + ".."
            with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_lstat("evil_link")):
                with mock.patch("closed_contract_eval.drift.safe_resolve_root") as mock_resolve:
                    with self.assertRaises(ValueError):
                        build_integrity_manifest(symlink_dotdot_root)
                    mock_resolve.assert_not_called()

            # Real POSIX/Windows symlink `<symlink>/..` traversal test when OS permits symlink creation
            sym_safe = Path(tmp) / "sym_safe"
            sym_safe.mkdir()
            outside_sub = Path(tmp) / "outside_target" / "sub"
            outside_sub.mkdir(parents=True)
            real_link = sym_safe / "real_sym_dir"
            try:
                os.symlink(outside_sub, real_link, target_is_directory=True)
            except (OSError, NotImplementedError):
                pass
            else:
                with self.assertRaises(ValueError):
                    build_integrity_manifest(str(real_link) + os.sep + "..")

            # CLI snapshot refuses to write when anomalies exist, refuses symlink targets and UNC paths
            snap_anomalous_out = Path(tmp) / "anomalous_snap.json"
            with mock.patch(
                "closed_contract_eval.scope.os.lstat",
                side_effect=make_reparse_lstat("src/ok.py"),
            ):
                c_sanom, out_sanom, _ = self._run_cli_inproc(
                    ["snapshot", "--root", str(root), "--output", str(snap_anomalous_out)]
                )
            self.assertEqual(c_sanom, 2)
            self.assertTrue(json.loads(out_sanom)["anomalies"])
            self.assertFalse(snap_anomalous_out.exists())

            snap_victim = Path(tmp) / "victim_snap.json"
            snap_victim.write_text("KEEP_INTACT\n", encoding="utf-8")
            with mock.patch(
                "closed_contract_eval.drift.os.lstat",
                side_effect=make_reparse_lstat("victim_snap.json"),
            ):
                c_svic, _, err_svic = self._run_cli_inproc(
                    ["snapshot", "--root", str(root), "--output", str(snap_victim)]
                )
            self.assertEqual(c_svic, 1, err_svic)
            self.assertIn("Refusing to overwrite symlink", err_svic)
            self.assertEqual(snap_victim.read_text(encoding="utf-8"), "KEEP_INTACT\n")

            c_sunc, _, _ = self._run_cli_inproc(
                ["snapshot", "--root", str(root), "--output", "\\\\attacker.invalid\\share\\s.json"]
            )
            self.assertEqual(c_sunc, 1)

            # Unsafe entry names in drift.py walks emit 'unsafe_filename' anomalies (mock scandir)
            from closed_contract_eval import drift as drift_mod

            class _FakeScanCtx:
                def __init__(self, entries: list[Any]) -> None:
                    self._entries = entries

                def __enter__(self) -> list[Any]:
                    return self._entries

                def __exit__(self, *exc_info: Any) -> bool:
                    return False

            fake_entries = [
                SimpleNamespace(name="bad:stream.py", path=str(root / "bad:stream.py")),
                SimpleNamespace(name="trailing.", path=str(root / "trailing.")),
                SimpleNamespace(name="CON.py", path=str(root / "CON.py")),
            ]
            with mock.patch.object(drift_mod.os, "scandir", return_value=_FakeScanCtx(fake_entries)):
                m_unsafe = build_integrity_manifest(root, include_globs=["**"])
            unsafe_paths = {
                a["path"] for a in m_unsafe["anomalies"] if a["reason"] == "unsafe_filename"
            }
            self.assertEqual(unsafe_paths, {"bad:stream.py", "trailing.", "CON.py"})

            # Targeted --ignore case-sensitivity test (insensitive on Windows, sensitive on POSIX)
            case_root = Path(tmp) / "case_repo"
            _write_text(case_root, "BUILD/gen.py", "GEN = 1\n")
            _write_text(case_root, "src/keep.py", "KEEP = 1\n")
            m_lower_ign = build_integrity_manifest(
                case_root,
                include_globs=["**/*.py"],
                ignore=["build/**"],
            )
            self.assertIn("src/keep.py", m_lower_ign["files"])
            if os.name == "nt":
                self.assertNotIn("BUILD/gen.py", m_lower_ign["files"])
            else:
                self.assertIn("BUILD/gen.py", m_lower_ign["files"])
            m_exact_ign = build_integrity_manifest(
                case_root,
                include_globs=["**/*.py"],
                ignore=["BUILD/**"],
            )
            self.assertNotIn("BUILD/gen.py", m_exact_ign["files"])

    def test_v02_public_skills_pack_clean_and_leak_free(self) -> None:
        import re

        expected_skills = (
            "weekly-dream-audit",
            "context-handoff-relay",
            "blind-proof-audit",
        )
        host_path_patterns = (
            re.compile(r"[A-Za-z]:[/\\](?:Users|home|Program Files)\b", re.IGNORECASE),
            re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+/"),
        )
        for slug in expected_skills:
            skill_file = REPO_ROOT / "skills" / slug / "SKILL.md"
            self.assertTrue(skill_file.is_file(), f"Missing skill file: {skill_file}")
            text = skill_file.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), f"Missing frontmatter in {slug}")
            self.assertIn(f"name: {slug}\n", text)
            self.assertIn("description: ", text)
            for pat in host_path_patterns:
                self.assertIsNone(pat.search(text), f"Host-specific path leaked in {slug}")

        hygiene = scan_residues_and_secrets(REPO_ROOT / "skills")
        self.assertTrue(hygiene["passed"], hygiene)
        self.assertEqual(hygiene["secret_count"], 0)
        self.assertEqual(hygiene["residue_count"], 0)

        handoff_text = (REPO_ROOT / "skills" / "context-handoff-relay" / "SKILL.md").read_text(encoding="utf-8")
        self.assertIn("docs/handoffs/<task-slug>.md", handoff_text)

    def test_v021_cli_input_confinement_and_action_hardening(self) -> None:
        import re
        from closed_contract_eval import cli as cli_mod

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            _write_text(root, "src/ok.py", "X = 1\n")
            good_cit = Path(tmp) / "cit.json"
            good_cit.write_text('{"citations": []}\n', encoding="utf-8")
            good_txt = Path(tmp) / "cit.md"
            good_txt.write_text("See `src/ok.py:1`.\n", encoding="utf-8")
            big_file = Path(tmp) / "oversized.json"
            big_file.write_text("{" + " " * 128 + "}", encoding="utf-8")

            # 1. Symlink / reparse point rejected for both JSON and text CLI inputs
            real_lstat = os.lstat

            def make_reparse_for(name: str) -> Any:
                def _fake_lstat(p: Any, *args: Any, **kwargs: Any) -> Any:
                    st = real_lstat(p, *args, **kwargs)
                    if Path(os.fspath(p)).name == name:
                        return SimpleNamespace(
                            st_mode=st.st_mode,
                            st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT,
                        )
                    return st

                return _fake_lstat

            with mock.patch("closed_contract_eval.cli.os.lstat", side_effect=make_reparse_for("cit.json")):
                with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_for("cit.json")):
                    c1, _, e1 = self._run_cli_inproc(
                        ["verify-citations", "--root", str(root), "--input", str(good_cit)]
                    )
            self.assertEqual(c1, 1)
            self.assertIn("symlink or reparse", e1.lower())

            with mock.patch("closed_contract_eval.cli.os.lstat", side_effect=make_reparse_for("cit.md")):
                with mock.patch("closed_contract_eval.drift.os.lstat", side_effect=make_reparse_for("cit.md")):
                    c2, _, e2 = self._run_cli_inproc(
                        ["verify-citations", "--root", str(root), "--input", str(good_txt), "--format", "text"]
                    )
            self.assertEqual(c2, 1)
            self.assertIn("symlink or reparse", e2.lower())

            # 2. Directory (non-regular file) rejected
            c_dir, _, e_dir = self._run_cli_inproc(
                ["verify-citations", "--root", str(root), "--input", str(root), "--format", "text"]
            )
            self.assertEqual(c_dir, 1)
            self.assertIn("non-regular", e_dir.lower())

            # 3. UNC path and Windows reserved device names (leaf & parent) rejected BEFORE any os.lstat call
            with mock.patch("closed_contract_eval.cli.os.lstat") as mock_cli_lstat, mock.patch(
                "closed_contract_eval.drift.os.lstat"
            ) as mock_drift_lstat:
                c_unc, _, e_unc = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", "\\\\attacker.invalid\\share\\c.json"]
                )
                self.assertEqual(c_unc, 1)
                self.assertIn("unc", e_unc.lower())
                mock_cli_lstat.assert_not_called()
                mock_drift_lstat.assert_not_called()

                c_dev, _, e_dev = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", str(Path(tmp) / "CON.json")]
                )
                self.assertEqual(c_dev, 1)
                self.assertIn("reserved", e_dev.lower())
                mock_cli_lstat.assert_not_called()
                mock_drift_lstat.assert_not_called()

                c_parent_dev, _, e_parent_dev = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", str(Path(tmp) / "CON" / "cit.json")]
                )
                self.assertEqual(c_parent_dev, 1)
                self.assertIn("reserved", e_parent_dev.lower())
                mock_cli_lstat.assert_not_called()
                mock_drift_lstat.assert_not_called()

            # 4. Oversized CLI input rejected fail-closed (stat check AND streaming read check)
            with mock.patch.object(cli_mod, "_MAX_CLI_INPUT_BYTES", 64):
                c_big, _, e_big = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", str(big_file)]
                )
            self.assertEqual(c_big, 1)
            self.assertIn("maximum allowed size", e_big.lower())

            # Streaming ceiling check when st_size is small/0 but os.read returns more bytes than limit
            real_os_read = os.read
            stream_reads = iter([b"{" + b" " * 40, b" " * 40, b""])
            with mock.patch.object(cli_mod, "_MAX_CLI_INPUT_BYTES", 64), mock.patch(
                "closed_contract_eval.cli.os.read", side_effect=lambda fd, n: next(stream_reads)
            ):
                c_stream, _, e_stream = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", str(good_cit)]
                )
            self.assertEqual(c_stream, 1)
            self.assertIn("maximum allowed size", e_stream.lower())
            _ = real_os_read

            # Invalid UTF-8 rejected cleanly
            bad_utf8 = Path(tmp) / "bad_utf8.md"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            c_utf8, _, e_utf8 = self._run_cli_inproc(
                ["verify-citations", "--root", str(root), "--input", str(bad_utf8), "--format", "text"]
            )
            self.assertEqual(c_utf8, 1)
            self.assertIn("invalid utf-8", e_utf8.lower())

            # 5. TOCTOU swap rejected fail-closed
            with mock.patch("closed_contract_eval.cli.os.path.samestat", return_value=False):
                c_swap, _, e_swap = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", str(good_cit)]
                )
            self.assertEqual(c_swap, 1)
            self.assertIn("swap", e_swap.lower())

            # 6. Real symlink test when OS permits symlink creation
            sym_cit = Path(tmp) / "sym_cit.json"
            try:
                os.symlink(good_cit, sym_cit)
            except (OSError, NotImplementedError):
                pass
            else:
                c_sym, _, _ = self._run_cli_inproc(
                    ["verify-citations", "--root", str(root), "--input", str(sym_cit)]
                )
                self.assertEqual(c_sym, 1)

        # 7. Repository self-citations and action/CI SHA pinning verified
        c_self, out_self, err_self = self._run_cli_inproc(
            [
                "check-all",
                "--root",
                str(REPO_ROOT),
                "--citations",
                str(REPO_ROOT / "examples" / "citations.example.json"),
                "--require-citations",
            ]
        )
        self.assertEqual(c_self, 0, f"stdout={out_self}\nstderr={err_self}")

        sha40_re = re.compile(r"uses:\s+actions/(?:checkout|setup-python)@[0-9a-f]{40}\b")
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertTrue(sha40_re.search(action_text), "action.yml must pin setup-python by 40-hex SHA")
        self.assertIn("--manifest=$INPUT_MANIFEST", action_text)
        self.assertEqual(len(sha40_re.findall(ci_text)), 2, "ci.yml must pin checkout and setup-python by 40-hex SHA")
        self.assertIn('test "$FAIL_CODE" = "2"', ci_text)

    def test_malformed_wide_encoding_fail_closed_and_drift_sensitive_exclusions(self) -> None:
        fake_tok = _join("s", "k", "-", "p", "r", "o", "j", "-", "Z" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1) Malformed UTF-16 BOM + trailing odd byte (previously fell back to UTF-8 binary_file & passed=True!)
            (root / "bad_utf16_secret.env").write_bytes(
                (f"OPENAI_API_KEY={fake_tok}\n").encode("utf-16") + b"\x41"
            )
            # 2) Malformed UTF-32 BOM + truncated trailing byte without secret -> still fail-closed (passed=False)
            (root / "bad_utf32_nosig.txt").write_bytes("hello world\n".encode("utf-32") + b"\x00")
            # 3) BOM-less UTF-16LE + odd trailing byte embedding a secret
            (root / "bad_bomless_utf16.env").write_bytes(
                (f"OPENAI_API_KEY={fake_tok}\n").encode("utf-16-le") + b"\x41"
            )
            # 4) BOM-less UTF-32-LE & UTF-32-BE (valid and truncated malformed)
            (root / "bomless_utf32le.env").write_bytes(
                (f"OPENAI_API_KEY={fake_tok}\n").encode("utf-32-le")
            )
            (root / "bomless_utf32be.env").write_bytes(
                (f"OPENAI_API_KEY={fake_tok}\n").encode("utf-32-be")
            )
            (root / "bad_bomless_utf32le.env").write_bytes(
                (f"OPENAI_API_KEY={fake_tok}\n").encode("utf-32-le") + b"\x41"
            )
            (root / "bad_bomless_utf32be_nosig.txt").write_bytes(
                "clean utf32be text\n".encode("utf-32-be") + b"\x41"
            )
            res = scan_residues_and_secrets(root)
            self.assertFalse(res["passed"])
            err_by_path = {e["path"]: e["code"] for e in res["errors"]}
            self.assertEqual(err_by_path.get("bad_utf16_secret.env"), "malformed_wide_encoding")
            self.assertEqual(err_by_path.get("bad_utf32_nosig.txt"), "malformed_wide_encoding")
            self.assertEqual(err_by_path.get("bad_bomless_utf16.env"), "malformed_wide_encoding")
            self.assertEqual(err_by_path.get("bad_bomless_utf32le.env"), "malformed_wide_encoding")
            self.assertEqual(err_by_path.get("bad_bomless_utf32be_nosig.txt"), "malformed_wide_encoding")
            secret_paths = {s["path"] for s in res["secrets"]}
            self.assertIn("bad_utf16_secret.env", secret_paths)
            self.assertIn("bad_bomless_utf16.env", secret_paths)
            self.assertIn("bomless_utf32le.env", secret_paths)
            self.assertIn("bomless_utf32be.env", secret_paths)
            self.assertIn("bad_bomless_utf32le.env", secret_paths)

        # 4) Sensitive extensions/filenames excluded from drift hashing (never opened or hashed)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            _write_text(root, "src/ok.py", "X = 1\n")
            sensitive_files = (
                "certs/tls.pem",
                "certs/server.key",
                "rdagent.env",
                ".env.rdagent",
                ".vault_key",
            )
            for rel in sensitive_files:
                _write_text(root, rel, "DO_NOT_OPEN\n")

            from closed_contract_eval import drift as drift_mod

            opened: list[str] = []
            real_open = drift_mod.open_regular_file_confined

            def _spy_open(root_resolved: Path, rel_parts: tuple[str, ...]) -> int:
                opened.append("/".join(rel_parts))
                return real_open(root_resolved, rel_parts)

            with mock.patch.object(drift_mod, "open_regular_file_confined", side_effect=_spy_open):
                manifest = build_integrity_manifest(root, include_globs=["**"])
            self.assertEqual(manifest["anomalies"], [])
            self.assertEqual(list(manifest["files"].keys()), ["src/ok.py"])
            self.assertEqual(opened, ["src/ok.py"])
            self.assertGreaterEqual(manifest["excluded_skipped"], len(sensitive_files))

    def test_windows_toctou_confined_open_and_linear_yaml_prefix_scan(self) -> None:
        from closed_contract_eval import hygiene as hygiene_mod
        from closed_contract_eval import scope as scope_mod

        # 1) Linear-time YAML prefix check equivalence and O(L) anti-DoS guarantee
        tricky_lines = (
            "   - export my_token: abcd1234",
            "   export token: abcd1234",
            "   - \"token\": abcd1234",
            "   hello world token: abcd1234",
            "   - foo bar token: abcd1234",
            "   \"a\" token: abcd1234",
            "  -   token: abcd1234",
            "export_token: abcd1234",
        )
        for ln in tricky_lines:
            lim = hygiene_mod._yaml_key_prefix_limit(ln)
            for k in range(len(ln) + 1):
                expected = hygiene_mod._YAML_KEY_PREFIX_RE.fullmatch(ln[:k]) is not None
                self.assertEqual(k <= lim, expected, f"Mismatch on {ln!r} at k={k} (lim={lim})")

        # ~100 KB line with 4000 real >=16-char `api_key: ...` prose matches must compute YAML prefix ONCE
        long_prose = "prose " + (_join("a", "p", "i", "_", "k", "e", "y", ": ") + "AbCdEfGh12345678 ") * 4000
        t0 = time.perf_counter()
        with mock.patch.object(
            hygiene_mod,
            "_yaml_key_prefix_limit",
            wraps=hygiene_mod._yaml_key_prefix_limit,
        ) as spy_yaml:
            findings = scan_text_for_secrets(long_prose)
        elapsed = time.perf_counter() - t0
        self.assertEqual(findings, [])
        self.assertEqual(spy_yaml.call_count, 1)
        self.assertLess(elapsed, 0.5, f"Unquoted YAML colon scan too slow: {elapsed:.4f}s")

        # 2) Non-dir_fd confined open (Windows path) fails closed on TOCTOU samestat swap and reparse point
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            sub = root / "sub"
            sub.mkdir()
            target = sub / "safe.py"
            target.write_bytes(b"X = 1\n")

            # Normal open succeeds and returns readable fd
            fd = scope_mod.open_regular_file_confined(root, ("sub", "safe.py"))
            try:
                self.assertEqual(os.read(fd, 64), b"X = 1\n")
            finally:
                os.close(fd)

            # Force non-dir_fd branch so both POSIX and Windows CI verify TOCTOU guards
            with mock.patch.object(scope_mod.os, "supports_dir_fd", set()):
                # 2a) samestat mismatch between pre-open lstat and fstat -> NotRegularFileError + fd closed
                with mock.patch.object(
                    scope_mod.os, "close", wraps=os.close
                ) as spy_close_2a, mock.patch.object(
                    scope_mod.os.path, "samestat", return_value=False
                ):
                    with self.assertRaises(NotRegularFileError):
                        scope_mod.open_regular_file_confined(root, ("sub", "safe.py"))
                self.assertEqual(spy_close_2a.call_count, 1)

                # 2b) Reparse point injected on ancestor directory -> NotRegularFileError
                real_lstat = os.lstat

                def _fake_reparse_ancestor(p: Any) -> Any:
                    st = real_lstat(p)
                    if Path(p) == sub:
                        return SimpleNamespace(
                            st_mode=st.st_mode,
                            st_dev=st.st_dev,
                            st_ino=st.st_ino,
                            st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT,
                        )
                    return st

                with mock.patch.object(scope_mod.os, "lstat", side_effect=_fake_reparse_ancestor):
                    with self.assertRaises(NotRegularFileError):
                        scope_mod.open_regular_file_confined(root, ("sub", "safe.py"))

                # 2c) Post-open reparse swap on target -> NotRegularFileError + fd closed
                calls = {"n": 0}

                def _fake_post_open_swap(p: Any) -> Any:
                    st = real_lstat(p)
                    if Path(p) == target:
                        calls["n"] += 1
                        if calls["n"] >= 2:
                            return SimpleNamespace(
                                st_mode=st.st_mode,
                                st_dev=st.st_dev,
                                st_ino=st.st_ino,
                                st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT,
                            )
                    return st

                with mock.patch.object(
                    scope_mod.os, "close", wraps=os.close
                ) as spy_close_2c, mock.patch.object(
                    scope_mod.os, "lstat", side_effect=_fake_post_open_swap
                ):
                    with self.assertRaises(NotRegularFileError):
                        scope_mod.open_regular_file_confined(root, ("sub", "safe.py"))
                self.assertEqual(spy_close_2c.call_count, 1)


if __name__ == "__main__":
    unittest.main()
