"""Repository residue and linear-time secret hygiene scanner."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Sequence

from closed_contract_eval.scope import (
    NotRegularFileError,
    has_control_chars,
    is_reserved_windows_name,
    is_symlink_or_reparse,
    match_glob,
    open_regular_file_confined,
    resolve_ignore_patterns,
    safe_resolve_root,
)

_MAX_SCAN_BYTES = 4 * 1024 * 1024
_HARD_STREAM_SCAN_LIMIT = 32 * 1024 * 1024
_BINARY_SNIFF_BYTES = 8192

_RESIDUE_DIR_NAMES: frozenset[str] = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)
_RESIDUE_FILE_NAMES_LOWER: frozenset[str] = frozenset({".ds_store", "thumbs.db"})
_RESIDUE_FILE_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo")

_TOKEN_LEFT_BOUNDARY_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
)
_TOKEN_RIGHT_BOUNDARY_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
)
_ALNUM_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)
_SCHEME_CHARS: frozenset[str] = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-"
)

_CODE_EXPR_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_.]*(?:\[[^\]]*\]|\([^)]*\))\Z", re.ASCII)
_YAML_KEY_PREFIX_RE = re.compile(r"\A[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?(?:[\"']?[A-Za-z0-9_.-]*)\Z", re.ASCII)
_YAML_KEY_PREFIX_SCAN_RE = re.compile(r"\A[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?(?:[\"']?[A-Za-z0-9_.-]*)", re.ASCII)

_PLACEHOLDER_LOWER_VALUES: frozenset[str] = frozenset(
    {
        "changeme",
        "change_me",
        "change-me",
        "replace_me",
        "replace-me",
        "placeholder",
        "your_key_here",
        "your-key-here",
        "your_token_here",
        "your-token-here",
        "example_value",
        "example-value",
        "dummy_value_here",
        "not_configured",
    }
)


def _join(*chunks: str) -> str:
    return "".join(chunks)


def _compile_secret_rules() -> tuple[tuple[str, tuple[str, ...], bool, re.Pattern[str]], ...]:
    """Assemble linear-time secret rules with fast C-level literal prefilters (zero literal token prefixes)."""
    p_openai_proj = _join("s", "k", "-", "p", "r", "o", "j", "-")
    p_openai_svcacct = _join("s", "k", "-", "s", "v", "c", "a", "c", "c", "t", "-")
    p_openai_admin = _join("s", "k", "-", "a", "d", "m", "i", "n", "-")
    p_anthropic = _join("s", "k", "-", "a", "n", "t", "-")
    p_openai_std = _join("s", "k", "-")
    p_stripe_live = _join("s", "k", "_", "l", "i", "v", "e", "_")
    p_stripe_test = _join("s", "k", "_", "t", "e", "s", "t", "_")

    gh_prefixes = (
        _join("g", "h", "p", "_"),
        _join("g", "h", "o", "_"),
        _join("g", "h", "u", "_"),
        _join("g", "h", "s", "_"),
        _join("g", "h", "r", "_"),
    )
    gh_pat = _join("g", "i", "t", "h", "u", "b", "_", "p", "a", "t", "_")
    aws_prefixes = (
        _join("A", "K", "I", "A"),
        _join("A", "S", "I", "A"),
        _join("A", "I", "D", "A"),
        _join("A", "R", "O", "A"),
    )
    google_pfx = _join("A", "I", "z", "a")
    slack_prefixes = (
        _join("x", "o", "x", "b", "-"),
        _join("x", "o", "x", "p", "-"),
        _join("x", "o", "x", "a", "-"),
        _join("x", "o", "x", "r", "-"),
        _join("x", "o", "x", "s", "-"),
    )
    hf_pfx = _join("h", "f", "_")
    pypi_pfx = _join("p", "y", "p", "i", "-")
    npm_pfx = _join("n", "p", "m", "_")
    glpat_pfx = _join("g", "l", "p", "a", "t", "-")

    pem_prefix_lower = _join("-----", "beg", "in ")
    pem_header = _join(
        "-----",
        "BEG",
        "IN ",
        r"(?:[A-Z0-9 -]{1,32} )?",
        "PRI",
        "VATE ",
        "KEY",
        "(?: BLOCK)?",
        "-----",
    )

    jwt_hdr = _join("e", "y", "J")

    url_cred_pattern = _join(
        ":",
        "//",
        r"([^\s/:@\"'<>]{0,64})",
        ":",
        r"([^\s/@\"'<>]{3,128})",
        "@",
    )

    kv_list = (
        _join("a", "p", "i", "_", "k", "e", "y"),
        _join("a", "p", "i", "k", "e", "y"),
        _join("s", "e", "c", "r", "e", "t", "_", "k", "e", "y"),
        _join("a", "c", "c", "e", "s", "s", "_", "t", "o", "k", "e", "n"),
        _join("a", "u", "t", "h", "_", "t", "o", "k", "e", "n"),
        _join("p", "r", "i", "v", "a", "t", "e", "_", "k", "e", "y"),
        _join("c", "l", "i", "e", "n", "t", "_", "s", "e", "c", "r", "e", "t"),
        _join("d", "b", "_", "p", "a", "s", "s", "w", "o", "r", "d"),
        _join("b", "e", "a", "r", "e", "r", "_", "t", "o", "k", "e", "n"),
        _join("s", "i", "g", "n", "i", "n", "g", "_", "s", "e", "c", "r", "e", "t"),
        _join("p", "a", "s", "s", "w", "o", "r", "d"),
        _join("p", "a", "s", "s", "w", "d"),
    )
    kv_names = "|".join(kv_list)
    kv_quoted = re.compile(
        r"("
        + kv_names
        + r")(?:[\"']?)[ \t]{0,8}[:=][ \t]{0,8}([\"'])([^\s\"']{12,4096})\2",
        re.IGNORECASE | re.ASCII,
    )
    kv_unquoted = re.compile(
        r"("
        + kv_names
        + r")(?:[\"']?)[ \t]{0,4}(?:(=)[ \t]{0,4}|(:)[ \t]{1,4})([^\s\"'#;,]{16,4096})(?=$|[ \t#;,])",
        re.IGNORECASE | re.ASCII,
    )

    ai_prefixes = (p_openai_proj, p_openai_svcacct, p_openai_admin, p_anthropic)

    return (
        (
            "provider_token_openai_or_anthropic",
            ai_prefixes,
            False,
            re.compile(
                "(?:" + "|".join(re.escape(p) for p in ai_prefixes) + r")[A-Za-z0-9_-]{20,1024}",
                re.ASCII,
            ),
        ),
        (
            "provider_token_sk_secret",
            (p_stripe_live, p_stripe_test),
            False,
            re.compile(
                "(?:"
                + re.escape(p_stripe_live)
                + "|"
                + re.escape(p_stripe_test)
                + r")[A-Za-z0-9]{16,1024}",
                re.ASCII,
            ),
        ),
        (
            "provider_token_sk_generic",
            (p_openai_std,),
            False,
            re.compile(re.escape(p_openai_std) + r"[A-Za-z0-9_-]{20,1024}", re.ASCII),
        ),
        (
            "provider_token_github",
            (*gh_prefixes, gh_pat),
            False,
            re.compile(
                "(?:(?:"
                + "|".join(re.escape(p) for p in gh_prefixes)
                + r")[A-Za-z0-9]{30,1024}|"
                + re.escape(gh_pat)
                + r"[A-Za-z0-9_]{30,1024})",
                re.ASCII,
            ),
        ),
        (
            "provider_token_aws",
            aws_prefixes,
            False,
            re.compile(
                "(?:" + "|".join(re.escape(p) for p in aws_prefixes) + r")[A-Z0-9]{16}",
                re.ASCII,
            ),
        ),
        (
            "provider_token_google",
            (google_pfx,),
            False,
            re.compile(re.escape(google_pfx) + r"[0-9A-Za-z_-]{35}", re.ASCII),
        ),
        (
            "provider_token_slack",
            slack_prefixes,
            False,
            re.compile(
                "(?:" + "|".join(re.escape(p) for p in slack_prefixes) + r")[0-9A-Za-z-]{16,1024}",
                re.ASCII,
            ),
        ),
        (
            "provider_token_package_or_forge",
            (hf_pfx, pypi_pfx, npm_pfx, glpat_pfx),
            False,
            re.compile(
                "(?:"
                + re.escape(hf_pfx)
                + r"[A-Za-z0-9]{24,1024}|"
                + re.escape(pypi_pfx)
                + r"[A-Za-z0-9_-]{24,1024}|"
                + re.escape(npm_pfx)
                + r"[A-Za-z0-9]{24,1024}|"
                + re.escape(glpat_pfx)
                + r"[A-Za-z0-9_-]{20,1024})",
                re.ASCII,
            ),
        ),
        (
            "pem_or_pgp_private_key",
            (pem_prefix_lower,),
            True,
            re.compile(pem_header, re.IGNORECASE | re.ASCII),
        ),
        (
            "url_credentials",
            ("://",),
            False,
            re.compile(url_cred_pattern, re.ASCII),
        ),
        (
            "jwt_token",
            (jwt_hdr,),
            False,
            re.compile(
                re.escape(jwt_hdr)
                + r"[A-Za-z0-9_-]{8,2048}\."
                + re.escape(jwt_hdr)
                + r"[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{16,2048}",
                re.ASCII,
            ),
        ),
        ("secret_kv_pair_quoted", kv_list, True, kv_quoted),
        ("secret_kv_pair_unquoted", kv_list, True, kv_unquoted),
    )


_SECRET_RULES = _compile_secret_rules()


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    if lowered in _PLACEHOLDER_LOWER_VALUES:
        return True
    if value.startswith(("$", "{", "<", "%")):
        return True
    if len(set(value)) <= 2:
        return True
    return False


def _yaml_key_prefix_limit(line: str) -> int:
    """Return the maximum prefix end offset in `line` matching `_YAML_KEY_PREFIX_RE` in O(L) time."""
    m = _YAML_KEY_PREFIX_SCAN_RE.match(line)
    return m.end() if m is not None else 0


def _is_non_secret_unquoted_value(
    line: str,
    match_start: int,
    is_colon_sep: bool,
    value: str,
    *,
    yaml_prefix_end: int | None = None,
) -> bool:
    """Filter prose, doc URLs, and code expressions from unquoted KV matches in O(1) per match."""
    if _looks_like_placeholder(value):
        return True
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        return True
    if _CODE_EXPR_RE.fullmatch(value):
        return True
    if is_colon_sep:
        limit = _yaml_key_prefix_limit(line) if yaml_prefix_end is None else yaml_prefix_end
        if match_start > limit:
            return True
        if value.isalpha() and (value.islower() or value.isupper()):
            return True
    return False


def _has_token_boundaries(line: str, start: int, end: int) -> bool:
    if start > 0 and line[start - 1] in _TOKEN_LEFT_BOUNDARY_CHARS:
        return False
    if end < len(line) and line[end] in _TOKEN_RIGHT_BOUNDARY_CHARS:
        return False
    return True


def scan_text_for_secrets(text: str, rel_path: str = "<memory>") -> list[dict[str, Any]]:
    """Scan UTF-8 text line-by-line in linear time without leaking captured secret values."""
    findings: list[dict[str, Any]] = []
    if not text:
        return findings

    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line_no, line in enumerate(lines, start=1):
        if not line:
            continue
        line_lower: str | None = None
        yaml_prefix_end: int | None = None
        has_eq = "=" in line
        has_colon = ":" in line
        has_kv_sep = has_eq or has_colon
        has_yaml_sep = (": " in line) or (":\t" in line)
        has_at = "@" in line
        reported_spans: set[tuple[int, int]] = set()

        for rule_name, hints, ci_hints, pattern in _SECRET_RULES:
            if rule_name == "url_credentials":
                if not has_at or "://" not in line:
                    continue
            elif rule_name == "secret_kv_pair_quoted":
                if not has_kv_sep or ('"' not in line and "'" not in line):
                    continue
                if line_lower is None:
                    line_lower = line.lower()
                if not any(h in line_lower for h in hints):
                    continue
            elif rule_name == "secret_kv_pair_unquoted":
                if not has_eq and not has_yaml_sep:
                    continue
                if line_lower is None:
                    line_lower = line.lower()
                if not any(h in line_lower for h in hints):
                    continue
            else:
                target = line
                if ci_hints:
                    if line_lower is None:
                        line_lower = line.lower()
                    target = line_lower
                if not any(h in target for h in hints):
                    continue

            for match in pattern.finditer(line):
                start, end = match.span()
                if (start, end) in reported_spans:
                    continue

                if rule_name == "url_credentials":
                    if start == 0 or line[start - 1] not in _SCHEME_CHARS:
                        continue
                    rule_out = rule_name
                elif rule_name == "pem_or_pgp_private_key":
                    rule_out = rule_name
                elif rule_name == "secret_kv_pair_quoted":
                    if start > 0 and line[start - 1] in _ALNUM_CHARS:
                        continue
                    if _looks_like_placeholder(match.group(3)):
                        continue
                    rule_out = "secret_kv_pair"
                elif rule_name == "secret_kv_pair_unquoted":
                    if start > 0 and line[start - 1] in _ALNUM_CHARS:
                        continue
                    is_colon_sep = match.group(3) is not None
                    if is_colon_sep and yaml_prefix_end is None:
                        yaml_prefix_end = _yaml_key_prefix_limit(line)
                    if _is_non_secret_unquoted_value(
                        line,
                        start,
                        is_colon_sep,
                        match.group(4),
                        yaml_prefix_end=yaml_prefix_end,
                    ):
                        continue
                    rule_out = "secret_kv_pair"
                else:
                    if not _has_token_boundaries(line, start, end):
                        continue
                    rule_out = rule_name

                reported_spans.add((start, end))
                findings.append(
                    {
                        "kind": "secret",
                        "rule": rule_out,
                        "path": rel_path,
                        "line": line_no,
                        "column": start + 1,
                        "match_length": end - start,
                    }
                )
    return findings


def _is_ignored(rel_path: str, ignore_patterns: Sequence[str]) -> bool:
    case_sensitive = os.name != "nt"
    return any(match_glob(rel_path, pat, case_sensitive=case_sensitive) for pat in ignore_patterns)


def _decode_utf16_or_utf32_if_text(raw: bytes) -> tuple[str | None, bool]:
    """Detect BOM-prefixed or BOM-less UTF-16/UTF-32 text files (e.g. PowerShell .env).

    Returns `(decoded_text, is_malformed_wide)`. When wide-encoding markers are present
    but decoding raises `UnicodeDecodeError` (e.g. truncated byte or lone surrogate),
    returns `(lossy_decoded_text, True)` so secrets are still scanned AND callers fail closed.
    """
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        try:
            return raw.decode("utf-32"), False
        except UnicodeDecodeError:
            return raw.decode("utf-32", errors="replace"), True
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16"), False
        except UnicodeDecodeError:
            return raw.decode("utf-16", errors="replace"), True

    sample = raw[:_BINARY_SNIFF_BYTES]
    if b"\x00" in sample:
        # Check BOM-less UTF-32-LE / UTF-32-BE before UTF-16 (3 NULs per 4-byte ASCII char)
        quad_len = len(sample) - (len(sample) % 4)
        if quad_len >= 8:
            sample_quad = sample[:quad_len]
            n_quads = quad_len // 4
            n0 = sample_quad[0::4].count(0)
            n1 = sample_quad[1::4].count(0)
            n2 = sample_quad[2::4].count(0)
            n3 = sample_quad[3::4].count(0)
            min_hi = max(2, int(n_quads * 0.85))
            min_mid = max(2, int(n_quads * 0.35))
            max_lo = int(n_quads * 0.05)
            if n0 <= max_lo and n1 >= min_mid and n2 >= min_hi and n3 >= min_hi:
                try:
                    return raw.decode("utf-32-le"), False
                except UnicodeDecodeError:
                    return raw.decode("utf-32-le", errors="replace"), True
            if n3 <= max_lo and n2 >= min_mid and n0 >= min_hi and n1 >= min_hi:
                try:
                    return raw.decode("utf-32-be"), False
                except UnicodeDecodeError:
                    return raw.decode("utf-32-be", errors="replace"), True

        even_len = len(sample) - (len(sample) % 2)
        if even_len >= 4:
            sample_even = sample[:even_len]
            half = even_len // 2
            even_nulls = sample_even[0::2].count(0)
            odd_nulls = sample_even[1::2].count(0)
            if odd_nulls >= max(2, int(half * 0.35)) and even_nulls <= int(half * 0.05):
                try:
                    return raw.decode("utf-16-le"), False
                except UnicodeDecodeError:
                    return raw.decode("utf-16-le", errors="replace"), True
            if even_nulls >= max(2, int(half * 0.35)) and odd_nulls <= int(half * 0.05):
                try:
                    return raw.decode("utf-16-be"), False
                except UnicodeDecodeError:
                    return raw.decode("utf-16-be", errors="replace"), True
    return None, False


def _read_text_for_scan(
    root_resolved: Path,
    rel_parts: Sequence[str],
    max_bytes: int,
) -> tuple[str | None, str | None]:
    """Read file safely without following symlinks; return (scannable_text, skip_reason).

    Even when a file contains NUL bytes ('binary_file') or exceeds `max_bytes`
    ('file_too_large', up to `_HARD_STREAM_SCAN_LIMIT`), scannable text is still
    returned so embedded/padded secrets cannot bypass detection fail-open. Files
    exceeding `_HARD_STREAM_SCAN_LIMIT` return `(None, 'oversized_unscannable_file')`.
    """
    try:
        fd = open_regular_file_confined(root_resolved, rel_parts)
    except NotRegularFileError:
        return None, "not_a_regular_file"

    hard_cap = max(max_bytes, _HARD_STREAM_SCAN_LIMIT)
    try:
        fst = os.fstat(fd)
        if fst.st_size > hard_cap:
            return None, "oversized_unscannable_file"
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(hard_cap + 1)
    finally:
        os.close(fd)

    if len(raw) > hard_cap:
        return None, "oversized_unscannable_file"

    exceeded_soft_cap = len(raw) > max_bytes
    utf_wide, malformed_wide = _decode_utf16_or_utf32_if_text(raw)
    if utf_wide is not None:
        if malformed_wide:
            return utf_wide, "malformed_wide_encoding"
        return utf_wide, ("file_too_large" if exceeded_soft_cap else None)

    if b"\x00" in raw[:_BINARY_SNIFF_BYTES]:
        sanitized_raw = raw.replace(b"\x00", b"\xef\xbf\xbd")
        return sanitized_raw.decode("utf-8", errors="replace"), "binary_file"

    decoded = raw.decode("utf-8", errors="replace")
    if exceeded_soft_cap:
        return decoded, "file_too_large"
    return decoded, None


def scan_residues_and_secrets(
    root: str | Path,
    ignore: Sequence[str] | None = None,
    *,
    include_default_ignore: bool = True,
    max_file_bytes: int = _MAX_SCAN_BYTES,
) -> dict[str, Any]:
    """Scan a directory tree for unwanted residues, symlinks/reparse points, and secret patterns."""
    root_resolved = safe_resolve_root(root)
    ignore_patterns = resolve_ignore_patterns(ignore, include_default_ignore=include_default_ignore)

    residues: list[dict[str, Any]] = []
    secrets: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    skipped_files: list[dict[str, str]] = []
    files_scanned = 0

    stack: list[tuple[Path, str]] = [(root_resolved, "")]
    while stack:
        current_dir, rel_dir = stack.pop()
        try:
            with os.scandir(current_dir) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            errors.append(
                {
                    "code": "os_error",
                    "path": rel_dir or ".",
                    "detail": f"{type(exc).__name__}: {exc.strerror or exc}",
                }
            )
            continue

        dirs_to_visit: list[tuple[Path, str]] = []
        for entry in entries:
            name = entry.name
            rel_path = f"{rel_dir}/{name}" if rel_dir else name

            if (
                has_control_chars(name)
                or name in (".", "..")
                or ":" in name
                or "\\" in name
                or "/" in name
                or name.endswith((" ", "."))
            ):
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "unsafe_path_name",
                        "path": rel_path,
                        "detail": "Entry name contains unsafe characters",
                    }
                )
                continue

            if is_reserved_windows_name(name):
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "reserved_windows_name",
                        "path": rel_path,
                        "detail": "Entry matches a reserved Windows device name",
                    }
                )
                continue

            if _is_ignored(rel_path, ignore_patterns):
                continue

            entry_path = current_dir / name
            try:
                st = os.lstat(entry_path)
            except OSError as exc:
                errors.append(
                    {
                        "code": "os_error",
                        "path": rel_path,
                        "detail": f"{type(exc).__name__}: {exc.strerror or exc}",
                    }
                )
                continue

            if is_symlink_or_reparse(st):
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "symlink_or_reparse",
                        "path": rel_path,
                        "detail": "Symlink or reparse point detected",
                    }
                )
                continue

            if stat.S_ISDIR(st.st_mode):
                if name in _RESIDUE_DIR_NAMES:
                    residues.append(
                        {
                            "kind": "residue",
                            "rule": "pycache_directory"
                            if name == "__pycache__"
                            else "tool_cache_directory",
                            "path": rel_path,
                            "detail": f"Cache directory {name!r} detected",
                        }
                    )
                dirs_to_visit.append((entry_path, rel_path))
                continue

            if not stat.S_ISREG(st.st_mode):
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "non_regular_file",
                        "path": rel_path,
                        "detail": "Non-regular filesystem entry detected",
                    }
                )
                continue

            lower_name = name.lower()
            if lower_name in _RESIDUE_FILE_NAMES_LOWER:
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "os_metadata_residue",
                        "path": rel_path,
                        "detail": f"Unwanted metadata file {name!r} detected",
                    }
                )
                continue

            if lower_name.endswith(_RESIDUE_FILE_SUFFIXES):
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "python_bytecode_residue",
                        "path": rel_path,
                        "detail": "Compiled Python bytecode file detected",
                    }
                )
                continue

            try:
                text, skip_reason = _read_text_for_scan(root_resolved, rel_path.split("/"), max_file_bytes)
            except OSError as exc:
                errors.append(
                    {
                        "code": "os_error",
                        "path": rel_path,
                        "detail": f"{type(exc).__name__}: {exc.strerror or exc}",
                    }
                )
                continue

            if skip_reason == "not_a_regular_file":
                residues.append(
                    {
                        "kind": "residue",
                        "rule": "non_regular_file",
                        "path": rel_path,
                        "detail": "Target is not a regular file when opened",
                    }
                )
                continue

            if skip_reason == "oversized_unscannable_file":
                errors.append(
                    {
                        "code": "file_too_large",
                        "path": rel_path,
                        "detail": f"File exceeds hard secret-scan ceiling ({_HARD_STREAM_SCAN_LIMIT} bytes)",
                    }
                )
                continue

            if skip_reason == "malformed_wide_encoding":
                if text is not None:
                    secrets.extend(scan_text_for_secrets(text, rel_path=rel_path))
                errors.append(
                    {
                        "code": "malformed_wide_encoding",
                        "path": rel_path,
                        "detail": "Malformed UTF-16/UTF-32 byte sequence detected (fail-closed)",
                    }
                )
                continue

            if skip_reason is not None:
                skipped_files.append({"path": rel_path, "reason": skip_reason})
                if text is not None:
                    secrets.extend(scan_text_for_secrets(text, rel_path=rel_path))
                continue

            if text is None:
                skipped_files.append({"path": rel_path, "reason": "skipped"})
                continue

            files_scanned += 1
            secrets.extend(scan_text_for_secrets(text, rel_path=rel_path))

        for item in reversed(dirs_to_visit):
            stack.append(item)

    residues.sort(key=lambda item: (item["path"], item["rule"]))
    secrets.sort(key=lambda item: (item["path"], item["line"], item["column"], item["rule"]))
    errors.sort(key=lambda item: (item["path"], item["code"]))
    skipped_files.sort(key=lambda item: (item["path"], item["reason"]))

    passed = (len(residues) == 0) and (len(secrets) == 0) and (len(errors) == 0)
    return {
        "passed": passed,
        "files_scanned": files_scanned,
        "skipped_count": len(skipped_files),
        "skipped_files": skipped_files,
        "residue_count": len(residues),
        "secret_count": len(secrets),
        "error_count": len(errors),
        "residues": residues,
        "secrets": secrets,
        "errors": errors,
    }
