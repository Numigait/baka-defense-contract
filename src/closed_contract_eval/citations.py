"""Mechanical anti-hallucination verifier for AI review citations."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

from closed_contract_eval.scope import (
    NotRegularFileError,
    has_control_chars,
    is_symlink_or_reparse,
    open_regular_file_confined,
    safe_resolve_root,
    validate_relative_path,
)

DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024

_ASCII_LINE_RANGE_RE = re.compile(r"\A([0-9]+)(?:-([0-9]+))?\Z", re.ASCII)
_HASH_LINE_RANGE_RE = re.compile(r"\AL([0-9]+)(?:-L?([0-9]+))?\Z", re.ASCII)
_CANDIDATE_TOKEN_RE = re.compile(r"[A-Za-z0-9_./\\:+#-]+", re.ASCII)

_ALLOWED_CITATION_KEYS: frozenset[str] = frozenset(
    {"path", "lines", "line", "start", "end", "excerpt"}
)
_ROOTLESS_REPO_FILES_LOWER: frozenset[str] = frozenset(
    {
        "license",
        "makefile",
        "dockerfile",
        "procfile",
        "gemfile",
        "rakefile",
        "justfile",
        "vagrantfile",
        "cmakelists",
        "notice",
        "authors",
        "contributors",
        "changelog",
        "copying",
        "security",
        "readme",
    }
)

_NETWORK_HOST_TLDS: frozenset[str] = frozenset(
    {
        "com",
        "org",
        "net",
        "io",
        "dev",
        "app",
        "cloud",
        "internal",
        "local",
        "localhost",
        "lan",
        "corp",
        "home",
        "arpa",
        "gov",
        "edu",
        "mil",
        "co",
        "ai",
        "uk",
        "fr",
        "de",
        "eu",
        "info",
        "biz",
        "xyz",
        "me",
        "tv",
        "gg",
    }
)


def _strip_single_eol(text: str) -> str:
    if text.endswith("\r\n"):
        return text[:-2]
    if text.endswith(("\n", "\r")):
        return text[:-1]
    return text


def split_source_lines(text: str) -> list[str]:
    """Split text into editor-compatible lines using CR/LF line endings only."""
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n")


def _normalize_excerpt_lines(excerpt: str) -> list[str]:
    """Normalize line endings and trailing spaces/tabs per line without altering indentation."""
    if excerpt == "":
        return [""]
    normalized = _strip_single_eol(excerpt.replace("\r\n", "\n").replace("\r", "\n"))
    return [line.rstrip(" \t") for line in normalized.split("\n")]


def _parse_line_spec(raw_lines: Any) -> tuple[int, int]:
    """Parse strict ASCII line number or inclusive start-end range."""
    if isinstance(raw_lines, bool):
        raise ValueError("Line specification must not be a boolean")
    if isinstance(raw_lines, int):
        return raw_lines, raw_lines
    if isinstance(raw_lines, (list, tuple)):
        if len(raw_lines) == 1:
            start = raw_lines[0]
            if isinstance(start, bool) or not isinstance(start, int):
                raise ValueError("Line number must be an integer")
            return start, start
        if len(raw_lines) == 2:
            start, end = raw_lines
            if (
                isinstance(start, bool)
                or isinstance(end, bool)
                or not isinstance(start, int)
                or not isinstance(end, int)
            ):
                raise ValueError("Line range bounds must be integers")
            return start, end
        raise ValueError("Line range sequence must contain 1 or 2 integers")
    if isinstance(raw_lines, str):
        if has_control_chars(raw_lines):
            raise ValueError("Line range contains control characters")
        match = _ASCII_LINE_RANGE_RE.fullmatch(raw_lines)
        if not match:
            raise ValueError(f"Invalid ASCII line range: {raw_lines!r}")
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) is not None else start
        return start, end
    raise ValueError("Unsupported line specification type")


def parse_citation_spec(spec: str) -> dict[str, Any]:
    """Parse a single 'path:line', 'path:start-end', or 'path#Lstart-Lend' citation string strictly."""
    if not isinstance(spec, str) or not spec:
        raise ValueError("Citation spec must be a non-empty string")
    if has_control_chars(spec):
        raise ValueError("Citation spec contains forbidden control characters")
    if "#L" in spec and "://" not in spec:
        raw_path, hash_lines = spec.rsplit("#", 1)
        m_hash = _HASH_LINE_RANGE_RE.fullmatch(hash_lines)
        if not raw_path or not m_hash:
            raise ValueError(f"Malformed '#L' citation spec: {spec!r}")
        start = int(m_hash.group(1))
        end = int(m_hash.group(2)) if m_hash.group(2) is not None else start
        return {"path": raw_path, "start": start, "end": end, "excerpt": None, "raw": spec}
    if ":" not in spec:
        raise ValueError(f"Citation spec missing ':line' suffix: {spec!r}")
    raw_path, raw_lines = spec.rsplit(":", 1)
    if not raw_path or not raw_lines:
        raise ValueError(f"Malformed citation spec: {spec!r}")
    start, end = _parse_line_spec(raw_lines)
    return {"path": raw_path, "start": start, "end": end, "excerpt": None, "raw": spec}


def extract_citations_from_text(text: str) -> list[str]:
    """Extract 'path:line', 'path:start-end', and 'path#Lstart-Lend' citation tokens in linear time."""
    if not isinstance(text, str):
        raise ValueError("Text input must be a string")
    found: list[str] = []
    for match in _CANDIDATE_TOKEN_RE.finditer(text):
        token = match.group(0).rstrip(".,;:").lstrip(":;,")
        if not token or "://" in token:
            continue
        raw_path = ""
        raw_lines = ""
        if "#L" in token:
            cand_path, hash_part = token.rsplit("#", 1)
            m_hash = _HASH_LINE_RANGE_RE.fullmatch(hash_part)
            if cand_path and m_hash:
                raw_path = cand_path
                s_num = m_hash.group(1)
                e_num = m_hash.group(2)
                raw_lines = f"{s_num}-{e_num}" if e_num is not None else s_num
        elif ":" in token:
            cand_path, cand_lines = token.rsplit(":", 1)
            if cand_path and _ASCII_LINE_RANGE_RE.fullmatch(cand_lines):
                raw_path = cand_path
                raw_lines = cand_lines
        if not raw_path or not raw_lines:
            continue
        has_slash = ("/" in raw_path) or ("\\" in raw_path)
        has_dot = "." in raw_path
        has_alpha = any(ch.isalpha() for ch in raw_path)
        is_known_rootless = raw_path.lower() in _ROOTLESS_REPO_FILES_LOWER
        if not ((has_slash or has_dot or is_known_rootless) and has_alpha):
            continue
        if not has_slash and has_dot and "-" not in raw_lines:
            suffix = raw_path.rsplit(".", 1)[-1].lower()
            if suffix in _NETWORK_HOST_TLDS:
                continue
        found.append(f"{raw_path}:{raw_lines}")
    return found


def _read_safe_text_file(
    root_resolved: Path,
    canon_rel_path: str,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[str] | None, str | None, str | None]:
    """Safely inspect every path component under root and read bounded UTF-8 source lines."""
    current = root_resolved
    parts = canon_rel_path.split("/")
    for idx, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return None, "file_not_found", f"Path does not exist: {canon_rel_path}"
        except OSError as exc:
            return None, "os_error", f"{type(exc).__name__}: {exc.strerror or exc}"

        if is_symlink_or_reparse(st):
            return None, "symlink_or_reparse_blocked", f"Symlink or reparse point blocked at {canon_rel_path}"

        is_last = idx == len(parts) - 1
        if not is_last and not stat.S_ISDIR(st.st_mode):
            return None, "not_a_directory", f"Intermediate component is not a directory: {canon_rel_path}"
        if is_last and not stat.S_ISREG(st.st_mode):
            return None, "not_a_regular_file", f"Target is not a regular file: {canon_rel_path}"

    try:
        resolved_target = current.resolve(strict=True)
    except OSError as exc:
        return None, "os_error", f"{type(exc).__name__}: {exc.strerror or exc}"

    if not resolved_target.is_relative_to(root_resolved):
        return None, "path_traversal_blocked", f"Resolved path escapes root: {canon_rel_path}"

    resolved_rel = resolved_target.relative_to(root_resolved).as_posix()
    if resolved_rel != canon_rel_path:
        return (
            None,
            "case_mismatch",
            f"Path case or 8.3 alias mismatch on disk: cited {canon_rel_path!r}, actual {resolved_rel!r}",
        )

    try:
        fd = open_regular_file_confined(root_resolved, parts)
    except NotRegularFileError:
        return None, "not_a_regular_file", f"Target is not a regular file: {canon_rel_path}"
    except OSError as exc:
        return None, "os_error", f"{type(exc).__name__}: {exc.strerror or exc}"

    try:
        fst = os.fstat(fd)
        if fst.st_size > max_file_bytes:
            return (
                None,
                "file_too_large",
                f"File exceeds maximum allowed size ({max_file_bytes} bytes): {canon_rel_path}",
            )
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw_bytes = handle.read(max_file_bytes + 1)
    except OSError as exc:
        return None, "os_error", f"{type(exc).__name__}: {exc.strerror or exc}"
    finally:
        os.close(fd)

    if len(raw_bytes) > max_file_bytes:
        return (
            None,
            "file_too_large",
            f"File exceeds maximum allowed size ({max_file_bytes} bytes): {canon_rel_path}",
        )

    try:
        decoded = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        return None, "invalid_utf8", f"File is not valid UTF-8 text: {exc.reason}"

    return split_source_lines(decoded), None, None


def _normalize_citation_entry(entry: Any) -> tuple[dict[str, Any] | None, str | None, str | None]:
    if isinstance(entry, str):
        try:
            return parse_citation_spec(entry), None, None
        except ValueError as exc:
            return None, "invalid_citation_syntax", str(exc)

    if isinstance(entry, Mapping):
        unknown_keys = sorted(set(entry.keys()) - _ALLOWED_CITATION_KEYS)
        if unknown_keys:
            return (
                None,
                "invalid_citation_schema",
                f"Unknown key(s) in structured citation: {', '.join(unknown_keys)}",
            )

        raw_path = entry.get("path")
        if not isinstance(raw_path, str) or not raw_path:
            return None, "invalid_citation_schema", "Structured citation requires non-empty string 'path'"

        has_lines_key = "lines" in entry
        has_line_key = "line" in entry
        has_start_or_end = ("start" in entry) or ("end" in entry)
        if int(has_lines_key) + int(has_line_key) + int(has_start_or_end) != 1:
            return (
                None,
                "invalid_citation_schema",
                "Structured citation requires exactly one of 'lines', 'line', or ('start' + 'end')",
            )
        if has_start_or_end and not ("start" in entry and "end" in entry):
            return (
                None,
                "invalid_citation_schema",
                "Structured citation using 'start'/'end' requires both keys",
            )

        if has_lines_key:
            raw_lines = entry["lines"]
        elif has_line_key:
            raw_lines = entry["line"]
        else:
            raw_lines = (entry["start"], entry["end"])

        try:
            start, end = _parse_line_spec(raw_lines)
        except ValueError as exc:
            return None, "invalid_line_range", str(exc)

        excerpt = entry.get("excerpt")
        if excerpt is not None and not isinstance(excerpt, str):
            return None, "invalid_citation_schema", "Structured citation 'excerpt' must be a string or null"

        return {
            "path": raw_path,
            "start": start,
            "end": end,
            "excerpt": excerpt,
            "raw": f"{raw_path}:{start}" if start == end else f"{raw_path}:{start}-{end}",
        }, None, None

    return None, "invalid_citation_schema", "Citation entry must be a string or mapping"


def verify_citations(
    root: str | Path,
    citations: Sequence[str | Mapping[str, Any]] | str,
    *,
    require_non_empty: bool = False,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Mechanically verify file existence, line bounds, and optional literal excerpts."""
    root_resolved = safe_resolve_root(root)

    if isinstance(citations, str):
        if citations == "":
            entries: list[Any] = []
        elif any(ch in citations for ch in (" ", "\t", "\n", "\r")) or (
            ":" not in citations and "#L" not in citations
        ):
            entries = extract_citations_from_text(citations)
        else:
            entries = [citations]
    else:
        entries = list(citations)

    file_cache: dict[str, tuple[list[str] | None, str | None, str | None]] = {}
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    if require_non_empty and not entries:
        failures.append(
            {
                "index": -1,
                "raw": "",
                "code": "no_citations_found",
                "detail": "At least one citation is required",
            }
        )

    for idx, entry in enumerate(entries):
        parsed, err_code, err_detail = _normalize_citation_entry(entry)
        if parsed is None:
            record = {
                "index": idx,
                "raw": str(entry),
                "passed": False,
                "code": err_code or "invalid_citation",
                "detail": err_detail or "Invalid citation",
            }
            results.append(record)
            failures.append(record)
            continue

        raw_path = parsed["path"]
        start = parsed["start"]
        end = parsed["end"]
        excerpt = parsed["excerpt"]
        raw_label = parsed["raw"]

        try:
            canon_path = validate_relative_path(raw_path)
        except ValueError as exc:
            record = {
                "index": idx,
                "raw": raw_label,
                "path": raw_path,
                "start": start,
                "end": end,
                "passed": False,
                "code": "unsafe_path",
                "detail": str(exc),
            }
            results.append(record)
            failures.append(record)
            continue

        if start < 1 or end < 1 or start > end:
            record = {
                "index": idx,
                "raw": raw_label,
                "path": canon_path,
                "start": start,
                "end": end,
                "passed": False,
                "code": "invalid_line_range",
                "detail": f"Line range {start}-{end} violates 1 <= start <= end",
            }
            results.append(record)
            failures.append(record)
            continue

        if canon_path not in file_cache:
            file_cache[canon_path] = _read_safe_text_file(
                root_resolved,
                canon_path,
                max_file_bytes=max_file_bytes,
            )
        lines, read_code, read_detail = file_cache[canon_path]
        if lines is None:
            record = {
                "index": idx,
                "raw": raw_label,
                "path": canon_path,
                "start": start,
                "end": end,
                "passed": False,
                "code": read_code or "file_error",
                "detail": read_detail or "Unable to read file",
            }
            results.append(record)
            failures.append(record)
            continue

        total_lines = len(lines)
        if end > total_lines:
            record = {
                "index": idx,
                "raw": raw_label,
                "path": canon_path,
                "start": start,
                "end": end,
                "total_lines": total_lines,
                "passed": False,
                "code": "line_out_of_bounds",
                "detail": f"Line range {start}-{end} exceeds file length ({total_lines} lines)",
            }
            results.append(record)
            failures.append(record)
            continue

        if excerpt is not None:
            actual_slice = [ln.rstrip(" \t") for ln in lines[start - 1 : end]]
            expected_slice = _normalize_excerpt_lines(excerpt)
            if actual_slice != expected_slice:
                record = {
                    "index": idx,
                    "raw": raw_label,
                    "path": canon_path,
                    "start": start,
                    "end": end,
                    "total_lines": total_lines,
                    "passed": False,
                    "code": "excerpt_mismatch",
                    "detail": (
                        f"Provided excerpt ({len(expected_slice)} line(s)) does not match "
                        f"{canon_path}:{start}-{end} ({len(actual_slice)} line(s))"
                    ),
                }
                results.append(record)
                failures.append(record)
                continue

        results.append(
            {
                "index": idx,
                "raw": raw_label,
                "path": canon_path,
                "start": start,
                "end": end,
                "total_lines": total_lines,
                "excerpt_checked": excerpt is not None,
                "passed": True,
                "code": "ok",
                "detail": "Verified",
            }
        )

    return {
        "passed": len(failures) == 0,
        "total": len(entries),
        "verified": len(entries) - len([f for f in failures if f["index"] >= 0]),
        "failed": len(failures),
        "results": results,
        "failures": failures,
    }
