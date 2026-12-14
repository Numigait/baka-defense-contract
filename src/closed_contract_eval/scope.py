"""Deterministic tree snapshotting and fail-closed scope verification."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
DEFAULT_IGNORE_PATTERNS: tuple[str, ...] = (".git", ".git/**")

_RESERVED_WINDOWS_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CLOCK$",
        "CONIN$",
        "CONOUT$",
        "COM\u00b9",
        "COM\u00b2",
        "COM\u00b3",
        "LPT\u00b9",
        "LPT\u00b2",
        "LPT\u00b3",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_CHUNK_SIZE = 65536


class NotRegularFileError(OSError):
    """Raised when an opened target is not a regular file."""


def has_control_chars(value: str) -> bool:
    """Return True if value contains any C0 control character or DEL."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def is_reserved_windows_name(segment: str) -> bool:
    """Return True if a single path segment matches a Windows reserved device name."""
    cleaned = segment.rstrip(" .")
    if not cleaned:
        return True
    stem = cleaned.split(".", 1)[0].rstrip(" ").upper()
    return stem in _RESERVED_WINDOWS_NAMES


def is_symlink_or_reparse(st: os.stat_result) -> bool:
    """Return True if lstat metadata indicates a symlink or Windows reparse point."""
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0) or 0
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def validate_relative_path(raw_path: str) -> str:
    """Validate and canonicalize a relative POSIX path, failing closed on unsafe inputs."""
    if not isinstance(raw_path, str) or not raw_path:
        raise ValueError("Path must be a non-empty string")
    if has_control_chars(raw_path):
        raise ValueError("Path contains forbidden control characters")
    if raw_path.startswith(("/", "\\")):
        raise ValueError(f"Absolute path is forbidden: {raw_path!r}")
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        raise ValueError(f"Drive-qualified path is forbidden: {raw_path!r}")

    normalized = raw_path.replace("\\", "/")
    parts = normalized.split("/")
    validated: list[str] = []
    for part in parts:
        if not part:
            raise ValueError(f"Empty path segment is forbidden: {raw_path!r}")
        if part in (".", ".."):
            raise ValueError(f"Path traversal segment is forbidden: {raw_path!r}")
        if ":" in part:
            raise ValueError(f"Colon in path segment is forbidden: {raw_path!r}")
        if part.endswith((" ", ".")):
            raise ValueError(f"Trailing space or dot in segment is forbidden: {raw_path!r}")
        if is_reserved_windows_name(part):
            raise ValueError(f"Reserved Windows device name is forbidden: {raw_path!r}")
        validated.append(part)
    return "/".join(validated)


def validate_glob_pattern(pattern: str) -> str:
    """Validate and canonicalize a relative glob pattern."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("Glob pattern must be a non-empty string")
    if has_control_chars(pattern):
        raise ValueError("Glob pattern contains forbidden control characters")
    if pattern.startswith(("/", "\\")):
        raise ValueError(f"Absolute glob pattern is forbidden: {pattern!r}")
    if len(pattern) >= 2 and pattern[1] == ":" and pattern[0].isalpha():
        raise ValueError(f"Drive-qualified glob pattern is forbidden: {pattern!r}")

    normalized = pattern.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if not normalized:
        raise ValueError(f"Empty glob pattern after normalization: {pattern!r}")

    parts = normalized.split("/")
    for part in parts:
        if not part:
            raise ValueError(f"Empty segment in glob pattern: {pattern!r}")
        if part in (".", ".."):
            raise ValueError(f"Traversal segment in glob pattern: {pattern!r}")
        if ":" in part:
            raise ValueError(f"Colon in glob pattern segment: {pattern!r}")
    return "/".join(parts)


def resolve_ignore_patterns(
    ignore: Sequence[str] | None = None,
    *,
    include_default_ignore: bool = True,
) -> list[str]:
    """Merge default ignore patterns with user-provided ignore globs."""
    merged: list[str] = []
    if include_default_ignore:
        for pat in DEFAULT_IGNORE_PATTERNS:
            norm = validate_glob_pattern(pat)
            if norm not in merged:
                merged.append(norm)
    if ignore is not None:
        for pat in ignore:
            norm = validate_glob_pattern(pat)
            if norm not in merged:
                merged.append(norm)
    return merged


def _match_segment(text: str, pattern: str) -> bool:
    """Linear/bounded single-segment glob match supporting '*' and '?' without regex."""
    ti = 0
    pi = 0
    star_pi = -1
    star_ti = 0
    tlen = len(text)
    plen = len(pattern)

    while ti < tlen:
        if pi < plen and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < plen and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False

    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


def match_glob(rel_path: str, pattern: str, *, case_sensitive: bool = True) -> bool:
    """Match a canonical relative POSIX path against a glob pattern ('*', '?', '**')."""
    norm_pattern = validate_glob_pattern(pattern)
    if not case_sensitive:
        rel_path = rel_path.lower()
        norm_pattern = norm_pattern.lower()

    path_parts = rel_path.split("/")
    pat_parts = norm_pattern.split("/")
    plen = len(pat_parts)
    slen = len(path_parts)

    dp: list[bool] = [False] * (slen + 1)
    dp[0] = True
    for pi in range(plen):
        pat = pat_parts[pi]
        next_dp: list[bool] = [False] * (slen + 1)
        if pat == "**":
            if pi == plen - 1 and plen > 1:
                seen_prev = False
                for si in range(slen + 1):
                    next_dp[si] = seen_prev
                    if dp[si]:
                        seen_prev = True
            else:
                matched = False
                for si in range(slen + 1):
                    if dp[si]:
                        matched = True
                    next_dp[si] = matched
        else:
            for si in range(slen):
                if dp[si] and _match_segment(path_parts[si], pat):
                    next_dp[si + 1] = True
        dp = next_dp
    return dp[slen]


def safe_resolve_root(root: str | Path) -> Path:
    """Validate that root exists, is a real directory, and is not a symlink/reparse point."""
    try:
        raw_s = os.fspath(root)
    except TypeError as exc:
        raise ValueError("Root path must be a path string or PathLike") from exc
    if not isinstance(raw_s, str) or not raw_s.strip():
        raise ValueError("Root path must be non-empty")
    if has_control_chars(raw_s):
        raise ValueError("Root path contains forbidden control characters")
    root_path = Path(raw_s)
    try:
        st = os.lstat(root_path)
    except OSError as exc:
        raise ValueError(f"Root directory is not accessible: {exc.strerror or exc}") from exc
    if is_symlink_or_reparse(st):
        raise ValueError("Root directory must not be a symlink or reparse point")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError("Root path must be a directory")
    return root_path.resolve(strict=True)


_WIN32_NO_REPARSE_API: tuple[Any, Any, Any, Any, int] | None = None


def _get_win32_no_reparse_api() -> tuple[Any, Any, Any, Any, int]:
    """Lazily initialize Win32 kernel32 bindings and structs once per process."""
    global _WIN32_NO_REPARSE_API
    if _WIN32_NO_REPARSE_API is not None:
        return _WIN32_NO_REPARSE_API

    import ctypes
    from ctypes import wintypes
    import msvcrt

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", _FILETIME),
            ("ftLastAccessTime", _FILETIME),
            ("ftLastWriteTime", _FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    kernel32.GetFileType.restype = wintypes.DWORD
    kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    invalid_handle_value = ctypes.c_void_p(-1).value
    _WIN32_NO_REPARSE_API = (ctypes, msvcrt, kernel32, _BY_HANDLE_FILE_INFORMATION, invalid_handle_value)
    return _WIN32_NO_REPARSE_API


def _open_regular_file_windows_no_reparse(target_path: Path) -> int:
    """Open `target_path` on Windows with FILE_FLAG_OPEN_REPARSE_POINT and verify regular disk file."""
    ctypes_mod, msvcrt_mod, kernel32, bhfi_cls, invalid_handle_value = _get_win32_no_reparse_api()

    generic_read = 0x80000000
    file_share_all = 0x00000007
    open_existing = 3
    file_flag_open_reparse_point = 0x00200000
    file_attribute_directory = 0x10
    file_type_disk = 0x0001

    handle = kernel32.CreateFileW(
        os.fspath(target_path),
        generic_read,
        file_share_all,
        None,
        open_existing,
        file_flag_open_reparse_point,
        None,
    )
    if not handle or handle == invalid_handle_value:
        raise ctypes_mod.WinError(ctypes_mod.get_last_error())

    transferred = False
    try:
        if kernel32.GetFileType(handle) != file_type_disk:
            raise NotRegularFileError("Target is not a regular disk file")
        info = bhfi_cls()
        if not kernel32.GetFileInformationByHandle(handle, ctypes_mod.byref(info)):
            raise ctypes_mod.WinError(ctypes_mod.get_last_error())
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise NotRegularFileError("Target is a symlink or reparse point")
        if info.dwFileAttributes & file_attribute_directory:
            raise NotRegularFileError("Target is a directory, not a regular file")
        fd = msvcrt_mod.open_osfhandle(int(handle), os.O_RDONLY | os.O_BINARY)
        transferred = True
        return fd
    finally:
        if not transferred:
            kernel32.CloseHandle(handle)


def _verify_ancestors_no_reparse(root_resolved: Path, rel_parts: Sequence[str]) -> Path:
    """Walk `root_resolved` and intermediate directories via lstat, failing closed on any reparse point."""
    cur = root_resolved
    st_root = os.lstat(cur)
    if is_symlink_or_reparse(st_root) or not stat.S_ISDIR(st_root.st_mode):
        raise NotRegularFileError("Root directory became invalid or reparse point")
    for part in rel_parts[:-1]:
        cur = cur / part
        st_dir = os.lstat(cur)
        if is_symlink_or_reparse(st_dir) or not stat.S_ISDIR(st_dir.st_mode):
            raise NotRegularFileError(f"Ancestor directory is a symlink or reparse point: {part!r}")
    return cur / rel_parts[-1]


def open_regular_file_confined(root_resolved: Path, rel_parts: Sequence[str]) -> int:
    """Open a regular file safely under root_resolved without following symlinks or reparse points."""
    if not rel_parts:
        raise ValueError("Relative path segments must not be empty")

    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    use_dir_fd = (os.open in os.supports_dir_fd) and hasattr(os, "O_DIRECTORY")

    if use_dir_fd:
        dir_flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        root_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NONBLOCK", 0)
        dir_fd = os.open(os.fspath(root_resolved), root_flags)
        try:
            for part in rel_parts[:-1]:
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                old_fd = dir_fd
                dir_fd = next_fd
                os.close(old_fd)
            fd = os.open(rel_parts[-1], file_flags, dir_fd=dir_fd)
        finally:
            os.close(dir_fd)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise NotRegularFileError("Target is not a regular file")
        except Exception:
            os.close(fd)
            raise
        return fd

    # Non-dir_fd platforms (notably Windows): pre-open ancestor+target lstat, atomic no-reparse open,
    # and post-open (st_dev, st_ino) + ancestor re-verification (strictly fail-closed against TOCTOU).
    target_path = _verify_ancestors_no_reparse(root_resolved, rel_parts)
    st_pre = os.lstat(target_path)
    if is_symlink_or_reparse(st_pre) or not stat.S_ISREG(st_pre.st_mode):
        raise NotRegularFileError("Target is not a regular file or is a reparse point")

    if os.name == "nt":
        fd = _open_regular_file_windows_no_reparse(target_path)
    else:
        fd = os.open(os.fspath(target_path), file_flags)

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise NotRegularFileError("Target is not a regular file")
        if not os.path.samestat(st_pre, fst):
            raise NotRegularFileError("TOCTOU swap detected between lstat and open")
        _verify_ancestors_no_reparse(root_resolved, rel_parts)
        st_post = os.lstat(target_path)
        if is_symlink_or_reparse(st_post) or not os.path.samestat(st_post, fst):
            raise NotRegularFileError("TOCTOU swap or reparse point detected after open")
    except Exception:
        os.close(fd)
        raise
    return fd


def _hash_file_sha256(root_resolved: Path, rel_parts: Sequence[str]) -> tuple[str, int]:
    """Compute SHA-256 hex digest and byte length for a regular file without following symlinks."""
    hasher = hashlib.sha256()
    total_bytes = 0
    fd = open_regular_file_confined(root_resolved, rel_parts)
    try:
        with os.fdopen(fd, "rb", closefd=False) as handle:
            while True:
                chunk = handle.read(_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
                total_bytes += len(chunk)
    finally:
        os.close(fd)
    return hasher.hexdigest(), total_bytes


def _is_ignored(rel_path: str, ignore_patterns: Sequence[str]) -> bool:
    case_sensitive = os.name != "nt"
    return any(match_glob(rel_path, pat, case_sensitive=case_sensitive) for pat in ignore_patterns)


def snapshot_tree(
    root: str | Path,
    ignore: Sequence[str] | None = None,
    *,
    include_default_ignore: bool = True,
) -> dict[str, Any]:
    """Build a deterministic SHA-256 snapshot of all regular files under root."""
    root_resolved = safe_resolve_root(root)
    ignore_patterns = resolve_ignore_patterns(ignore, include_default_ignore=include_default_ignore)

    files: dict[str, dict[str, Any]] = {}
    anomalies: list[dict[str, str]] = []

    stack: list[tuple[Path, str]] = [(root_resolved, "")]
    while stack:
        current_dir, rel_dir = stack.pop()
        try:
            with os.scandir(current_dir) as iterator:
                entries = sorted(iterator, key=lambda entry: entry.name)
        except OSError as exc:
            anomalies.append(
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
                anomalies.append(
                    {
                        "code": "unsafe_path_name",
                        "path": rel_path,
                        "detail": "Entry name contains unsafe characters or traversal syntax",
                    }
                )
                continue

            if is_reserved_windows_name(name):
                anomalies.append(
                    {
                        "code": "reserved_windows_name",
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
                anomalies.append(
                    {
                        "code": "os_error",
                        "path": rel_path,
                        "detail": f"{type(exc).__name__}: {exc.strerror or exc}",
                    }
                )
                continue

            if is_symlink_or_reparse(st):
                anomalies.append(
                    {
                        "code": "symlink_or_reparse",
                        "path": rel_path,
                        "detail": "Symlink or reparse point is forbidden",
                    }
                )
                continue

            if stat.S_ISDIR(st.st_mode):
                dirs_to_visit.append((entry_path, rel_path))
            elif stat.S_ISREG(st.st_mode):
                try:
                    digest, size = _hash_file_sha256(root_resolved, rel_path.split("/"))
                except NotRegularFileError:
                    anomalies.append(
                        {
                            "code": "non_regular_file",
                            "path": rel_path,
                            "detail": "Target is not a regular file when opened",
                        }
                    )
                    continue
                except OSError as exc:
                    anomalies.append(
                        {
                            "code": "os_error",
                            "path": rel_path,
                            "detail": f"{type(exc).__name__}: {exc.strerror or exc}",
                        }
                    )
                    continue
                files[rel_path] = {"sha256": digest, "size": size}
            else:
                anomalies.append(
                    {
                        "code": "non_regular_file",
                        "path": rel_path,
                        "detail": "Special filesystem entry is not a regular file",
                    }
                )

        for item in reversed(dirs_to_visit):
            stack.append(item)

    sorted_files = {k: files[k] for k in sorted(files)}
    anomalies.sort(key=lambda item: (item["path"], item["code"], item["detail"]))
    return {
        "schema_version": 1,
        "ignore": ignore_patterns,
        "files": sorted_files,
        "anomalies": anomalies,
    }


def _validate_snapshot_anomalies(
    snap: Mapping[str, Any],
    label: str,
    violations: list[dict[str, str]],
) -> None:
    """Validate snapshot anomalies list and fail closed if any anomaly is present."""
    if not isinstance(snap, Mapping):
        return
    raw_anomalies = snap.get("anomalies", [])
    if not isinstance(raw_anomalies, list):
        violations.append(
            {
                "code": "invalid_snapshot",
                "path": "",
                "detail": f"{label} snapshot 'anomalies' field must be a list",
            }
        )
        return
    for anomaly in raw_anomalies:
        if isinstance(anomaly, Mapping):
            violations.append(
                {
                    "code": "snapshot_anomaly",
                    "path": str(anomaly.get("path", "")),
                    "detail": f"{label} snapshot {anomaly.get('code', 'anomaly')}: {anomaly.get('detail', '')}",
                }
            )
        else:
            violations.append(
                {
                    "code": "snapshot_anomaly",
                    "path": "",
                    "detail": f"Malformed anomaly entry in {label} snapshot",
                }
            )


def _extract_snapshot_files(
    snap: Mapping[str, Any],
    label: str,
    violations: list[dict[str, str]],
) -> dict[str, str]:
    """Validate snapshot mapping and extract {canonical_rel_path: sha256}."""
    if not isinstance(snap, Mapping):
        violations.append(
            {
                "code": "invalid_snapshot",
                "path": "",
                "detail": f"{label} snapshot must be a mapping",
            }
        )
        return {}
    raw_files = snap.get("files")
    if not isinstance(raw_files, Mapping):
        violations.append(
            {
                "code": "invalid_snapshot",
                "path": "",
                "detail": f"{label} snapshot missing valid 'files' mapping",
            }
        )
        return {}

    extracted: dict[str, str] = {}
    for raw_path, meta in raw_files.items():
        try:
            canon = validate_relative_path(raw_path)
        except ValueError as exc:
            violations.append(
                {
                    "code": "invalid_snapshot_path",
                    "path": str(raw_path),
                    "detail": f"{label} snapshot contains unsafe path: {exc}",
                }
            )
            continue

        if canon in extracted:
            violations.append(
                {
                    "code": "duplicate_snapshot_path",
                    "path": canon,
                    "detail": f"{label} snapshot contains duplicate canonical path ({raw_path!r})",
                }
            )
            continue

        if isinstance(meta, Mapping):
            digest = meta.get("sha256")
        elif isinstance(meta, str):
            digest = meta
        else:
            digest = None
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(ch not in _HEX_CHARS for ch in digest)
        ):
            violations.append(
                {
                    "code": "invalid_snapshot_hash",
                    "path": canon,
                    "detail": f"{label} snapshot entry has invalid SHA-256 digest",
                }
            )
            continue
        extracted[canon] = digest.lower()
    return extracted


def verify_closed_scope(
    before_snap: Mapping[str, Any],
    after_snap: Mapping[str, Any],
    allowed_globs: Sequence[str],
    forbidden_globs: Sequence[str] = (),
    *,
    declared_modified: Sequence[str] | None = None,
    allow_deletions: bool = True,
    ignore: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compute real tree diff and enforce closed-contract scope rules (fail-closed)."""
    violations: list[dict[str, str]] = []

    before_files = _extract_snapshot_files(before_snap, "before", violations)
    after_files = _extract_snapshot_files(after_snap, "after", violations)

    _validate_snapshot_anomalies(before_snap, "before", violations)
    _validate_snapshot_anomalies(after_snap, "after", violations)

    if ignore:
        norm_ignore: list[str] = []
        for pat in ignore:
            try:
                norm_ignore.append(validate_glob_pattern(pat))
            except ValueError as exc:
                violations.append(
                    {
                        "code": "invalid_glob_pattern",
                        "path": str(pat),
                        "detail": f"Invalid ignore pattern: {exc}",
                    }
                )
        if norm_ignore:
            before_files = {
                p: h for p, h in before_files.items() if not _is_ignored(p, norm_ignore)
            }
            after_files = {
                p: h for p, h in after_files.items() if not _is_ignored(p, norm_ignore)
            }

    norm_allowed: list[str] = []
    for pat in allowed_globs:
        try:
            norm_allowed.append(validate_glob_pattern(pat))
        except ValueError as exc:
            violations.append(
                {
                    "code": "invalid_glob_pattern",
                    "path": str(pat),
                    "detail": f"Invalid allowed_globs pattern: {exc}",
                }
            )

    norm_forbidden: list[str] = []
    for pat in forbidden_globs:
        try:
            norm_forbidden.append(validate_glob_pattern(pat))
        except ValueError as exc:
            violations.append(
                {
                    "code": "invalid_glob_pattern",
                    "path": str(pat),
                    "detail": f"Invalid forbidden_globs pattern: {exc}",
                }
            )

    before_keys = set(before_files)
    after_keys = set(after_files)

    created = sorted(after_keys - before_keys)
    deleted = sorted(before_keys - after_keys)
    common = sorted(before_keys & after_keys)
    modified = [p for p in common if before_files[p] != after_files[p]]
    unchanged_count = len(common) - len(modified)

    touched_events: list[tuple[str, str]] = (
        [(p, "created") for p in created]
        + [(p, "modified") for p in modified]
        + [(p, "deleted") for p in deleted]
    )

    for rel_path, change_type in touched_events:
        is_forbidden = any(
            match_glob(rel_path, pat, case_sensitive=True)
            or match_glob(rel_path, pat, case_sensitive=False)
            for pat in norm_forbidden
        )
        if is_forbidden:
            violations.append(
                {
                    "code": "forbidden_path_touched",
                    "path": rel_path,
                    "detail": f"Forbidden path was {change_type}",
                }
            )
            continue

        is_allowed = bool(norm_allowed) and any(
            match_glob(rel_path, pat, case_sensitive=True) for pat in norm_allowed
        )
        if not is_allowed:
            violations.append(
                {
                    "code": "out_of_scope_change",
                    "path": rel_path,
                    "detail": f"Path was {change_type} outside allowed_globs",
                }
            )
            continue

        if change_type == "deleted" and not allow_deletions:
            violations.append(
                {
                    "code": "deletion_not_allowed",
                    "path": rel_path,
                    "detail": "File deletion is disallowed by contract",
                }
            )

    created_set = set(created)
    modified_set = set(modified)
    deleted_set = set(deleted)

    if declared_modified is not None:
        for raw_declared in declared_modified:
            try:
                canon = validate_relative_path(raw_declared)
            except ValueError as exc:
                violations.append(
                    {
                        "code": "invalid_declared_path",
                        "path": str(raw_declared),
                        "detail": str(exc),
                    }
                )
                continue

            if canon in created_set or canon in modified_set:
                continue
            if canon in before_files and canon in after_files:
                violations.append(
                    {
                        "code": "declared_modified_unchanged",
                        "path": canon,
                        "detail": "Declared modified file is unchanged on disk",
                    }
                )
            elif canon in deleted_set:
                violations.append(
                    {
                        "code": "declared_modified_deleted",
                        "path": canon,
                        "detail": "Declared modified file was deleted instead of modified",
                    }
                )
            else:
                violations.append(
                    {
                        "code": "declared_modified_missing",
                        "path": canon,
                        "detail": "Declared modified file does not exist on disk",
                    }
                )

    violations.sort(key=lambda item: (item["path"], item["code"], item["detail"]))
    return {
        "passed": len(violations) == 0,
        "allowed_globs": norm_allowed,
        "forbidden_globs": norm_forbidden,
        "created": created,
        "modified": modified,
        "deleted": deleted,
        "unchanged_count": unchanged_count,
        "violations": violations,
    }
