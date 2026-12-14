"""Deterministic file-integrity and third-party tool-schema drift verification.

Pure Python 3.10+ standard library (zero external dependencies, zero network,
zero subprocess execution). Designed for fail-closed detection of silent edits
to watched repository files and third-party MCP/tool schema directories.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any, Mapping, Sequence

from closed_contract_eval.scope import (
    NotRegularFileError,
    has_control_chars,
    is_reserved_windows_name,
    is_symlink_or_reparse,
    match_glob,
    open_regular_file_confined,
    resolve_ignore_patterns,
    safe_resolve_root,
    validate_glob_pattern,
    validate_relative_path,
)

SUPPORTED_ALGORITHMS: frozenset[str] = frozenset({"sha256", "md5"})
SCHEMA_EXTENSIONS: frozenset[str] = frozenset({".json", ".md", ".yaml", ".yml"})

# Hardcoded fail-closed exclusions: secret/credential files are never opened or hashed.
EXCLUDED_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".env.rdagent",
        ".env.encrypted",
        "rdagent.env",
        ".vault_key",
        "settings.json",
        "mcp_config.json",
    }
)
EXCLUDED_EXTENSIONS: tuple[str, ...] = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".kdbx",
    ".ppk",
)
EXCLUDED_NAME_SUBSTRINGS: tuple[str, ...] = (
    "secret",
    "token",
    "credential",
    "private_key",
    "id_rsa",
    "id_ed25519",
)

_HEX_RE_BY_ALGO: dict[str, re.Pattern[str]] = {
    "sha256": re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII),
    "md5": re.compile(r"\A[0-9a-f]{32}\Z", re.ASCII),
}
_ALLOWED_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "algorithm",
        "include_globs",
        "tool_schema_dirs",
        "files",
        "tool_schemas",
        "excluded_skipped",
        "anomalies",
    }
)
_CHUNK_SIZE = 65536


def is_excluded_sensitive_name(name: str) -> bool:
    """Return True if a filename or directory name matches hardcoded secret exclusions."""
    low = name.lower()
    if (
        low in EXCLUDED_FILENAMES
        or low.startswith(".env.")
        or low.endswith(".env")
        or low.endswith(EXCLUDED_EXTENSIONS)
    ):
        return True
    return any(part in low for part in EXCLUDED_NAME_SUBSTRINGS)


def _is_unsafe_entry_name(name: str) -> bool:
    """Return True if a directory entry name violates cross-platform safe path rules."""
    if not name or name in (".", ".."):
        return True
    if has_control_chars(name) or ":" in name or "/" in name or "\\" in name:
        return True
    if name.endswith((" ", ".")):
        return True
    return is_reserved_windows_name(name)


def _validate_algorithm(algorithm: str) -> str:
    if type(algorithm) is not str or algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(
            f"Unsupported hash algorithm {algorithm!r}; expected one of {sorted(SUPPORTED_ALGORITHMS)}"
        )
    return algorithm


def _is_unc_or_device_prefix(raw_s: str) -> bool:
    """Return True if a path starts with UNC (\\\\, //) or Win32 device namespace prefixes."""
    return len(raw_s) >= 2 and raw_s[0] in ("\\", "/") and raw_s[1] in ("\\", "/")


def _is_valid_ascii_win_drive_prefix(raw_s: str) -> bool:
    """Return True iff `raw_s` starts with an ASCII Windows drive root (e.g. C:\\ or C:/)."""
    return (
        os.name == "nt"
        and len(raw_s) >= 3
        and raw_s[0].isascii()
        and raw_s[0].isalpha()
        and raw_s[1] == ":"
        and raw_s[2] in ("\\", "/")
        and ":" not in raw_s[2:]
    )


def _check_raw_ancestors_no_reparse(path: Path) -> None:
    """Reject any symlink or Windows reparse point on `path` or any existing ancestor (un-resolved)."""
    abs_path = Path(os.path.abspath(os.fspath(path)))
    for anc in (abs_path, *abs_path.parents):
        if os.path.lexists(anc):
            st = os.lstat(anc)
            if is_symlink_or_reparse(st):
                raise ValueError(
                    f"Symlink or reparse point forbidden in path ancestor: {anc.name!r}"
                )


def _check_raw_prefix_walk_no_reparse(raw_s: str) -> None:
    """Walk every raw un-normalized path prefix via lstat BEFORE abspath/normpath collapses '..'."""
    if _is_unc_or_device_prefix(raw_s):
        raise ValueError("UNC and Win32 device namespace paths are forbidden")

    if ":" in raw_s:
        if not _is_valid_ascii_win_drive_prefix(raw_s):
            raise ValueError("Root path must not contain colons, drive-relative paths, or NTFS ADS")
        base = raw_s[:2] + os.sep
        tail = raw_s[3:]
    elif raw_s.startswith(("/", "\\")):
        base = (os.path.splitdrive(os.getcwd())[0] + os.sep) if os.name == "nt" else "/"
        tail = raw_s[1:]
    else:
        cwd = os.getcwd()
        _check_raw_ancestors_no_reparse(Path(cwd))
        base = cwd
        tail = raw_s

    cur = base
    if os.path.lexists(cur):
        st_base = os.lstat(cur)
        if is_symlink_or_reparse(st_base):
            raise ValueError(f"Symlink or reparse point forbidden in path ancestor: {cur!r}")

    for seg in re.split(r"[/\\]", tail):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not os.path.lexists(cur):
                raise ValueError("Root path contains '..' after nonexistent segment")
            st_prev = os.lstat(cur)
            if is_symlink_or_reparse(st_prev):
                raise ValueError(
                    f"Symlink or reparse point forbidden before '..': {Path(cur).name!r}"
                )
            cur = os.path.join(cur, "..")
            if os.path.lexists(cur):
                st_up = os.lstat(cur)
                if is_symlink_or_reparse(st_up):
                    raise ValueError("Symlink or reparse point forbidden in '..' traversal")
            continue
        cur = os.path.join(cur, seg)
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if is_symlink_or_reparse(st):
                raise ValueError(
                    f"Symlink or reparse point forbidden in path ancestor: {seg!r}"
                )


def _safe_resolve_root_strict(root: str | Path) -> Path:
    """Validate `root` and all raw un-normalized prefixes BEFORE resolving symlinks/junctions."""
    try:
        raw_s = os.fspath(root)
    except TypeError as exc:
        raise ValueError("Root path must be a path string or PathLike") from exc
    if not isinstance(raw_s, str) or not raw_s.strip():
        raise ValueError("Root path must be non-empty")
    if has_control_chars(raw_s):
        raise ValueError("Root path contains forbidden control characters")
    _check_raw_prefix_walk_no_reparse(raw_s)
    root_path = Path(raw_s)
    abs_lexical = Path(os.path.abspath(raw_s))
    _check_raw_ancestors_no_reparse(abs_lexical)
    resolved = safe_resolve_root(root_path)
    _check_raw_ancestors_no_reparse(resolved)
    try:
        if not os.path.samefile(abs_lexical, resolved):
            raise ValueError(
                "Root path lexical target differs from resolved directory (symlink traversal)"
            )
    except OSError as exc:
        raise ValueError(
            f"Unable to verify canonical root identity: {exc.strerror or exc}"
        ) from exc
    return resolved


def _hash_regular_file(root_resolved: Path, rel_parts: Sequence[str], algorithm: str) -> str:
    """Hash a confined regular file in chunks using `open_regular_file_confined`."""
    fd = open_regular_file_confined(root_resolved, rel_parts)
    try:
        hasher = hashlib.new(algorithm)
        while True:
            chunk = os.read(fd, _CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
        return hasher.hexdigest()
    finally:
        os.close(fd)


def _hash_tool_schema_dir(
    root_resolved: Path,
    dir_rel: str,
    algorithm: str,
    anomalies: list[dict[str, str]],
) -> tuple[str | None, int]:
    """Compute a deterministic Merkle digest for a third-party tool/MCP schema directory.

    Hashes both recognized schema files (`SCHEMA`) and any other regular non-excluded
    files (`OTHER`) so silent edits to adjacent prompts or helper scripts are caught.
    Fails closed (anomaly) if the directory contains zero hashable regular files.
    """
    excluded_count = 0
    parts = dir_rel.split("/")
    for seg in parts:
        if is_excluded_sensitive_name(seg):
            anomalies.append({"path": dir_rel, "reason": "excluded_sensitive_directory"})
            return None, excluded_count

    # Walk each path segment under root_resolved verifying no symlink/reparse point
    cur = root_resolved
    for idx, seg in enumerate(parts):
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except OSError as exc:
            anomalies.append(
                {
                    "path": "/".join(parts[: idx + 1]),
                    "reason": f"missing_or_unreadable_tool_schema_dir:{exc.strerror or type(exc).__name__}",
                }
            )
            return None, excluded_count
        if is_symlink_or_reparse(st):
            anomalies.append(
                {
                    "path": "/".join(parts[: idx + 1]),
                    "reason": "symlink_or_reparse_in_tool_schema_dir",
                }
            )
            return None, excluded_count
        if not stat.S_ISDIR(st.st_mode):
            anomalies.append(
                {
                    "path": "/".join(parts[: idx + 1]),
                    "reason": "tool_schema_target_not_a_directory",
                }
            )
            return None, excluded_count

    entries: list[tuple[str, str, str]] = []
    stack: list[tuple[Path, tuple[str, ...]]] = [(cur, tuple(parts))]
    visited_dirs: set[str] = set()

    while stack:
        current_dir, rel_tuple = stack.pop()
        real_key = os.path.normcase(os.path.realpath(current_dir))
        if real_key in visited_dirs:
            continue
        visited_dirs.add(real_key)

        try:
            with os.scandir(current_dir) as it:
                dir_entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            anomalies.append(
                {
                    "path": "/".join(rel_tuple),
                    "reason": f"unreadable_tool_schema_dir:{exc.strerror or type(exc).__name__}",
                }
            )
            return None, excluded_count

        for ent in dir_entries:
            name = ent.name
            child_parts = (*rel_tuple, name)
            child_rel = "/".join(child_parts)
            if _is_unsafe_entry_name(name):
                anomalies.append({"path": child_rel, "reason": "unsafe_filename_in_tool_schema_dir"})
                continue
            if is_excluded_sensitive_name(name):
                excluded_count += 1
                continue

            try:
                st = os.lstat(ent.path)
            except OSError as exc:
                anomalies.append(
                    {
                        "path": child_rel,
                        "reason": f"lstat_error:{exc.strerror or type(exc).__name__}",
                    }
                )
                continue

            if is_symlink_or_reparse(st):
                anomalies.append(
                    {"path": child_rel, "reason": "symlink_or_reparse_in_tool_schema_dir"}
                )
                continue

            if stat.S_ISDIR(st.st_mode):
                stack.append((Path(ent.path), child_parts))
            elif stat.S_ISREG(st.st_mode):
                inner_rel = "/".join(child_parts[len(parts) :])
                suffix = Path(name).suffix.lower()
                kind = "SCHEMA" if suffix in SCHEMA_EXTENSIONS else "OTHER"
                try:
                    digest = _hash_regular_file(root_resolved, child_parts, algorithm)
                except (OSError, NotRegularFileError, ValueError) as exc:
                    anomalies.append(
                        {
                            "path": child_rel,
                            "reason": f"read_error:{type(exc).__name__}",
                        }
                    )
                    continue
                entries.append((kind, inner_rel, digest))
            else:
                anomalies.append(
                    {"path": child_rel, "reason": "non_regular_entry_in_tool_schema_dir"}
                )

    if not entries:
        anomalies.append({"path": dir_rel, "reason": "empty_tool_schema_dir"})
        return None, excluded_count

    merkle = hashlib.new(algorithm)
    for kind, inner_rel, digest in sorted(entries):
        merkle.update(f"{kind}\0{inner_rel}\0{digest}\n".encode("utf-8"))
    return merkle.hexdigest(), excluded_count


def build_integrity_manifest(
    root: str | Path,
    *,
    include_globs: Sequence[str] | None = None,
    tool_schema_dirs: Sequence[str] | None = None,
    algorithm: str = "sha256",
    ignore: Sequence[str] | None = None,
    include_default_ignore: bool = True,
) -> dict[str, Any]:
    """Build a deterministic integrity manifest for watched files and tool-schema directories."""
    algo = _validate_algorithm(algorithm)
    root_resolved = _safe_resolve_root_strict(root)
    ignore_patterns = resolve_ignore_patterns(ignore, include_default_ignore=include_default_ignore)
    ignore_case_sensitive = os.name != "nt"

    norm_tool_dirs: list[str] = []
    if tool_schema_dirs is not None:
        for raw_d in tool_schema_dirs:
            norm_d = validate_relative_path(raw_d)
            if norm_d not in norm_tool_dirs:
                norm_tool_dirs.append(norm_d)
    norm_tool_dirs.sort()

    norm_globs: list[str] = []
    if include_globs is not None:
        for raw_g in include_globs:
            norm_g = validate_glob_pattern(raw_g)
            if norm_g not in norm_globs:
                norm_globs.append(norm_g)
    elif not norm_tool_dirs:
        norm_globs = ["**"]

    files: dict[str, str] = {}
    tool_schemas: dict[str, str] = {}
    anomalies: list[dict[str, str]] = []
    excluded_skipped = 0

    if norm_globs:
        stack: list[tuple[Path, tuple[str, ...]]] = [(root_resolved, ())]
        visited: set[str] = set()
        while stack:
            current_dir, rel_tuple = stack.pop()
            real_key = os.path.normcase(os.path.realpath(current_dir))
            if real_key in visited:
                continue
            visited.add(real_key)

            try:
                with os.scandir(current_dir) as it:
                    dir_entries = sorted(it, key=lambda e: e.name)
            except OSError as exc:
                anomalies.append(
                    {
                        "path": "/".join(rel_tuple) or ".",
                        "reason": f"unreadable_directory:{exc.strerror or type(exc).__name__}",
                    }
                )
                continue

            for ent in dir_entries:
                name = ent.name
                child_parts = (*rel_tuple, name)
                child_rel = "/".join(child_parts)

                if any(
                    match_glob(child_rel, pat, case_sensitive=ignore_case_sensitive)
                    for pat in ignore_patterns
                ):
                    continue
                if _is_unsafe_entry_name(name):
                    anomalies.append({"path": child_rel, "reason": "unsafe_filename"})
                    continue
                if is_excluded_sensitive_name(name):
                    excluded_skipped += 1
                    continue

                try:
                    st = os.lstat(ent.path)
                except OSError as exc:
                    anomalies.append(
                        {"path": child_rel, "reason": f"lstat_error:{type(exc).__name__}"}
                    )
                    continue

                if is_symlink_or_reparse(st):
                    anomalies.append({"path": child_rel, "reason": "symlink_or_reparse_point"})
                    continue

                if stat.S_ISDIR(st.st_mode):
                    stack.append((Path(ent.path), child_parts))
                elif stat.S_ISREG(st.st_mode):
                    if any(match_glob(child_rel, pat) for pat in norm_globs):
                        try:
                            files[child_rel] = _hash_regular_file(
                                root_resolved, child_parts, algo
                            )
                        except (OSError, NotRegularFileError, ValueError) as exc:
                            anomalies.append(
                                {"path": child_rel, "reason": f"read_error:{type(exc).__name__}"}
                            )
                else:
                    anomalies.append({"path": child_rel, "reason": "non_regular_file"})

    for dir_rel in norm_tool_dirs:
        digest, dir_excluded = _hash_tool_schema_dir(root_resolved, dir_rel, algo, anomalies)
        excluded_skipped += dir_excluded
        if digest is not None:
            tool_schemas[dir_rel] = digest

    anomalies.sort(key=lambda item: (item["path"], item["reason"]))
    return {
        "schema_version": 1,
        "algorithm": algo,
        "include_globs": norm_globs,
        "tool_schema_dirs": norm_tool_dirs,
        "files": dict(sorted(files.items())),
        "tool_schemas": dict(sorted(tool_schemas.items())),
        "excluded_skipped": excluded_skipped,
        "anomalies": anomalies,
    }


def _validate_manifest_output_path(
    raw_output: str | Path,
    *,
    label: str = "Manifest output",
) -> Path:
    """Validate JSON output path syntax before touching the filesystem."""
    raw_s = os.fspath(raw_output)
    if not isinstance(raw_s, str) or not raw_s.strip():
        raise ValueError(f"{label} path must be non-empty")
    if has_control_chars(raw_s):
        raise ValueError(f"{label} path contains forbidden control characters")
    if _is_unc_or_device_prefix(raw_s):
        raise ValueError(f"{label} path must not use UNC or Win32 device namespace prefixes")

    # Allow ':' ONLY as a valid ASCII Windows absolute drive prefix (e.g. C:\... or C:/...)
    valid_win_drive = _is_valid_ascii_win_drive_prefix(raw_s)
    if ":" in raw_s and not valid_win_drive:
        raise ValueError(f"{label} path must not contain colons or NTFS ADS")

    # Split raw path segments before abspath to reject '..' traversal and unsafe names
    tail = raw_s[3:] if valid_win_drive else raw_s
    raw_segments = [seg for seg in re.split(r"[/\\]", tail) if seg != ""]
    if not raw_segments:
        raise ValueError(f"{label} path has no filename")
    for seg in raw_segments:
        if seg == "..":
            raise ValueError(f"{label} path must not contain '..' segments")
        if seg == ".":
            continue
        if seg.endswith((" ", ".")) or is_reserved_windows_name(seg) or is_excluded_sensitive_name(seg):
            raise ValueError(f"Forbidden path segment in {label.lower()} path: {seg!r}")

    target = Path(raw_s)
    if target.suffix.lower() != ".json":
        raise ValueError(f"{label} path must use .json extension")
    return target


def _ensure_safe_parent_dir(
    abs_parent: Path,
    root_resolved: Path | None,
) -> Path:
    """Verify all existing ancestors are symlink/reparse-free BEFORE creating missing dirs."""
    _check_raw_ancestors_no_reparse(abs_parent)

    missing_parts: list[str] = []
    cur = abs_parent
    while not os.path.lexists(cur):
        missing_parts.append(cur.name)
        nxt = cur.parent
        if nxt == cur:
            raise ValueError(f"Cannot resolve existing ancestor for {abs_parent}")
        cur = nxt

    st_existing = os.lstat(cur)
    if is_symlink_or_reparse(st_existing) or not stat.S_ISDIR(st_existing.st_mode):
        raise ValueError(f"Existing ancestor is not a regular directory: {cur.name!r}")

    real_existing = Path(os.path.realpath(cur))
    if root_resolved is not None:
        norm_root = os.path.normcase(str(root_resolved))
        norm_exist = os.path.normcase(str(real_existing))
        try:
            if os.path.commonpath([norm_root, norm_exist]) != norm_root:
                raise ValueError("Manifest output path escapes confinement root")
        except ValueError as exc:
            raise ValueError("Manifest output path escapes confinement root") from exc

    # Create missing subdirectories segment-by-segment with reparse checks
    build_cur = real_existing
    for part in reversed(missing_parts):
        if _is_unsafe_entry_name(part) or is_excluded_sensitive_name(part):
            raise ValueError(f"Forbidden directory segment: {part!r}")
        build_cur = build_cur / part
        if not os.path.lexists(build_cur):
            os.mkdir(build_cur)
        st_sub = os.lstat(build_cur)
        if is_symlink_or_reparse(st_sub) or not stat.S_ISDIR(st_sub.st_mode):
            raise ValueError(f"Directory creation target became unsafe: {part!r}")

    return Path(os.path.realpath(build_cur))


def _write_json_atomic_safe(
    payload: Mapping[str, Any],
    output_path: str | Path,
    *,
    root: str | Path | None = None,
    label: str = "Manifest output",
) -> Path:
    """Atomically write a JSON object with pre-mkdir anti-symlink/reparse/ADS/UNC checks."""
    raw_target = _validate_manifest_output_path(output_path, label=label)
    root_resolved: Path | None = None
    if root is not None:
        root_resolved = _safe_resolve_root_strict(root)

    abs_target = Path(os.path.abspath(os.fspath(raw_target)))
    if root_resolved is not None:
        norm_root = os.path.normcase(str(root_resolved))
        norm_target = os.path.normcase(str(abs_target))
        try:
            if os.path.commonpath([norm_root, norm_target]) != norm_root:
                raise ValueError(f"{label} path escapes confinement root")
        except ValueError as exc:
            raise ValueError(f"{label} path escapes confinement root") from exc

    safe_parent = _ensure_safe_parent_dir(abs_target.parent, root_resolved)
    safe_target = safe_parent / abs_target.name

    if os.path.lexists(safe_target):
        st = os.lstat(safe_target)
        if is_symlink_or_reparse(st) or not stat.S_ISREG(st.st_mode):
            raise ValueError("Refusing to overwrite symlink, reparse point, or non-regular target")

    data = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    tmp_path = safe_parent / f".{safe_target.name}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = -1
    created = False
    try:
        fd = os.open(os.fspath(tmp_path), flags, 0o600)
        created = True
        view = memoryview(data)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError(f"Short write while saving {label.lower()}")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if os.path.lexists(safe_target) and is_symlink_or_reparse(os.lstat(safe_target)):
            raise ValueError(f"TOCTOU symlink/reparse detected on {label.lower()} target")
        os.replace(tmp_path, safe_target)
        created = False
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if created and os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return safe_target


def write_integrity_manifest(
    manifest: Mapping[str, Any],
    output_path: str | Path,
    *,
    root: str | Path | None = None,
) -> Path:
    """Atomically write an integrity manifest JSON file with pre-mkdir confinement checks."""
    return _write_json_atomic_safe(manifest, output_path, root=root, label="Manifest output")


def _validate_manifest_structure(
    manifest: Mapping[str, Any],
) -> tuple[str, dict[str, str], dict[str, str], list[str], list[str]]:
    if not isinstance(manifest, Mapping):
        raise ValueError("Manifest must be a JSON object")
    unknown_keys = sorted(str(k) for k in manifest.keys() if k not in _ALLOWED_MANIFEST_KEYS)
    if unknown_keys:
        raise ValueError(f"Unknown key(s) in integrity manifest: {', '.join(unknown_keys)}")
    if type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != 1:
        raise ValueError("Manifest requires integer 'schema_version' == 1")
    algo = _validate_algorithm(manifest.get("algorithm", ""))  # type: ignore[arg-type]
    hex_re = _HEX_RE_BY_ALGO[algo]

    if "excluded_skipped" in manifest:
        raw_skipped = manifest["excluded_skipped"]
        if type(raw_skipped) is not int or raw_skipped < 0:
            raise ValueError("Manifest 'excluded_skipped' must be a non-negative integer")

    if "anomalies" in manifest:
        raw_anom = manifest["anomalies"]
        if not isinstance(raw_anom, list):
            raise ValueError("Manifest 'anomalies' must be a list")
        if raw_anom:
            raise ValueError("Manifest contains recorded anomalies and cannot be trusted")

    raw_files = manifest.get("files")
    if not isinstance(raw_files, Mapping):
        raise ValueError("Manifest requires a 'files' object")
    files: dict[str, str] = {}
    for k, v in raw_files.items():
        if type(k) is not str or type(v) is not str:
            raise ValueError("Manifest 'files' keys and digests must be strings")
        norm_k = validate_relative_path(k)
        if not hex_re.fullmatch(v):
            raise ValueError(f"Invalid {algo} hex digest for file {norm_k!r}")
        if norm_k in files:
            raise ValueError(f"Duplicate canonical path in manifest 'files': {norm_k!r}")
        files[norm_k] = v

    raw_schemas = manifest.get("tool_schemas", {})
    if not isinstance(raw_schemas, Mapping):
        raise ValueError("Manifest 'tool_schemas' must be an object")
    tool_schemas: dict[str, str] = {}
    for k, v in raw_schemas.items():
        if type(k) is not str or type(v) is not str:
            raise ValueError("Manifest 'tool_schemas' keys and digests must be strings")
        norm_k = validate_relative_path(k)
        if not hex_re.fullmatch(v):
            raise ValueError(f"Invalid {algo} hex digest for tool schema dir {norm_k!r}")
        if norm_k in tool_schemas:
            raise ValueError(f"Duplicate canonical path in manifest 'tool_schemas': {norm_k!r}")
        tool_schemas[norm_k] = v

    raw_globs = manifest.get("include_globs", [])
    if not isinstance(raw_globs, list) or not all(type(g) is str for g in raw_globs):
        raise ValueError("Manifest 'include_globs' must be a list of strings")
    include_globs = [validate_glob_pattern(g) for g in raw_globs]

    raw_dirs = manifest.get("tool_schema_dirs", sorted(tool_schemas.keys()))
    if not isinstance(raw_dirs, list) or not all(type(d) is str for d in raw_dirs):
        raise ValueError("Manifest 'tool_schema_dirs' must be a list of strings")
    tool_schema_dirs = sorted({validate_relative_path(d) for d in raw_dirs})

    return algo, files, tool_schemas, include_globs, tool_schema_dirs


def verify_integrity_manifest(
    root: str | Path,
    manifest: Mapping[str, Any],
    *,
    include_globs: Sequence[str] | None = None,
    tool_schema_dirs: Sequence[str] | None = None,
    ignore: Sequence[str] | None = None,
    include_default_ignore: bool = True,
) -> dict[str, Any]:
    """Verify current tree files and third-party tool-schema dirs against a frozen manifest."""
    algo, expected_files, expected_schemas, manifest_globs, manifest_dirs = (
        _validate_manifest_structure(manifest)
    )

    eff_globs = list(include_globs) if include_globs is not None else manifest_globs
    eff_dirs = list(tool_schema_dirs) if tool_schema_dirs is not None else manifest_dirs

    current = build_integrity_manifest(
        root,
        include_globs=eff_globs,
        tool_schema_dirs=eff_dirs,
        algorithm=algo,
        ignore=ignore,
        include_default_ignore=include_default_ignore,
    )
    actual_files: dict[str, str] = current["files"]
    actual_schemas: dict[str, str] = current["tool_schemas"]
    anomalies: list[dict[str, str]] = list(current["anomalies"])

    file_keys_a = set(actual_files.keys())
    file_keys_e = set(expected_files.keys())
    modified_files = sorted(
        k for k in (file_keys_a & file_keys_e) if actual_files[k] != expected_files[k]
    )
    added_files = sorted(file_keys_a - file_keys_e)
    removed_files = sorted(file_keys_e - file_keys_a)

    schema_keys_a = set(actual_schemas.keys())
    schema_keys_e = set(expected_schemas.keys())
    modified_schemas = sorted(
        k for k in (schema_keys_a & schema_keys_e) if actual_schemas[k] != expected_schemas[k]
    )
    added_schemas = sorted(schema_keys_a - schema_keys_e)
    removed_schemas = sorted(schema_keys_e - schema_keys_a)

    total_checked = len(file_keys_a | file_keys_e) + len(schema_keys_a | schema_keys_e)
    if total_checked == 0:
        anomalies.append({"path": ".", "reason": "empty_manifest_zero_targets"})

    passed = (
        total_checked > 0
        and not anomalies
        and not modified_files
        and not added_files
        and not removed_files
        and not modified_schemas
        and not added_schemas
        and not removed_schemas
    )
    return {
        "schema_version": 1,
        "passed": passed,
        "algorithm": algo,
        "files_checked": len(file_keys_a | file_keys_e),
        "tool_schemas_checked": len(schema_keys_a | schema_keys_e),
        "modified_files": modified_files,
        "added_files": added_files,
        "removed_files": removed_files,
        "modified_tool_schemas": modified_schemas,
        "added_tool_schemas": added_schemas,
        "removed_tool_schemas": removed_schemas,
        "excluded_skipped": current["excluded_skipped"],
        "anomalies": anomalies,
    }
