"""Command-line interface for closed-contract-eval."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Sequence

if __package__ in (None, ""):
    _SRC_DIR = str(Path(__file__).resolve().parents[1])
    if _SRC_DIR not in sys.path:
        sys.path.insert(0, _SRC_DIR)

from closed_contract_eval import (
    __version__,
    build_integrity_manifest,
    evaluate_contract,
    snapshot_tree,
    verify_citations,
    verify_closed_scope,
    verify_integrity_manifest,
    write_integrity_manifest,
)
from closed_contract_eval.citations import extract_citations_from_text
from closed_contract_eval.drift import (
    _check_raw_ancestors_no_reparse,
    _check_raw_prefix_walk_no_reparse,
    _write_json_atomic_safe,
)
from closed_contract_eval.scope import (
    has_control_chars,
    is_reserved_windows_name,
    is_symlink_or_reparse,
)

_MAX_CLI_INPUT_BYTES = 10 * 1024 * 1024
_CLI_READ_CHUNK_BYTES = 65536

_ALLOWED_CONTRACT_KEYS: frozenset[str] = frozenset(
    {
        "allowed_globs",
        "forbidden_globs",
        "declared_modified",
        "allow_deletions",
        "require_citations",
        "ignore",
    }
)
_CONTRACT_LIST_KEYS: tuple[str, ...] = (
    "allowed_globs",
    "forbidden_globs",
    "declared_modified",
    "ignore",
)
_CONTRACT_BOOL_KEYS: tuple[str, ...] = (
    "allow_deletions",
    "require_citations",
)


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser returning exit code 1 on usage errors so 2 is reserved for FAIL."""

    def error(self, message: str) -> Any:
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant is forbidden: {token!r}")


def _check_raw_segments_not_reserved(raw_path: str, label: str) -> None:
    """Reject Windows reserved device names on every raw path segment BEFORE any os.lstat call."""
    tail = raw_path
    if len(tail) >= 2 and tail[0].isascii() and tail[0].isalpha() and tail[1] == ":":
        tail = tail[2:]
    for seg in re.split(r"[/\\]", tail):
        if seg in ("", ".", ".."):
            continue
        if is_reserved_windows_name(seg):
            raise RuntimeError(f"Unsafe {label} file path {raw_path!r}: reserved Windows device name")


def _read_regular_text_bounded(
    path: str,
    label: str,
    *,
    max_bytes: int | None = None,
) -> str:
    limit = _MAX_CLI_INPUT_BYTES if max_bytes is None else max_bytes
    if not isinstance(path, str) or not path.strip():
        raise RuntimeError(f"Invalid empty {label} file path")
    if has_control_chars(path):
        raise RuntimeError(f"Invalid {label} file path: control characters are forbidden")

    _check_raw_segments_not_reserved(path, label)

    try:
        _check_raw_prefix_walk_no_reparse(path)
    except ValueError as exc:
        raise RuntimeError(f"Unsafe {label} file path {path!r}: {exc}") from exc

    abs_path = Path(os.path.abspath(path))
    if is_reserved_windows_name(abs_path.name):
        raise RuntimeError(f"Unsafe {label} file path {path!r}: reserved Windows device name")
    try:
        _check_raw_ancestors_no_reparse(abs_path)
    except ValueError as exc:
        raise RuntimeError(f"Unsafe {label} file path {path!r}: {exc}") from exc

    try:
        st_before = os.lstat(abs_path)
    except OSError as exc:
        raise RuntimeError(f"Unable to read {label} file {path!r}: {exc.strerror or exc}") from exc

    if is_symlink_or_reparse(st_before):
        raise RuntimeError(f"Refusing to read symlink or reparse point for {label} file {path!r}")
    if not stat.S_ISREG(st_before.st_mode):
        raise RuntimeError(f"Refusing to read non-regular {label} file {path!r}")
    if st_before.st_size > limit:
        raise RuntimeError(
            f"{label} file {path!r} exceeds maximum allowed size ({limit} bytes)"
        )

    flags = os.O_RDONLY
    for attr in ("O_BINARY", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, attr, 0)

    try:
        fd = os.open(os.fspath(abs_path), flags)
    except OSError as exc:
        raise RuntimeError(f"Unable to read {label} file {path!r}: {exc.strerror or exc}") from exc

    chunks: list[bytes] = []
    total = 0
    try:
        st_open = os.fstat(fd)
        if not stat.S_ISREG(st_open.st_mode):
            raise RuntimeError(f"Refusing to read non-regular {label} file {path!r}")
        if not os.path.samestat(st_before, st_open):
            raise RuntimeError(f"Concurrent path swap detected while opening {label} file {path!r}")
        if st_open.st_size > limit:
            raise RuntimeError(
                f"{label} file {path!r} exceeds maximum allowed size ({limit} bytes)"
            )
        while True:
            chunk = os.read(fd, _CLI_READ_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise RuntimeError(
                    f"{label} file {path!r} exceeds maximum allowed size ({limit} bytes)"
                )
            chunks.append(chunk)
    except OSError as exc:
        raise RuntimeError(f"Unable to read {label} file {path!r}: {exc.strerror or exc}") from exc
    finally:
        os.close(fd)

    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError(f"Invalid UTF-8 in {label} file {path!r}: {exc.reason}") from exc


def _load_json_file(path: str, label: str, *, require_object: bool = False) -> Any:
    raw = _read_regular_text_bounded(path, label)
    try:
        data = json.loads(
            raw,
            object_pairs_hook=_strict_pairs_hook,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        msg = exc.msg if isinstance(exc, json.JSONDecodeError) else str(exc)
        raise RuntimeError(f"Invalid JSON in {label} file {path!r}: {msg}") from exc
    if require_object and not isinstance(data, dict):
        raise RuntimeError(f"{label} file {path!r} must contain a JSON object")
    return data


def _load_citations_file(path: str, fmt: str) -> list[Any]:
    if not isinstance(path, str) or not path.strip():
        raise RuntimeError("Invalid empty citations file path")
    effective_fmt = fmt
    if effective_fmt == "auto":
        effective_fmt = "json" if Path(path).suffix.lower() == ".json" else "text"

    if effective_fmt == "json":
        data = _load_json_file(path, "citations")
        if isinstance(data, dict) and "citations" in data and isinstance(data["citations"], list):
            return list(data["citations"])
        if isinstance(data, list):
            return list(data)
        raise RuntimeError("Citations JSON must be a list or an object containing a 'citations' list")

    raw_text = _read_regular_text_bounded(path, "citations text")
    return extract_citations_from_text(raw_text)


def _load_contract_config(path: str | None) -> dict[str, Any]:
    if path is None:
        return {}
    data = _load_json_file(path, "contract")
    if not isinstance(data, dict):
        raise RuntimeError("Contract file must contain a JSON object")

    unknown = sorted(set(data.keys()) - _ALLOWED_CONTRACT_KEYS)
    if unknown:
        raise RuntimeError(f"Unknown key(s) in contract file: {', '.join(unknown)}")

    for bool_key in _CONTRACT_BOOL_KEYS:
        if bool_key in data and type(data[bool_key]) is not bool:
            raise RuntimeError(f"Contract field {bool_key!r} must be a JSON boolean (true/false)")

    for list_key in _CONTRACT_LIST_KEYS:
        if list_key in data:
            val = data[list_key]
            if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
                raise RuntimeError(f"Contract field {list_key!r} must be a list of strings")

    return data


def _merge_str_list(base: Any, extra: Sequence[str] | None, field_name: str) -> list[str]:
    result: list[str] = []
    if base is not None:
        if not isinstance(base, list) or not all(isinstance(item, str) for item in base):
            raise RuntimeError(f"Contract field {field_name!r} must be a list of strings")
        result.extend(base)
    if extra:
        result.extend(extra)
    return result


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="closed-contract-eval",
        description="Mechanical closed-contract scope, citation, hygiene, and integrity-drift evaluator.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_snap = subparsers.add_parser("snapshot", help="Create a deterministic SHA-256 tree snapshot.")
    p_snap.add_argument("--root", default=".", help="Root directory to snapshot (default: '.').")
    p_snap.add_argument("-o", "--output", help="Optional path to write the snapshot JSON file.")
    p_snap.add_argument("--contract", help="Optional JSON contract file providing ignore globs.")
    p_snap.add_argument("--ignore", action="append", default=None, help="Glob pattern to ignore (repeatable).")
    p_snap.add_argument(
        "--no-default-ignore",
        action="store_true",
        help="Do not include default ignore patterns (.git, .git/**).",
    )

    p_scope = subparsers.add_parser("verify-scope", help="Verify real filesystem diff against a closed scope.")
    p_scope.add_argument("--before", required=True, help="Path to before-change snapshot JSON.")
    p_scope.add_argument("--after", help="Path to after-change snapshot JSON (defaults to live snapshot of --root).")
    p_scope.add_argument("--root", default=".", help="Root directory when taking live after-snapshot.")
    p_scope.add_argument("--contract", help="Optional JSON contract file.")
    p_scope.add_argument("--allowed", action="append", default=None, help="Allowed glob pattern (repeatable).")
    p_scope.add_argument("--forbidden", action="append", default=None, help="Forbidden glob pattern (repeatable).")
    p_scope.add_argument(
        "--declared-modified",
        action="append",
        default=None,
        help="File declared modified that must actually change on disk (repeatable).",
    )
    p_scope.add_argument("--disallow-deletions", action="store_true", help="Fail if any file is deleted.")
    p_scope.add_argument("--ignore", action="append", default=None, help="Glob pattern to ignore for live snapshot.")
    p_scope.add_argument(
        "--no-default-ignore",
        action="store_true",
        help="Do not include default ignore patterns (.git, .git/**).",
    )

    p_cit = subparsers.add_parser("verify-citations", help="Mechanically verify review citations against files.")
    p_cit.add_argument("--root", default=".", help="Root directory containing cited files (default: '.').")
    p_cit.add_argument("--input", help="Path to citations JSON or Markdown/text report file.")
    p_cit.add_argument("--format", choices=("auto", "json", "text"), default="auto", help="Input file format.")
    p_cit.add_argument("--citation", action="append", default=None, help="Direct 'path:line' or 'path:start-end' spec.")
    p_cit.add_argument("--require-non-empty", action="store_true", help="Fail if zero citations are provided/found.")

    p_all = subparsers.add_parser("check-all", help="Run scope, citations, hygiene, and drift checks together.")
    p_all.add_argument("--root", default=".", help="Root directory to evaluate (default: '.').")
    p_all.add_argument("--contract", help="Optional JSON contract file.")
    p_all.add_argument("--before", help="Path to before-change snapshot JSON.")
    p_all.add_argument("--after", help="Path to after-change snapshot JSON.")
    p_all.add_argument("--allowed", action="append", default=None, help="Allowed glob pattern (repeatable).")
    p_all.add_argument("--forbidden", action="append", default=None, help="Forbidden glob pattern (repeatable).")
    p_all.add_argument("--declared-modified", action="append", default=None, help="Declared modified file (repeatable).")
    p_all.add_argument("--disallow-deletions", action="store_true", help="Fail if any file is deleted.")
    p_all.add_argument("--citations", help="Path to citations JSON or Markdown/text report file.")
    p_all.add_argument(
        "--citations-format",
        choices=("auto", "json", "text"),
        default="auto",
        help="Format of --citations file.",
    )
    p_all.add_argument("--require-citations", action="store_true", help="Require at least one valid citation.")
    p_all.add_argument("--manifest", help="Optional frozen integrity/tool-schema manifest JSON to verify for drift.")
    p_all.add_argument("--skip-hygiene", action="store_true", help="Skip residue and secret hygiene scan.")
    p_all.add_argument("--ignore", action="append", default=None, help="Glob pattern to ignore (repeatable).")
    p_all.add_argument(
        "--no-default-ignore",
        action="store_true",
        help="Do not include default ignore patterns (.git, .git/**).",
    )

    p_freeze = subparsers.add_parser(
        "freeze-manifest",
        help="Freeze deterministic file and third-party tool-schema Merkle hashes into a manifest JSON.",
    )
    p_freeze.add_argument("--root", default=".", help="Root directory to hash (default: '.').")
    p_freeze.add_argument("-o", "--output", help="Optional path to atomically write the manifest JSON.")
    p_freeze.add_argument(
        "--include",
        action="append",
        default=None,
        help="Watched file glob pattern (repeatable; defaults to '**' if no --tool-schemas given).",
    )
    p_freeze.add_argument(
        "--tool-schemas",
        action="append",
        default=None,
        help="Relative directory containing third-party MCP/tool schemas to Merkle-hash (repeatable).",
    )
    p_freeze.add_argument(
        "--algorithm",
        choices=("sha256", "md5"),
        default="sha256",
        help="Hash algorithm: sha256 (default) or md5.",
    )
    p_freeze.add_argument("--ignore", action="append", default=None, help="Glob pattern to ignore (repeatable).")
    p_freeze.add_argument(
        "--no-default-ignore",
        action="store_true",
        help="Do not include default ignore patterns (.git, .git/**).",
    )

    p_drift = subparsers.add_parser(
        "verify-drift",
        help="Verify watched files and third-party tool-schema Merkle hashes against a frozen manifest.",
    )
    p_drift.add_argument("--root", default=".", help="Root directory to check (default: '.').")
    p_drift.add_argument("--manifest", required=True, help="Path to frozen integrity manifest JSON.")
    p_drift.add_argument("--include", action="append", default=None, help="Override watched file glob (repeatable).")
    p_drift.add_argument(
        "--tool-schemas",
        action="append",
        default=None,
        help="Override third-party tool-schema directory (repeatable).",
    )
    p_drift.add_argument("--ignore", action="append", default=None, help="Glob pattern to ignore (repeatable).")
    p_drift.add_argument(
        "--no-default-ignore",
        action="store_true",
        help="Do not include default ignore patterns (.git, .git/**).",
    )

    return parser


def _cmd_snapshot(args: argparse.Namespace) -> int:
    contract = _load_contract_config(args.contract)
    ignore_list = _merge_str_list(contract.get("ignore"), args.ignore, "ignore")
    effective_ignore = ignore_list if (ignore_list or "ignore" in contract or args.ignore is not None) else None
    snap = snapshot_tree(
        args.root,
        ignore=effective_ignore,
        include_default_ignore=not args.no_default_ignore,
    )
    if snap["anomalies"]:
        _emit_json(snap)
        return 2
    if args.output is not None:
        _write_json_atomic_safe(snap, args.output, label="Snapshot output")
    _emit_json(snap)
    return 0


def _cmd_verify_scope(args: argparse.Namespace) -> int:
    contract = _load_contract_config(args.contract)
    before_snap = _load_json_file(args.before, "before snapshot", require_object=True)

    ignore_list = _merge_str_list(contract.get("ignore"), args.ignore, "ignore")
    effective_ignore = ignore_list if (ignore_list or "ignore" in contract or args.ignore is not None) else None

    if args.after is not None:
        after_snap = _load_json_file(args.after, "after snapshot", require_object=True)
    else:
        after_snap = snapshot_tree(
            args.root,
            ignore=effective_ignore,
            include_default_ignore=not args.no_default_ignore,
        )

    allowed = _merge_str_list(contract.get("allowed_globs"), args.allowed, "allowed_globs")
    forbidden = _merge_str_list(contract.get("forbidden_globs"), args.forbidden, "forbidden_globs")

    has_declared = ("declared_modified" in contract) or (args.declared_modified is not None)
    declared = _merge_str_list(contract.get("declared_modified"), args.declared_modified, "declared_modified") if has_declared else None

    allow_deletions = contract.get("allow_deletions", True) and (not args.disallow_deletions)
    result = verify_closed_scope(
        before_snap=before_snap,
        after_snap=after_snap,
        allowed_globs=allowed,
        forbidden_globs=forbidden,
        declared_modified=declared,
        allow_deletions=allow_deletions,
        ignore=effective_ignore,
    )
    _emit_json(result)
    return 0 if result["passed"] else 2


def _cmd_verify_citations(args: argparse.Namespace) -> int:
    if args.input is None and not args.citation:
        raise RuntimeError("verify-citations requires --input or at least one --citation")

    combined: list[Any] = []
    if args.input is not None:
        combined.extend(_load_citations_file(args.input, args.format))
    if args.citation:
        combined.extend(args.citation)

    result = verify_citations(args.root, combined, require_non_empty=args.require_non_empty)
    _emit_json(result)
    return 0 if result["passed"] else 2


def _cmd_check_all(args: argparse.Namespace) -> int:
    contract = _load_contract_config(args.contract)

    scope_flags_used = bool(
        args.contract is not None
        or args.after is not None
        or args.allowed is not None
        or args.forbidden is not None
        or args.declared_modified is not None
        or args.disallow_deletions
    )
    if scope_flags_used and args.before is None:
        raise RuntimeError(
            "Scope options (--contract, --after, --allowed, --forbidden, --declared-modified, --disallow-deletions) require --before"
        )

    if (
        args.skip_hygiene
        and args.before is None
        and args.citations is None
        and not args.require_citations
        and args.manifest is None
    ):
        raise RuntimeError("check-all requires at least one active check")

    ignore_list = _merge_str_list(contract.get("ignore"), args.ignore, "ignore")
    effective_ignore = ignore_list if (ignore_list or "ignore" in contract or args.ignore is not None) else None

    before_snap = (
        _load_json_file(args.before, "before snapshot", require_object=True)
        if args.before is not None
        else None
    )
    after_snap = (
        _load_json_file(args.after, "after snapshot", require_object=True)
        if args.after is not None
        else None
    )
    manifest_data = (
        _load_json_file(args.manifest, "integrity manifest", require_object=True)
        if args.manifest is not None
        else None
    )

    has_allowed = ("allowed_globs" in contract) or (args.allowed is not None)
    allowed = _merge_str_list(contract.get("allowed_globs"), args.allowed, "allowed_globs") if has_allowed else None
    forbidden = _merge_str_list(contract.get("forbidden_globs"), args.forbidden, "forbidden_globs")

    has_declared = ("declared_modified" in contract) or (args.declared_modified is not None)
    declared = _merge_str_list(contract.get("declared_modified"), args.declared_modified, "declared_modified") if has_declared else None

    allow_deletions = contract.get("allow_deletions", True) and (not args.disallow_deletions)
    require_citations = contract.get("require_citations", False) or bool(args.require_citations)

    citations_data = (
        _load_citations_file(args.citations, args.citations_format)
        if args.citations is not None
        else None
    )

    report = evaluate_contract(
        args.root,
        before_snap=before_snap,
        after_snap=after_snap,
        allowed_globs=allowed,
        forbidden_globs=forbidden,
        declared_modified=declared,
        allow_deletions=allow_deletions,
        citations=citations_data,
        require_citations=require_citations,
        check_hygiene=not args.skip_hygiene,
        manifest=manifest_data,
        ignore=effective_ignore,
        include_default_ignore=not args.no_default_ignore,
    )
    _emit_json(report.to_dict())
    return report.exit_code


def _cmd_freeze_manifest(args: argparse.Namespace) -> int:
    manifest = build_integrity_manifest(
        args.root,
        include_globs=args.include,
        tool_schema_dirs=args.tool_schemas,
        algorithm=args.algorithm,
        ignore=args.ignore,
        include_default_ignore=not args.no_default_ignore,
    )
    total = len(manifest["files"]) + len(manifest["tool_schemas"])
    if manifest["anomalies"] or total == 0:
        _emit_json(manifest)
        return 2
    if args.output is not None:
        write_integrity_manifest(manifest, args.output)
    _emit_json(manifest)
    return 0


def _cmd_verify_drift(args: argparse.Namespace) -> int:
    manifest = _load_json_file(args.manifest, "integrity manifest", require_object=True)
    result = verify_integrity_manifest(
        args.root,
        manifest,
        include_globs=args.include,
        tool_schema_dirs=args.tool_schemas,
        ignore=args.ignore,
        include_default_ignore=not args.no_default_ignore,
    )
    _emit_json(result)
    return 0 if result["passed"] else 2


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (PASS), 2 (FAIL), or 1 (usage/input error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        if hasattr(args, "root") and (not isinstance(args.root, str) or not args.root.strip()):
            raise RuntimeError("Root path must be non-empty")
        if args.command == "snapshot":
            return _cmd_snapshot(args)
        if args.command == "verify-scope":
            return _cmd_verify_scope(args)
        if args.command == "verify-citations":
            return _cmd_verify_citations(args)
        if args.command == "check-all":
            return _cmd_check_all(args)
        if args.command == "freeze-manifest":
            return _cmd_freeze_manifest(args)
        if args.command == "verify-drift":
            return _cmd_verify_drift(args)
        sys.stderr.write(f"Unknown command: {args.command}\n")
        return 1
    except (RuntimeError, ValueError, OSError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
