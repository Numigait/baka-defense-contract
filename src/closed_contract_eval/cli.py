"""Command-line interface for closed-contract-eval."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

if __package__ in (None, ""):
    _SRC_DIR = str(Path(__file__).resolve().parents[1])
    if _SRC_DIR not in sys.path:
        sys.path.insert(0, _SRC_DIR)

from closed_contract_eval import (
    __version__,
    evaluate_contract,
    snapshot_tree,
    verify_citations,
    verify_closed_scope,
)
from closed_contract_eval.citations import extract_citations_from_text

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


def _load_json_file(path: str, label: str) -> Any:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Unable to read {label} file {path!r}: {exc.strerror or exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"Invalid JSON in {label} file {path!r}: {exc.msg}") from exc


def _load_citations_file(path: str, fmt: str) -> list[Any]:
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

    try:
        raw_text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError(f"Unable to read citations text file {path!r}: {exc.strerror or exc}") from exc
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
        description="Mechanical closed-contract scope, citation, and hygiene evaluator.",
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

    p_all = subparsers.add_parser("check-all", help="Run scope, citations, and hygiene checks together.")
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
    p_all.add_argument("--skip-hygiene", action="store_true", help="Skip residue and secret hygiene scan.")
    p_all.add_argument("--ignore", action="append", default=None, help="Glob pattern to ignore (repeatable).")
    p_all.add_argument(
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
    if args.output:
        try:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                json.dumps(snap, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        except OSError as exc:
            raise RuntimeError(f"Unable to write snapshot to {args.output!r}: {exc.strerror or exc}") from exc
    _emit_json(snap)
    return 0 if not snap["anomalies"] else 2


def _cmd_verify_scope(args: argparse.Namespace) -> int:
    contract = _load_contract_config(args.contract)
    before_snap = _load_json_file(args.before, "before snapshot")

    ignore_list = _merge_str_list(contract.get("ignore"), args.ignore, "ignore")
    effective_ignore = ignore_list if (ignore_list or "ignore" in contract or args.ignore is not None) else None

    if args.after:
        after_snap = _load_json_file(args.after, "after snapshot")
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
    if not args.input and not args.citation:
        raise RuntimeError("verify-citations requires --input or at least one --citation")

    combined: list[Any] = []
    if args.input:
        combined.extend(_load_citations_file(args.input, args.format))
    if args.citation:
        combined.extend(args.citation)

    result = verify_citations(args.root, combined, require_non_empty=args.require_non_empty)
    _emit_json(result)
    return 0 if result["passed"] else 2


def _cmd_check_all(args: argparse.Namespace) -> int:
    contract = _load_contract_config(args.contract)

    scope_flags_used = bool(
        args.contract
        or args.after
        or args.allowed
        or args.forbidden
        or args.declared_modified
        or args.disallow_deletions
    )
    if scope_flags_used and not args.before:
        raise RuntimeError(
            "Scope options (--contract, --after, --allowed, --forbidden, --declared-modified, --disallow-deletions) require --before"
        )

    if args.skip_hygiene and not args.before and not args.citations and not args.require_citations:
        raise RuntimeError("check-all requires at least one active check")

    ignore_list = _merge_str_list(contract.get("ignore"), args.ignore, "ignore")
    effective_ignore = ignore_list if (ignore_list or "ignore" in contract or args.ignore is not None) else None

    before_snap = _load_json_file(args.before, "before snapshot") if args.before else None
    after_snap = _load_json_file(args.after, "after snapshot") if args.after else None

    has_allowed = ("allowed_globs" in contract) or (args.allowed is not None)
    allowed = _merge_str_list(contract.get("allowed_globs"), args.allowed, "allowed_globs") if has_allowed else None
    forbidden = _merge_str_list(contract.get("forbidden_globs"), args.forbidden, "forbidden_globs")

    has_declared = ("declared_modified" in contract) or (args.declared_modified is not None)
    declared = _merge_str_list(contract.get("declared_modified"), args.declared_modified, "declared_modified") if has_declared else None

    allow_deletions = contract.get("allow_deletions", True) and (not args.disallow_deletions)
    require_citations = contract.get("require_citations", False) or bool(args.require_citations)

    citations_data = _load_citations_file(args.citations, args.citations_format) if args.citations else None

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
        ignore=effective_ignore,
        include_default_ignore=not args.no_default_ignore,
    )
    _emit_json(report.to_dict())
    return report.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning 0 (PASS), 2 (FAIL), or 1 (usage/input error)."""
    parser = _build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    try:
        if args.command == "snapshot":
            return _cmd_snapshot(args)
        if args.command == "verify-scope":
            return _cmd_verify_scope(args)
        if args.command == "verify-citations":
            return _cmd_verify_citations(args)
        if args.command == "check-all":
            return _cmd_check_all(args)
        sys.stderr.write(f"Unknown command: {args.command}\n")
        return 1
    except (RuntimeError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
