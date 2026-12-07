"""Mechanical closed-contract evaluator for AI coding agents."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from closed_contract_eval.citations import verify_citations
from closed_contract_eval.drift import (
    build_integrity_manifest,
    verify_integrity_manifest,
    write_integrity_manifest,
)
from closed_contract_eval.hygiene import scan_residues_and_secrets
from closed_contract_eval.scope import snapshot_tree, verify_closed_scope

__version__ = "0.2.0"

__all__ = [
    "ContractReport",
    "__version__",
    "build_integrity_manifest",
    "evaluate_contract",
    "scan_residues_and_secrets",
    "snapshot_tree",
    "verify_citations",
    "verify_closed_scope",
    "verify_integrity_manifest",
    "write_integrity_manifest",
]


@dataclass(frozen=True)
class ContractReport:
    """Deterministic evaluation report for a closed contract check."""

    passed: bool
    exit_code: int
    scope: dict[str, Any] | None = None
    citations: dict[str, Any] | None = None
    hygiene: dict[str, Any] | None = None
    drift: dict[str, Any] | None = None
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a deterministic JSON-compatible dictionary."""
        return {
            "schema_version": 1,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "errors": list(self.errors),
            "scope": self.scope,
            "citations": self.citations,
            "hygiene": self.hygiene,
            "drift": self.drift,
        }


def evaluate_contract(
    root: str | Path,
    *,
    before_snap: Mapping[str, Any] | None = None,
    after_snap: Mapping[str, Any] | None = None,
    allowed_globs: Sequence[str] | None = None,
    forbidden_globs: Sequence[str] = (),
    declared_modified: Sequence[str] | None = None,
    allow_deletions: bool = True,
    citations: Sequence[str | Mapping[str, Any]] | str | None = None,
    require_citations: bool = False,
    check_hygiene: bool = True,
    manifest: Mapping[str, Any] | None = None,
    ignore: Sequence[str] | None = None,
    include_default_ignore: bool = True,
) -> ContractReport:
    """Run scope, citation, hygiene, and integrity-drift checks and return a fail-closed ContractReport."""
    errors: list[str] = []
    scope_result: dict[str, Any] | None = None
    citations_result: dict[str, Any] | None = None
    hygiene_result: dict[str, Any] | None = None
    drift_result: dict[str, Any] | None = None

    wants_scope = (
        before_snap is not None
        or after_snap is not None
        or allowed_globs is not None
        or bool(forbidden_globs)
        or declared_modified is not None
    )

    if wants_scope:
        if before_snap is None:
            errors.append("Scope verification requested without 'before_snap'")
        elif allowed_globs is None:
            errors.append("Scope verification requested without 'allowed_globs'")
        else:
            effective_after = (
                after_snap
                if after_snap is not None
                else snapshot_tree(root, ignore=ignore, include_default_ignore=include_default_ignore)
            )
            scope_result = verify_closed_scope(
                before_snap=before_snap,
                after_snap=effective_after,
                allowed_globs=allowed_globs,
                forbidden_globs=forbidden_globs,
                declared_modified=declared_modified,
                allow_deletions=allow_deletions,
                ignore=ignore,
            )

    if citations is not None or require_citations:
        citations_result = verify_citations(
            root,
            citations if citations is not None else [],
            require_non_empty=require_citations,
        )

    if check_hygiene:
        hygiene_result = scan_residues_and_secrets(
            root,
            ignore=ignore,
            include_default_ignore=include_default_ignore,
        )

    if manifest is not None:
        drift_result = verify_integrity_manifest(
            root,
            manifest,
            ignore=ignore,
            include_default_ignore=include_default_ignore,
        )

    executed = [
        res
        for res in (scope_result, citations_result, hygiene_result, drift_result)
        if res is not None
    ]
    if not executed and not errors:
        errors.append("No evaluation checks were executed")

    passed = (len(errors) == 0) and all(bool(res.get("passed")) for res in executed)
    return ContractReport(
        passed=passed,
        exit_code=0 if passed else 2,
        scope=scope_result,
        citations=citations_result,
        hygiene=hygiene_result,
        drift=drift_result,
        errors=tuple(errors),
    )
