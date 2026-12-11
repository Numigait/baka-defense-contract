# closed-contract-eval

Zero-dependency, fail-closed mechanical verifier for AI coding agent outputs: **closed-contract file scope**, **anti-hallucination review citations**, **repository residue/secret hygiene**, and **file & third-party tool-schema drift detection**.

## Why?

When AI coding agents open Pull Requests or write automated code reviews, four silent failure modes recur:

1. **Scope drift**: editing, creating, or deleting files outside the assigned contract, or claiming a pre-existing file was modified when its bytes never changed.
2. **Hallucinated citations**: referencing nonexistent paths, out-of-bounds or inverted line ranges, or paraphrased code snippets presented as verbatim quotes.
3. **Artifact & secret leakage**: leaving behind bytecode caches (`__pycache__`, `*.pyc`, `.DS_Store`), symlinks/junctions, or hardcoded credentials.
4. **Silent integrity & tool-schema drift**: mutating watched files or third-party MCP/tool schemas between runs without triggering review.

`closed-contract-eval` catches all four mechanically using deterministic SHA-256/MD5 tree & Merkle snapshots, strict path/line/excerpt verification, and linear-time hygiene scans—running completely offline on the Python 3.10+ standard library under `python -I -S -B -X utf8`.

## Key Properties

- **100% Python 3.10+ stdlib** (`dependencies = []`), zero network access, zero `subprocess` shell calls, zero `eval`/`exec`/`pickle`.
- **Isolated execution**: tested with `python -I -S -B -X utf8` across Linux and Windows.
- **Fail-closed path security**: blocks `..` traversal, absolute/drive paths, NTFS colon streams, C0 control characters, Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), symlinks, and Windows reparse points (`0x400`).
- **Deterministic JSON output** with strict exit codes:
  - `0` — PASS
  - `2` — FAIL (contract violation, hallucinated citation, residue, secret, or integrity/tool-schema drift detected)
  - `1` — usage or unreadable input error

## Installation

Install directly from source (editable or wheel) with Python 3.10+:

```bash
pip install .
```

Or run directly without installing anything:

```bash
python -I -S -B -X utf8 src/closed_contract_eval/cli.py --help
```

## CLI Usage

### 1. Capture a before-change snapshot

```bash
closed-contract-eval snapshot --root . --output /tmp/before.json
```

### 2. Verify closed contract scope after agent edits

```bash
closed-contract-eval verify-scope \
  --before /tmp/before.json \
  --root . \
  --contract examples/contract.example.json
```

This computes the real SHA-256 diff (`created`, `modified`, `deleted`) and fails closed if:

- Any touched file falls outside `allowed_globs` or inside `forbidden_globs`.
- A file in `declared_modified` was not actually changed on disk.
- Any snapshot anomaly (symlink/reparse point, reserved device name, or `OSError`) occurs.

### 3. Verify AI review citations

```bash
closed-contract-eval verify-citations \
  --root . \
  --input examples/citations.example.json \
  --require-non-empty
```

Supports structured JSON (`[{"path", "lines", "excerpt"}]`), direct `path:line` / `path:start-end` flags (`--citation`), and Markdown/plain-text reports (`--format text`).

### 4. Run all checks together

```bash
closed-contract-eval check-all \
  --root . \
  --before /tmp/before.json \
  --contract examples/contract.example.json \
  --citations examples/citations.example.json \
  --require-citations
```

When `--before` and `--contract` are omitted, `check-all` runs the residue/secret hygiene scan (plus optional citation and `--manifest` integrity/tool-schema drift checks).

### 5. Freeze and verify file & third-party tool-schema integrity (`v0.2.x`)

Detect silent edits to watched files or third-party MCP/tool schema directories (Merkle hashes over `.json`, `.md`, `.yaml`, `.yml` plus unexpected non-schema files), while automatically skipping sensitive files (`.env`, `*secret*`, `*token*`, `*credential*`, `settings.json`, `mcp_config.json`):

```bash
closed-contract-eval freeze-manifest \
  --root . \
  --include "src/**/*.py" \
  --tool-schemas "schemas/mcp_tools" \
  --algorithm sha256 \
  --output /tmp/integrity_manifest.json

closed-contract-eval verify-drift \
  --root . \
  --manifest /tmp/integrity_manifest.json
```

`--algorithm md5` is also supported when 32-hex manifests are required, and `check-all --manifest /tmp/integrity_manifest.json` combines drift verification with scope, citation, and hygiene checks.

## Included Public Agent Method Skills (`skills/`)

Generic, tool-agnostic workflow protocols (zero secrets, zero local host paths) included under `skills/`:

- [`skills/weekly-dream-audit/SKILL.md`](skills/weekly-dream-audit/SKILL.md): read-only weekly consolidation and hygiene audit pattern (standalone `0/1/2/3` scheduled-routine convention, distinct from this CLI's `0/2/1` exit codes, with live-workload guard and human-reviewed draft output).
- [`skills/context-handoff-relay/SKILL.md`](skills/context-handoff-relay/SKILL.md): factual 5-block session handoff protocol triggered on `/handoff` or silently at `40%`, `60%`, and `80%` context utilization.
- [`skills/blind-proof-audit/SKILL.md`](skills/blind-proof-audit/SKILL.md): blind adversarial review protocol with third-party tool/package intake gate, non-diluted severity grading, and mandatory Attack-Class Coverage Log.

## Python API

```python
from closed_contract_eval import (
    build_integrity_manifest,
    evaluate_contract,
    scan_residues_and_secrets,
    snapshot_tree,
    verify_citations,
    verify_closed_scope,
    verify_integrity_manifest,
)

before = snapshot_tree(".")
# ... agent edits files ...
report = evaluate_contract(
    ".",
    before_snap=before,
    allowed_globs=["src/app/*.py"],
    forbidden_globs=[".github/workflows/**"],
    declared_modified=["src/app/calculator.py"],
    citations=[
        {"path": "src/app/calculator.py", "lines": "1-2", "excerpt": "def add(a, b):\n    return a + b"}
    ],
)
assert report.passed
assert report.exit_code == 0
```

## GitHub Action (PR Guard)

Use the included composite action to guard AI-generated Pull Requests:

```yaml
name: Closed Contract Check

on:
  pull_request:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - name: Verify PR hygiene and review citations
        uses: Numigait/baka-defense-contract@main # Pin to a full 40-hex commit SHA in production
        with:
          root: "."
          citations: "examples/citations.example.json"
          require-citations: "true"
```

To also enforce file-scope or integrity-drift contracts in CI, pass `contract` with `before-snapshot` (and optionally `after-snapshot`) and/or `manifest`.

## Honest Limitations

- **Heuristic secret scanning**: built-in rules detect common provider tokens, PEM/PGP private key headers, embedded URL credentials, standalone JWTs, and secret key-value assignments in linear time without ever printing captured values. They complement—and do not replace—dedicated enterprise secret scanners or secret rotation.
- **Byte-level diffing**: `snapshot_tree` compares SHA-256 file hashes rather than semantic AST diffs; whitespace-only edits count as modifications, while untouched files remain unchanged.
- **OS metadata trust boundary**: symlink and reparse-point blocking relies on `os.lstat` and `O_NOFOLLOW` guarantees provided by the host OS and cannot protect against a compromised kernel or concurrent privileged tampering.
- **Single-repo local evaluation**: `closed-contract-eval` operates strictly on local filesystem trees and does not call GitHub APIs or remote services.

## License

MIT — see [LICENSE](LICENSE).
