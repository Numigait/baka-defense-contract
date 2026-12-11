# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| 0.1.x   | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in `closed-contract-eval` (such as a path-traversal bypass, symlink/reparse-point escape, regex backtracking DoS, or secret-value leakage in reports), please report it responsibly through GitHub Security Advisories for this repository rather than opening a public issue.

Please include:

- A minimal reproduction script or fixture.
- Operating system and Python version (`python --version`).
- Expected fail-closed behavior vs. observed behavior.

## Design Threat Model

- **Offline, stdlib-only execution**: runs with `python -I -S -B -X utf8`, zero external dependencies, zero network calls, zero `subprocess` shell usage, and zero `eval`/`exec`/`pickle`.
- **Fail-closed filesystem checks**: blocks path traversal (`..`), absolute/drive paths, embedded path separators, NTFS alternate data streams (`:`), C0 control characters, Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `COM¹`–`COM³`, `LPT1`–`LPT9`, `LPT¹`–`LPT³`), symlinks, and Windows reparse points (`0x400`). On POSIX systems supporting `dir_fd`, regular files are opened segment-by-segment using `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK`. CLI input files (contracts, snapshots, citations, manifests) are also verified as non-symlink regular files with a strict `10 MiB` read ceiling.
- **Zero secret echoing**: secret hygiene reports emit file path, line number, column, rule name, and match length only—never the matched secret value.
- **Linear-time scanning**: secret rules and glob/citation matchers avoid catastrophic regex backtracking.
- **GitHub Actions pinning policy**: both the composite action (`action.yml`) and CI workflow (`.github/workflows/ci.yml`) pin third-party actions (`actions/checkout`, `actions/setup-python`) to verified full 40-character commit SHAs; downstream consumers should likewise pin `Numigait/baka-defense-contract` to a verified full commit SHA.
