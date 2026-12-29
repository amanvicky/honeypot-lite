# Maintaining honeypot-lite

honeypot-lite is a defensive, real-time trap for scanners and
brute-forcers: fake SSH banner, telnet-style login and HTTP service, live
attack feed, JSONL forensics. This document describes how it is
maintained.

## Maintainer

- Primary maintainer: [@amanvicky](https://github.com/amanvicky)
- Security reports: private vulnerability reporting only - see
  [SECURITY.md](SECURITY.md).
- General help: see [SUPPORT.md](SUPPORT.md).

## Triage

Bugs and feature requests arrive through structured issue templates.
Triage is best-effort. Reports containing captured credentials, live
payloads, or unredacted forensic logs will be edited or closed for
safety.

## Pull requests

- CI must pass before merge.
- Hostile-input handling changes need tests proving captured input stays
  inert: never executed, never reflected unsanitised.
- Defensive-only scope is non-negotiable.

## Dependencies

Dependabot checks GitHub Actions and Python dependencies weekly. Patch
and minor updates with green CI are merged after review; majors are
evaluated individually.

## Priorities

1. Host safety: the trap must never become the vulnerability.
2. Forensic log integrity and safe handling of captured data.
3. Detection coverage for common scanner and brute-force patterns.
4. Lightweight, dependency-minimal operation.
