# Security Policy

honeypot-lite is a defensive tool: a real-time trap for scanners and
brute-forcers with a fake SSH banner, telnet-style login and HTTP
service, a live attack feed, and JSONL forensics. Because it deliberately
listens for hostile traffic, its own safety boundaries matter.

## Reporting a vulnerability

Report vulnerabilities privately using GitHub's private vulnerability
reporting for this repository (Security tab -> Report a vulnerability).
Do not open a public issue for a suspected vulnerability, and never
attach captured credentials, attacker payloads with live malware, or
forensic logs containing third-party personal data.

Useful reports include the version or commit, how you deployed it, and
the boundary you expected to hold - for example, that captured input is
never executed, that the trap cannot be used as a relay or amplifier,
and that logs cannot be poisoned into executing code on the host.

## Supported versions

Security fixes are applied to the latest code on the default branch.

## Responsible use

Run honeypot-lite only on systems and networks you own or are explicitly
authorised to defend. It is a detection and forensics tool, not a
counter-attack tool: do not use it to interact with, scan back, or harm
third-party systems.
