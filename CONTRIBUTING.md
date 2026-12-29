# Contributing to honeypot-lite

Thanks for helping defenders see attacks coming.

## Ground rules

- Defensive only. Changes must not turn the trap into an offensive,
  retaliatory, or relay/amplification tool.
- Captured input is hostile by definition: never execute it, never
  reflect it unsanitised into logs, terminals, or web views.
- Never commit captured credentials, live payloads, forensic logs, or
  third-party personal data. Test fixtures must be synthetic.
- Keep the tool lightweight and dependency-minimal.

## Workflow

1. Open an issue first for anything larger than a small fix.
2. Fork, branch, and add tests for changed behaviour - especially for
   input handling and log writing.
3. Make sure CI passes.
4. Open a pull request using the template and describe how you verified
   hostile input stays inert.
