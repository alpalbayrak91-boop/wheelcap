# Security Policy

## Scope
WheelCap statically analyzes untrusted Python source files, `.whl` ZIP archives, and `.tar.gz` sdists without executing target code. Security boundaries include:

- Archive path traversal (`..` / absolute paths) fail-closed rejection
- Uncompressed archive size (`32 MiB`), single-file size (`2 MiB`), and member count (`4,000`) DoS guards
- AST parser recursion guard and strict HTTP request payload limit (`128 KiB`)
- Zero third-party runtime dependencies

## Reporting a Vulnerability
Please open a GitHub Security Advisory or private report on `https://github.com/alpalbayrak91-boop/wheelcap/security` with a minimal reproduction payload (no real secrets or live credentials). Target initial triage is within 72 hours.
