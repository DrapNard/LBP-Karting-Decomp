# Security policy

## Reporting a vulnerability

Please do not publish exploit details, private dumps, guest addresses, or
credentials in a public issue. If GitHub private vulnerability reporting is
enabled for this repository, use the repository's **Security → Advisories →
Report a vulnerability** flow. If it is not enabled, contact the maintainers
privately through the contact method on their GitHub profiles and ask for a
secure reporting channel before sending technical details.

Include the affected commit or release, host platform, build configuration,
reproduction steps that do not require distributing game files, and the
security impact. Redact personal data, tokens, local paths, and proprietary
game material.

## Scope

The project is research software and may contain bugs in binary parsing,
generated-code execution, guest memory handling, threading, file access, and
graphics/audio backends. Do not use it with untrusted executables or media
unless you have reviewed the relevant parser and sandboxing behavior. This
project does not promise a security support SLA; maintainers will assess reports
and coordinate disclosure where practical.
