# Security policy

Kit Seguro is a security tool, so it must be held to a higher standard than the software it scans.

## Reporting a vulnerability in Kit Seguro

Please **do not open a public issue**. Use GitHub's private vulnerability reporting ("Security" tab → "Report a vulnerability") or contact the maintainer directly. We aim to acknowledge reports within 5 working days.

## Principles

- **Least privilege.** The scanner only reads. It never changes the systems it analyses and stores no credentials.
- **Data minimization.** Source code never leaves the machine. Online mode sends only package names and versions to OSV.dev; offline mode sends nothing.
- **No shell execution.** External tools are called with argument lists, never through a shell.
- **Untrusted input is escaped.** Advisory text from public databases is third-party content and is always escaped in reports.
- **Supply chain.** Releases will be signed (Sigstore/cosign). Dependencies and CI actions are pinned by commit hash, never by mutable tags. The runtime has no third-party Python dependencies.

## Supported versions

Only the latest release receives security fixes while the project is in prototype stage.
