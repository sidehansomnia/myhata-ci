# Security Policy

## Supported Versions

Only the latest release on the `main` branch receives security updates.

## Reporting a Vulnerability

Please report security vulnerabilities privately using GitHub Security Advisories on this repository rather than opening a public issue. Include:

- Affected file(s) and commit SHA
- Minimal reproduction steps
- Potential impact and suggested fix (if available)

## Security Model

- **Zero `docker.sock` mount for scanners:** `Trivy` scans an exported `docker save` tarball copied into an ephemeral container (`aquasec/trivy` digest-pinned).
- **Default strict CVE scanning:** `Trivy` includes unfixed `CRITICAL`/`HIGH` CVEs by default (`trivy_ignore_unfixed: false`), and `npm audit` fails closed on missing lockfiles (`ENOLOCK`) and singular/plural vulnerability counts.
- **Non-root target enforcement:** Target images running as `root`/`0` fail `L5_SUPPLY_CHAIN` when `require_non_root_image: true`.
- **Orphan-free container lifecycle:** Gate containers run with explicit `--name` and `managed-by=myhata-ci` labels and are forcibly removed on timeout or cancellation.
- **Input & script safety:** Profile paths, container images, env var names, HTTP probes, and SSH deploy fields are strictly validated against traversal and shell metacharacters.
- **Secret redaction:** `report.json`, `report.md`, and console summaries redact API tokens, `Bearer`/`Basic` headers, DB URL passwords, and sensitive environment variables.
- **Strict-by-default `WARN` & zero-warning deploys:** CLI exits `1` on `WARN` unless `--allow-warn` is explicitly passed on a non-deploy run. `L8_DEPLOY` (`ship` / `--deploy`) enforces full `L1`–`L6` execution, fresh `L5` builds, and `PASS` status only.

> **Transparency Note:** `myhata-ci` is a self-attested local CI runner executing on the developer workstation. It enforces strict local gates, but does not replace an independent third-party hosted runner for external compliance audits.
