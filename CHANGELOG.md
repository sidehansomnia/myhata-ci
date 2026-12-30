# Changelog

## v1.0.0 (2026-12-30)

Initial open-source release of `myhata-ci` under the MIT License.

### Highlights
- **7-layer containerized quality gate (`L1`–`L7`)** plus strictly gated **`L8_DEPLOY`** (`ship` / `--deploy` zero-build SSH + Docker Compose rollout with automatic rollback on readiness and post-check failure).
- **Zero external Go dependencies** (pure standard library CLI).
- **Speed architecture:** native Linux `ext4` source sync volume (`tar` cold-seed + read-only-safe Python incremental mirror), ephemeral RAM Postgres (`tmpfs` + `fsync=off`), incremental `gitleaks` watermark with staged-file coverage, and parallel DAG execution.
- **High-signal security posture:** digest-pinned `Trivy` tarball scanning with zero `docker.sock` mount and unfixed `CRITICAL`/`HIGH` CVEs enabled by default, blocking `gosec` (`G124`, `G703`, `G705`, `G710`, SQLi/SSRF/TLS/crypto rules), optional `max_advisory_lint` ratchet, and strict-by-default `WARN -> exit 1` (`--allow-warn` opt-out for non-deploy local runs only).
- **Full-stack companion suites:** `web_dir` / `web_suites` (`vite` and `node_test`), `python_suites` (with offline `/opt/ci-py-venv`), dynamic pure-JVM Android discovery (`android_dir` + `android_package`/`android_test_classes`), Cloudflare Worker syntax checks, multi-env Postgres DSN injection (`postgres_test_env_vars`), and real Chromium Playwright E2E (`browser_e2e`).
- **Cross-process safety:** atomic lockfiles for source sync, watermarks, TSV audit logs, and Trivy cache; `DockerRunManaged` forced cleanup on timeout/cancellation; secret redaction and Markdown fence escaping.
- **Cross-platform:** Linux, macOS, and Windows support with sanitized templates in `examples/profiles/`.
