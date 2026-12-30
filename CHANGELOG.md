# Changelog

## v1.0.0 (2026-12-30)

Initial open-source release of `myhata-ci` under the MIT License.

### Highlights
- **`myhata-ci init <repo-path>` auto-generator:** detects Go modules, Dockerfiles (`EXPOSE`, `USER`, `HEALTHCHECK`), PostgreSQL/`pgvector`, Vite/Node `web_suites`, Playwright `browser_e2e`, Python `test_*.py` suites, Rust crates, and GitHub remotes, emitting a validated `profiles/<name>.json` (`--name`, `--out`, `--force`, `--print`).
- **Pre-built distribution:** cross-platform GitHub Release binaries (`linux`/`darwin` `amd64`/`arm64`, `windows/amd64`) with `checksums.txt`, `myhata-ci version`, and pull-first pre-built `ghcr.io/sidehansomnia/myhata-ci-go-gate:1.27` in `init-images` (with automatic local build fallback and explicit `--build-local` flag).
- **First-class polyglot `custom_checks`:** run arbitrary containerized checks in `L1`, `L2`, or `L3` with safe positional command execution in `writable` mode, deterministic sorted env vars, and named cache volumes (`examples/profiles/custom-polyglot.json`).
- **7-layer containerized quality gate (`L1`–`L7`)** plus strictly gated **`L8_DEPLOY`** (`ship` / `--deploy` zero-build SSH + Docker Compose rollout with automatic rollback on readiness and post-check failure).
- **Zero external Go dependencies** (pure standard library CLI).
- **Speed architecture:** native Linux `ext4` source sync volume (`tar` cold-seed + read-only-safe incremental mirror), ephemeral RAM Postgres (`tmpfs` + `fsync=off`), incremental `gitleaks` watermark with staged-file coverage, and parallel DAG execution.
- **High-signal security posture:** digest-pinned `Trivy` tarball scanning with zero `docker.sock` mount and unfixed `CRITICAL`/`HIGH` CVEs enabled by default, blocking `gosec` (`G124`, `G703`, `G705`, `G710`, SQLi/SSRF/TLS/crypto rules), optional `max_advisory_lint` ratchet, and strict-by-default `WARN -> exit 1` (`--allow-warn` opt-out for non-deploy local runs only).
- **Cross-process safety:** atomic lockfiles for source sync, watermarks, TSV audit logs, and Trivy cache; `DockerRunManaged` forced cleanup on timeout/cancellation; secret redaction and Markdown fence escaping.
- **Multi-arch gate image support:** `images/Dockerfile.go-gate` parameterizes `TARGETARCH` for `gitleaks` and `hadolint` across `amd64` and `arm64`.
