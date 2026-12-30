# myhata-ci

[![CI](https://github.com/sidehansomnia/myhata-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/sidehansomnia/myhata-ci/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/sidehansomnia/myhata-ci?include_prereleases)](https://github.com/sidehansomnia/myhata-ci/releases)
[![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Zero-cost local DevSecOps gate + zero-build SSH deploy for indie Go, fullstack, and polyglot self-hosters.**

Stop paying for CI minutes or debugging blind YAML pipelines. `myhata-ci` runs a strict 7-layer Docker gate on your workstation (`-race`, `golangci-lint`, `gitleaks`, `govulncheck`, `npm audit`, tarball-based `Trivy` with **zero `docker.sock` mount**, ephemeral RAM PostgreSQL, and real Chromium Playwright E2E) and ships the exact verified image over SSH with automatic rollback.

Built with the **Go standard library only** — zero external Go dependencies.

> **Transparency Note:** `myhata-ci` is a self-attested local CI runner executing on your own machine. It enforces strict local gates, but does not replace an independent third-party hosted runner for external compliance audits.

## 30-Second Quickstart

### 1. Install

**Pre-built binary (recommended):** download the archive for Linux, macOS, or Windows (`amd64`/`arm64`) from [GitHub Releases](https://github.com/sidehansomnia/myhata-ci/releases) and verify against `checksums.txt`.

**Or via Go:**

```bash
go install github.com/sidehansomnia/myhata-ci/cmd/myhata-ci@latest
```

**Or build from source:**

```bash
git clone https://github.com/sidehansomnia/myhata-ci.git
cd myhata-ci
go build -o bin/myhata-ci ./cmd/myhata-ci
```

### 2. Auto-generate a profile for your repo

```bash
myhata-ci init /path/to/your-repo
```

`init` inspects `go.mod`, `Dockerfile` (`EXPOSE`, `USER`, `HEALTHCHECK`), `docker-compose*.yml` (PostgreSQL / `pgvector`), `package.json` (`vite` / `node:test`), `e2e/playwright.config.*`, Python `test_*.py` suites, `Cargo.toml`, and `.git/config` (`origin` remote), then writes a validated profile to `profiles/<name>.json`.

Use `--print` to preview JSON without writing a file, `--name <slug>` to override the profile name, or `--out <path>` to save elsewhere.

### 3. Pull the pre-built gate image & run

```bash
myhata-ci init-images
myhata-ci run <name>
```

`init-images` pulls the pre-built `ghcr.io/sidehansomnia/myhata-ci-go-gate:1.27` image and companion runtime images (pass `--build-local` to build from `images/Dockerfile.go-gate` instead, or override the registry via `MYHATA_CI_GO_GATE_IMAGE`).

## How It Compares

| Capability | `myhata-ci` | `nektos/act` | `Dagger` | `Earthly` | `Woodpecker CI` |
|---|---|---|---|---|---|
| Primary model | Opinionated local DevSecOps gate + SSH ship | Emulate GitHub Actions YAML | Programmable SDK pipelines | BuildKit build/CI graph | Self-hosted CI server + agents |
| Setup friction | **1 binary + `init .`** | Existing `.github/workflows` | SDK code + engine | Earthfile DSL | Server + DB + agent + webhooks |
| External Go deps | **0 (stdlib only)** | Many | SDK + runtime | BuildKit daemon | Server stack |
| `docker.sock` inside scanners | **Never** (`docker save` tarball to Trivy) | Often mounted by actions | Engine-managed | BuildKit-managed | Often mounted in plugins |
| Strict `WARN -> exit 1` default | **Yes** (`--allow-warn` opt-out) | Workflow-defined | Pipeline-defined | Target-defined | Pipeline-defined |
| Built-in RAM Postgres + Playwright E2E | **First-class profile fields** | Bring your own action | Write pipeline code | Write target code | Configure services YAML |
| Zero-build SSH deploy + auto-rollback | **Built-in (`L8_DEPLOY` / `ship`)** | No | Write pipeline code | No | Write plugin/step |
| Best fit | Indie devs & small teams shipping self-hosted apps fast | Debugging GH Actions locally | Platform teams building custom pipelines | Reproducible polyglot builds | Multi-user orgs needing central hosted UI |

**Honest trade-off:** If your team needs a centralized multi-user web dashboard, PR audit logs signed by a third party, or arbitrary hosted runners, use GitHub Actions or Woodpecker CI. `myhata-ci` wins when a solo builder or small team wants `$0` CI bills, strict security defaults, fast local feedback, and safe one-command rollouts.

## Speed Architecture

- **Native Linux `ext4` source volume (`myhata-ci-src-<project>`):** Cold-seeded via `tar` stream and incrementally mirrored per run, eliminating slow cross-OS bind-mount I/O (especially on Windows/macOS Docker Desktop). Skips `node_modules`, `.vite`, `.audit`, `reports`, and JS-only `dist`/`build` while preserving Go `//go:embed dist`.
- **Ephemeral RAM PostgreSQL:** Runs on `tmpfs` with `fsync=off`, `synchronous_commit=off`, and `full_page_writes=off` for full SQL/constraint/`pgvector` parity in seconds.
- **Incremental `gitleaks` watermark:** Stored locally in `.audit/gitleaks-watermarks.json` — scans `<watermark>..HEAD` plus staged and untracked files, failing closed on rebase/force-push or `--full-history`.
- **Parallel DAG execution:** `Track A (L3)` runs concurrently with `Track B: (L1 || L2) -> ((L5 -> L6) || L4)`.
- **Orphan-free & lock-safe:** Atomic lockfiles protect source sync, watermarks, TSV logs, and the `Trivy` cache. Every container runs with `managed-by=myhata-ci` and is forcibly removed on timeout or cancellation.

## 7-Layer Gate (+ Optional `L8_DEPLOY`)

| Layer | Checks |
|---|---|
| `L1_HYGIENE` | `gofmt`, LF line endings, `shellcheck`, `hadolint` (missing Dockerfile = `FAIL`, error = `FAIL`, warning = `WARN`), git-aware `gitleaks --redact` with incremental watermark + staged/working-tree coverage (`--full-history` supported), plus `L1` `custom_checks` |
| `L2_SAST` | `go vet ./...`, single-pass non-test `golangci-lint` JSON with exit-code verification (`bodyclose`, `sqlclosecheck`, critical `gosec` incl. `G102`, `G106`, `G107`, `G124`, `G201`–`G204`, `G401`, `G402`, `G404`, `G501`, `G505`, `G701`–`G705`, `G710` = `FAIL`; remaining findings = `WARN` with optional `max_advisory_lint` ratchet), custom `secrules`, plus `L2` `custom_checks` |
| `L3_TEST_RACE` | `go test -race` (+ ephemeral RAM Postgres injecting every env var in `postgres_test_env_vars`, default `TEST_DATABASE_URL`) concurrently with `web_dir`/`web_suites` (`vite`, `node_test`), `python_suites` (offline `/opt/ci-py-venv`), dynamic pure-JVM Android tests (`android_dir` + `android_test_classes`), Worker `node --check`, and `L3` `custom_checks` |
| `L4_FUZZ` | Fast-skips in milliseconds when no `Fuzz*` targets exist; otherwise runs `go test -fuzz` with dynamic timeout (`6m`–`30m`) |
| `L5_SUPPLY_CHAIN` | `govulncheck`, `npm audit` (`web_dir` defaults to `moderate` incl. devDeps; singular/plural vulns and `ENOLOCK` fail closed), and Docker build in parallel; hardening inspect (`USER` / `HEALTHCHECK`); digest-pinned `Trivy` tarball scan (no `docker.sock`, unfixed `CRITICAL`/`HIGH` included by default) |
| `L6_E2E_SMOKE` | Isolated ephemeral network, optional RAM Postgres, strictly validated black-box HTTP/header/leak/size probes, and optional real Chromium **Playwright E2E** (`browser_e2e`) directly against the running container |
| `L7_REPORT_STATUS` | Redacted `report.json`, fence-escaped `report.md` (16 KiB head + 48 KiB tail ring buffer), locked/sanitized `.audit/ci-runs.tsv`, optional GitHub Commit Status (`PASS -> success`; `WARN`/`FAIL`/`SKIPPED -> failure`) |
| `L8_DEPLOY` | Optional `ship` / `--deploy` zero-build SSH + `docker compose up -d --no-build` with `flock`, disk/`.env` checks, backup hook, healthcheck-aware polling, and automatic rollback on readiness or post-check failure |

## Polyglot Support (`custom_checks`)

Non-Go repositories (Rust, Python, Node/Bun, custom linters) are first-class via `custom_checks` attached to `L1`, `L2`, or `L3` (default `L3`). When `writable: true`, the source tree is copied into `/tmp/work` inside the container while keeping `/src:ro` untouched, and `cmd` executes via positional argument without shell interpolation.

```json
"custom_checks": [
  {
    "name": "rust-clippy",
    "layer": "L2",
    "dir": "services/core",
    "image": "rust:1.85-bookworm",
    "cmd": "cargo clippy --all-targets -- -D warnings",
    "env": { "CARGO_HOME": "/cache/cargo", "CARGO_TERM_COLOR": "never" },
    "cache_volume": "myhata-ci-cargo",
    "writable": true,
    "timeout_minutes": 10
  }
]
```

See the full sanitized templates under [`examples/profiles/`](examples/profiles/):
- [`go-api.json`](examples/profiles/go-api.json) — minimal Go HTTP service + black-box `smoke_probes`
- [`go-postgres-spa.json`](examples/profiles/go-postgres-spa.json) — Go + `pgvector/pgvector:pg17` + multi-env DSNs + Vite/Node `web_suites` + `python_suites` + Playwright `browser_e2e`
- [`go-with-deploy.json`](examples/profiles/go-with-deploy.json) — Go service + `L8_DEPLOY` zero-build SSH/Compose rollout
- [`custom-polyglot.json`](examples/profiles/custom-polyglot.json) — Rust + Python + Node using `custom_checks` across `L1`–`L3`

## CLI Reference

```bash
myhata-ci init <repo-path> [--name <slug>] [--out <path>] [--force] [--print]
myhata-ci init-images [--build-local]
myhata-ci list
myhata-ci run <profile|path.json> [--layers L1,L2,...] [--fail-fast] [--publish-github] [--allow-warn] [--keep-image] [--full-history] [--image <tag>] [--deploy] [--dry-run]
myhata-ci ship <profile|path.json> [--publish-github=true|false] [--dry-run] [--keep-image] [--full-history] [--fail-fast]
myhata-ci run-all [--publish-github] [--allow-warn] [--full-history]
myhata-ci version
```

Environment variables:
- `MYHATA_CI_ROOT` — custom directory for `profiles/`, `reports/`, and `.audit/`.
- `MYHATA_CI_GO_GATE_IMAGE` — custom pre-built `go-gate` image reference used by `init-images`.

Policy notes:
- Flags may appear before or after `<profile>` or `<repo-path>`.
- `WARN` exits `1` by default. `--allow-warn` is rejected when combined with `--deploy` (and `ship` always enforces zero warnings).
- `--deploy` rejects partial `--layers` subsets and reused `--image` tags.

## Pinned Container Toolchain (`images/Dockerfile.go-gate`)

- `golang:1.27-bookworm`
- `govulncheck`: `v1.11.0`
- `golangci-lint`: `v2.16.0`
- `gitleaks`: `v8.30.1` (`linux/amd64` and `linux/arm64`)
- `hadolint`: `v2.17.0` (`linux/amd64` and `linux/arm64`)
- Python offline test venv (`/opt/ci-py-venv`): `fastapi==0.115.12`, `httpx==0.28.1`
- `Trivy`: `aquasec/trivy@sha256:cffe3f5161a47a6823fbd23d985795b3ed72a4c806da4c4df16266c02accdd6f` (`0.72.0`)
- Default Playwright image: `mcr.microsoft.com/playwright:v1.66.0-noble`

## Prerequisites

- Docker Engine or Docker Desktop
- `git` (and `ssh`/`scp` only when using `L8_DEPLOY`)
- Go 1.27+ (only when building from source or via `go install`)

## Security & Contributing

- Security model and vulnerability reporting: [SECURITY.md](SECURITY.md)
- Development and PR guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release notes: [CHANGELOG.md](CHANGELOG.md)

## License

[MIT](LICENSE)
