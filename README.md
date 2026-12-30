# myhata-ci

Zero-cost, sovereign, 7-layer local Docker CI engine with ephemeral RAM PostgreSQL, tarball-based `Trivy` scanning (no `docker.sock` mount), Playwright browser E2E, and strictly gated `L8_DEPLOY` zero-build SSH rollouts.

Built with the Go standard library only (zero external Go module dependencies).

> **Transparency Note:** `myhata-ci` is a self-attested local CI runner executing on your workstation. It enforces strict local gates, but does not replace an independent third-party hosted runner for external compliance audits.

## Why myhata-ci?

- **Zero CI minutes:** Run full Linux-parity verification (`-race`, `golangci-lint`, `govulncheck`, `npm audit`, `Trivy`, `Playwright`) on your own machine.
- **Fast by design:**
  - Native Linux `ext4` source volume (`myhata-ci-src-<project>`) cold-seeded via `tar` stream and incrementally mirrored per run (skips `node_modules`, `.vite`, `.audit`, `reports`, and JS-only `dist`/`build`, preserving Go `//go:embed dist`).
  - Ephemeral PostgreSQL in RAM (`tmpfs` + `fsync=off`) with full SQL/constraint/`pgvector` parity.
  - Incremental `gitleaks` watermark stored locally in `.audit/gitleaks-watermarks.json` (scans `<watermark>..HEAD` plus staged and untracked files; fails closed on rebase/force-push or `--full-history`).
  - Parallel DAG execution (`Track A: L3` || `Track B: (L1 || L2) -> ((L5 -> L6) || L4)`).
- **Strict + high-signal security:**
  - `Trivy` scans an exported `docker save` tarball (never mounts `/var/run/docker.sock`) and includes unfixed `CRITICAL`/`HIGH` CVEs by default.
  - CLI exits `1` on `WARN` by default (`--allow-warn` opt-out for local non-deploy debugging only).
  - `ship` / `--deploy` requires a full `L1`–`L6` run, a fresh `L5`-built image, a clean git tree on the required branch, and **zero warnings (`PASS` only)**.
- **Cross-process safe & orphan-free:** Atomic lockfiles guard source sync, watermarks, TSV logs, and the `Trivy` cache. Every gate container uses an explicit `managed-by=myhata-ci` name and is forcibly removed on timeout or cancellation.

## Installation

### Build from source (recommended)

```bash
git clone https://github.com/sidehansomnia/myhata-ci.git
cd myhata-ci
go build -o bin/myhata-ci ./cmd/myhata-ci
```

On Windows PowerShell:

```powershell
go build -o bin\myhata-ci.exe .\cmd\myhata-ci
```

### Or via `go install`

```bash
go install github.com/sidehansomnia/myhata-ci/cmd/myhata-ci@latest
```

### Prerequisites

- Go 1.27+
- Docker Engine or Docker Desktop
- `git` (and `ssh`/`scp` only if using `L8_DEPLOY`)

## Quickstart

1. **Build the pinned Go gate image and pull companion images:**

```bash
./bin/myhata-ci init-images
```

2. **Copy a sanitized template profile into `profiles/` (gitignored):**

```bash
cp examples/profiles/go-api.json profiles/my-app.json
```

Edit `repo_path`, `runtime_port`, `runtime_env`, and `smoke_probes` to match your project.

3. **List and run:**

```bash
./bin/myhata-ci list
./bin/myhata-ci run my-app
```

Templates available under [`examples/profiles/`](examples/profiles/):
- `go-api.json` — minimal Go HTTP service + black-box `smoke_probes`
- `go-postgres-spa.json` — Go + `pgvector/pgvector:pg17` + multi-env DSNs + Vite/Node `web_suites` + `python_suites` + Playwright `browser_e2e`
- `go-with-deploy.json` — Go service + `L8_DEPLOY` zero-build SSH/Compose rollout

## 7-Layer Gate (+ Optional `L8_DEPLOY`)

| Layer | Checks |
|---|---|
| `L1_HYGIENE` | `gofmt`, LF line endings, `shellcheck`, `hadolint` (missing Dockerfile = `FAIL`, error = `FAIL`, warning = `WARN`), git-aware `gitleaks --redact` with incremental watermark + staged/working-tree coverage (`--full-history` supported) |
| `L2_SAST` | `go vet ./...`, single-pass non-test `golangci-lint` JSON with exit-code verification (`bodyclose`, `sqlclosecheck`, critical `gosec` incl. `G102`, `G106`, `G107`, `G124`, `G201`–`G204`, `G401`, `G402`, `G404`, `G501`, `G505`, `G701`–`G705`, `G710` = `FAIL`; remaining findings = `WARN` with optional `max_advisory_lint` ratchet), custom domain `secrules` (shared with `L1`) |
| `L3_TEST_RACE` | `go test -race` (+ ephemeral RAM Postgres injecting every env var in `postgres_test_env_vars`, default `TEST_DATABASE_URL`) concurrently with `web_dir`/`web_suites` (`vite`, `node_test`), `python_suites` (offline `/opt/ci-py-venv`), dynamic pure-JVM Android tests (`android_dir` + `android_test_classes`), and Worker `node --check` |
| `L4_FUZZ` | Fast-skips in milliseconds when no `Fuzz*` targets exist; otherwise runs `go test -fuzz` with dynamic timeout (`6m`–`30m`) |
| `L5_SUPPLY_CHAIN` | `govulncheck`, `npm audit` (`web_dir` defaults to `moderate` incl. devDeps; singular/plural vulns and `ENOLOCK` fail closed), and Docker build in parallel; hardening inspect (`USER` / `HEALTHCHECK`); digest-pinned `Trivy` tarball scan (no `docker.sock`, unfixed `CRITICAL`/`HIGH` included by default) |
| `L6_E2E_SMOKE` | Isolated ephemeral network, optional RAM Postgres, strictly validated black-box HTTP/header/leak/size probes, and optional real Chromium **Playwright E2E** (`browser_e2e`) directly against the running container |
| `L7_REPORT_STATUS` | Redacted `report.json`, fence-escaped `report.md` (16 KiB head + 48 KiB tail ring buffer), locked/sanitized `.audit/ci-runs.tsv`, optional GitHub Commit Status (`PASS -> success`; `WARN`/`FAIL`/`SKIPPED -> failure`) |
| `L8_DEPLOY` | Optional `ship` / `--deploy` zero-build SSH + `docker compose up -d --no-build` with `flock`, disk/`.env` checks, backup hook, healthcheck-aware polling, and automatic rollback on readiness or post-check failure |

## CLI Reference

```bash
myhata-ci init-images
myhata-ci list
myhata-ci run <profile|path.json> [--layers L1,L2,...] [--fail-fast] [--publish-github] [--allow-warn] [--keep-image] [--full-history] [--image <tag>] [--deploy] [--dry-run]
myhata-ci ship <profile|path.json> [--publish-github=true|false] [--dry-run] [--keep-image] [--full-history] [--fail-fast]
myhata-ci run-all [--publish-github] [--allow-warn] [--full-history]
```

Notes:
- Flags may appear before or after `<profile>`.
- `WARN` exits `1` by default. `--allow-warn` is rejected when combined with `--deploy` (and `ship` always enforces zero warnings).
- `--deploy` rejects partial `--layers` subsets and reused `--image` tags.
- Set `MYHATA_CI_ROOT` to store `profiles/`, `reports/`, and `.audit/` in a custom directory.

## Pinned Container Toolchain (`images/Dockerfile.go-gate`)

- `golang:1.27-bookworm`
- `govulncheck`: `v1.11.0`
- `golangci-lint`: `v2.16.0`
- `gitleaks`: `v8.30.1`
- `hadolint`: `v2.17.0`
- Python offline test venv (`/opt/ci-py-venv`): `fastapi==0.115.12`, `httpx==0.28.1`
- `Trivy`: `aquasec/trivy@sha256:cffe3f5161a47a6823fbd23d985795b3ed72a4c806da4c4df16266c02accdd6f` (`0.72.0`)
- Default Playwright image: `mcr.microsoft.com/playwright:v1.66.0-noble`

## Security & Contributing

- Security model and vulnerability reporting: [SECURITY.md](SECURITY.md)
- Development and PR guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Release notes: [CHANGELOG.md](CHANGELOG.md)

## License

[MIT](LICENSE)
