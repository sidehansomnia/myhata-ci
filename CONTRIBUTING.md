# Contributing

Thank you for contributing to `myhata-ci`.

## Prerequisites

- Go 1.27+
- Docker Desktop or Docker Engine
- `git`

## Local Development Workflow

1. Fork and create a focused branch.
2. Follow TDD: write a failing regression test first, verify it fails, then implement the minimal root-cause fix.
3. Keep `myhata-ci` generic and dependency-free (Go standard library only). Do not commit private project names, hostnames, credentials, or local profiles.
4. Run verification before opening a pull request:

```bash
gofmt -l .
go vet ./...
go test -race -count=1 ./...
go build ./cmd/myhata-ci
```

If CGO/GCC is unavailable on your host (e.g., Windows without MinGW), run `-race` inside the `myhata-ci-go-gate:1.27` container or rely on GitHub Actions Linux CI.

## Adding Profiles

Place personal/local profiles in `profiles/*.json` (gitignored). Share sanitized templates under `examples/profiles/`.
