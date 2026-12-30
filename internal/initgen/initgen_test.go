package initgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateMinimalGoAPI(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "billing-api")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, repo, "go.mod", "module github.com/acme/billing-api\n\ngo 1.24\n")
	writeTestFile(t, repo, "Dockerfile", strings.Join([]string{
		"FROM golang:1.24-alpine AS build",
		"WORKDIR /src",
		"COPY . .",
		"RUN go build -o /app ./cmd/server",
		"FROM alpine:3.21",
		"USER 10001:10001",
		"EXPOSE 8090/tcp",
		"HEALTHCHECK CMD curl -sf http://127.0.0.1:8090/readyz || exit 1",
		"ENTRYPOINT [\"/app\"]",
	}, "\n")+"\n")
	writeTestFile(t, repo, ".git/config", "[remote \"origin\"]\n\turl = git@github.com:acme/billing-api.git\n")

	res, err := Generate(Options{RepoPath: repo})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	p := res.Profile
	if err := p.Validate(); err != nil {
		t.Fatalf("generated profile invalid: %v", err)
	}
	if p.Name != "billing-api" {
		t.Fatalf("Name = %q, want billing-api", p.Name)
	}
	if p.GitHubRepo != "acme/billing-api" {
		t.Fatalf("GitHubRepo = %q, want acme/billing-api", p.GitHubRepo)
	}
	if p.RuntimePort != 8090 {
		t.Fatalf("RuntimePort = %d, want 8090", p.RuntimePort)
	}
	if !p.RequireNonRootImage {
		t.Fatalf("RequireNonRootImage should be true for USER 10001:10001")
	}
	if p.RuntimeUser != "10001:10001" {
		t.Fatalf("RuntimeUser = %q, want 10001:10001", p.RuntimeUser)
	}
	if p.HealthPath != "/readyz" {
		t.Fatalf("HealthPath = %q, want /readyz", p.HealthPath)
	}
	if p.NeedsPostgres {
		t.Fatalf("NeedsPostgres should be false")
	}
	if len(p.SmokeProbes) == 0 || p.SmokeProbes[0].Path != "/readyz" {
		t.Fatalf("expected starter smoke probe for /readyz, got %+v", p.SmokeProbes)
	}
}

func TestGenerateGoPostgresFullstack(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "search-portal")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, repo, "go.mod", "module github.com/acme/search-portal\n\nrequire github.com/jackc/pgx/v5 v5.7.0\n")
	writeTestFile(t, repo, "Dockerfile", "FROM alpine:3.21\nEXPOSE 8080\nUSER root\n")
	writeTestFile(t, repo, "docker-compose.yml", "services:\n  db:\n    image: pgvector/pgvector:pg17\n")
	writeTestFile(t, repo, "cmd/server/main.go", "package main\nfunc main() { _ = \"/healthz\" }\n")
	writeTestFile(t, repo, ".git/config", "[remote \"origin\"]\n\turl = https://github.com/acme/search-portal.git\n")

	writeTestFile(t, repo, "web/package.json", `{"name":"web","scripts":{"typecheck":"tsc --noEmit","test":"vitest run","build":"vite build"},"devDependencies":{"vite":"^6.0.0"}}`)
	writeTestFile(t, repo, "worker/package.json", `{"name":"worker","scripts":{"test":"node --test tests/*.test.mjs"}}`)
	writeTestFile(t, repo, "worker/tests/app.test.mjs", `import test from 'node:test'; test('ok', () => {});`)
	writeTestFile(t, repo, "e2e/playwright.config.ts", `export default {};`)
	writeTestFile(t, repo, "e2e/package.json", `{"name":"e2e","scripts":{"test:e2e":"playwright test"}}`)
	writeTestFile(t, repo, "scripts/check/test_smoke.py", "import unittest\n")

	res, err := Generate(Options{RepoPath: repo})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	p := res.Profile
	if err := p.Validate(); err != nil {
		t.Fatalf("generated profile invalid: %v", err)
	}
	if !p.NeedsPostgres {
		t.Fatalf("expected NeedsPostgres=true")
	}
	if !strings.Contains(p.PostgresImage, "pgvector") {
		t.Fatalf("PostgresImage = %q, want pgvector image", p.PostgresImage)
	}
	if p.GitHubRepo != "acme/search-portal" {
		t.Fatalf("GitHubRepo = %q, want acme/search-portal", p.GitHubRepo)
	}
	if p.RequireNonRootImage {
		t.Fatalf("RequireNonRootImage should be false for USER root")
	}
	var hasVite, hasNodeTest bool
	for _, ws := range p.WebSuites {
		if ws.Kind == "vite" && ws.Dir == "web" {
			hasVite = true
			if ws.AuditLevel != "moderate" || ws.AuditOmitDev {
				t.Fatalf("expected vite suite audit moderate incl devDeps, got %+v", ws)
			}
		}
		if ws.Kind == "node_test" && ws.Dir == "worker" {
			hasNodeTest = true
		}
	}
	if !hasVite || !hasNodeTest {
		t.Fatalf("expected vite and node_test web suites, got %+v", p.WebSuites)
	}
	if p.BrowserE2E == nil || p.BrowserE2E.Dir != "e2e" || p.BrowserE2E.TestCmd != "npm run test:e2e" {
		t.Fatalf("unexpected BrowserE2E: %+v", p.BrowserE2E)
	}
	if len(p.PythonSuites) != 1 || p.PythonSuites[0].Dir != "scripts/check" {
		t.Fatalf("unexpected PythonSuites: %+v", p.PythonSuites)
	}
}

func TestGeneratePureRustRepo(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "edge-proxy")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, repo, "Cargo.toml", "[package]\nname = \"edge-proxy\"\nversion = \"0.1.0\"\n")
	writeTestFile(t, repo, "Dockerfile", "FROM debian:bookworm-slim\nEXPOSE 3000\nUSER appuser\n")

	res, err := Generate(Options{RepoPath: repo})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	p := res.Profile
	if err := p.Validate(); err != nil {
		t.Fatalf("generated profile invalid: %v", err)
	}
	if p.RuntimePort != 3000 {
		t.Fatalf("RuntimePort = %d, want 3000", p.RuntimePort)
	}
	var hasClippy, hasTest bool
	for _, cc := range p.CustomChecks {
		if cc.Name == "cargo-clippy" && cc.Layer == "L2" && cc.Writable && cc.CacheVolume != "" {
			hasClippy = true
		}
		if cc.Name == "cargo-test" && cc.Layer == "L3" && cc.Writable && cc.CacheVolume != "" {
			hasTest = true
		}
	}
	if !hasClippy || !hasTest {
		t.Fatalf("expected cargo-clippy (L2) and cargo-test (L3) custom checks, got %+v", p.CustomChecks)
	}
}

func TestGeneratePureNodeRepo(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "json-relay")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, repo, "package.json", `{"name":"json-relay","scripts":{"test":"node --test"}}`)
	writeTestFile(t, repo, "Dockerfile", "FROM node:22-alpine\nEXPOSE 4000\nUSER node\n")

	res, err := Generate(Options{RepoPath: repo})
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	p := res.Profile
	if err := p.Validate(); err != nil {
		t.Fatalf("generated profile invalid: %v", err)
	}
	if len(p.CustomChecks) != 1 || p.CustomChecks[0].Name != "node-test" || p.CustomChecks[0].Layer != "L3" {
		t.Fatalf("expected single node-test L3 custom check, got %+v", p.CustomChecks)
	}
}

func TestGenerateErrorsAndSlugify(t *testing.T) {
	if _, err := Generate(Options{RepoPath: filepath.Join(t.TempDir(), "does-not-exist")}); err == nil {
		t.Fatalf("expected error for missing directory")
	}

	weird := filepath.Join(t.TempDir(), "My App (2026)!")
	if err := os.MkdirAll(weird, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Generate(Options{RepoPath: weird})
	if err != nil {
		t.Fatalf("Generate weird dir failed: %v", err)
	}
	if err := res.Profile.Validate(); err != nil {
		t.Fatalf("weird dir slug invalid: %q (%v)", res.Profile.Name, err)
	}
	if len(res.Warnings) == 0 {
		t.Fatalf("expected warning when Dockerfile is missing")
	}

	named, err := Generate(Options{RepoPath: weird, Name: "custom-service"})
	if err != nil {
		t.Fatalf("Generate with explicit Name failed: %v", err)
	}
	if named.Profile.Name != "custom-service" {
		t.Fatalf("Name = %q, want custom-service", named.Profile.Name)
	}
}
