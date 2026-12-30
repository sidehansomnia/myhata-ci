package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/model"
)

func TestParseLayerFilter(t *testing.T) {
	all, err := ParseLayerFilter("")
	if err != nil || len(all) != 7 {
		t.Fatalf("empty filter should enable all 7 layers, got %v err=%v", all, err)
	}
	sub, err := ParseLayerFilter("L1,l3_test_race,L6")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !sub[model.LayerL1Hygiene] || !sub[model.LayerL3TestRace] || !sub[model.LayerL6E2ESmoke] || sub[model.LayerL2SAST] {
		t.Fatalf("unexpected layer filter map: %+v", sub)
	}
	if _, err := ParseLayerFilter("L99"); err == nil {
		t.Fatalf("expected error on unknown layer L99")
	}
	if _, err := ParseLayerFilter(",,,"); err == nil {
		t.Fatalf("expected error on empty comma-only layer filter")
	}
}

func TestComputeOverallStatus(t *testing.T) {
	if s := ComputeOverall([]model.GateResult{{Status: model.StatusPass}, {Status: model.StatusSkipped}}); s != model.StatusPass {
		t.Fatalf("expected PASS, got %s", s)
	}
	if s := ComputeOverall([]model.GateResult{{Status: model.StatusPass}, {Status: model.StatusWarn}}); s != model.StatusWarn {
		t.Fatalf("expected WARN, got %s", s)
	}
	if s := ComputeOverall([]model.GateResult{{Status: model.StatusWarn}, {Status: model.StatusFail}}); s != model.StatusFail {
		t.Fatalf("expected FAIL, got %s", s)
	}
}

func TestProfileImageAndFlagHelpers(t *testing.T) {
	def := model.ProjectProfile{}
	if got := profilePostgresImage(def); got != PostgresImage {
		t.Fatalf("default postgres image = %q, want %q", got, PostgresImage)
	}
	if got := profileNodeImage(def); got != NodeImage {
		t.Fatalf("default node image = %q, want %q", got, NodeImage)
	}
	wantDefFlags := []string{"-count=1", "-race", "-shuffle=on", "./..."}
	if got := profileGoTestFlags(def); !reflect.DeepEqual(got, wantDefFlags) {
		t.Fatalf("default go test flags = %v, want %v", got, wantDefFlags)
	}
	if got := profileGoTestTimeout(def); got != 8*time.Minute {
		t.Fatalf("default go test timeout = %s, want 8m", got)
	}
	if got := profileDockerBuildTimeout(def); got != 8*time.Minute {
		t.Fatalf("default docker build timeout = %s, want 8m", got)
	}

	custom := model.ProjectProfile{
		PostgresImage:             "pgvector/pgvector:pg17",
		NodeImage:                 "node:24-alpine",
		GoTestFlags:               []string{"-timeout", "20m", "-p", "1", "-count=1", "-race", "./..."},
		GoTestTimeoutMinutes:      25,
		DockerBuildTimeoutMinutes: 15,
	}
	if got := profilePostgresImage(custom); got != "pgvector/pgvector:pg17" {
		t.Fatalf("custom postgres image = %q", got)
	}
	if got := profileNodeImage(custom); got != "node:24-alpine" {
		t.Fatalf("custom node image = %q", got)
	}
	if got := profileGoTestFlags(custom); !reflect.DeepEqual(got, custom.GoTestFlags) {
		t.Fatalf("custom go test flags = %v, want %v", got, custom.GoTestFlags)
	}
	if got := profileGoTestTimeout(custom); got != 25*time.Minute {
		t.Fatalf("custom go test timeout = %s, want 25m", got)
	}
	if got := profileDockerBuildTimeout(custom); got != 15*time.Minute {
		t.Fatalf("custom docker build timeout = %s, want 15m", got)
	}
}

func TestDeriveAndroidPackage(t *testing.T) {
	if got := deriveAndroidPackage(model.ProjectProfile{AndroidPackage: "com.example.app"}); got != "com.example.app" {
		t.Fatalf("explicit package = %q", got)
	}
	if got := deriveAndroidPackage(model.ProjectProfile{AndroidTestClasses: []string{"com.example.worker.CoreUnitTests"}}); got != "com.example.worker" {
		t.Fatalf("derived package = %q", got)
	}
	if got := deriveAndroidPackage(model.ProjectProfile{AndroidTestClasses: []string{"CoreUnitTests"}}); got != "" {
		t.Fatalf("unqualified class should return empty pkg, got %q", got)
	}
}

func TestComputeFuzzTimeout(t *testing.T) {
	if got := computeFuzzTimeout(0, 10); got != 5*time.Minute {
		t.Fatalf("0 targets = %s, want 5m", got)
	}
	if got := computeFuzzTimeout(4, 10); got != 5*time.Minute {
		t.Fatalf("4 targets x 10s = %s, want 5m floor", got)
	}
	if got := computeFuzzTimeout(30, 10); got != 870*time.Second {
		t.Fatalf("30 targets x 10s = %s, want 14m30s", got)
	}
	if got := computeFuzzTimeout(200, 30); got != 30*time.Minute {
		t.Fatalf("huge targets = %s, want 30m cap", got)
	}
}

func TestCountFuzzTargets(t *testing.T) {
	dir := t.TempDir()
	code := `package sample
import "testing"
// func FuzzIgnoredComment(f *testing.F) {}
func FuzzAlpha(f *testing.F) {}
func FuzzBeta(f *testing.F) {
}
func TestNotAFuzz(t *testing.T) {}
`
	if err := os.WriteFile(filepath.Join(dir, "sample_test.go"), []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "prod.go"), []byte("package sample\nfunc FuzzProd(f *testing.F) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "node_modules", "x_test.go"), []byte("package x\nfunc FuzzNM(f *testing.F) {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := countFuzzTargets(dir); got != 2 {
		t.Fatalf("countFuzzTargets = %d, want 2", got)
	}
}

func TestRunBoundedParallelPreservesOrder(t *testing.T) {
	items := []int{50, 10, 40, 5, 30, 15}
	outs, failed := runBoundedParallel(items, 3, func(idx, ms int) (string, bool) {
		time.Sleep(time.Duration(ms) * time.Millisecond)
		return fmt.Sprintf("item-%d=%d", idx, ms), idx == 4
	})
	if !failed {
		t.Fatalf("expected failed=true when one item fails")
	}
	if len(outs) != len(items) {
		t.Fatalf("len(outs)=%d want %d", len(outs), len(items))
	}
	for i, ms := range items {
		want := fmt.Sprintf("item-%d=%d", i, ms)
		if outs[i] != want {
			t.Fatalf("outs[%d]=%q want %q", i, outs[i], want)
		}
	}
}

func TestClassifyLintJSON(t *testing.T) {
	raw := `{"Issues":[
		{"FromLinter":"sqlclosecheck","Text":"Close should use defer","Pos":{"Filename":"internal/store/sqlite.go","Line":408,"Column":16}},
		{"FromLinter":"bodyclose","Text":"response body must be closed","Pos":{"Filename":"internal/api/client.go","Line":44,"Column":12}},
		{"FromLinter":"gosec","Text":"G704: SSRF via taint analysis","Pos":{"Filename":"cmd/app/main.go","Line":61,"Column":25}},
		{"FromLinter":"gosec","Text":"G703: Path traversal via taint analysis","Pos":{"Filename":"internal/http/srv.go","Line":10,"Column":4}},
		{"FromLinter":"gosec","Text":"G705: XSS via taint analysis","Pos":{"Filename":"internal/http/srv.go","Line":20,"Column":4}},
		{"FromLinter":"gosec","Text":"G710: Open redirect via taint analysis","Pos":{"Filename":"internal/http/srv.go","Line":30,"Column":4}},
		{"FromLinter":"gosec","Text":"G124: http.Cookie missing Secure","Pos":{"Filename":"internal/http/srv.go","Line":40,"Column":4}},
		{"FromLinter":"gosec","Text":"G101: Potential hardcoded credentials","Pos":{"Filename":"internal/settings/store.go","Line":21,"Column":2}},
		{"FromLinter":"unused","Text":"func dead is unused","Pos":{"Filename":"internal/util/old.go","Line":10,"Column":6}}
	]}`
	crit, adv, err := classifyLintJSON([]byte(raw))
	if err != nil {
		t.Fatalf("classifyLintJSON err: %v", err)
	}
	if len(crit) != 7 {
		t.Fatalf("expected 7 critical issues (incl. G124/G703/G705/G710), got %d: %v", len(crit), crit)
	}
	if len(adv) != 2 {
		t.Fatalf("expected 2 advisory issues, got %d: %v", len(adv), adv)
	}
}

func TestProfilePostgresTestEnvVars(t *testing.T) {
	def := model.ProjectProfile{}
	wantDef := []string{"TEST_DATABASE_URL"}
	if got := profilePostgresTestEnvVars(def); !reflect.DeepEqual(got, wantDef) {
		t.Fatalf("default postgres env vars = %v, want %v", got, wantDef)
	}
	custom := model.ProjectProfile{
		PostgresTestEnvVars: []string{"TEST_DATABASE_URL", "APP_PG17_TEST_DSN"},
	}
	if got := profilePostgresTestEnvVars(custom); !reflect.DeepEqual(got, custom.PostgresTestEnvVars) {
		t.Fatalf("custom postgres env vars = %v, want %v", got, custom.PostgresTestEnvVars)
	}
}

func TestAdvisoryLintRatchetExceeded(t *testing.T) {
	maxZero := 0
	maxTwo := 2
	if advisoryLintExceeded(nil, 100) {
		t.Fatalf("nil budget must not fail ratchet")
	}
	if !advisoryLintExceeded(&maxZero, 1) {
		t.Fatalf("1 > 0 must exceed ratchet")
	}
	if advisoryLintExceeded(&maxTwo, 2) {
		t.Fatalf("2 == 2 must pass ratchet")
	}
	if !advisoryLintExceeded(&maxTwo, 3) {
		t.Fatalf("3 > 2 must exceed ratchet")
	}
}

func TestSourceVolumeName(t *testing.T) {
	if got := sourceVolumeName("acme-api"); got != "myhata-ci-src-acme-api" {
		t.Fatalf("sourceVolumeName = %q, want %q", got, "myhata-ci-src-acme-api")
	}
}

func TestPostgresPerfArgs(t *testing.T) {
	args := postgresRunArgs("pg-test", "net-test", "pgvector/pgvector:pg17", "app_db", "pw", "768m")
	joined := " " + joinSpace(args) + " "
	for _, want := range []string{
		"--tmpfs /var/lib/postgresql/data:rw,size=768m",
		"-c fsync=off",
		"-c synchronous_commit=off",
		"-c full_page_writes=off",
		"-c max_wal_size=256MB",
		"-c checkpoint_completion_target=0.9",
		"-c max_connections=300",
	} {
		if !containsSubstr(joined, want) {
			t.Fatalf("postgresRunArgs missing %q in %v", want, args)
		}
	}
}

func TestDAGGateOrdering(t *testing.T) {
	res := map[model.LayerID]model.GateResult{
		model.LayerL6E2ESmoke:    {Layer: model.LayerL6E2ESmoke, Status: model.StatusPass},
		model.LayerL3TestRace:    {Layer: model.LayerL3TestRace, Status: model.StatusPass},
		model.LayerL1Hygiene:     {Layer: model.LayerL1Hygiene, Status: model.StatusWarn},
		model.LayerL5SupplyChain: {Layer: model.LayerL5SupplyChain, Status: model.StatusPass},
		model.LayerL2SAST:        {Layer: model.LayerL2SAST, Status: model.StatusFail},
		model.LayerL4Fuzz:        {Layer: model.LayerL4Fuzz, Status: model.StatusSkipped},
	}
	ordered := assembleCanonicalGates(res)
	want := []model.LayerID{
		model.LayerL1Hygiene,
		model.LayerL2SAST,
		model.LayerL3TestRace,
		model.LayerL4Fuzz,
		model.LayerL5SupplyChain,
		model.LayerL6E2ESmoke,
	}
	if len(ordered) != len(want) {
		t.Fatalf("len(ordered)=%d want %d", len(ordered), len(want))
	}
	for i, w := range want {
		if ordered[i].Layer != w {
			t.Fatalf("ordered[%d].Layer=%q want %q", i, ordered[i].Layer, w)
		}
	}
}

func TestTrivyScanArgs(t *testing.T) {
	strict := trivyScanArgs(false)
	joinedStrict := joinSpace(strict)
	if containsSubstr(joinedStrict, "--ignore-unfixed") {
		t.Fatalf("strict Trivy args must NOT contain --ignore-unfixed: %v", strict)
	}
	for _, want := range []string{"--scanners vuln", "--severity CRITICAL,HIGH", "--exit-code 1"} {
		if !containsSubstr(joinedStrict, want) {
			t.Fatalf("strict Trivy args missing %q: %v", want, strict)
		}
	}

	optOut := trivyScanArgs(true)
	if !containsSubstr(joinSpace(optOut), "--ignore-unfixed") {
		t.Fatalf("opt-out Trivy args must contain --ignore-unfixed: %v", optOut)
	}
}

func TestIsNpmAuditVulnFailure(t *testing.T) {
	for _, hit := range []string{
		"2 low severity vulnerabilities",
		"1 moderate severity vulnerability",
		"3 high severity vulnerabilities",
		"1 critical severity vulnerability",
		"found 2 vulnerabilities (1 moderate, 1 high)",
		"found 1 vulnerability (1 moderate)",
		"npm error code ENOLOCK",
		"npm error audit This command requires an existing lockfile.",
	} {
		if !isNpmAuditVulnFailure(hit) {
			t.Fatalf("expected vuln/lockfile failure for %q", hit)
		}
	}
	for _, miss := range []string{
		"found 0 vulnerabilities",
		"npm error code ENOTFOUND",
		"npm error request to https://registry.npmjs.org failed",
	} {
		if isNpmAuditVulnFailure(miss) {
			t.Fatalf("expected non-vuln network error for %q", miss)
		}
	}
}

func TestBuildPostgresDSNEncodesSpecialChars(t *testing.T) {
	got := buildPostgresDSN("p@ss:w/rd?#1%", "myhata-ci-pg-1", "app_db")
	want := "post" + "gres://post" + "gres:p%40ss%3Aw%2Frd%3F%231%25@myhata-ci-pg-1:5432/app_db?sslmode=disable"
	if got != want {
		t.Fatalf("buildPostgresDSN = %q, want %q", got, want)
	}
}

func TestNeedsSourceSyncIncludesStandaloneL6BrowserE2E(t *testing.T) {
	pNoBrowser := model.ProjectProfile{Name: "a"}
	pWithBrowser := model.ProjectProfile{Name: "b", BrowserE2E: &model.BrowserE2EConfig{Dir: "e2e"}}
	l6Only := map[model.LayerID]bool{model.LayerL6E2ESmoke: true}
	if needsSourceSync(pNoBrowser, l6Only) {
		t.Fatalf("standalone L6 without browser_e2e should not require source sync")
	}
	if !needsSourceSync(pWithBrowser, l6Only) {
		t.Fatalf("standalone L6 WITH browser_e2e MUST require source sync")
	}
}

func TestHasGoMod(t *testing.T) {
	d := t.TempDir()
	if hasGoMod(d) {
		t.Fatalf("empty dir should not have go.mod")
	}
	if err := os.WriteFile(filepath.Join(d, "go.mod"), []byte("module example.com/x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasGoMod(d) {
		t.Fatalf("dir with go.mod should return true")
	}
}

func TestMergeAppEnv(t *testing.T) {
	base := map[string]string{
		"SESSION_SECRET": "abc",
		"APP_ENV":        "production",
		"DATABASE_URL":   "example-dsn",
	}
	over := map[string]string{
		"APP_ENV":          "development",
		"DEV_MEMORY_STORE": "true",
	}
	got := mergeAppEnv(base, over, []string{"DATABASE_URL"})
	if got["SESSION_SECRET"] != "abc" {
		t.Fatalf("expected base key preserved, got %v", got)
	}
	if got["APP_ENV"] != "development" {
		t.Fatalf("expected override key applied, got %v", got)
	}
	if _, hasDB := got["DATABASE_URL"]; hasDB {
		t.Fatalf("expected DATABASE_URL removed via unsetEnv, got %v", got)
	}
	if base["APP_ENV"] != "production" {
		t.Fatalf("mergeAppEnv must not mutate base map")
	}
}

func TestCustomChecksForLayerAndArgs(t *testing.T) {
	p := model.ProjectProfile{
		CustomChecks: []model.CustomCheck{
			{Name: "fmt", Layer: "l1", Image: "alpine:3.21", Cmd: "echo fmt"},
			{Name: "clippy", Layer: "L2", Image: "rust:1.85-bookworm", Cmd: "cargo clippy"},
			{Name: "unit-default", Image: "alpine:3.21", Cmd: "echo def"},
			{Name: "unit-explicit", Layer: " L3 ", Image: "python:3.12-slim", Cmd: "pytest"},
		},
	}

	l1 := customChecksForLayer(p, "L1")
	if len(l1) != 1 || l1[0].Name != "fmt" {
		t.Fatalf("L1 custom checks = %+v, want [fmt]", l1)
	}
	l2 := customChecksForLayer(p, "L2")
	if len(l2) != 1 || l2[0].Name != "clippy" {
		t.Fatalf("L2 custom checks = %+v, want [clippy]", l2)
	}
	l3 := customChecksForLayer(p, "L3")
	if len(l3) != 2 || l3[0].Name != "unit-default" || l3[1].Name != "unit-explicit" {
		t.Fatalf("L3 custom checks = %+v, want [unit-default unit-explicit]", l3)
	}

	roArgs := buildCustomCheckDockerArgs("myhata-ci-src-demo", model.CustomCheck{
		Name:  "ro-check",
		Dir:   "sub/dir",
		Image: "alpine:3.21",
		Cmd:   "ls -la",
		Env:   map[string]string{"Z_VAR": "2", "A_VAR": "1"},
	})
	roJoined := joinSpace(roArgs)
	for _, want := range []string{
		"--rm",
		"-v myhata-ci-src-demo:/src:ro",
		"-e A_VAR=1 -e Z_VAR=2",
		"-w /src/sub/dir",
		"alpine:3.21 sh -c ls -la",
	} {
		if !containsSubstr(roJoined, want) {
			t.Fatalf("roArgs missing %q in %v", want, roArgs)
		}
	}

	rwArgs := buildCustomCheckDockerArgs("myhata-ci-src-demo", model.CustomCheck{
		Name:        "rw-check",
		Dir:         "crates/api",
		Image:       "rust:1.85-bookworm",
		Cmd:         "cargo test --locked",
		CacheVolume: "myhata-ci-cargo",
		Writable:    true,
		Env:         map[string]string{"B_FLAG": "yes", "A_FLAG": "1"},
	})
	rwJoined := joinSpace(rwArgs)
	for _, want := range []string{
		"-v myhata-ci-src-demo:/src:ro",
		"-v myhata-ci-cargo:/cache",
		"-e MYHATA_CI_CACHE=/cache",
		"-e A_FLAG=1 -e B_FLAG=yes",
		"tar -C \"/src/crates/api\"",
		"sh -c \"$1\"",
		"rust:1.85-bookworm sh -c",
		"_ cargo test --locked",
	} {
		if !containsSubstr(rwJoined, want) {
			t.Fatalf("rwArgs missing %q in %v", want, rwArgs)
		}
	}
	if containsSubstr(rwJoined, "cargo test --locked;") {
		t.Fatalf("writable command must be passed via positional arg, not shell-interpolated: %v", rwArgs)
	}
}

func TestL2SummaryAndVetErrorFormatting(t *testing.T) {
	errTO := fmt.Errorf("context deadline exceeded")
	if got := formatVetFailure("", errTO); !containsSubstr(got, "context deadline exceeded") {
		t.Fatalf("empty combined vet failure must include err text, got %q", got)
	}
	if got := formatVetFailure("vet stderr line", errTO); !containsSubstr(got, "vet stderr line") || !containsSubstr(got, "context deadline exceeded") {
		t.Fatalf("non-empty vet failure must include combined output and err text, got %q", got)
	}
	if got := l2GateSummary(true, false, false, 0); containsSubstr(got, "prod-critical golangci-lint findings") {
		t.Fatalf("infra/vet failure without critical lint MUST NOT mislabel as prod-critical lint findings: %q", got)
	}
	if got := l2GateSummary(true, false, true, 0); !containsSubstr(got, "prod-critical golangci-lint findings") {
		t.Fatalf("real critical lint failure should mention prod-critical golangci-lint findings: %q", got)
	}
	if got := l2GateSummary(false, true, false, 2); !containsSubstr(got, "advisory") || !containsSubstr(got, "custom=2") {
		t.Fatalf("warn summary unexpected: %q", got)
	}
}

func TestL2VetTimeout(t *testing.T) {
	if got := profileGoVetTimeout(model.ProjectProfile{}); got != 8*time.Minute {
		t.Fatalf("default go vet timeout = %s, want 8m", got)
	}
	if got := profileGoVetTimeout(model.ProjectProfile{GoTestTimeoutMinutes: 12}); got != 12*time.Minute {
		t.Fatalf("12m test timeout should scale vet timeout to 12m, got %s", got)
	}
	if got := profileGoVetTimeout(model.ProjectProfile{GoTestTimeoutMinutes: 25}); got != 15*time.Minute {
		t.Fatalf("25m test timeout should cap vet timeout at 15m, got %s", got)
	}
}

func TestL4FuzzArgsWritableWorkdir(t *testing.T) {
	script := buildL4FuzzScript(10, 4)
	for _, want := range []string{
		"/tmp/fuzzwork",
		"tar -C /src",
		"cd /tmp/fuzzwork",
		"-parallel=4",
	} {
		if !containsSubstr(script, want) {
			t.Fatalf("L4 fuzz script missing %q:\n%s", want, script)
		}
	}
	if containsSubstr(script, "-fuzzcachedir") {
		t.Fatalf("L4 fuzz script must NOT pass internal -fuzzcachedir flag:\n%s", script)
	}
	args := buildL4FuzzArgs("myhata-ci-src-demo", script)
	joined := joinSpace(args)
	if !containsSubstr(joined, "-v myhata-ci-src-demo:/src:ro") {
		t.Fatalf("L4 fuzz args must keep /src mounted read-only: %v", args)
	}
	if containsSubstr(joined, "-w /src ") {
		t.Fatalf("L4 fuzz args must NOT set workdir to read-only /src: %v", args)
	}
}

func TestIsHeavyProfile(t *testing.T) {
	if isHeavyProfile(model.ProjectProfile{Name: "lite-api"}) {
		t.Fatalf("simple Go API should not be classified as heavy")
	}
	if !isHeavyProfile(model.ProjectProfile{Name: "pg-app", NeedsPostgres: true}) {
		t.Fatalf("NeedsPostgres profile must be heavy")
	}
	if !isHeavyProfile(model.ProjectProfile{Name: "multi-web", WebSuites: []model.WebSuite{{Name: "a"}, {Name: "b"}}}) {
		t.Fatalf("profile with >=2 web suites must be heavy")
	}
	if !isHeavyProfile(model.ProjectProfile{Name: "pw-app", BrowserE2E: &model.BrowserE2EConfig{Dir: "e2e"}}) {
		t.Fatalf("BrowserE2E profile must be heavy")
	}
}

func joinSpace(ss []string) string {
	out := ""
	for i, s := range ss {
		if i > 0 {
			out += " "
		}
		out += s
	}
	return out
}

func containsSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
