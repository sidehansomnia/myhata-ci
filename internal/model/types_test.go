package model

import (
	"path/filepath"
	"testing"
)

func TestValidateProfileAcceptsValidAndRejectsUnsafe(t *testing.T) {
	valid := ProjectProfile{
		Name:            "acme-api",
		RepoPath:        "/srv/repos/acme-api",
		Dockerfile:      "Dockerfile",
		DockerBuildMode: "prebuild_go_binary",
		GoMainPkg:       "./cmd/acme-api",
		BinaryName:      "acme-api-linux-amd64",
		RuntimePort:     8090,
		FuzzSeconds:     10,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid profile, got %v", err)
	}

	badCases := []struct {
		name string
		mod  func(*ProjectProfile)
	}{
		{"invalid slug uppercase", func(p *ProjectProfile) { p.Name = "AcmeApi!" }},
		{"empty repo path", func(p *ProjectProfile) { p.RepoPath = "" }},
		{"traversal dockerfile", func(p *ProjectProfile) { p.Dockerfile = "../Dockerfile" }},
		{"traversal web dir", func(p *ProjectProfile) { p.WebDir = "../../web" }},
		{"traversal android dir", func(p *ProjectProfile) { p.AndroidDir = "../android" }},
		{"invalid android package", func(p *ProjectProfile) { p.AndroidPackage = "Bad.Pkg;id" }},
		{"bad build mode", func(p *ProjectProfile) { p.DockerBuildMode = "shell_eval" }},
		{"missing binary name in prebuild", func(p *ProjectProfile) { p.BinaryName = "" }},
		{"bad port", func(p *ProjectProfile) { p.RuntimePort = 70000 }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := valid
			tc.mod(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestAllLayersAreOrderedAndCanonical(t *testing.T) {
	layers := AllLayers()
	if len(layers) != 7 {
		t.Fatalf("expected 7 canonical layers, got %d", len(layers))
	}
	want := []LayerID{LayerL1Hygiene, LayerL2SAST, LayerL3TestRace, LayerL4Fuzz, LayerL5SupplyChain, LayerL6E2ESmoke, LayerL7Report}
	for i, w := range want {
		if layers[i] != w {
			t.Fatalf("layer[%d] = %q, want %q", i, layers[i], w)
		}
	}
}

func TestValidateProfileWebSuitesAndExampleProfiles(t *testing.T) {
	base := ProjectProfile{
		Name:                      "acme-fullstack",
		RepoPath:                  "/srv/repos/acme-fullstack",
		Dockerfile:                "Dockerfile",
		DockerBuildMode:           "multistage",
		DockerBuildTimeoutMinutes: 15,
		NeedsPostgres:             true,
		PostgresImage:             "pgvector/pgvector:pg17",
		NodeImage:                 "node:24-alpine",
		GoTestFlags:               []string{"-timeout", "20m", "-p", "1", "-count=1", "-race", "./..."},
		GoTestTimeoutMinutes:      25,
		RuntimePort:               8080,
		WebSuites: []WebSuite{
			{Name: "portal", Dir: "frontends/portal", Kind: "node_test", TestCmd: "node --test tests/*.test.mjs"},
			{Name: "dashboard", Dir: "frontends/dashboard", Kind: "vite", TypecheckCmd: "npx tsc --noEmit", TestCmd: "npx vitest run --maxWorkers=2", BuildCmd: "npm run build", AuditLevel: "moderate", AuditOmitDev: false},
		},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid web_suites profile, got %v", err)
	}

	bad := []struct {
		name string
		mod  func(*ProjectProfile)
	}{
		{"empty suite name", func(p *ProjectProfile) { p.WebSuites = []WebSuite{{Dir: "frontends/app", Kind: "vite"}} }},
		{"empty suite dir", func(p *ProjectProfile) { p.WebSuites = []WebSuite{{Name: "app", Kind: "vite"}} }},
		{"traversal suite dir", func(p *ProjectProfile) { p.WebSuites = []WebSuite{{Name: "app", Dir: "../app", Kind: "vite"}} }},
		{"invalid suite kind", func(p *ProjectProfile) {
			p.WebSuites = []WebSuite{{Name: "app", Dir: "frontends/app", Kind: "webpack"}}
		}},
		{"invalid audit level", func(p *ProjectProfile) {
			p.WebSuites = []WebSuite{{Name: "app", Dir: "frontends/app", Kind: "vite", AuditLevel: "extreme"}}
		}},
		{"shell metachar in dockerfile", func(p *ProjectProfile) { p.Dockerfile = "Dockerfile;id" }},
		{"shell metachar in web dir", func(p *ProjectProfile) { p.WebDir = "web$(whoami)" }},
		{"shell metachar in android dir", func(p *ProjectProfile) { p.AndroidDir = "android`id`" }},
		{"shell metachar in worker file", func(p *ProjectProfile) { p.WorkerFile = "worker|cat.mjs" }},
		{"quote in suite dir", func(p *ProjectProfile) { p.WebSuites = []WebSuite{{Name: "app", Dir: "frontends/'app'", Kind: "vite"}} }},
		{"negative go timeout", func(p *ProjectProfile) { p.GoTestTimeoutMinutes = -1 }},
		{"excessive go timeout", func(p *ProjectProfile) { p.GoTestTimeoutMinutes = 61 }},
		{"negative docker timeout", func(p *ProjectProfile) { p.DockerBuildTimeoutMinutes = -1 }},
		{"excessive docker timeout", func(p *ProjectProfile) { p.DockerBuildTimeoutMinutes = 61 }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			cp := base
			cp.WebSuites = append([]WebSuite(nil), base.WebSuites...)
			tc.mod(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	for _, ex := range []string{
		filepath.Join("..", "..", "examples", "profiles", "go-api.json"),
		filepath.Join("..", "..", "examples", "profiles", "go-postgres-spa.json"),
		filepath.Join("..", "..", "examples", "profiles", "go-with-deploy.json"),
		filepath.Join("..", "..", "examples", "profiles", "custom-polyglot.json"),
	} {
		if _, err := LoadProfile(ex); err != nil {
			t.Fatalf("example profile %s failed load: %v", ex, err)
		}
	}
}

func TestValidateDeployConfig(t *testing.T) {
	base := func() ProjectProfile {
		return ProjectProfile{
			Name:            "acme-api",
			RepoPath:        "/srv/repos/acme-api",
			Dockerfile:      "Dockerfile",
			DockerBuildMode: "multistage",
			RuntimePort:     8080,
			Deploy: &DeployConfig{
				SSHHost:       "deploy-host",
				RemoteDir:     "/srv/apps/acme-api",
				Service:       "app",
				ContainerName: "acme-api-app",
				ImageName:     "acme-api:local",
				HealthURL:     "http://127.0.0.1:18080/readyz",
			},
		}
	}

	p := base()
	p.Deploy.ApplyDefaults()
	if err := p.Validate(); err != nil {
		t.Fatalf("expected valid deploy config, got %v", err)
	}
	if p.Deploy.ComposeFile != "docker-compose.yml" {
		t.Fatalf("ComposeFile default = %q, want docker-compose.yml", p.Deploy.ComposeFile)
	}
	if p.Deploy.RollbackTag != "acme-api:rollback" {
		t.Fatalf("RollbackTag default = %q, want acme-api:rollback", p.Deploy.RollbackTag)
	}
	if p.Deploy.RequireBranch != "main" {
		t.Fatalf("RequireBranch default = %q, want main", p.Deploy.RequireBranch)
	}
	if p.Deploy.HealthTimeoutSec != 60 {
		t.Fatalf("HealthTimeoutSec default = %d, want 60", p.Deploy.HealthTimeoutSec)
	}
	if p.Deploy.MinFreeDiskGB != 4 {
		t.Fatalf("MinFreeDiskGB default = %d, want 4", p.Deploy.MinFreeDiskGB)
	}
	if LayerL8Deploy != "L8_DEPLOY" {
		t.Fatalf("LayerL8Deploy = %q, want L8_DEPLOY", LayerL8Deploy)
	}

	pOpt := base()
	pOpt.Deploy.BackupScript = "scripts/backup-db.sh"
	pOpt.Deploy.PostCheckScript = "/opt/acme-ops/monitor-readyz.sh"
	pOpt.Deploy.HealthURL = "http://localhost:8080/healthz"
	pOpt.Deploy.SyncGit = true
	pOpt.Deploy.ApplyDefaults()
	if err := pOpt.Validate(); err != nil {
		t.Fatalf("expected valid deploy config with optional fields, got %v", err)
	}

	badCases := []struct {
		name string
		mod  func(*DeployConfig)
	}{
		{"empty ssh_host", func(d *DeployConfig) { d.SSHHost = "" }},
		{"leading dash ssh_host", func(d *DeployConfig) { d.SSHHost = "-oProxyCommand=id" }},
		{"metachar ssh_host", func(d *DeployConfig) { d.SSHHost = "vps;id" }},
		{"relative remote_dir", func(d *DeployConfig) { d.RemoteDir = "srv/apps/app" }},
		{"traversal remote_dir", func(d *DeployConfig) { d.RemoteDir = "/srv/apps/../etc" }},
		{"metachar remote_dir", func(d *DeployConfig) { d.RemoteDir = "/srv/apps/$(id)" }},
		{"traversal compose_file", func(d *DeployConfig) { d.ComposeFile = "../docker-compose.yml" }},
		{"metachar compose_file", func(d *DeployConfig) { d.ComposeFile = "docker-compose.yml;rm" }},
		{"metachar service", func(d *DeployConfig) { d.Service = "app;id" }},
		{"metachar container_name", func(d *DeployConfig) { d.ContainerName = "app$(whoami)" }},
		{"untagged image_name", func(d *DeployConfig) { d.ImageName = "acme-api" }},
		{"unsafe image_name", func(d *DeployConfig) { d.ImageName = "acme-api:local;id" }},
		{"untagged rollback_tag", func(d *DeployConfig) { d.RollbackTag = "acme-api" }},
		{"unsafe rollback_tag", func(d *DeployConfig) { d.RollbackTag = "acme-api:bad tag" }},
		{"traversal backup_script", func(d *DeployConfig) { d.BackupScript = "../scripts/backup.sh" }},
		{"metachar backup_script", func(d *DeployConfig) { d.BackupScript = "scripts/backup.sh|id" }},
		{"relative traversal post_check_script", func(d *DeployConfig) { d.PostCheckScript = "/opt/../bin/check.sh" }},
		{"metachar post_check_script", func(d *DeployConfig) { d.PostCheckScript = "/opt/check.sh && id" }},
		{"non-loopback health_url", func(d *DeployConfig) { d.HealthURL = "https://example.com/readyz" }},
		{"non-http health_url", func(d *DeployConfig) { d.HealthURL = "ftp://127.0.0.1:8080/readyz" }},
		{"metachar health_url", func(d *DeployConfig) { d.HealthURL = "http://127.0.0.1:8080/readyz;id" }},
		{"health_url missing port", func(d *DeployConfig) { d.HealthURL = "http://127.0.0.1/readyz" }},
		{"health_timeout_sec too low", func(d *DeployConfig) { d.HealthTimeoutSec = 5 }},
		{"health_timeout_sec too high", func(d *DeployConfig) { d.HealthTimeoutSec = 301 }},
		{"min_free_disk_gb too low", func(d *DeployConfig) { d.MinFreeDiskGB = -1 }},
		{"min_free_disk_gb too high", func(d *DeployConfig) { d.MinFreeDiskGB = 101 }},
		{"leading dash require_branch", func(d *DeployConfig) { d.RequireBranch = "-main" }},
		{"traversal require_branch", func(d *DeployConfig) { d.RequireBranch = "main..other" }},
		{"metachar require_branch", func(d *DeployConfig) { d.RequireBranch = "main;id" }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			cp := base()
			cp.Deploy.ApplyDefaults()
			tc.mod(cp.Deploy)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateBrowserE2EAndExampleFullstackProfile(t *testing.T) {
	base := ProjectProfile{
		Name:            "acme-fullstack",
		RepoPath:        "/srv/repos/acme-fullstack",
		Dockerfile:      "Dockerfile",
		DockerBuildMode: "multistage",
		RuntimePort:     8080,
		BrowserE2E: &BrowserE2EConfig{
			Dir:            "e2e",
			Image:          "mcr.microsoft.com/playwright:v1.66.0-noble",
			TestCmd:        "npm run test:e2e",
			AuditLevel:     "moderate",
			AuditOmitDev:   false,
			TimeoutMinutes: 5,
			UnsetEnv:       []string{"DATABASE_URL"},
		},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid BrowserE2E config, got %v", err)
	}

	bad := []struct {
		name string
		mod  func(*BrowserE2EConfig)
	}{
		{"empty dir", func(b *BrowserE2EConfig) { b.Dir = "" }},
		{"traversal dir", func(b *BrowserE2EConfig) { b.Dir = "../e2e" }},
		{"shell metachar dir", func(b *BrowserE2EConfig) { b.Dir = "e2e;id" }},
		{"invalid audit level", func(b *BrowserE2EConfig) { b.AuditLevel = "severe" }},
		{"negative timeout", func(b *BrowserE2EConfig) { b.TimeoutMinutes = -1 }},
		{"excessive timeout", func(b *BrowserE2EConfig) { b.TimeoutMinutes = 31 }},
		{"image with spaces", func(b *BrowserE2EConfig) { b.Image = "mcr.microsoft.com/playwright:v1 --bad" }},
		{"image with shell metachar", func(b *BrowserE2EConfig) { b.Image = "pw:1$(id)" }},
		{"invalid unset_env", func(b *BrowserE2EConfig) { b.UnsetEnv = []string{"bad-env"} }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			cp := base
			b := *base.BrowserE2E
			tc.mod(&b)
			cp.BrowserE2E = &b
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected validation error for BrowserE2E %s", tc.name)
			}
		})
	}

	mp, err := LoadProfile(filepath.Join("..", "..", "examples", "profiles", "go-postgres-spa.json"))
	if err != nil {
		t.Fatalf("load go-postgres-spa.json: %v", err)
	}
	if mp.TrivyIgnoreUnfixed {
		t.Fatalf("go-postgres-spa.json must have trivy_ignore_unfixed=false")
	}
	if mp.BrowserE2E == nil || mp.BrowserE2E.Dir != "e2e" {
		t.Fatalf("go-postgres-spa.json missing browser_e2e config for e2e/")
	}
	if mp.BrowserE2E.AuditLevel != "moderate" || mp.BrowserE2E.AuditOmitDev {
		t.Fatalf("go-postgres-spa.json browser_e2e must audit moderate incl. devDeps")
	}
	if len(mp.PostgresTestEnvVars) < 2 {
		t.Fatalf("go-postgres-spa.json should demonstrate multi postgres_test_env_vars")
	}
	if len(mp.PythonSuites) < 1 {
		t.Fatalf("go-postgres-spa.json should demonstrate python_suites")
	}
}

func TestValidateStrictProbesImagesAndCmds(t *testing.T) {
	base := func() ProjectProfile {
		return ProjectProfile{
			Name:            "stress-app",
			RepoPath:        "/srv/staging/stress-app",
			Dockerfile:      "Dockerfile",
			DockerBuildMode: "multistage",
			RuntimePort:     8080,
			SmokeProbes: []SmokeProbe{
				{Name: "healthz", Method: "GET", Path: "/healthz", ExpectStatus: []int{200}},
			},
		}
	}
	p := base()
	if err := p.Validate(); err != nil {
		t.Fatalf("expected valid profile, got %v", err)
	}

	bad := []struct {
		name string
		mod  func(*ProjectProfile)
	}{
		{"probe empty name", func(p *ProjectProfile) { p.SmokeProbes[0].Name = "  " }},
		{"probe relative path", func(p *ProjectProfile) { p.SmokeProbes[0].Path = "healthz" }},
		{"probe empty expect_status", func(p *ProjectProfile) { p.SmokeProbes[0].ExpectStatus = nil }},
		{"probe invalid expect_status", func(p *ProjectProfile) { p.SmokeProbes[0].ExpectStatus = []int{999} }},
		{"probe negative repeat_body_bytes", func(p *ProjectProfile) { p.SmokeProbes[0].RepeatBodyBytes = -5 }},
		{"probe huge repeat_body_bytes", func(p *ProjectProfile) { p.SmokeProbes[0].RepeatBodyBytes = 20 * 1024 * 1024 }},
		{"probe invalid method", func(p *ProjectProfile) { p.SmokeProbes[0].Method = "TRACE;id" }},
		{"unsafe postgres_image", func(p *ProjectProfile) { p.PostgresImage = "postgres:16;id" }},
		{"whitespace node_image", func(p *ProjectProfile) { p.NodeImage = "node:22-alpine --bad" }},
		{"newline in web_suite test_cmd", func(p *ProjectProfile) {
			p.WebSuites = []WebSuite{{Name: "w", Dir: "web", Kind: "node_test", TestCmd: "node --test\nrm -rf /"}}
		}},
		{"newline in browser_e2e test_cmd", func(p *ProjectProfile) {
			p.BrowserE2E = &BrowserE2EConfig{Dir: "e2e", TestCmd: "npm test\r\nid"}
		}},
		{"invalid web_audit_level", func(p *ProjectProfile) { p.WebAuditLevel = "extreme" }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			cp := base()
			tc.mod(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateStrictHighSignalProfileFields(t *testing.T) {
	zero := 0
	neg := -1
	base := func() ProjectProfile {
		return ProjectProfile{
			Name:                "acme-fullstack",
			RepoPath:            "/srv/repos/acme-fullstack",
			Dockerfile:          "Dockerfile",
			DockerBuildMode:     "multistage",
			RuntimePort:         8080,
			PostgresTestEnvVars: []string{"TEST_DATABASE_URL", "APP_PG17_TEST_DSN"},
			PythonSuites: []PythonSuite{
				{
					Name:    "py-checks",
					Dir:     "scripts/checks",
					TestCmd: "python3 -m unittest discover -v",
					Env:     map[string]string{"TEST_STAGING_DIR": "/tmp/py-checks-test"},
				},
			},
			MaxAdvisoryLint: &zero,
		}
	}
	p := base()
	if err := p.Validate(); err != nil {
		t.Fatalf("expected valid strict high-signal profile, got %v", err)
	}

	bad := []struct {
		name string
		mod  func(*ProjectProfile)
	}{
		{"bad postgres env lowercase", func(p *ProjectProfile) { p.PostgresTestEnvVars = []string{"bad_var"} }},
		{"bad postgres env injection", func(p *ProjectProfile) { p.PostgresTestEnvVars = []string{"FOO;ID"} }},
		{"python suite empty name", func(p *ProjectProfile) { p.PythonSuites[0].Name = " " }},
		{"python suite traversal dir", func(p *ProjectProfile) { p.PythonSuites[0].Dir = "../scripts" }},
		{"python suite newline cmd", func(p *ProjectProfile) { p.PythonSuites[0].TestCmd = "python3 -m unittest\nid" }},
		{"python suite bad env key", func(p *ProjectProfile) { p.PythonSuites[0].Env = map[string]string{"bad-key": "1"} }},
		{"python suite nul env val", func(p *ProjectProfile) { p.PythonSuites[0].Env = map[string]string{"GOOD_KEY": "a\x00b"} }},
		{"negative max_advisory_lint", func(p *ProjectProfile) { p.MaxAdvisoryLint = &neg }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			cp := base()
			cp.PythonSuites = append([]PythonSuite(nil), cp.PythonSuites...)
			tc.mod(&cp)
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateCustomChecks(t *testing.T) {
	base := func() ProjectProfile {
		return ProjectProfile{
			Name:            "acme-polyglot",
			RepoPath:        "/srv/repos/acme-polyglot",
			Dockerfile:      "Dockerfile",
			DockerBuildMode: "multistage",
			RuntimePort:     8080,
			CustomChecks: []CustomCheck{
				{
					Name:           "fmt-check",
					Layer:          "L1",
					Image:          "rust:1.85-bookworm",
					Cmd:            "cargo fmt --check",
					TimeoutMinutes: 5,
				},
				{
					Name:           "clippy",
					Layer:          "L2",
					Dir:            "crates/api",
					Image:          "rust:1.85-bookworm",
					Cmd:            "cargo clippy -- -D warnings",
					Env:            map[string]string{"CARGO_TERM_COLOR": "never"},
					CacheVolume:    "myhata-ci-cargo",
					Writable:       true,
					TimeoutMinutes: 10,
				},
				{
					Name:  "default-layer-unit",
					Image: "alpine:3.21",
					Cmd:   "sh scripts/check.sh",
				},
				{
					Name:  "l3-explicit",
					Layer: "L3",
					Image: "python:3.12-slim",
					Cmd:   "python3 -m unittest discover -v",
				},
			},
		}
	}
	p := base()
	if err := p.Validate(); err != nil {
		t.Fatalf("expected valid custom_checks profile, got %v", err)
	}

	bad := []struct {
		name string
		mod  func(*CustomCheck)
	}{
		{"empty name", func(c *CustomCheck) { c.Name = "  " }},
		{"newline in name", func(c *CustomCheck) { c.Name = "bad\nname" }},
		{"nul in name", func(c *CustomCheck) { c.Name = "bad\x00name" }},
		{"unsupported layer L4", func(c *CustomCheck) { c.Layer = "L4" }},
		{"unsupported layer L9", func(c *CustomCheck) { c.Layer = "L9" }},
		{"traversal dir", func(c *CustomCheck) { c.Dir = "../escape" }},
		{"empty image", func(c *CustomCheck) { c.Image = "  " }},
		{"shell metachar image", func(c *CustomCheck) { c.Image = "alpine:3.21;id" }},
		{"empty cmd", func(c *CustomCheck) { c.Cmd = "  " }},
		{"newline in cmd", func(c *CustomCheck) { c.Cmd = "echo ok\nid" }},
		{"nul in cmd", func(c *CustomCheck) { c.Cmd = "echo\x00ok" }},
		{"invalid env key", func(c *CustomCheck) { c.Env = map[string]string{"bad-key": "1"} }},
		{"nul in env value", func(c *CustomCheck) { c.Env = map[string]string{"GOOD_KEY": "a\x00b"} }},
		{"negative timeout", func(c *CustomCheck) { c.TimeoutMinutes = -1 }},
		{"excessive timeout", func(c *CustomCheck) { c.TimeoutMinutes = 31 }},
		{"traversal cache_volume", func(c *CustomCheck) { c.CacheVolume = "../bad" }},
		{"uppercase cache_volume", func(c *CustomCheck) { c.CacheVolume = "UPPER_VOL" }},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			cp := base()
			c := cp.CustomChecks[1]
			tc.mod(&c)
			cp.CustomChecks = []CustomCheck{c}
			if err := cp.Validate(); err == nil {
				t.Fatalf("expected validation error for custom_checks %s, got nil", tc.name)
			}
		})
	}
}
