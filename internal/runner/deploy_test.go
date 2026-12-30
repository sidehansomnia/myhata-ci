package runner

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sidehansomnia/myhata-ci/internal/model"
)

func testDeployProfile() model.ProjectProfile {
	p := model.ProjectProfile{
		Name:            "acme-api",
		RepoPath:        "/srv/repos/acme-api",
		Dockerfile:      "Dockerfile",
		DockerBuildMode: "multistage",
		RuntimePort:     8080,
		Deploy: &model.DeployConfig{
			SSHHost:         "deploy-host",
			RemoteDir:       "/srv/apps/acme-api",
			ComposeFile:     "docker-compose.yml",
			Service:         "app",
			ContainerName:   "acme-api-app",
			ImageName:       "acme-api:local",
			RollbackTag:     "acme-api:rollback",
			BackupScript:    "scripts/backup-db.sh",
			HealthURL:       "http://127.0.0.1:18080/readyz",
			PostCheckScript: "/opt/acme-ops/monitor-readyz.sh",
			RequireBranch:   "main",
			SyncGit:         true,
		},
	}
	p.Deploy.ApplyDefaults()
	return p
}

func TestEvaluateDeployPreconditions(t *testing.T) {
	p := testDeployProfile()
	fullLayers, _ := ParseLayerFilter("")
	okIn := deployPreconditionInput{
		profile:    p,
		ciOverall:  model.StatusPass,
		strictWarn: false,
		imageBuilt: true,
		ownImage:   true,
		layers:     fullLayers,
		l6Status:   model.StatusPass,
		branch:     "main",
		dirtyTree:  false,
		dryRun:     false,
	}
	if err := evaluateDeployPreconditions(okIn); err != nil {
		t.Fatalf("expected valid preconditions, got %v", err)
	}

	// Zero-warning deploy policy: WARN is ALWAYS blocked even when strictWarn is false
	warnIn := okIn
	warnIn.ciOverall = model.StatusWarn
	warnIn.strictWarn = false
	if err := evaluateDeployPreconditions(warnIn); err == nil {
		t.Fatalf("expected WARN blocked for deploy even when strictWarn=false")
	}

	warnStrict := okIn
	warnStrict.ciOverall = model.StatusWarn
	warnStrict.strictWarn = true
	if err := evaluateDeployPreconditions(warnStrict); err == nil {
		t.Fatalf("expected WARN blocked with strictWarn=true")
	}

	cases := []struct {
		name string
		mod  func(*deployPreconditionInput)
	}{
		{"nil deploy config", func(in *deployPreconditionInput) { in.profile.Deploy = nil }},
		{"ci failed", func(in *deployPreconditionInput) { in.ciOverall = model.StatusFail }},
		{"image not built", func(in *deployPreconditionInput) { in.imageBuilt = false }},
		{"reused image blocked", func(in *deployPreconditionInput) { in.ownImage = false }},
		{"partial layers L5,L6 bypass blocked", func(in *deployPreconditionInput) {
			in.layers = map[model.LayerID]bool{
				model.LayerL5SupplyChain: true,
				model.LayerL6E2ESmoke:    true,
			}
		}},
		{"missing L4 fuzz blocked", func(in *deployPreconditionInput) {
			cpL := make(map[model.LayerID]bool, len(fullLayers))
			for k, v := range fullLayers {
				cpL[k] = v
			}
			delete(cpL, model.LayerL4Fuzz)
			in.layers = cpL
		}},
		{"l6 not pass", func(in *deployPreconditionInput) { in.l6Status = model.StatusSkipped }},
		{"l6 failed", func(in *deployPreconditionInput) { in.l6Status = model.StatusFail }},
		{"wrong branch", func(in *deployPreconditionInput) { in.branch = "feat/x" }},
		{"dirty working tree", func(in *deployPreconditionInput) { in.dirtyTree = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := okIn
			tc.mod(&cp)
			if err := evaluateDeployPreconditions(cp); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestRenderRemoteDeployScriptSafetyAndContent(t *testing.T) {
	p := testDeployProfile()
	remoteTar := "/tmp/myhata-ci-deploy-acme-api-run1.tar.gz"
	script := renderRemoteDeployScript(p, "run1", remoteTar)

	if strings.Contains(script, "\r") {
		t.Fatalf("script must be pure LF (no CR)")
	}
	required := []string{
		"set -euo pipefail",
		"trap 'rm -f " + remoteTar + "' EXIT",
		"flock -n 9",
		"df -PB1",
		"4294967296",
		"[ -f \"$APP_DIR/.env\" ]",
		"scripts/backup-db.sh",
		"docker tag acme-api:local acme-api:rollback",
		"git fetch --quiet origin main",
		"git reset --hard origin/main",
		"gunzip -c " + remoteTar + " | docker load",
		"docker compose -f docker-compose.yml up -d --no-build app",
		"http://127.0.0.1:18080/readyz",
		"acme-api-app",
		"docker tag acme-api:rollback acme-api:local",
		"rollback_release",
		"{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
		"if ! bash \"/opt/acme-ops/monitor-readyz.sh\"; then",
		"docker image prune -f",
	}
	for _, want := range required {
		if !strings.Contains(script, want) {
			t.Fatalf("rendered script missing %q\n---SCRIPT---\n%s", want, script)
		}
	}
	forbidden := []string{
		"volume prune",
		"system prune",
		"--build",
		"cat .env",
		"cat \"$APP_DIR/.env\"",
	}
	for _, bad := range forbidden {
		if strings.Contains(script, bad) {
			t.Fatalf("rendered script contains forbidden snippet %q\n---SCRIPT---\n%s", bad, script)
		}
	}
}

func TestRenderRemoteDeployScriptOmitsOptionalSteps(t *testing.T) {
	p := testDeployProfile()
	p.Deploy.BackupScript = ""
	p.Deploy.PostCheckScript = ""
	p.Deploy.SyncGit = false
	script := renderRemoteDeployScript(p, "run2", "/tmp/t.tar.gz")

	if strings.Contains(script, "backup-db.sh") {
		t.Fatalf("unexpected backup script reference when unset")
	}
	if strings.Contains(script, "monitor-readyz.sh") {
		t.Fatalf("unexpected post check reference when unset")
	}
	if strings.Contains(script, "git reset --hard") {
		t.Fatalf("unexpected git reset when SyncGit=false")
	}
}

func TestGzipFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "in.bin")
	dst := filepath.Join(dir, "out.bin.gz")
	want := bytes.Repeat([]byte("myhata-ci-deploy-stream-"), 1024)
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := gzipFile(src, dst); err != nil {
		t.Fatalf("gzipFile failed: %v", err)
	}
	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("gzip roundtrip mismatch: got %d bytes, want %d bytes", len(got), len(want))
	}
}
