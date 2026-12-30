package runner

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
	"github.com/sidehansomnia/myhata-ci/internal/model"
)

type deployPreconditionInput struct {
	profile    model.ProjectProfile
	ciOverall  model.GateStatus
	strictWarn bool
	imageBuilt bool
	ownImage   bool
	layers     map[model.LayerID]bool
	l6Status   model.GateStatus
	branch     string
	dirtyTree  bool
	dryRun     bool
}

var requiredDeployLayers = []model.LayerID{
	model.LayerL1Hygiene,
	model.LayerL2SAST,
	model.LayerL3TestRace,
	model.LayerL4Fuzz,
	model.LayerL5SupplyChain,
	model.LayerL6E2ESmoke,
}

func evaluateDeployPreconditions(in deployPreconditionInput) error {
	d := in.profile.Deploy
	if d == nil {
		return fmt.Errorf("profile %q has no deploy configuration", in.profile.Name)
	}
	if err := d.Validate(); err != nil {
		return err
	}
	for _, layer := range requiredDeployLayers {
		if !in.layers[layer] {
			return fmt.Errorf("deploy requires full L1-L6 gate run; missing layer %s", layer)
		}
	}
	if in.ciOverall == model.StatusFail {
		return fmt.Errorf("CI overall status is FAIL; deploy blocked")
	}
	if in.ciOverall == model.StatusWarn {
		return fmt.Errorf("CI overall status is WARN; deploy blocked (zero-warning deploy policy)")
	}
	if !in.imageBuilt || !in.ownImage {
		return fmt.Errorf("deploy requires image built in current L5 run (reused --image blocked)")
	}
	if in.l6Status != model.StatusPass {
		return fmt.Errorf("L6_E2E_SMOKE status is %s (must be PASS); deploy blocked", in.l6Status)
	}
	if strings.TrimSpace(d.RequireBranch) != "" && in.branch != d.RequireBranch {
		return fmt.Errorf("branch %q does not match required deploy branch %q", in.branch, d.RequireBranch)
	}
	if in.dirtyTree {
		return fmt.Errorf("working tree is dirty; commit or stash changes before deploying")
	}
	return nil
}

func gitWorkingTreeDirty(ctx context.Context, repoPath string) (bool, error) {
	res, err := dockerexec.Run(ctx, 10*time.Second, "git", "-C", repoPath, "status", "--porcelain")
	if err != nil {
		return true, fmt.Errorf("git status check failed: %s", strings.TrimSpace(res.Combined()))
	}
	return strings.TrimSpace(res.Stdout) != "", nil
}

func gzipFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	zw, err := gzip.NewWriterLevel(out, gzip.BestSpeed)
	if err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		_ = out.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func renderRemoteDeployScript(p model.ProjectProfile, runID, remoteTarPath string) string {
	d := p.Deploy
	minFreeBytes := int64(d.MinFreeDiskGB) * 1024 * 1024 * 1024
	pollAttempts := d.HealthTimeoutSec / 2
	if pollAttempts < 5 {
		pollAttempts = 5
	}
	lockFile := fmt.Sprintf("/tmp/myhata-ci-deploy-%s.lock", p.Name)

	var b strings.Builder
	b.WriteString("set -euo pipefail\n")
	fmt.Fprintf(&b, "trap 'rm -f %s' EXIT\n", remoteTarPath)
	fmt.Fprintf(&b, "exec 9>%s\n", lockFile)
	b.WriteString("flock -n 9 || { echo \"DEPLOY_LOCKED: another deploy is running\"; exit 1; }\n")
	fmt.Fprintf(&b, "APP_DIR=%q\n", d.RemoteDir)
	b.WriteString("cd \"$APP_DIR\"\n")
	b.WriteString("echo \"=== DISK_CHECK ===\"\n")
	fmt.Fprintf(&b, "FREE_BYTES=$(df -PB1 \"$APP_DIR\" | awk 'NR==2 {print $4}')\n")
	fmt.Fprintf(&b, "echo \"FREE_BYTES=${FREE_BYTES} MIN_BYTES=%d\"\n", minFreeBytes)
	fmt.Fprintf(&b, "if [ \"${FREE_BYTES}\" -lt %d ]; then echo \"ERROR: insufficient free disk\"; exit 1; fi\n", minFreeBytes)
	b.WriteString("echo \"=== ENV_CHECK ===\"\n")
	b.WriteString("[ -f \"$APP_DIR/.env\" ] || { echo \"ERROR: missing $APP_DIR/.env\"; exit 1; }\n")

	if s := strings.TrimSpace(d.BackupScript); s != "" {
		backupTarget := s
		if !strings.HasPrefix(s, "/") {
			backupTarget = "$APP_DIR/" + s
		}
		b.WriteString("echo \"=== BACKUP ===\"\n")
		fmt.Fprintf(&b, "sh \"%s\"\n", backupTarget)
	}

	b.WriteString("echo \"=== TAG_ROLLBACK ===\"\n")
	fmt.Fprintf(&b, "if docker image inspect %s >/dev/null 2>&1; then\n", d.ImageName)
	fmt.Fprintf(&b, "  docker tag %s %s\n", d.ImageName, d.RollbackTag)
	fmt.Fprintf(&b, "  PREV_ID=$(docker inspect %s --format '{{.Id}}')\n", d.RollbackTag)
	b.WriteString("  echo \"ROLLBACK_ID=${PREV_ID}\"\n")
	b.WriteString("else\n")
	b.WriteString("  PREV_ID=\"\"\n")
	b.WriteString("fi\n")

	if d.SyncGit {
		b.WriteString("echo \"=== SYNC_GIT ===\"\n")
		fmt.Fprintf(&b, "git fetch --quiet origin %s\n", d.RequireBranch)
		fmt.Fprintf(&b, "git reset --hard origin/%s\n", d.RequireBranch)
		fmt.Fprintf(&b, "echo \"DEPLOY_HEAD=$(git rev-parse --short HEAD)\"\n")
	}

	b.WriteString("echo \"=== LOAD_IMAGE ===\"\n")
	fmt.Fprintf(&b, "gunzip -c %s | docker load\n", remoteTarPath)
	fmt.Fprintf(&b, "NEW_ID=$(docker inspect %s --format '{{.Id}}')\n", d.ImageName)
	b.WriteString("echo \"NEW_ID=${NEW_ID}\"\n")

	b.WriteString("rollback_release() {\n")
	fmt.Fprintf(&b, "  echo \"DEPLOY_FAILED run=%s rolling back\"\n", runID)
	fmt.Fprintf(&b, "  docker logs --tail 60 %s || true\n", d.ContainerName)
	fmt.Fprintf(&b, "  if docker image inspect %s >/dev/null 2>&1; then\n", d.RollbackTag)
	fmt.Fprintf(&b, "    docker tag %s %s\n", d.RollbackTag, d.ImageName)
	fmt.Fprintf(&b, "    docker compose -f %s up -d --no-build %s || true\n", d.ComposeFile, d.Service)
	b.WriteString("  fi\n")
	b.WriteString("}\n")

	b.WriteString("echo \"=== ROLLOUT_NO_BUILD ===\"\n")
	fmt.Fprintf(&b, "docker compose -f %s up -d --no-build %s\n", d.ComposeFile, d.Service)

	b.WriteString("READY=0\n")
	fmt.Fprintf(&b, "for i in $(seq 1 %d); do\n", pollAttempts)
	fmt.Fprintf(&b, "  CODE=$(curl -s -o /dev/null -w '%%{http_code}' %s || true)\n", d.HealthURL)
	fmt.Fprintf(&b, "  HEALTH=$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' %s 2>/dev/null || echo 'unknown')\n", d.ContainerName)
	fmt.Fprintf(&b, "  STATE=$(docker inspect --format '{{.State.Status}}' %s 2>/dev/null || echo 'unknown')\n", d.ContainerName)
	b.WriteString("  if [ \"$CODE\" = \"200\" ] && { [ \"$HEALTH\" = \"healthy\" ] || { [ \"$HEALTH\" = \"none\" ] && [ \"$STATE\" = \"running\" ]; }; }; then\n")
	b.WriteString("    READY=1\n")
	b.WriteString("    echo \"HEALTH_OK try=${i} http=${CODE} health=${HEALTH} state=${STATE}\"\n")
	b.WriteString("    break\n")
	b.WriteString("  fi\n")
	b.WriteString("  sleep 2\n")
	b.WriteString("done\n")

	b.WriteString("if [ \"$READY\" != \"1\" ]; then\n")
	b.WriteString("  rollback_release\n")
	b.WriteString("  exit 1\n")
	b.WriteString("fi\n")

	if s := strings.TrimSpace(d.PostCheckScript); s != "" {
		checkTarget := s
		if !strings.HasPrefix(s, "/") {
			checkTarget = "$APP_DIR/" + s
		}
		b.WriteString("echo \"=== POST_CHECK ===\"\n")
		fmt.Fprintf(&b, "if ! bash \"%s\"; then\n", checkTarget)
		b.WriteString("  rollback_release\n")
		b.WriteString("  exit 1\n")
		b.WriteString("fi\n")
	}

	b.WriteString("echo \"=== PRUNE_DANGLING ===\"\n")
	b.WriteString("docker image prune -f\n")
	fmt.Fprintf(&b, "echo \"DEPLOY_OK project=%s run=%s\"\n", p.Name, runID)

	return strings.ReplaceAll(b.String(), "\r\n", "\n")
}

func runL8Deploy(
	ctx context.Context,
	p model.ProjectProfile,
	opts Options,
	rep model.RunReport,
	builtImageTag string,
	imageBuilt bool,
	ownImage bool,
	l6Status model.GateStatus,
) model.GateResult {
	start := time.Now()
	if p.Deploy == nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    fmt.Sprintf("deploy blocked: profile %q has no deploy configuration", p.Name),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if err := p.Deploy.Validate(); err != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "deploy blocked: " + err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	dirty, dirtyErr := gitWorkingTreeDirty(ctx, p.RepoPath)
	if dirtyErr != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "deploy blocked: unable to check git working tree",
			Details:    dirtyErr.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	preIn := deployPreconditionInput{
		profile:    p,
		ciOverall:  rep.Overall,
		strictWarn: opts.StrictWarn,
		imageBuilt: imageBuilt,
		ownImage:   ownImage,
		layers:     opts.Layers,
		l6Status:   l6Status,
		branch:     rep.Branch,
		dirtyTree:  dirty,
		dryRun:     opts.DryRun,
	}
	if err := evaluateDeployPreconditions(preIn); err != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "deploy blocked: " + err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	d := p.Deploy
	remoteTar := fmt.Sprintf("/tmp/myhata-ci-deploy-%s-%s.tar.gz", p.Name, rep.RunID)
	script := renderRemoteDeployScript(p, rep.RunID, remoteTar)

	if opts.DryRun {
		details := fmt.Sprintf("=== DRY-RUN TARGET ===\nhost=%s dir=%s image=%s rollback=%s service=%s container=%s health=%s\n\n=== REMOTE SCRIPT ===\n%s",
			d.SSHHost, d.RemoteDir, d.ImageName, d.RollbackTag, d.Service, d.ContainerName, d.HealthURL, script)
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusPass,
			Summary:    fmt.Sprintf("dry-run deploy validated for %s:%s (no SSH/SCP executed)", d.SSHHost, d.Service),
			Details:    details,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	var notes []string
	deployTmp := filepath.Join(opts.CIRoot, "build", "deploy-"+p.Name+"-"+rep.RunID)
	if err := os.MkdirAll(deployTmp, 0o755); err != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "failed to create staging deploy dir",
			Details:    err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer os.RemoveAll(deployTmp)

	if tagRes, tagErr := dockerexec.Docker(ctx, 20*time.Second, "tag", builtImageTag, d.ImageName); tagErr != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "failed to tag deploy image " + d.ImageName,
			Details:    tagRes.Combined(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if d.ImageName != builtImageTag {
		defer dockerexec.RemoveImage(context.Background(), d.ImageName)
	}

	tarPath := filepath.Join(deployTmp, "image.tar")
	gzPath := tarPath + ".gz"
	saveRes, saveErr := dockerexec.Docker(ctx, 4*time.Minute, "save", "-o", tarPath, d.ImageName)
	if saveErr != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "docker save failed for " + d.ImageName,
			Details:    saveRes.Combined(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if err := gzipFile(tarPath, gzPath); err != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "gzip compression failed for image tarball",
			Details:    err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	_ = os.Remove(tarPath)
	if fi, err := os.Stat(gzPath); err == nil {
		notes = append(notes, fmt.Sprintf("=== ARTIFACT ===\nimage=%s gz_bytes=%d (%s)", d.ImageName, fi.Size(), gzPath))
	}

	scpRes, scpErr := dockerexec.Run(ctx, 5*time.Minute, "scp",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=20",
		gzPath,
		fmt.Sprintf("%s:%s", d.SSHHost, remoteTar),
	)
	notes = append(notes, "=== SCP ===\n"+scpRes.Combined())
	if scpErr != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "scp upload to " + d.SSHHost + " failed",
			Details:    strings.Join(notes, "\n\n"),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(script))
	remoteCmd := "echo " + b64 + " | base64 -d | bash"
	sshRes, sshErr := dockerexec.Run(ctx, 4*time.Minute, "ssh",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=20",
		"-o", "ServerAliveInterval=15",
		d.SSHHost,
		remoteCmd,
	)
	notes = append(notes, "=== REMOTE DEPLOY ===\n"+sshRes.Combined())
	if sshErr != nil {
		return model.GateResult{
			Layer:      model.LayerL8Deploy,
			Status:     model.StatusFail,
			Summary:    "remote zero-build deploy failed on " + d.SSHHost,
			Details:    strings.Join(notes, "\n\n"),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	return model.GateResult{
		Layer:      model.LayerL8Deploy,
		Status:     model.StatusPass,
		Summary:    fmt.Sprintf("zero-build deployed %s -> %s (%s)", d.ImageName, d.SSHHost, rep.CommitSHA),
		Details:    strings.Join(notes, "\n\n"),
		DurationMS: time.Since(start).Milliseconds(),
	}
}
