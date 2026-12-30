package runner

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
	"github.com/sidehansomnia/myhata-ci/internal/model"
	"github.com/sidehansomnia/myhata-ci/internal/report"
	"github.com/sidehansomnia/myhata-ci/internal/secrules"
)

const (
	GoGateImage            = "myhata-ci-go-gate:1.27"
	PrebuiltGoGateImage    = "ghcr.io/sidehansomnia/myhata-ci-go-gate:1.27"
	PostgresImage          = "postgres:16-alpine"
	NodeImage              = "node:22-alpine"
	TrivyImage             = "aquasec/trivy@sha256:cffe3f5161a47a6823fbd23d985795b3ed72a4c806da4c4df16266c02accdd6f"
	JavaImage              = "eclipse-temurin:17-jdk-jammy"
	DefaultPlaywrightImage = "mcr.microsoft.com/playwright:v1.66.0-noble"

	defaultCompanionWorkers = 3
)

var fuzzFuncDeclRe = regexp.MustCompile(`(?m)^func\s+Fuzz[A-Z0-9_][A-Za-z0-9_]*\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*testing\.F\s*\)`)

var fuzzSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"build":        true,
	"dist":         true,
	".audit":       true,
	"reports":      true,
}

func needsSourceSync(p model.ProjectProfile, layers map[model.LayerID]bool) bool {
	return layers[model.LayerL1Hygiene] ||
		layers[model.LayerL2SAST] ||
		layers[model.LayerL3TestRace] ||
		layers[model.LayerL4Fuzz] ||
		layers[model.LayerL5SupplyChain] ||
		(layers[model.LayerL6E2ESmoke] && p.BrowserE2E != nil)
}

func hasGoMod(repoPath string) bool {
	fi, err := os.Stat(filepath.Join(repoPath, "go.mod"))
	return err == nil && !fi.IsDir()
}

func buildPostgresDSN(pass, host, db string) string {
	u := url.URL{
		Scheme:   "postgres",
		User:     url.UserPassword("postgres", pass),
		Host:     host + ":5432",
		Path:     "/" + db,
		RawQuery: "sslmode=disable",
	}
	return u.String()
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func profilePostgresTestEnvVars(p model.ProjectProfile) []string {
	if len(p.PostgresTestEnvVars) > 0 {
		return append([]string(nil), p.PostgresTestEnvVars...)
	}
	return []string{"TEST_DATABASE_URL"}
}

func advisoryLintExceeded(maxAllowed *int, count int) bool {
	return maxAllowed != nil && count > *maxAllowed
}

func deriveAndroidPackage(p model.ProjectProfile) string {
	if pkg := strings.TrimSpace(p.AndroidPackage); pkg != "" {
		return pkg
	}
	if len(p.AndroidTestClasses) > 0 {
		cls := strings.TrimSpace(p.AndroidTestClasses[0])
		if idx := strings.LastIndex(cls, "."); idx > 0 {
			return cls[:idx]
		}
	}
	return ""
}

func profilePostgresImage(p model.ProjectProfile) string {
	if s := strings.TrimSpace(p.PostgresImage); s != "" {
		return s
	}
	return PostgresImage
}

func profileNodeImage(p model.ProjectProfile) string {
	if s := strings.TrimSpace(p.NodeImage); s != "" {
		return s
	}
	return NodeImage
}

func profileGoTestFlags(p model.ProjectProfile) []string {
	if len(p.GoTestFlags) > 0 {
		return append([]string(nil), p.GoTestFlags...)
	}
	return []string{"-count=1", "-race", "-shuffle=on", "./..."}
}

func profileGoTestTimeout(p model.ProjectProfile) time.Duration {
	if p.GoTestTimeoutMinutes > 0 {
		return time.Duration(p.GoTestTimeoutMinutes) * time.Minute
	}
	return 8 * time.Minute
}

func profileGoVetTimeout(p model.ProjectProfile) time.Duration {
	t := profileGoTestTimeout(p)
	if t < 8*time.Minute {
		return 8 * time.Minute
	}
	if t > 15*time.Minute {
		return 15 * time.Minute
	}
	return t
}

func isHeavyProfile(p model.ProjectProfile) bool {
	return p.NeedsPostgres || len(p.WebSuites) >= 2 || p.BrowserE2E != nil
}

func formatVetFailure(combined string, err error) string {
	trimmed := strings.TrimSpace(combined)
	if err == nil {
		return trimmed
	}
	if trimmed == "" {
		return fmt.Sprintf("go vet failed: %v", err)
	}
	return fmt.Sprintf("%s\n(error: %v)", trimmed, err)
}

func l2GateSummary(failed, warned, hasCriticalLint bool, customCount int) string {
	if failed {
		if hasCriticalLint {
			return fmt.Sprintf("SAST failed: prod-critical golangci-lint findings (custom=%d)", customCount)
		}
		return fmt.Sprintf("SAST failed (go vet, lint error, or critical secrule, custom=%d)", customCount)
	}
	if warned {
		return fmt.Sprintf("prod-critical OK; advisory SAST/secrules reported findings (custom=%d)", customCount)
	}
	return "go vet, prod-critical & advisory golangci-lint, and secrules clean"
}

func profileDockerBuildTimeout(p model.ProjectProfile) time.Duration {
	if p.DockerBuildTimeoutMinutes > 0 {
		return time.Duration(p.DockerBuildTimeoutMinutes) * time.Minute
	}
	return 8 * time.Minute
}

func countFuzzTargets(repoPath string) int {
	count := 0
	_ = filepath.WalkDir(repoPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if fuzzSkipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		data, rErr := os.ReadFile(path)
		if rErr != nil || len(data) > 4*1024*1024 {
			return nil
		}
		count += len(fuzzFuncDeclRe.FindAllIndex(data, -1))
		return nil
	})
	return count
}

func computeFuzzTimeout(targets, fuzzSecs int) time.Duration {
	const (
		minTimeout = 5 * time.Minute
		maxTimeout = 30 * time.Minute
	)
	if targets <= 0 {
		return minTimeout
	}
	if fuzzSecs <= 0 {
		fuzzSecs = 10
	}
	calc := time.Duration(targets*(fuzzSecs+15)+120) * time.Second
	if calc < minTimeout {
		return minTimeout
	}
	if calc > maxTimeout {
		return maxTimeout
	}
	return calc
}

func runBoundedParallel[T any](items []T, maxWorkers int, fn func(idx int, item T) (string, bool)) ([]string, bool) {
	outs := make([]string, len(items))
	if len(items) == 0 {
		return outs, false
	}
	if maxWorkers <= 0 {
		maxWorkers = 1
	}
	if maxWorkers > len(items) {
		maxWorkers = len(items)
	}
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := false

	for i, item := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, it T) {
			defer wg.Done()
			defer func() { <-sem }()
			out, ok := fn(idx, it)
			outs[idx] = out
			if !ok {
				mu.Lock()
				failed = true
				mu.Unlock()
			}
		}(i, item)
	}
	wg.Wait()
	return outs, failed
}

type Options struct {
	CIRoot        string
	Layers        map[model.LayerID]bool
	FailFast      bool
	PublishGitHub bool
	StrictWarn    bool
	KeepImage     bool
	FullHistory   bool
	ReuseImage    string
	Deploy        bool
	DryRun        bool
}

func postgresRunArgs(containerName, netName, pgImg, pgDB, pgPass, tmpfsSize string) []string {
	return []string{
		"run", "-d", "--name", containerName,
		"--label", "managed-by=myhata-ci",
		"--network", netName,
		"--tmpfs", "/var/lib/postgresql/data:rw,size=" + tmpfsSize,
		"-e", "POSTGRES_USER=postgres",
		"-e", "POSTGRES_PASSWORD=" + pgPass,
		"-e", "POSTGRES_DB=" + pgDB,
		pgImg,
		"-c", "fsync=off",
		"-c", "synchronous_commit=off",
		"-c", "full_page_writes=off",
		"-c", "max_wal_size=256MB",
		"-c", "checkpoint_completion_target=0.9",
		"-c", "max_connections=300",
	}
}

func assembleCanonicalGates(results map[model.LayerID]model.GateResult) []model.GateResult {
	order := []model.LayerID{
		model.LayerL1Hygiene,
		model.LayerL2SAST,
		model.LayerL3TestRace,
		model.LayerL4Fuzz,
		model.LayerL5SupplyChain,
		model.LayerL6E2ESmoke,
	}
	out := make([]model.GateResult, 0, len(order))
	for _, id := range order {
		if g, ok := results[id]; ok {
			out = append(out, g)
		}
	}
	return out
}

func extractGitleaksCleanHead(out string) string {
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "GITLEAKS_CLEAN_HEAD=") {
			sha := strings.TrimPrefix(trim, "GITLEAKS_CLEAN_HEAD=")
			if isValidGitSHA(sha) {
				return strings.ToLower(sha)
			}
		}
	}
	return ""
}

func ParseLayerFilter(raw string) (map[model.LayerID]bool, error) {
	out := make(map[model.LayerID]bool)
	s := strings.TrimSpace(raw)
	if s == "" {
		for _, l := range model.AllLayers() {
			out[l] = true
		}
		return out, nil
	}
	alias := map[string]model.LayerID{
		"L1":               model.LayerL1Hygiene,
		"L1_HYGIENE":       model.LayerL1Hygiene,
		"L2":               model.LayerL2SAST,
		"L2_SAST":          model.LayerL2SAST,
		"L3":               model.LayerL3TestRace,
		"L3_TEST_RACE":     model.LayerL3TestRace,
		"L4":               model.LayerL4Fuzz,
		"L4_FUZZ":          model.LayerL4Fuzz,
		"L5":               model.LayerL5SupplyChain,
		"L5_SUPPLY_CHAIN":  model.LayerL5SupplyChain,
		"L6":               model.LayerL6E2ESmoke,
		"L6_E2E_SMOKE":     model.LayerL6E2ESmoke,
		"L7":               model.LayerL7Report,
		"L7_REPORT_STATUS": model.LayerL7Report,
	}
	for _, tok := range strings.Split(s, ",") {
		k := strings.ToUpper(strings.TrimSpace(tok))
		if k == "" {
			continue
		}
		id, ok := alias[k]
		if !ok {
			return nil, fmt.Errorf("unknown layer %q (valid: L1..L7)", tok)
		}
		out[id] = true
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("layer filter %q contains no valid layers (valid: L1..L7)", raw)
	}
	return out, nil
}

func ComputeOverall(gates []model.GateResult) model.GateStatus {
	hasWarn := false
	for _, g := range gates {
		if g.Status == model.StatusFail {
			return model.StatusFail
		}
		if g.Status == model.StatusWarn {
			hasWarn = true
		}
	}
	if hasWarn {
		return model.StatusWarn
	}
	return model.StatusPass
}

func newRunID(now time.Time) string {
	var buf [3]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("%s-%s", now.UTC().Format("20060102-150405"), hex.EncodeToString(buf[:]))
}

func gitInfo(ctx context.Context, repo string) (branch, sha string) {
	bRes, bErr := dockerexec.Run(ctx, 5*time.Second, "git", "-C", repo, "rev-parse", "--abbrev-ref", "HEAD")
	sRes, sErr := dockerexec.Run(ctx, 5*time.Second, "git", "-C", repo, "rev-parse", "--short=12", "HEAD")
	if bErr != nil || strings.TrimSpace(bRes.Stdout) == "" {
		return "nogit", "nogit"
	}
	if sErr != nil || strings.TrimSpace(sRes.Stdout) == "" {
		return strings.TrimSpace(bRes.Stdout), "nogit"
	}
	return strings.TrimSpace(bRes.Stdout), strings.TrimSpace(sRes.Stdout)
}

func gitFullSHA(ctx context.Context, repo string) string {
	res, err := dockerexec.Run(ctx, 5*time.Second, "git", "-C", repo, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(res.Stdout)
}

func ensureCaches(ctx context.Context) {
	for _, vol := range []string{
		"myhata-ci-go-mod",
		"myhata-ci-go-build",
		"myhata-ci-golangci",
		"myhata-ci-npm",
		"myhata-ci-trivy",
	} {
		_ = dockerexec.EnsureVolume(ctx, vol)
	}
}

func RunProfile(ctx context.Context, p model.ProjectProfile, opts Options) (model.RunReport, report.OutputPaths, error) {
	if err := p.Validate(); err != nil {
		return model.RunReport{}, report.OutputPaths{}, err
	}
	if fi, err := os.Stat(p.RepoPath); err != nil || !fi.IsDir() {
		return model.RunReport{}, report.OutputPaths{}, fmt.Errorf("repo_path %q is not an accessible directory", p.RepoPath)
	}
	if opts.Deploy {
		if p.Deploy == nil {
			return model.RunReport{}, report.OutputPaths{}, fmt.Errorf("profile %q has no deploy configuration", p.Name)
		}
		if err := p.Deploy.Validate(); err != nil {
			return model.RunReport{}, report.OutputPaths{}, err
		}
	}
	if _, err := dockerexec.CheckDaemon(ctx); err != nil {
		return model.RunReport{}, report.OutputPaths{}, err
	}
	if len(opts.Layers) == 0 {
		opts.Layers, _ = ParseLayerFilter("")
	}
	ensureCaches(ctx)

	start := time.Now()
	runID := newRunID(start)
	branch, sha := gitInfo(ctx, p.RepoPath)
	rep := model.RunReport{
		RunID:     runID,
		Project:   p.Name,
		RepoPath:  p.RepoPath,
		CommitSHA: sha,
		Branch:    branch,
		StartedAt: start,
	}

	builtImageTag := fmt.Sprintf("myhata-ci-target-%s:%s", p.Name, runID)
	imageBuilt := false
	ownImage := false
	if strings.TrimSpace(opts.ReuseImage) != "" && !opts.Layers[model.LayerL5SupplyChain] {
		builtImageTag = strings.TrimSpace(opts.ReuseImage)
		imageBuilt = true
	}
	defer func() {
		if ownImage && !opts.KeepImage {
			dockerexec.RemoveImage(context.Background(), builtImageTag)
		}
	}()

	// Serialize heavy multi-suite/Postgres runs across concurrent myhata-ci processes to avoid CPU saturation & Vitest timeouts.
	if isHeavyProfile(p) && strings.TrimSpace(os.Getenv("MYHATA_CI_DISABLE_HEAVY_LOCK")) != "1" {
		heavyLockPath := filepath.Join(opts.CIRoot, ".audit", ".lock-global-heavy")
		waitStart := time.Now()
		releaseHeavy, lockErr := dockerexec.AcquireFileLock(ctx, heavyLockPath, 30*time.Minute)
		if lockErr != nil {
			return model.RunReport{}, report.OutputPaths{}, fmt.Errorf("acquire heavy CI slot: %w", lockErr)
		}
		if waited := time.Since(waitStart); waited > time.Second {
			fmt.Printf("[%s] %-16s OK (%dms) — waited for heavy CI slot\n", p.Name, "HEAVY_SLOT", waited.Milliseconds())
		}
		defer releaseHeavy()
	}

	// Sync source once to native Linux ext4 volume for L1-L5 (and standalone L6 with BrowserE2E).
	srcMount := dockerexec.DockerMountPath(p.RepoPath)
	if needsSourceSync(p, opts.Layers) {
		volName, syncSummary, syncMS, syncErr := syncSourceToVolume(ctx, opts.CIRoot, runID, p)
		rep.SyncDurationMS = syncMS
		if syncErr != nil {
			if _, daemonErr := dockerexec.CheckDaemon(ctx); daemonErr != nil {
				return model.RunReport{}, report.OutputPaths{}, fmt.Errorf("docker daemon unavailable during source sync (%dms): %w", syncMS, daemonErr)
			}
			rep.SyncSummary = "fallback-bind-mount: " + syncErr.Error()
			fmt.Printf("[%s] WARN: ext4 sync failed (%dms), falling back to bind-mount: %v\n", p.Name, syncMS, syncErr)
		} else {
			srcMount = volName
			rep.SyncSummary = syncSummary
			fmt.Printf("[%s] %-16s %s (%dms) — %s\n", p.Name, "SRC_EXT4_SYNC", "OK", syncMS, syncSummary)
		}
	}

	var (
		mu        sync.Mutex
		results   = make(map[model.LayerID]model.GateResult)
		stopEarly bool
	)
	recordGate := func(res model.GateResult) {
		res.Details = secrules.RedactSecrets(res.Details)
		res.Summary = secrules.RedactSecrets(res.Summary)
		mu.Lock()
		results[res.Layer] = res
		fmt.Printf("[%s] %-16s %s (%dms) — %s\n", p.Name, res.Layer, res.Status, res.DurationMS, res.Summary)
		if opts.FailFast && res.Status == model.StatusFail {
			stopEarly = true
		}
		mu.Unlock()
	}

	// Single secrules pass shared by L1 and L2.
	var secFindings []model.Finding
	var secErr error
	if opts.Layers[model.LayerL1Hygiene] || opts.Layers[model.LayerL2SAST] {
		secFindings, secErr = secrules.ScanDir(p.RepoPath)
	}

	wmSHA := ""
	if opts.Layers[model.LayerL1Hygiene] && !opts.FullHistory {
		wmSHA = loadGitleaksWatermark(opts.CIRoot, p.Name)
	}

	runL1 := opts.Layers[model.LayerL1Hygiene]
	runL2 := opts.Layers[model.LayerL2SAST]
	runL3 := opts.Layers[model.LayerL3TestRace]
	runL4 := opts.Layers[model.LayerL4Fuzz]
	runL5 := opts.Layers[model.LayerL5SupplyChain]
	runL6 := opts.Layers[model.LayerL6E2ESmoke]

	if opts.FailFast {
		if runL1 && !stopEarly {
			recordGate(runL1Hygiene(ctx, p, opts.CIRoot, runID, srcMount, wmSHA, secFindings, secErr))
		}
		if runL2 && !stopEarly {
			recordGate(runL2SAST(ctx, p, opts.CIRoot, runID, srcMount, secFindings, secErr))
		}
		if runL3 && !stopEarly {
			recordGate(runL3TestRace(ctx, p, runID, srcMount))
		}
		if runL4 && !stopEarly {
			recordGate(runL4Fuzz(ctx, p, runID, srcMount, 0))
		}
		if runL5 && !stopEarly {
			g, ok := runL5SupplyChain(ctx, p, opts.CIRoot, runID, srcMount, builtImageTag)
			imageBuilt = ok
			ownImage = ok
			if ok && opts.KeepImage {
				g.Summary += " (kept image: " + builtImageTag + ")"
			}
			recordGate(g)
		}
		if runL6 && !stopEarly {
			if !imageBuilt {
				recordGate(model.GateResult{
					Layer:   model.LayerL6E2ESmoke,
					Status:  model.StatusSkipped,
					Summary: "skipped (no production image built in L5 or supplied via --image)",
				})
			} else {
				recordGate(runL6E2ESmoke(ctx, p, runID, srcMount, builtImageTag))
			}
		}
	} else {
		// Parallel DAG: Track A (L3) || Track B (Stage B1: L1||L2 -> Stage B2: (L5->L6) || L4)
		var dagWG sync.WaitGroup

		if runL3 {
			dagWG.Add(1)
			go func() {
				defer dagWG.Done()
				recordGate(runL3TestRace(ctx, p, runID, srcMount))
			}()
		}

		if runL1 || runL2 || runL4 || runL5 || runL6 {
			dagWG.Add(1)
			go func() {
				defer dagWG.Done()

				// Stage B1: L1 || L2
				var b1WG sync.WaitGroup
				if runL1 {
					b1WG.Add(1)
					go func() {
						defer b1WG.Done()
						recordGate(runL1Hygiene(ctx, p, opts.CIRoot, runID, srcMount, wmSHA, secFindings, secErr))
					}()
				}
				if runL2 {
					b1WG.Add(1)
					go func() {
						defer b1WG.Done()
						recordGate(runL2SAST(ctx, p, opts.CIRoot, runID, srcMount, secFindings, secErr))
					}()
				}
				b1WG.Wait()

				// Stage B2: (L5 -> L6) || L4 (capped fuzz parallelism so L3 is not starved)
				var b2WG sync.WaitGroup
				if runL4 {
					b2WG.Add(1)
					go func() {
						defer b2WG.Done()
						fuzzPar := 0
						if runL3 {
							fuzzPar = 8
						}
						recordGate(runL4Fuzz(ctx, p, runID, srcMount, fuzzPar))
					}()
				}
				if runL5 || runL6 {
					b2WG.Add(1)
					go func() {
						defer b2WG.Done()
						localBuilt := imageBuilt
						if runL5 {
							g, ok := runL5SupplyChain(ctx, p, opts.CIRoot, runID, srcMount, builtImageTag)
							mu.Lock()
							imageBuilt = ok
							ownImage = ok
							mu.Unlock()
							localBuilt = ok
							if ok && opts.KeepImage {
								g.Summary += " (kept image: " + builtImageTag + ")"
							}
							recordGate(g)
						}
						if runL6 {
							if !localBuilt {
								recordGate(model.GateResult{
									Layer:   model.LayerL6E2ESmoke,
									Status:  model.StatusSkipped,
									Summary: "skipped (no production image built in L5 or supplied via --image)",
								})
							} else {
								recordGate(runL6E2ESmoke(ctx, p, runID, srcMount, builtImageTag))
							}
						}
					}()
				}
				b2WG.Wait()
			}()
		}

		dagWG.Wait()
	}

	rep.Gates = assembleCanonicalGates(results)

	rep.DurationMS = time.Since(start).Milliseconds()
	rep.Overall = ComputeOverall(rep.Gates)

	// L7: Evidence & Optional GitHub Commit Status
	l7Start := time.Now()
	l7Status := model.StatusPass
	l7Summary := "report saved locally (json/md/tsv)"
	l7Details := ""
	if opts.PublishGitHub {
		fullSHA := gitFullSHA(ctx, p.RepoPath)
		desc := fmt.Sprintf("myhata-ci 7-layer gate: %s (%d ms)", rep.Overall, rep.DurationMS)
		if err := report.PublishGitHubStatus(ctx, p.GitHubRepo, fullSHA, rep.Overall, desc); err != nil {
			l7Status = model.StatusWarn
			l7Summary = "report saved; github status publish failed"
			l7Details = err.Error()
		} else {
			state := report.GitHubStatusState(rep.Overall)
			l7Summary = fmt.Sprintf("report saved & GitHub Commit Status published (%s -> %s)", rep.Overall, state)
		}
	}
	rep.Gates = append(rep.Gates, model.GateResult{
		Layer:      model.LayerL7Report,
		Status:     l7Status,
		Summary:    l7Summary,
		Details:    l7Details,
		DurationMS: time.Since(l7Start).Milliseconds(),
	})
	rep.Overall = ComputeOverall(rep.Gates)
	rep.DurationMS = time.Since(start).Milliseconds()

	// L8: Optional Zero-Build Deploy (strictly gated on L1-L7 & built image)
	if opts.Deploy {
		l6Status := results[model.LayerL6E2ESmoke].Status
		l8 := runL8Deploy(ctx, p, opts, rep, builtImageTag, imageBuilt, ownImage, l6Status)
		l8.Summary = secrules.RedactSecrets(l8.Summary)
		l8.Details = secrules.RedactSecrets(l8.Details)
		fmt.Printf("[%s] %-16s %s (%dms) — %s\n", p.Name, l8.Layer, l8.Status, l8.DurationMS, l8.Summary)
		rep.Gates = append(rep.Gates, l8)
		rep.Overall = ComputeOverall(rep.Gates)
		rep.DurationMS = time.Since(start).Milliseconds()
	}

	paths, err := report.Write(opts.CIRoot, rep)
	if err != nil {
		return rep, report.OutputPaths{}, err
	}
	return rep, paths, nil
}

func runL1Hygiene(ctx context.Context, p model.ProjectProfile, ciRoot, runID, srcMount, wmSHA string, secFindings []model.Finding, secErr error) model.GateResult {
	start := time.Now()
	var notes []string
	failed := false
	warned := false
	if secErr != nil {
		failed = true
		notes = append(notes, "=== SECRULES ERROR ===\n"+secErr.Error())
	}

	dfSlash := filepath.ToSlash(p.Dockerfile)
	script := `set -u
RC=0
echo "=== GOFMT ==="
FMT=$(find . \( -name node_modules -o -name .git -o -name build -o -name dist -o -name vendor \) -prune -o -name '*.go' -print0 | xargs -0 -r gofmt -l)
if [ -n "$FMT" ]; then
  echo "UNFORMATTED:"
  echo "$FMT"
  RC=1
else
  echo "OK"
fi

echo "=== SHELLCHECK ==="
SH_FILES=$(find . \( -name node_modules -o -name .git -o -name build -o -name dist -o -name vendor \) -prune -o -name '*.sh' -print)
if [ -n "$SH_FILES" ]; then
  if ! find . \( -name node_modules -o -name .git -o -name build -o -name dist -o -name vendor \) -prune -o -name '*.sh' -print0 | xargs -0 -r shellcheck -S warning; then
    RC=1
  else
    echo "OK"
  fi
else
  echo "NONE"
fi

echo "=== HADOLINT ==="
if [ -f "` + dfSlash + `" ]; then
  if ! hadolint --failure-threshold error "` + dfSlash + `"; then
    RC=1
  elif ! hadolint --failure-threshold warning "` + dfSlash + `" >/dev/null 2>&1; then
    echo "HADOLINT_WARN"
  else
    echo "OK"
  fi
else
  echo "ERROR: Dockerfile not found: ` + dfSlash + `"
  RC=1
fi

echo "=== GITLEAKS ==="
GL_RC=0
GL_IGNORE_ARGS=()
if [ -f /src/.gitleaksignore ]; then
  GL_IGNORE_ARGS=(--gitleaks-ignore-path /src/.gitleaksignore)
fi
if [ -d .git ]; then
  git config --global --add safe.directory /src
  HEAD_SHA=$(git rev-parse --verify HEAD 2>/dev/null || echo "")
  WM_SHA="` + wmSHA + `"
  if [ -z "$HEAD_SHA" ]; then
    echo "[mode: unborn HEAD (no commits yet) — scanning staged & working tree only]"
  elif [ -n "$WM_SHA" ] && git cat-file -e "${WM_SHA}^{commit}" 2>/dev/null && git merge-base --is-ancestor "$WM_SHA" "$HEAD_SHA" 2>/dev/null; then
    if [ "$HEAD_SHA" = "$WM_SHA" ]; then
      echo "[mode: watermark hit — HEAD already clean; scanning staged & working tree only]"
    else
      echo "[mode: incremental git history ${WM_SHA:0:12}..${HEAD_SHA:0:12} + staged & working tree]"
      if [ -f .gitleaks.toml ]; then
        gitleaks detect --source . --log-opts="${WM_SHA}..HEAD" --config .gitleaks.toml "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
      else
        gitleaks detect --source . --log-opts="${WM_SHA}..HEAD" "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
      fi
    fi
  else
    echo "[mode: full git-history + staged & working tree]"
    if [ -f .gitleaks.toml ]; then
      gitleaks detect --source . --config .gitleaks.toml "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
    else
      gitleaks detect --source . "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
    fi
  fi
  rm -rf /tmp/gl-wt
  mkdir -p /tmp/gl-wt
  WT_COUNT=0
  copy_wt_file() {
    local f="$1"
    if [ -f "$f" ] && [ ! -e "/tmp/gl-wt/$f" ]; then
      mkdir -p "/tmp/gl-wt/$(dirname "$f")"
      cp -p "$f" "/tmp/gl-wt/$f"
      WT_COUNT=$((WT_COUNT+1))
    fi
  }
  while IFS= read -r -d '' f; do
    copy_wt_file "$f"
  done < <(git diff --cached --name-only --diff-filter=ACMR -z 2>/dev/null || true)
  while IFS= read -r -d '' f; do
    copy_wt_file "$f"
  done < <(git ls-files -m -o --exclude-standard -z 2>/dev/null || true)
  if [ "$WT_COUNT" -gt 0 ]; then
    echo "[working-tree files scanned: $WT_COUNT]"
    if [ -f .gitleaks.toml ]; then
      gitleaks detect --source /tmp/gl-wt --no-git --config .gitleaks.toml "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
    else
      gitleaks detect --source /tmp/gl-wt --no-git "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
    fi
  fi
  rm -rf /tmp/gl-wt
  if [ "$GL_RC" -ne 0 ]; then
    RC=1
  elif [ -n "$HEAD_SHA" ]; then
    echo "GITLEAKS_CLEAN_HEAD=$HEAD_SHA"
  fi
else
  echo "[mode: no-git with local artifact allowlist]"
  if [ -f .gitleaks.toml ]; then
    gitleaks detect --source . --no-git --config .gitleaks.toml "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
  else
    cat > /tmp/gl-nogit.toml <<'EOF'
[extend]
useDefault = true

[allowlist]
paths = ['(^|/)(\.keys|node_modules|vendor|build|dist|\.audit)/']
EOF
    gitleaks detect --source . --no-git --config /tmp/gl-nogit.toml "${GL_IGNORE_ARGS[@]}" --verbose --no-color --redact --exit-code 1 || GL_RC=1
  fi
  if [ "$GL_RC" -ne 0 ]; then
    RC=1
  fi
fi
exit $RC`

	res, err := dockerexec.DockerRunManaged(ctx, 10*time.Minute, "myhata-ci-l1-"+runID,
		"--rm",
		"-v", srcMount+":/src:ro",
		"-w", "/src",
		GoGateImage,
		"bash", "-c", script,
	)
	out := res.Combined()
	notes = append(notes, out)
	if cleanHead := extractGitleaksCleanHead(out); cleanHead != "" {
		_ = saveGitleaksWatermark(ciRoot, p.Name, cleanHead)
	}
	if err != nil {
		failed = true
	} else if strings.Contains(out, "HADOLINT_WARN") {
		warned = true
	}

	for _, f := range secFindings {
		if f.RuleID == "CRLF_LINE_ENDINGS" || f.RuleID == "DOCKERFILE_NO_USER" || f.RuleID == "DOCKERFILE_ROOT_USER" {
			notes = append(notes, fmt.Sprintf("[SECRULE:%s] %s:%d %s", f.RuleID, f.File, f.Line, f.Message))
			if f.RuleID == "DOCKERFILE_ROOT_USER" || f.RuleID == "CRLF_LINE_ENDINGS" {
				failed = true
			} else {
				warned = true
			}
		}
	}

	if l1Checks := customChecksForLayer(p, "L1"); len(l1Checks) > 0 {
		ccNotes, ccFailed := runBoundedParallel(l1Checks, defaultCompanionWorkers, func(idx int, cc model.CustomCheck) (string, bool) {
			return runCustomCheck(ctx, runID, srcMount, "L1", idx, cc)
		})
		notes = append(notes, ccNotes...)
		if ccFailed {
			failed = true
		}
	}

	status := model.StatusPass
	summary := "gofmt, LF, shellcheck, hadolint, gitleaks clean"
	if failed {
		status = model.StatusFail
		summary = "hygiene/secret check failed (see details)"
	} else if warned {
		status = model.StatusWarn
		summary = "passed with hadolint/Dockerfile USER warning"
	}
	return model.GateResult{
		Layer:      model.LayerL1Hygiene,
		Status:     status,
		Summary:    summary,
		Details:    strings.Join(notes, "\n"),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

type lintIssue struct {
	FromLinter string `json:"FromLinter"`
	Text       string `json:"Text"`
	Pos        struct {
		Filename string `json:"Filename"`
		Line     int    `json:"Line"`
		Column   int    `json:"Column"`
	} `json:"Pos"`
}

var blockingGosecRules = map[string]bool{
	"G102": true, "G106": true, "G107": true, "G124": true,
	"G201": true, "G202": true, "G203": true, "G204": true,
	"G401": true, "G402": true, "G404": true,
	"G501": true, "G505": true,
	"G701": true, "G702": true, "G703": true, "G704": true, "G705": true, "G710": true,
}

func classifyLintJSON(raw []byte) (critical []string, advisory []string, err error) {
	var parsed struct {
		Issues []lintIssue `json:"Issues"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, nil, err
	}
	for _, iss := range parsed.Issues {
		line := fmt.Sprintf("%s:%d:%d [%s] %s", iss.Pos.Filename, iss.Pos.Line, iss.Pos.Column, iss.FromLinter, strings.TrimSpace(iss.Text))
		isCrit := false
		switch iss.FromLinter {
		case "bodyclose", "sqlclosecheck":
			isCrit = true
		case "gosec":
			code := strings.SplitN(strings.TrimSpace(iss.Text), ":", 2)[0]
			isCrit = blockingGosecRules[code]
		}
		if isCrit {
			critical = append(critical, line)
		} else {
			advisory = append(advisory, line)
		}
	}
	return critical, advisory, nil
}

func runL2SAST(ctx context.Context, p model.ProjectProfile, ciRoot, runID, srcMount string, secFindings []model.Finding, secErr error) model.GateResult {
	start := time.Now()
	var notes []string
	failed := false
	warned := false
	hasCriticalLint := false
	if secErr != nil {
		failed = true
		notes = append(notes, "=== SECRULES ERROR ===\n"+secErr.Error())
	}

	if !hasGoMod(p.RepoPath) {
		notes = append(notes, "=== GO SAST ===\nskipped (no go.mod found at repo root)")
	} else {
		// 1. go vet ./... (all packages, blocking)
		vetArgs := []string{
			"--rm",
			"-v", srcMount + ":/src:ro",
		}
		vetArgs = append(vetArgs, dockerexec.CacheVolumeMounts()...)
		vetArgs = append(vetArgs, "-w", "/src", GoGateImage, "go", "vet", "./...")
		vetRes, vetErr := dockerexec.DockerRunManaged(ctx, profileGoVetTimeout(p), "myhata-ci-l2-vet-"+runID, vetArgs...)
		if vetErr != nil {
			failed = true
			notes = append(notes, "=== GO VET ===\n"+formatVetFailure(vetRes.Combined(), vetErr))
		} else {
			notes = append(notes, "=== GO VET ===\nOK")
		}

		// 2. Single-pass golangci-lint (prod non-test files only) writing JSON to temp file (no truncation!)
		lintTmp := filepath.Join(ciRoot, "build", "lint-"+p.Name+"-"+runID)
		if mkErr := os.MkdirAll(lintTmp, 0o755); mkErr != nil {
			failed = true
			notes = append(notes, "=== GOLANGCI-LINT ===\nmkdir err: "+mkErr.Error())
		} else {
			defer os.RemoveAll(lintTmp)
			lintMount := dockerexec.DockerMountPath(lintTmp)
			lintScript := `set -u
cat > /tmp/gl-single.yml <<'EOF'
version: "2"
run:
  tests: false
issues:
  max-issues-per-linter: 0
  max-same-issues: 0
linters:
  default: none
  enable:
    - bodyclose
    - sqlclosecheck
    - ineffassign
    - unused
    - staticcheck
    - gosec
EOF
GL_EXIT=0
golangci-lint run --timeout=5m --config=/tmp/gl-single.yml --output.json.path=/lintout/gl-out.json --show-stats=false ./... >/tmp/gl-err.log 2>&1 || GL_EXIT=$?
if [ "$GL_EXIT" -gt 1 ] || [ ! -s /lintout/gl-out.json ]; then
  echo "GOLANGCI_EXIT=${GL_EXIT}" >&2
  cat /tmp/gl-err.log >&2
  exit 2
fi`
			lintArgs := []string{
				"--rm",
				"-v", srcMount + ":/src:ro",
				"-v", lintMount + ":/lintout",
			}
			lintArgs = append(lintArgs, dockerexec.CacheVolumeMounts()...)
			lintArgs = append(lintArgs, "-w", "/src", GoGateImage, "bash", "-c", lintScript)
			lintRes, lintErr := dockerexec.DockerRunManaged(ctx, 7*time.Minute, "myhata-ci-l2-lint-"+runID, lintArgs...)
			if lintErr != nil {
				failed = true
				notes = append(notes, "=== GOLANGCI-LINT ERROR ===\n"+lintRes.Combined())
			} else {
				rawJSON, rErr := os.ReadFile(filepath.Join(lintTmp, "gl-out.json"))
				if rErr != nil {
					failed = true
					notes = append(notes, "=== GOLANGCI-LINT READ ERROR ===\n"+rErr.Error())
				} else {
					crit, adv, pErr := classifyLintJSON(rawJSON)
					if pErr != nil {
						failed = true
						notes = append(notes, "=== GOLANGCI-LINT PARSE ERROR ===\n"+pErr.Error())
					} else {
						if len(crit) > 0 {
							failed = true
							hasCriticalLint = true
							notes = append(notes, fmt.Sprintf("=== GOLANGCI-LINT PROD CRITICAL (BLOCKING: %d) ===\n%s", len(crit), strings.Join(crit, "\n")))
						} else {
							notes = append(notes, "=== GOLANGCI-LINT PROD CRITICAL (BLOCKING: 0) ===\nOK")
						}
						if len(adv) > 0 {
							warned = true
							notes = append(notes, fmt.Sprintf("=== GOLANGCI-LINT PROD ADVISORY (WARN: %d) ===\n%s", len(adv), strings.Join(adv, "\n")))
							if advisoryLintExceeded(p.MaxAdvisoryLint, len(adv)) {
								failed = true
								notes = append(notes, fmt.Sprintf("=== ADVISORY RATCHET EXCEEDED ===\ngot %d > max_advisory_lint %d", len(adv), *p.MaxAdvisoryLint))
							}
						} else {
							notes = append(notes, "=== GOLANGCI-LINT PROD ADVISORY (WARN: 0) ===\nOK")
						}
					}
				}
			}
		}
	}

	customCount := 0
	for _, f := range secFindings {
		if f.RuleID == "HTTP_CLIENT_NO_TIMEOUT" || f.RuleID == "UNALIGNED_AUTH_RESULTS" || f.RuleID == "APK_OS_READFILE" {
			customCount++
			notes = append(notes, fmt.Sprintf("[SECRULE:%s] %s:%d %s", f.RuleID, f.File, f.Line, f.Message))
			if f.RuleID == "UNALIGNED_AUTH_RESULTS" {
				failed = true
			} else {
				warned = true
			}
		}
	}

	if l2Checks := customChecksForLayer(p, "L2"); len(l2Checks) > 0 {
		ccNotes, ccFailed := runBoundedParallel(l2Checks, defaultCompanionWorkers, func(idx int, cc model.CustomCheck) (string, bool) {
			return runCustomCheck(ctx, runID, srcMount, "L2", idx, cc)
		})
		notes = append(notes, ccNotes...)
		if ccFailed {
			failed = true
		}
	}

	status := model.StatusPass
	if failed {
		status = model.StatusFail
	} else if warned {
		status = model.StatusWarn
	}
	summary := l2GateSummary(failed, warned, hasCriticalLint, customCount)
	return model.GateResult{
		Layer:      model.LayerL2SAST,
		Status:     status,
		Summary:    summary,
		Details:    strings.Join(notes, "\n"),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

type companionTask struct {
	label string
	run   func() (string, bool)
}

func customChecksForLayer(p model.ProjectProfile, layer string) []model.CustomCheck {
	want := strings.ToUpper(strings.TrimSpace(layer))
	var out []model.CustomCheck
	for _, cc := range p.CustomChecks {
		ccLayer := strings.ToUpper(strings.TrimSpace(cc.Layer))
		if ccLayer == "" {
			ccLayer = "L3"
		}
		if ccLayer == want {
			out = append(out, cc)
		}
	}
	return out
}

func buildCustomCheckDockerArgs(srcMount string, c model.CustomCheck) []string {
	args := []string{
		"--rm",
		"-v", srcMount + ":/src:ro",
	}
	if vol := strings.TrimSpace(c.CacheVolume); vol != "" {
		args = append(args, "-v", vol+":/cache", "-e", "MYHATA_CI_CACHE=/cache")
	}
	if len(c.Env) > 0 {
		keys := make([]string, 0, len(c.Env))
		for k := range c.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			args = append(args, "-e", k+"="+c.Env[k])
		}
	}
	subDir := "/src"
	if d := strings.TrimPrefix(strings.TrimSuffix(filepath.ToSlash(strings.TrimSpace(c.Dir)), "/"), "/"); d != "" && d != "." {
		subDir = "/src/" + d
	}
	if c.Writable {
		copyScript := `set -eu; mkdir -p /tmp/work; tar -C "` + subDir + `" --exclude=.git --exclude=node_modules --exclude=target -cf - . | tar -C /tmp/work -xf -; cd /tmp/work; sh -c "$1"`
		args = append(args, c.Image, "sh", "-c", copyScript, "_", c.Cmd)
	} else {
		args = append(args, "-w", subDir, c.Image, "sh", "-c", c.Cmd)
	}
	return args
}

func runCustomCheck(ctx context.Context, runID, srcMount, layerTag string, idx int, c model.CustomCheck) (string, bool) {
	if vol := strings.TrimSpace(c.CacheVolume); vol != "" {
		_ = dockerexec.EnsureVolume(ctx, vol)
	}
	timeout := 5 * time.Minute
	if c.TimeoutMinutes > 0 {
		timeout = time.Duration(c.TimeoutMinutes) * time.Minute
	}
	name := fmt.Sprintf("myhata-ci-%s-cc-%s-%d", strings.ToLower(layerTag), runID, idx)
	res, err := dockerexec.DockerRunManaged(ctx, timeout, name, buildCustomCheckDockerArgs(srcMount, c)...)
	return fmt.Sprintf("=== CUSTOM CHECK %s (%s) ===\n%s", c.Name, c.Image, res.Combined()), err == nil
}

func runL3TestRace(ctx context.Context, p model.ProjectProfile, runID, srcMount string) model.GateResult {
	start := time.Now()
	nodeImg := profileNodeImage(p)

	// Run Go -race tests concurrently with bounded-parallel companion suites.
	var (
		goNote   string
		goFailed bool
		goWG     sync.WaitGroup
	)
	goWG.Add(1)
	go func() {
		defer goWG.Done()
		if !hasGoMod(p.RepoPath) {
			goNote = "=== GO TEST ===\nskipped (no go.mod found at repo root)"
			return
		}
		netName := ""
		pgName := ""
		if p.NeedsPostgres {
			netName = "myhata-ci-net-" + runID
			pgName = "myhata-ci-pg-" + runID
			if err := dockerexec.CreateNetwork(ctx, netName); err != nil {
				goNote = "=== GO TEST ===\nfailed to create ephemeral docker network: " + err.Error()
				goFailed = true
				return
			}
			defer dockerexec.RemoveNetwork(context.Background(), netName)

			pgDB := p.PostgresDBName
			if pgDB == "" {
				pgDB = "ci_test"
			}
			pgPass := p.PostgresPassword
			if pgPass == "" {
				pgPass = "ci_postgres_password"
			}
			pgImg := profilePostgresImage(p)
			_, pgErr := dockerexec.Docker(ctx, 90*time.Second, postgresRunArgs(pgName, netName, pgImg, pgDB, pgPass, "768m")...)
			if pgErr != nil {
				goNote = "=== GO TEST ===\nfailed to start ephemeral " + pgImg + ": " + pgErr.Error()
				goFailed = true
				return
			}
			defer dockerexec.RemoveContainer(context.Background(), pgName)

			ready := false
			for i := 0; i < 30; i++ {
				if !sleepCtx(ctx, 1*time.Second) {
					goNote = "=== GO TEST ===\ncancelled while waiting for " + pgImg
					goFailed = true
					return
				}
				if _, err := dockerexec.Docker(ctx, 5*time.Second, "exec", pgName, "pg_isready", "-U", "postgres", "-d", pgDB); err == nil {
					ready = true
					break
				}
			}
			if !ready {
				logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "40", pgName)
				goNote = "=== GO TEST ===\n" + pgImg + " did not become ready in 30s\n" + logsRes.Combined()
				goFailed = true
				return
			}
		}

		goArgs := []string{
			"--rm",
			"-v", srcMount + ":/src:ro",
		}
		goArgs = append(goArgs, dockerexec.CacheVolumeMounts()...)
		if netName != "" {
			pgDB := p.PostgresDBName
			if pgDB == "" {
				pgDB = "ci_test"
			}
			pgPass := p.PostgresPassword
			if pgPass == "" {
				pgPass = "ci_postgres_password"
			}
			dsn := buildPostgresDSN(pgPass, pgName, pgDB)
			goArgs = append(goArgs, "--network", netName)
			for _, envVar := range profilePostgresTestEnvVars(p) {
				goArgs = append(goArgs, "-e", envVar+"="+dsn)
			}
		}
		goTestFlags := profileGoTestFlags(p)
		goArgs = append(goArgs, "-e", "CGO_ENABLED=1", "-w", "/src", GoGateImage, "go", "test")
		goArgs = append(goArgs, goTestFlags...)

		goRes, goErr := dockerexec.DockerRunManaged(ctx, profileGoTestTimeout(p), "myhata-ci-l3-go-"+runID, goArgs...)
		goNote = "=== GO TEST (" + strings.Join(goTestFlags, " ") + ") ===\n" + goRes.Combined()
		if goErr != nil {
			goFailed = true
		}
	}()

	var tasks []companionTask
	if p.WebDir != "" {
		webRel := filepath.ToSlash(p.WebDir)
		tasks = append(tasks, companionTask{
			label: "web_dir",
			run: func() (string, bool) {
				webScript := `set -euo pipefail
mkdir -p /tmp/webwork
tar -C "/src/` + webRel + `" --exclude=node_modules --exclude=dist --exclude=.vite -cf - . | tar -C /tmp/webwork -xf -
cd /tmp/webwork
npm ci --no-audit --no-fund
npm run typecheck
npm run build`
				webRes, webErr := dockerexec.DockerRunManaged(ctx, 5*time.Minute, "myhata-ci-l3-web-"+runID,
					"--rm",
					"-v", srcMount+":/src:ro",
					"-v", "myhata-ci-npm:/root/.npm",
					nodeImg,
					"sh", "-c", webScript,
				)
				return "=== WEB SPA (npm ci + typecheck + build) ===\n" + webRes.Combined(), webErr == nil
			},
		})
	}

	for wsIdx, ws := range p.WebSuites {
		wsIdx := wsIdx
		ws := ws
		wsRel := filepath.ToSlash(ws.Dir)
		switch ws.Kind {
		case "node_test":
			tasks = append(tasks, companionTask{
				label: ws.Name,
				run: func() (string, bool) {
					cmd := strings.TrimSpace(ws.TestCmd)
					if cmd == "" {
						cmd = "node --test tests/*.test.mjs"
					}
					wsRes, wsErr := dockerexec.DockerRunManaged(ctx, 3*time.Minute, fmt.Sprintf("myhata-ci-l3-ws-%s-%d", runID, wsIdx),
						"--rm",
						"-v", srcMount+":/src:ro",
						"-w", "/src/"+wsRel,
						nodeImg,
						"sh", "-c", cmd,
					)
					return fmt.Sprintf("=== WEB SUITE %s (node_test) ===\n%s", ws.Name, wsRes.Combined()), wsErr == nil
				},
			})
		case "vite":
			tasks = append(tasks, companionTask{
				label: ws.Name,
				run: func() (string, bool) {
					var steps []string
					steps = append(steps, "set -euo pipefail",
						"mkdir -p /tmp/webwork",
						"tar -C \"/src/"+wsRel+"\" --exclude=node_modules --exclude=dist --exclude=.vite -cf - . | tar -C /tmp/webwork -xf -",
						"cd /tmp/webwork",
						"npm ci --no-audit --no-fund",
					)
					if tc := strings.TrimSpace(ws.TypecheckCmd); tc != "" {
						steps = append(steps, tc)
					}
					if tst := strings.TrimSpace(ws.TestCmd); tst != "" {
						steps = append(steps, tst)
					}
					bld := strings.TrimSpace(ws.BuildCmd)
					if bld == "" {
						bld = "npm run build"
					}
					steps = append(steps, bld)
					wsRes, wsErr := dockerexec.DockerRunManaged(ctx, 8*time.Minute, fmt.Sprintf("myhata-ci-l3-ws-%s-%d", runID, wsIdx),
						"--rm",
						"-v", srcMount+":/src:ro",
						"-v", "myhata-ci-npm:/root/.npm",
						nodeImg,
						"sh", "-c", strings.Join(steps, "\n"),
					)
					return fmt.Sprintf("=== WEB SUITE %s (vite) ===\n%s", ws.Name, wsRes.Combined()), wsErr == nil
				},
			})
		}
	}

	if p.AndroidDir != "" {
		andRel := filepath.ToSlash(p.AndroidDir)
		testClasses := p.AndroidTestClasses
		pkg := deriveAndroidPackage(p)
		tasks = append(tasks, companionTask{
			label: "android",
			run: func() (string, bool) {
				if len(testClasses) == 0 {
					return "=== ANDROID JVM CORE UNIT TESTS ===\nandroid_test_classes required when android_dir is set", false
				}
				var runLines []string
				for _, cls := range testClasses {
					runLines = append(runLines, "java -cp /tmp/andwork/classes "+cls)
				}
				stubBlock := "JAVA_SRCS=()\n"
				if pkg != "" {
					pkgDir := strings.ReplaceAll(pkg, ".", "/")
					stubBlock = fmt.Sprintf(`JAVA_SRCS=()
if ! find "/src/%s/src/main/java" -type f -name 'BuildConfig.java' 2>/dev/null | grep -q .; then
  mkdir -p "/tmp/andwork/gen/%s"
  cat > "/tmp/andwork/gen/%s/BuildConfig.java" <<'EOF'
package %s;
public final class BuildConfig {
    public static final boolean DEBUG = false;
    public static final String APPLICATION_ID = "%s";
    public static final String VERSION_NAME = "ci-test";
    public static final int VERSION_CODE = 1;
    public static final String DEFAULT_BASE_URL = "http://127.0.0.1:8080";
    public static final String DEFAULT_INGEST_TOKEN = "";
    private BuildConfig() {}
}
EOF
  JAVA_SRCS+=("/tmp/andwork/gen/%s/BuildConfig.java")
fi
`, andRel, pkgDir, pkgDir, pkg, pkg, pkgDir)
				}
				andScript := `set -euo pipefail
mkdir -p /tmp/andwork/classes
` + stubBlock + `while IFS= read -r -d '' jf; do
  if ! grep -qE '^import[[:space:]]+(android|androidx)\.' "$jf"; then
    JAVA_SRCS+=("$jf")
  fi
done < <(find "/src/` + andRel + `/src/main/java" -type f -name '*.java' -print0 2>/dev/null || true)
while IFS= read -r -d '' jf; do
  JAVA_SRCS+=("$jf")
done < <(find "/src/` + andRel + `/src/test/java" -type f -name '*.java' -print0 2>/dev/null || true)
cd /tmp/andwork
javac -encoding UTF-8 -d /tmp/andwork/classes "${JAVA_SRCS[@]}"
` + strings.Join(runLines, "\n")
				andRes, andErr := dockerexec.DockerRunManaged(ctx, 2*time.Minute, "myhata-ci-l3-android-"+runID,
					"--rm",
					"-v", srcMount+":/src:ro",
					JavaImage,
					"bash", "-c", andScript,
				)
				return "=== ANDROID JVM CORE UNIT TESTS ===\n" + andRes.Combined(), andErr == nil
			},
		})
	}

	if p.WorkerFile != "" {
		wrkRel := filepath.ToSlash(p.WorkerFile)
		tasks = append(tasks, companionTask{
			label: "worker",
			run: func() (string, bool) {
				wrkRes, wrkErr := dockerexec.DockerRunManaged(ctx, 1*time.Minute, "myhata-ci-l3-worker-"+runID,
					"--rm",
					"-v", srcMount+":/src:ro",
					NodeImage,
					"node", "--check", "/src/"+wrkRel,
				)
				return "=== CLOUDFLARE WORKER CHECK ===\n" + wrkRes.Combined(), wrkErr == nil
			},
		})
	}

	for pyIdx, ps := range p.PythonSuites {
		pyIdx := pyIdx
		ps := ps
		pyRel := filepath.ToSlash(ps.Dir)
		tasks = append(tasks, companionTask{
			label: "py:" + ps.Name,
			run: func() (string, bool) {
				cmd := strings.TrimSpace(ps.TestCmd)
				if cmd == "" {
					cmd = "python3 -m unittest discover -v"
				}
				pyArgs := []string{
					"--rm",
					"-v", srcMount + ":/src:ro",
					"-w", "/src/" + pyRel,
					"-e", "PYTHONDONTWRITEBYTECODE=1",
				}
				if len(ps.Env) > 0 {
					keys := make([]string, 0, len(ps.Env))
					for k := range ps.Env {
						keys = append(keys, k)
					}
					sort.Strings(keys)
					for _, k := range keys {
						pyArgs = append(pyArgs, "-e", k+"="+ps.Env[k])
					}
				}
				pyArgs = append(pyArgs, GoGateImage, "bash", "-c", cmd)
				pyRes, pyErr := dockerexec.DockerRunManaged(ctx, 5*time.Minute, fmt.Sprintf("myhata-ci-l3-py-%s-%d", runID, pyIdx), pyArgs...)
				return fmt.Sprintf("=== PYTHON SUITE %s ===\n%s", ps.Name, pyRes.Combined()), pyErr == nil
			},
		})
	}

	for ccIdx, cc := range customChecksForLayer(p, "L3") {
		ccIdx := ccIdx
		cc := cc
		tasks = append(tasks, companionTask{
			label: "custom:" + cc.Name,
			run: func() (string, bool) {
				return runCustomCheck(ctx, runID, srcMount, "L3", ccIdx, cc)
			},
		})
	}

	companionNotes, companionFailed := runBoundedParallel(tasks, defaultCompanionWorkers, func(_ int, t companionTask) (string, bool) {
		return t.run()
	})
	goWG.Wait()

	notes := make([]string, 0, 1+len(companionNotes))
	notes = append(notes, goNote)
	notes = append(notes, companionNotes...)
	failed := goFailed || companionFailed

	status := model.StatusPass
	summary := "go test -race + parallel companion suites PASS"
	if failed {
		status = model.StatusFail
		summary = "test/race suite failed (see details)"
	}
	return model.GateResult{
		Layer:      model.LayerL3TestRace,
		Status:     status,
		Summary:    summary,
		Details:    strings.Join(notes, "\n\n"),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func buildL4FuzzScript(secs, par int) string {
	return fmt.Sprintf(`set -euo pipefail
mkdir -p /tmp/fuzzwork
tar -C /src --exclude=.git --exclude=node_modules --exclude=build --exclude=dist --exclude=vendor --exclude=.audit --exclude=reports -cf - . | tar -C /tmp/fuzzwork -xf -
cd /tmp/fuzzwork
FOUND=0
PKGS=$(find . \( -name node_modules -o -name .git -o -name build -o -name dist -o -name vendor -o -name .audit -o -name reports \) -prune -o -name '*_test.go' -exec grep -l '^func Fuzz' {} + | xargs -r -n1 dirname | sort -u || true)
for pkg in $PKGS; do
  fuzzes=$(go test -list '^Fuzz' "$pkg" 2>/dev/null | grep '^Fuzz' || true)
  for fn in $fuzzes; do
    FOUND=$((FOUND+1))
    echo "--- FUZZ $pkg :: $fn (%ds) ---"
    go test -run='^$' -fuzz="^${fn}$" -fuzztime=%ds -fuzzminimizetime=1s -parallel=%d "$pkg"
  done
done
echo "FUZZ_COUNT=$FOUND"`, secs, secs, par)
}

func buildL4FuzzArgs(srcMount, script string) []string {
	args := []string{
		"--rm",
		"-v", srcMount + ":/src:ro",
	}
	args = append(args, dockerexec.CacheVolumeMounts()...)
	args = append(args, "-w", "/tmp", GoGateImage, "bash", "-c", script)
	return args
}

func runL4Fuzz(ctx context.Context, p model.ProjectProfile, runID, srcMount string, parallelLimit int) model.GateResult {
	start := time.Now()
	if !hasGoMod(p.RepoPath) {
		return model.GateResult{
			Layer:      model.LayerL4Fuzz,
			Status:     model.StatusSkipped,
			Summary:    "no go.mod found at repo root (fast skip)",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	secs := p.FuzzSeconds
	if secs <= 0 {
		secs = 10
	}
	targets := countFuzzTargets(p.RepoPath)
	if targets == 0 {
		return model.GateResult{
			Layer:      model.LayerL4Fuzz,
			Status:     model.StatusSkipped,
			Summary:    "no Fuzz* targets found in repo (fast skip)",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	timeout := computeFuzzTimeout(targets, secs)
	if timeout < 6*time.Minute {
		timeout = 6 * time.Minute
	}
	par := 8
	if parallelLimit > 0 {
		par = parallelLimit
	}

	script := buildL4FuzzScript(secs, par)
	args := buildL4FuzzArgs(srcMount, script)

	res, err := dockerexec.DockerRunManaged(ctx, timeout, "myhata-ci-l4-fuzz-"+runID, args...)
	out := res.Combined()
	if err != nil {
		return model.GateResult{
			Layer:      model.LayerL4Fuzz,
			Status:     model.StatusFail,
			Summary:    fmt.Sprintf("fuzz test crashed or timed out (targets=%d, timeout=%s)", targets, timeout),
			Details:    out,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if strings.Contains(out, "FUZZ_COUNT=0") {
		return model.GateResult{
			Layer:      model.LayerL4Fuzz,
			Status:     model.StatusSkipped,
			Summary:    "no Fuzz* targets found in repo",
			Details:    out,
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	return model.GateResult{
		Layer:      model.LayerL4Fuzz,
		Status:     model.StatusPass,
		Summary:    fmt.Sprintf("all discovered fuzz targets passed (%ds each, timeout=%s)", secs, timeout),
		Details:    out,
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func isNpmAuditVulnFailure(out string) bool {
	low := strings.ToLower(out)
	return strings.Contains(low, "low severity") ||
		strings.Contains(low, "moderate severity") ||
		strings.Contains(low, "high severity") ||
		strings.Contains(low, "critical severity") ||
		strings.Contains(low, "vulnerabilities (") ||
		strings.Contains(low, "vulnerability (") ||
		strings.Contains(low, "enolock") ||
		strings.Contains(low, "requires an existing lockfile")
}

func trivyScanArgs(ignoreUnfixed bool) []string {
	args := []string{
		"image", "--input", "/tmp/image.tar",
		"--scanners", "vuln",
		"--skip-version-check",
	}
	if ignoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	args = append(args, "--severity", "CRITICAL,HIGH", "--exit-code", "1", "--no-progress")
	return args
}

func mergeAppEnv(baseEnv, overrideEnv map[string]string, unsetEnv []string) map[string]string {
	out := make(map[string]string, len(baseEnv)+len(overrideEnv))
	for k, v := range baseEnv {
		out[k] = v
	}
	for k, v := range overrideEnv {
		out[k] = v
	}
	for _, k := range unsetEnv {
		delete(out, k)
	}
	return out
}

func runL5SupplyChain(ctx context.Context, p model.ProjectProfile, ciRoot, runID, srcMount, imageTag string) (model.GateResult, bool) {
	start := time.Now()
	nodeImg := profileNodeImage(p)

	var (
		gvNote   string
		gvFailed bool
		gvWG     sync.WaitGroup

		buildNote  string
		buildErr   bool
		imageBuilt bool
		buildWG    sync.WaitGroup
	)

	// 1. govulncheck (parallel with docker build + npm audits)
	gvWG.Add(1)
	go func() {
		defer gvWG.Done()
		if !hasGoMod(p.RepoPath) {
			gvNote = "=== GOVULNCHECK ===\nskipped (no go.mod found at repo root)"
			return
		}
		gvArgs := []string{
			"--rm",
			"-v", srcMount + ":/src:ro",
		}
		gvArgs = append(gvArgs, dockerexec.CacheVolumeMounts()...)
		gvArgs = append(gvArgs, "-w", "/src", GoGateImage, "govulncheck", "./...")
		gvRes, gvErr := dockerexec.DockerRunManaged(ctx, 4*time.Minute, "myhata-ci-l5-gv-"+runID, gvArgs...)
		gvNote = "=== GOVULNCHECK ===\n" + gvRes.Combined()
		if gvErr != nil {
			gvFailed = true
		}
	}()

	// 2. Build production Docker image (parallel with govulncheck + npm audits)
	buildWG.Add(1)
	go func() {
		defer buildWG.Done()
		switch p.DockerBuildMode {
		case "multistage":
			buildArgs := []string{"build"}
			if p.Deploy != nil {
				buildArgs = append(buildArgs, "--platform", "linux/amd64")
			}
			buildArgs = append(buildArgs, "-f", filepath.Join(p.RepoPath, p.Dockerfile), "-t", imageTag, p.RepoPath)
			bRes, bErr := dockerexec.Docker(ctx, profileDockerBuildTimeout(p), buildArgs...)
			buildNote = "=== DOCKER BUILD (multistage) ===\n" + bRes.Combined()
			if bErr != nil {
				buildErr = true
			} else {
				imageBuilt = true
			}
		case "prebuild_go_binary":
			tmpCtx := filepath.Join(ciRoot, "build", p.Name+"-"+runID)
			if err := os.MkdirAll(tmpCtx, 0o755); err != nil {
				buildNote = "mkdir build ctx err: " + err.Error()
				buildErr = true
				return
			}
			defer os.RemoveAll(tmpCtx)
			ctxMount := dockerexec.DockerMountPath(tmpCtx)
			buildArgs := []string{
				"--rm",
				"-v", srcMount + ":/src:ro",
				"-v", ctxMount + ":/out",
			}
			buildArgs = append(buildArgs, dockerexec.CacheVolumeMounts()...)
			buildArgs = append(buildArgs,
				"-e", "CGO_ENABLED=0", "-e", "GOOS=linux", "-e", "GOARCH=amd64",
				"-w", "/src", GoGateImage,
				"go", "build", "-trimpath", "-ldflags=-s -w", "-o", "/out/"+p.BinaryName, p.GoMainPkg,
			)
			gbRes, gbErr := dockerexec.DockerRunManaged(ctx, 4*time.Minute, "myhata-ci-l5-gobuild-"+runID, buildArgs...)
			var parts []string
			parts = append(parts, "=== GO LINUX BUILD ===\n"+gbRes.Combined())
			if gbErr != nil {
				buildErr = true
				buildNote = strings.Join(parts, "\n\n")
				return
			}
			dfSrc, rErr := os.ReadFile(filepath.Join(p.RepoPath, p.Dockerfile))
			if rErr != nil {
				parts = append(parts, "read Dockerfile err: "+rErr.Error())
				buildErr = true
				buildNote = strings.Join(parts, "\n\n")
				return
			}
			if wErr := os.WriteFile(filepath.Join(tmpCtx, "Dockerfile"), dfSrc, 0o644); wErr != nil {
				parts = append(parts, "write Dockerfile err: "+wErr.Error())
				buildErr = true
				buildNote = strings.Join(parts, "\n\n")
				return
			}
			dockerArgs := []string{"build"}
			if p.Deploy != nil {
				dockerArgs = append(dockerArgs, "--platform", "linux/amd64")
			}
			dockerArgs = append(dockerArgs, "-t", imageTag, tmpCtx)
			bRes, bErr := dockerexec.Docker(ctx, 4*time.Minute, dockerArgs...)
			parts = append(parts, "=== DOCKER BUILD (prebuild_go_binary) ===\n"+bRes.Combined())
			buildNote = strings.Join(parts, "\n\n")
			if bErr != nil {
				buildErr = true
			} else {
				imageBuilt = true
			}
		}
	}()

	// 3. npm audit tasks (bounded parallel)
	type auditTask struct {
		label string
		dir   string
		level string
		omit  bool
	}
	var audits []auditTask
	if p.WebDir != "" {
		webLevel := strings.TrimSpace(p.WebAuditLevel)
		if webLevel == "" {
			webLevel = "moderate"
		}
		webOmit := false
		if p.WebAuditOmitDev != nil {
			webOmit = *p.WebAuditOmitDev
		}
		audits = append(audits, auditTask{label: "web (" + webLevel + ")", dir: p.WebDir, level: webLevel, omit: webOmit})
	}
	for _, ws := range p.WebSuites {
		if strings.TrimSpace(ws.AuditLevel) == "" {
			continue
		}
		audits = append(audits, auditTask{label: ws.Name + " (" + ws.AuditLevel + ")", dir: ws.Dir, level: ws.AuditLevel, omit: ws.AuditOmitDev})
	}
	if p.BrowserE2E != nil && strings.TrimSpace(p.BrowserE2E.AuditLevel) != "" {
		audits = append(audits, auditTask{
			label: "browser-e2e (" + p.BrowserE2E.AuditLevel + ")",
			dir:   p.BrowserE2E.Dir,
			level: p.BrowserE2E.AuditLevel,
			omit:  p.BrowserE2E.AuditOmitDev,
		})
	}
	type auditResult struct {
		note string
		fail bool
		warn bool
	}
	auditResults := make([]auditResult, len(audits))
	_, _ = runBoundedParallel(audits, defaultCompanionWorkers, func(idx int, at auditTask) (string, bool) {
		wsRel := filepath.ToSlash(at.dir)
		auditArgs := []string{
			"--rm",
			"-v", srcMount + ":/src:ro",
			"-w", "/src/" + wsRel,
			nodeImg,
			"npm", "audit", "--audit-level=" + at.level,
		}
		if at.omit {
			auditArgs = append(auditArgs, "--omit=dev")
		}
		naRes, naErr := dockerexec.DockerRunManaged(ctx, 2*time.Minute, fmt.Sprintf("myhata-ci-l5-npm-%s-%d", runID, idx), auditArgs...)
		combined := naRes.Combined()
		ar := auditResult{note: fmt.Sprintf("=== NPM AUDIT %s ===\n%s", at.label, combined)}
		if naErr != nil {
			if isNpmAuditVulnFailure(combined) {
				ar.fail = true
			} else {
				ar.warn = true
			}
		}
		auditResults[idx] = ar
		return "", !ar.fail
	})

	gvWG.Wait()
	buildWG.Wait()

	var notes []string
	failed := gvFailed || buildErr
	warned := false
	notes = append(notes, gvNote)
	for _, ar := range auditResults {
		notes = append(notes, ar.note)
		if ar.fail {
			failed = true
		}
		if ar.warn {
			warned = true
		}
	}
	notes = append(notes, buildNote)

	// 4. Inspect image hardening (User, Healthcheck) + Trivy CVE scan via tarball (ZERO docker.sock mount!)
	if imageBuilt {
		insRes, insErr := dockerexec.Docker(ctx, 20*time.Second,
			"image", "inspect", imageTag, "--format", "{{.Config.User}}|{{if .Config.Healthcheck}}HAS_HC{{else}}NO_HC{{end}}",
		)
		if insErr == nil {
			parts := strings.Split(strings.TrimSpace(insRes.Stdout), "|")
			userVal := ""
			hcVal := ""
			if len(parts) >= 2 {
				userVal = strings.TrimSpace(parts[0])
				hcVal = strings.TrimSpace(parts[1])
			}
			notes = append(notes, fmt.Sprintf("=== IMAGE HARDENING ===\nuser=%q healthcheck=%s", userVal, hcVal))
			if userVal == "" || userVal == "root" || userVal == "0" || userVal == "0:0" {
				if p.RequireNonRootImage {
					failed = true
				} else {
					warned = true
				}
			}
			if hcVal != "HAS_HC" {
				warned = true
			}
		}

		trivyTmp := filepath.Join(ciRoot, "build", "trivy-"+p.Name+"-"+runID)
		if mkErr := os.MkdirAll(trivyTmp, 0o755); mkErr != nil {
			notes = append(notes, "=== TRIVY ===\nmkdir scan dir err: "+mkErr.Error())
			failed = true
		} else {
			defer os.RemoveAll(trivyTmp)
			tarPath := filepath.Join(trivyTmp, "image.tar")
			saveRes, saveErr := dockerexec.Docker(ctx, 4*time.Minute, "save", "-o", tarPath, imageTag)
			if saveErr != nil {
				notes = append(notes, "=== TRIVY (docker save) ===\n"+saveRes.Combined())
				failed = true
			} else {
				trivyName := "myhata-ci-trivy-" + runID
				defer dockerexec.RemoveContainer(context.Background(), trivyName)
				trivyCreateArgs := []string{
					"create", "--name", trivyName,
					"--label", "managed-by=myhata-ci",
					"-v", "myhata-ci-trivy:/root/.cache/trivy",
					"--tmpfs", "/root/.cache/trivy/fanal:rw,size=256m",
					TrivyImage,
				}
				trivyCreateArgs = append(trivyCreateArgs, trivyScanArgs(p.TrivyIgnoreUnfixed)...)
				cRes, cErr := dockerexec.Docker(ctx, 30*time.Second, trivyCreateArgs...)
				if cErr != nil {
					notes = append(notes, "=== TRIVY (docker create) ===\n"+cRes.Combined())
					failed = true
				} else if cpRes, cpErr := dockerexec.Docker(ctx, 2*time.Minute, "cp", tarPath, trivyName+":/tmp/image.tar"); cpErr != nil {
					notes = append(notes, "=== TRIVY (docker cp to ext4) ===\n"+cpRes.Combined())
					failed = true
				} else {
					releaseTrivy, lockErr := dockerexec.AcquireFileLock(ctx, filepath.Join(ciRoot, ".audit", ".lock-trivy"), 5*time.Minute)
					if lockErr != nil {
						notes = append(notes, "=== TRIVY (cache lock) ===\n"+lockErr.Error())
						failed = true
					} else {
						modeLabel := "include-unfixed"
						if p.TrivyIgnoreUnfixed {
							modeLabel = "ignore-unfixed"
						}
						tRes, tErr := dockerexec.Docker(ctx, 4*time.Minute, "start", "-a", trivyName)
						releaseTrivy()
						notes = append(notes, fmt.Sprintf("=== TRIVY (ext4 tarball, no docker.sock, CRITICAL/HIGH %s) ===\n%s", modeLabel, tRes.Combined()))
						if tErr != nil {
							failed = true
						}
					}
				}
			}
		}
	}

	status := model.StatusPass
	summary := "govulncheck, docker build, hardening inspect, and Trivy clean"
	if failed {
		status = model.StatusFail
		summary = "supply-chain/build/Trivy gate failed (see details)"
	} else if warned {
		status = model.StatusWarn
		summary = "passed with non-blocking audit/image hardening warning"
	}
	return model.GateResult{
		Layer:      model.LayerL5SupplyChain,
		Status:     status,
		Summary:    summary,
		Details:    strings.Join(notes, "\n\n"),
		DurationMS: time.Since(start).Milliseconds(),
	}, imageBuilt
}

func buildProbeBody(pr model.SmokeProbe) []byte {
	if pr.RepeatBodyBytes > 0 {
		ch := pr.RepeatBodyChar
		if ch == "" {
			ch = "X"
		}
		rep := strings.Repeat(ch, pr.RepeatBodyBytes)
		if pr.JSONWrapKey != "" {
			obj := make(map[string]any, len(pr.JSONBaseFields)+1)
			for k, v := range pr.JSONBaseFields {
				obj[k] = v
			}
			obj[pr.JSONWrapKey] = rep
			b, _ := json.Marshal(obj)
			return b
		}
		return []byte(rep)
	}
	if pr.Body != "" {
		return []byte(pr.Body)
	}
	return nil
}

func runL6E2ESmoke(ctx context.Context, p model.ProjectProfile, runID, srcMount, imageTag string) model.GateResult {
	start := time.Now()
	netName := "myhata-ci-smoke-net-" + runID
	appName := "myhata-ci-smoke-app-" + runID
	pgName := "myhata-ci-smoke-pg-" + runID
	var notes []string

	if err := dockerexec.CreateNetwork(ctx, netName); err != nil {
		return model.GateResult{
			Layer:      model.LayerL6E2ESmoke,
			Status:     model.StatusFail,
			Summary:    "failed to create smoke network",
			Details:    err.Error(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer dockerexec.RemoveNetwork(context.Background(), netName)

	envArgs := make([]string, 0, len(p.RuntimeEnv)*2+4)
	if p.NeedsPostgres {
		pgDB := p.PostgresDBName
		if pgDB == "" {
			pgDB = "ci_smoke"
		}
		pgPass := p.PostgresPassword
		if pgPass == "" {
			pgPass = "ci_smoke_password"
		}
		pgImg := profilePostgresImage(p)
		_, pgErr := dockerexec.Docker(ctx, 90*time.Second, postgresRunArgs(pgName, netName, pgImg, pgDB, pgPass, "256m")...)
		if pgErr != nil {
			return model.GateResult{
				Layer:      model.LayerL6E2ESmoke,
				Status:     model.StatusFail,
				Summary:    "failed to start smoke postgres",
				Details:    pgErr.Error(),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		defer dockerexec.RemoveContainer(context.Background(), pgName)

		pgReady := false
		for i := 0; i < 30; i++ {
			if !sleepCtx(ctx, 1*time.Second) {
				return model.GateResult{
					Layer:      model.LayerL6E2ESmoke,
					Status:     model.StatusFail,
					Summary:    "cancelled while waiting for smoke postgres",
					DurationMS: time.Since(start).Milliseconds(),
				}
			}
			if _, err := dockerexec.Docker(ctx, 5*time.Second, "exec", pgName, "pg_isready", "-U", "postgres", "-d", pgDB); err == nil {
				pgReady = true
				break
			}
		}
		if !pgReady {
			logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "40", pgName)
			return model.GateResult{
				Layer:      model.LayerL6E2ESmoke,
				Status:     model.StatusFail,
				Summary:    "smoke postgres " + pgImg + " did not become ready in 30s",
				Details:    logsRes.Combined(),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		envArgs = append(envArgs, "-e", "DATABASE_URL="+buildPostgresDSN(pgPass, pgName, pgDB))
	}

	for k, v := range p.RuntimeEnv {
		envArgs = append(envArgs, "-e", k+"="+v)
	}

	runArgs := []string{
		"run", "-d", "--name", appName,
		"--label", "managed-by=myhata-ci",
		"--network", netName,
		"-p", fmt.Sprintf("127.0.0.1:0:%d", p.RuntimePort),
	}
	if p.RuntimeUser != "" {
		runArgs = append(runArgs, "--user", p.RuntimeUser)
	}
	for _, tm := range p.RuntimeTmpfs {
		runArgs = append(runArgs, "--tmpfs", tm)
	}
	runArgs = append(runArgs, envArgs...)
	runArgs = append(runArgs, imageTag)

	if r, err := dockerexec.Docker(ctx, 30*time.Second, runArgs...); err != nil {
		return model.GateResult{
			Layer:      model.LayerL6E2ESmoke,
			Status:     model.StatusFail,
			Summary:    "failed to start built image container",
			Details:    r.Combined(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer dockerexec.RemoveContainer(context.Background(), appName)

	portRes, portErr := dockerexec.Docker(ctx, 10*time.Second, "port", appName, fmt.Sprintf("%d/tcp", p.RuntimePort))
	if portErr != nil {
		logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "80", appName)
		return model.GateResult{
			Layer:      model.LayerL6E2ESmoke,
			Status:     model.StatusFail,
			Summary:    "failed to resolve ephemeral host port",
			Details:    portRes.Combined() + "\n" + logsRes.Combined(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	hostAddr := strings.TrimSpace(strings.Split(portRes.Stdout, "\n")[0])
	baseURL := "http://" + hostAddr

	cli := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	healthy := false
	healthPath := p.HealthPath
	if healthPath == "" {
		healthPath = "/healthz"
	}
	for i := 0; i < 30; i++ {
		hReq, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+healthPath, nil)
		if reqErr == nil {
			resp, err := cli.Do(hReq)
			if err == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					healthy = true
					break
				}
			}
		}
		if !sleepCtx(ctx, 1*time.Second) {
			return model.GateResult{
				Layer:      model.LayerL6E2ESmoke,
				Status:     model.StatusFail,
				Summary:    "cancelled while waiting for container health check",
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
	}
	if !healthy {
		logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "80", appName)
		return model.GateResult{
			Layer:      model.LayerL6E2ESmoke,
			Status:     model.StatusFail,
			Summary:    "container failed health check " + healthPath,
			Details:    logsRes.Combined(),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	failed := false
	passedCount := 0
	for _, pr := range p.SmokeProbes {
		method := strings.ToUpper(strings.TrimSpace(pr.Method))
		if method == "" {
			method = http.MethodGet
		}
		bodyBytes := buildProbeBody(pr)
		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, baseURL+pr.Path, bodyReader)
		if err != nil {
			notes = append(notes, fmt.Sprintf("FAIL %s: build req err: %v", pr.Name, err))
			failed = true
			continue
		}
		for k, v := range pr.Headers {
			req.Header.Set(k, v)
		}
		resp, err := cli.Do(req)
		if err != nil {
			notes = append(notes, fmt.Sprintf("FAIL %s: do err: %v", pr.Name, err))
			failed = true
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
		respBody := string(raw)

		ok := true
		var reasons []string
		if len(pr.ExpectStatus) > 0 {
			matchStatus := false
			for _, want := range pr.ExpectStatus {
				if resp.StatusCode == want {
					matchStatus = true
					break
				}
			}
			if !matchStatus {
				ok = false
				reasons = append(reasons, fmt.Sprintf("status=%d want=%v", resp.StatusCode, pr.ExpectStatus))
			}
		}
		for _, sub := range pr.ExpectContains {
			if !strings.Contains(respBody, sub) {
				ok = false
				reasons = append(reasons, fmt.Sprintf("missing %q", sub))
			}
		}
		for _, forb := range pr.ForbidContains {
			if strings.Contains(respBody, forb) {
				ok = false
				reasons = append(reasons, fmt.Sprintf("forbidden leak %q", forb))
			}
		}
		for hk, hv := range pr.ExpectHeaders {
			got := resp.Header.Get(hk)
			if hv == "*" {
				if strings.TrimSpace(got) == "" {
					ok = false
					reasons = append(reasons, fmt.Sprintf("missing header %s", hk))
				}
			} else if !strings.Contains(strings.ToLower(got), strings.ToLower(hv)) {
				ok = false
				reasons = append(reasons, fmt.Sprintf("header %s=%q want contains %q", hk, got, hv))
			}
		}
		if ok {
			passedCount++
			notes = append(notes, fmt.Sprintf("PASS %s (HTTP %d)", pr.Name, resp.StatusCode))
		} else {
			failed = true
			notes = append(notes, fmt.Sprintf("FAIL %s: %s | body=%s", pr.Name, strings.Join(reasons, "; "), strings.TrimSpace(respBody)))
		}
	}

	if p.BrowserE2E != nil {
		bNote, bOK := runBrowserE2E(ctx, p, runID, srcMount, imageTag, netName, appName)
		notes = append(notes, bNote)
		if !bOK {
			failed = true
		}
	}

	status := model.StatusPass
	summary := fmt.Sprintf("black-box E2E smoke passed (%d/%d probes)", passedCount, len(p.SmokeProbes))
	if p.BrowserE2E != nil && !failed {
		summary += " + browser E2E PASS"
	}
	if failed {
		status = model.StatusFail
		summary = fmt.Sprintf("black-box E2E smoke failed (%d/%d probes passed)", passedCount, len(p.SmokeProbes))
		if p.BrowserE2E != nil {
			summary += " (check browser E2E output)"
		}
	}
	return model.GateResult{
		Layer:      model.LayerL6E2ESmoke,
		Status:     status,
		Summary:    summary,
		Details:    strings.Join(notes, "\n"),
		DurationMS: time.Since(start).Milliseconds(),
	}
}

func runBrowserE2E(ctx context.Context, p model.ProjectProfile, runID, srcMount, imageTag, netName, primaryAppName string) (string, bool) {
	b := p.BrowserE2E
	targetApp := primaryAppName
	var parts []string

	if len(b.AppEnv) > 0 {
		bAppName := "myhata-ci-smoke-browser-app-" + runID
		merged := mergeAppEnv(p.RuntimeEnv, b.AppEnv, b.UnsetEnv)
		runArgs := []string{
			"run", "-d", "--name", bAppName,
			"--label", "managed-by=myhata-ci",
			"--network", netName,
		}
		if p.RuntimeUser != "" {
			runArgs = append(runArgs, "--user", p.RuntimeUser)
		}
		for _, tm := range p.RuntimeTmpfs {
			runArgs = append(runArgs, "--tmpfs", tm)
		}
		for k, v := range merged {
			runArgs = append(runArgs, "-e", k+"="+v)
		}
		runArgs = append(runArgs, "-p", fmt.Sprintf("127.0.0.1:0:%d", p.RuntimePort), imageTag)
		if r, err := dockerexec.Docker(ctx, 30*time.Second, runArgs...); err != nil {
			return "=== BROWSER E2E (Playwright) ===\nfailed to start browser E2E app container: " + r.Combined(), false
		}
		defer dockerexec.RemoveContainer(context.Background(), bAppName)

		portRes, portErr := dockerexec.Docker(ctx, 10*time.Second, "port", bAppName, fmt.Sprintf("%d/tcp", p.RuntimePort))
		if portErr != nil {
			logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "60", bAppName)
			return "=== BROWSER E2E (Playwright) ===\nfailed to resolve browser E2E app port\n" + logsRes.Combined(), false
		}
		hostAddr := strings.TrimSpace(strings.Split(portRes.Stdout, "\n")[0])
		baseURL := "http://" + hostAddr
		healthPath := p.HealthPath
		if healthPath == "" {
			healthPath = "/healthz"
		}
		cli := &http.Client{Timeout: 5 * time.Second}
		ready := false
		for i := 0; i < 30; i++ {
			hReq, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+healthPath, nil)
			if reqErr == nil {
				resp, err := cli.Do(hReq)
				if err == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
					_ = resp.Body.Close()
					if resp.StatusCode >= 200 && resp.StatusCode < 300 {
						ready = true
						break
					}
				}
			}
			if !sleepCtx(ctx, 1*time.Second) {
				return "=== BROWSER E2E (Playwright) ===\ncancelled while waiting for browser E2E app health check", false
			}
		}
		if !ready {
			logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "60", bAppName)
			return "=== BROWSER E2E (Playwright) ===\nbrowser E2E app failed health check " + healthPath + "\n" + logsRes.Combined(), false
		}
		targetApp = bAppName
	}

	pwImg := strings.TrimSpace(b.Image)
	if pwImg == "" {
		pwImg = DefaultPlaywrightImage
	}
	testCmd := strings.TrimSpace(b.TestCmd)
	if testCmd == "" {
		testCmd = "npm run test:e2e"
	}
	timeoutMins := b.TimeoutMinutes
	if timeoutMins <= 0 {
		timeoutMins = 5
	}
	e2eRel := filepath.ToSlash(b.Dir)
	appBaseURL := fmt.Sprintf("http://127.0.0.1:%d", p.RuntimePort)
	script := `set -euo pipefail
mkdir -p /tmp/e2ework
tar -C "/src/` + e2eRel + `" --exclude=node_modules --exclude=test-results --exclude=playwright-report -cf - . | tar -C /tmp/e2ework -xf -
cd /tmp/e2ework
npm ci --no-audit --no-fund
` + testCmd

	pwRes, pwErr := dockerexec.DockerRunManaged(ctx, time.Duration(timeoutMins)*time.Minute, "myhata-ci-l6-pw-"+runID,
		"--rm",
		"--network", "container:"+targetApp,
		"--ipc=host",
		"-e", "CI=true",
		"-e", "BASE_URL="+appBaseURL,
		"-v", srcMount+":/src:ro",
		"-v", "myhata-ci-npm:/root/.npm",
		pwImg,
		"bash", "-c", script,
	)
	parts = append(parts, fmt.Sprintf("=== BROWSER E2E (Playwright: %s) ===\n%s", pwImg, pwRes.Combined()))
	if pwErr != nil {
		logsRes, _ := dockerexec.Docker(ctx, 10*time.Second, "logs", "--tail", "60", targetApp)
		parts = append(parts, "=== BROWSER E2E APP LOGS (tail 60) ===\n"+logsRes.Combined())
		return strings.Join(parts, "\n\n"), false
	}
	return strings.Join(parts, "\n\n"), true
}
