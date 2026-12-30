package report

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
	"github.com/sidehansomnia/myhata-ci/internal/model"
	"github.com/sidehansomnia/myhata-ci/internal/secrules"
)

type OutputPaths struct {
	JSONPath     string
	MarkdownPath string
	TSVPath      string
}

func sanitizeReport(rep model.RunReport) model.RunReport {
	cp := rep
	cp.SyncSummary = secrules.RedactSecrets(cp.SyncSummary)
	cp.Gates = make([]model.GateResult, len(rep.Gates))
	for i, g := range rep.Gates {
		g.Summary = secrules.RedactSecrets(g.Summary)
		g.Details = secrules.RedactSecrets(g.Details)
		cp.Gates[i] = g
	}
	return cp
}

func markdownCodeFence(body string) string {
	maxRun := 0
	cur := 0
	for i := 0; i < len(body); i++ {
		if body[i] == '`' {
			cur++
			if cur > maxRun {
				maxRun = cur
			}
		} else {
			cur = 0
		}
	}
	fenceLen := 3
	if maxRun >= fenceLen {
		fenceLen = maxRun + 1
	}
	return strings.Repeat("`", fenceLen)
}

func sanitizeTSVField(s string) string {
	r := strings.NewReplacer("\t", " ", "\r", " ", "\n", " ")
	return r.Replace(s)
}

func truncateRunes(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func RenderMarkdown(rep model.RunReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# myhata-ci Report — `%s`\n\n", rep.Project)
	fmt.Fprintf(&b, "- **Run ID:** `%s`\n", rep.RunID)
	fmt.Fprintf(&b, "- **Overall:** **%s**\n", rep.Overall)
	fmt.Fprintf(&b, "- **Branch / Commit:** `%s` / `%s`\n", rep.Branch, rep.CommitSHA)
	fmt.Fprintf(&b, "- **Started:** `%s`\n", rep.StartedAt.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Duration:** `%d ms`\n", rep.DurationMS)
	if rep.SyncDurationMS > 0 || strings.TrimSpace(rep.SyncSummary) != "" {
		fmt.Fprintf(&b, "- **Source Sync:** `%d ms` (%s)\n", rep.SyncDurationMS, strings.TrimSpace(rep.SyncSummary))
	}
	b.WriteString("\n")
	b.WriteString("| Layer | Status | Duration | Summary |\n")
	b.WriteString("|---|---|---:|---|\n")
	for _, g := range rep.Gates {
		summary := strings.ReplaceAll(strings.ReplaceAll(g.Summary, "\n", " "), "|", "/")
		fmt.Fprintf(&b, "| `%s` | **%s** | %d ms | %s |\n", g.Layer, g.Status, g.DurationMS, summary)
	}
	for _, g := range rep.Gates {
		trimmed := strings.TrimSpace(g.Details)
		if trimmed == "" {
			continue
		}
		fence := markdownCodeFence(trimmed)
		fmt.Fprintf(&b, "\n## %s (%s)\n\n%stext\n%s\n%s\n", g.Layer, g.Status, fence, trimmed, fence)
	}
	return b.String()
}

func Write(ciRoot string, rep model.RunReport) (OutputPaths, error) {
	safe := sanitizeReport(rep)
	safeDirRunID := sanitizeTSVField(safe.RunID)
	outDir := filepath.Join(ciRoot, "reports", safe.Project, safeDirRunID)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return OutputPaths{}, err
	}
	auditDir := filepath.Join(ciRoot, ".audit")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		return OutputPaths{}, err
	}

	jsonPath := filepath.Join(outDir, "report.json")
	jBytes, err := json.MarshalIndent(safe, "", "  ")
	if err != nil {
		return OutputPaths{}, err
	}
	if err := os.WriteFile(jsonPath, append(jBytes, '\n'), 0o644); err != nil {
		return OutputPaths{}, err
	}

	mdPath := filepath.Join(outDir, "report.md")
	if err := os.WriteFile(mdPath, []byte(RenderMarkdown(safe)), 0o644); err != nil {
		return OutputPaths{}, err
	}

	release, lockErr := dockerexec.AcquireFileLock(context.Background(), filepath.Join(auditDir, ".lock-tsv"), 15*time.Second)
	if lockErr != nil {
		return OutputPaths{}, lockErr
	}
	defer release()

	tsvPath := filepath.Join(auditDir, "ci-runs.tsv")
	needHeader := false
	if _, err := os.Stat(tsvPath); os.IsNotExist(err) {
		needHeader = true
	}
	f, err := os.OpenFile(tsvPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return OutputPaths{}, err
	}
	defer f.Close()
	if needHeader {
		_, _ = f.WriteString("ts\trun_id\tproject\tbranch\tcommit\toverall\tduration_ms\treport_path\n")
	}
	row := fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
		safe.StartedAt.UTC().Format(time.RFC3339),
		sanitizeTSVField(safe.RunID),
		sanitizeTSVField(safe.Project),
		sanitizeTSVField(safe.Branch),
		sanitizeTSVField(safe.CommitSHA),
		sanitizeTSVField(string(safe.Overall)),
		safe.DurationMS,
		sanitizeTSVField(filepath.ToSlash(mdPath)),
	)
	if _, err := f.WriteString(row); err != nil {
		return OutputPaths{}, err
	}

	return OutputPaths{
		JSONPath:     jsonPath,
		MarkdownPath: mdPath,
		TSVPath:      tsvPath,
	}, nil
}

// GitHubStatusState maps a GateStatus to GitHub's Commit Status state.
// Only PASS maps to "success"; WARN, FAIL, and SKIPPED always report "failure" to prevent false-green checks.
func GitHubStatusState(overall model.GateStatus) string {
	if overall == model.StatusPass {
		return "success"
	}
	return "failure"
}

// PublishGitHubStatus posts a free GitHub Commit Status check (zero Actions minutes consumed).
func PublishGitHubStatus(ctx context.Context, githubRepo, commitSHA string, overall model.GateStatus, desc string) error {
	repo := strings.TrimSpace(githubRepo)
	sha := strings.TrimSpace(commitSHA)
	if repo == "" || sha == "" || sha == "nogit" {
		return fmt.Errorf("missing github_repo or git commit sha")
	}
	state := GitHubStatusState(overall)
	desc = truncateRunes(desc, 130)
	endpoint := fmt.Sprintf("repos/%s/statuses/%s", repo, sha)
	res, err := dockerexec.Run(ctx, 20*time.Second, "gh", "api", "-X", "POST", endpoint,
		"-f", "state="+state,
		"-f", "context=myhata-ci/7-layer-gate",
		"-f", "description="+desc,
	)
	if err != nil {
		return fmt.Errorf("gh status publish failed: %s", secrules.RedactSecrets(res.Combined()))
	}
	return nil
}
