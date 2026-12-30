package report

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/model"
)

func TestWriteReportCreatesJSONMarkdownAndTSVWithRedaction(t *testing.T) {
	root := t.TempDir()
	fakeSecret := "demo_api_key_secretvalue1234567890"
	rep := model.RunReport{
		RunID:      "20261227-110500-abc123",
		Project:    "acme-api",
		CommitSHA:  "deadbeef",
		Branch:     "main",
		StartedAt:  time.Date(2026, 12, 27, 4, 5, 0, 0, time.UTC),
		DurationMS: 1234,
		Overall:    model.StatusPass,
		Gates: []model.GateResult{
			{
				Layer:      model.LayerL1Hygiene,
				Status:     model.StatusPass,
				Summary:    "hygiene clean",
				Details:    "checked API_KEY=" + fakeSecret,
				DurationMS: 500,
			},
		},
	}

	paths, err := Write(root, rep)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	for _, p := range []string{paths.JSONPath, paths.MarkdownPath, paths.TSVPath} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("missing output file %s: %v", p, err)
		}
	}
	mdBytes, _ := os.ReadFile(paths.MarkdownPath)
	if !strings.Contains(string(mdBytes), "L1_HYGIENE") || strings.Contains(string(mdBytes), fakeSecret) {
		t.Fatalf("unexpected markdown output: %s", string(mdBytes))
	}
	jsonBytes, _ := os.ReadFile(paths.JSONPath)
	if strings.Contains(string(jsonBytes), fakeSecret) {
		t.Fatalf("secret leaked in report.json")
	}
	tsvBytes, _ := os.ReadFile(paths.TSVPath)
	if !strings.Contains(string(tsvBytes), "acme-api") || !strings.Contains(string(tsvBytes), "PASS") {
		t.Fatalf("unexpected TSV content: %s", string(tsvBytes))
	}
	if !strings.HasPrefix(paths.JSONPath, filepath.Join(root, "reports")) {
		t.Fatalf("unexpected report dir %s", paths.JSONPath)
	}
}

func TestGitHubStatusState(t *testing.T) {
	cases := []struct {
		overall model.GateStatus
		want    string
	}{
		{model.StatusPass, "success"},
		{model.StatusWarn, "failure"},
		{model.StatusFail, "failure"},
		{model.StatusSkipped, "failure"},
	}
	for _, tc := range cases {
		if got := GitHubStatusState(tc.overall); got != tc.want {
			t.Fatalf("GitHubStatusState(%s) = %q, want %q", tc.overall, got, tc.want)
		}
	}
}

func TestRenderMarkdownEscapesNestedCodeFencesAndSanitizesTSV(t *testing.T) {
	root := t.TempDir()
	rep := model.RunReport{
		RunID:      "run\t1\n2",
		Project:    "stress-md",
		CommitSHA:  "abc\rdef",
		Branch:     "feat\ttab",
		StartedAt:  time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC),
		DurationMS: 42,
		Overall:    model.StatusPass,
		Gates: []model.GateResult{
			{
				Layer:   model.LayerL1Hygiene,
				Status:  model.StatusPass,
				Summary: "ok",
				Details: "sample:\n```go\nfmt.Println(\"hi\")\n```\nend",
			},
		},
	}
	md := RenderMarkdown(rep)
	if !strings.Contains(md, "````text\n") {
		t.Fatalf("expected 4-backtick outer fence when details contain triple backticks, got:\n%s", md)
	}
	paths, err := Write(root, rep)
	if err != nil {
		t.Fatal(err)
	}
	tsv, err := os.ReadFile(paths.TSVPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(tsv)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected exactly 2 TSV lines (header + 1 row), got %d: %q", len(lines), string(tsv))
	}
	cols := strings.Split(lines[1], "\t")
	if len(cols) != 8 {
		t.Fatalf("expected 8 TSV columns, got %d: %q", len(cols), lines[1])
	}
}

func TestTruncateUTF8Runes(t *testing.T) {
	s := strings.Repeat("é", 150)
	got := truncateRunes(s, 130)
	if len([]rune(got)) != 130 {
		t.Fatalf("expected 130 runes, got %d", len([]rune(got)))
	}
	if !strings.HasSuffix(got, "é") {
		t.Fatalf("multi-byte UTF-8 rune corrupted: %q", got)
	}
}

func TestWriteReportConcurrentTSVNoDuplicateHeaders(t *testing.T) {
	root := t.TempDir()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rep := model.RunReport{
				RunID:      "r-" + strings.Repeat("x", idx%3) + string(rune('a'+idx)),
				Project:    "conc",
				CommitSHA:  "deadbeef",
				Branch:     "main",
				StartedAt:  time.Now(),
				DurationMS: int64(idx),
				Overall:    model.StatusPass,
			}
			if _, err := Write(root, rep); err != nil {
				t.Errorf("concurrent Write failed: %v", err)
			}
		}(i)
	}
	wg.Wait()
	tsv, err := os.ReadFile(filepath.Join(root, ".audit", "ci-runs.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(tsv)), "\n")
	if len(lines) != 13 {
		t.Fatalf("expected 1 header + 12 rows = 13 lines, got %d:\n%s", len(lines), string(tsv))
	}
}

func TestRenderMarkdownAndJSONIncludeSourceSync(t *testing.T) {
	root := t.TempDir()
	rep := model.RunReport{
		RunID:          "20261230-233500-sync01",
		Project:        "sync-demo",
		CommitSHA:      "deadbeef",
		Branch:         "main",
		StartedAt:      time.Date(2026, 12, 30, 16, 35, 0, 0, time.UTC),
		DurationMS:     5432,
		SyncDurationMS: 1234,
		SyncSummary:    "mode=incremental copied=2 unchanged=100 removed=0 API_KEY=secret_should_redact_123456",
		Overall:        model.StatusPass,
	}
	paths, err := Write(root, rep)
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	mdBytes, _ := os.ReadFile(paths.MarkdownPath)
	md := string(mdBytes)
	if !strings.Contains(md, "**Source Sync:** `1234 ms`") {
		t.Fatalf("report.md missing Source Sync line:\n%s", md)
	}
	if strings.Contains(md, "secret_should_redact_123456") {
		t.Fatalf("SyncSummary secret leaked in report.md")
	}
	jBytes, _ := os.ReadFile(paths.JSONPath)
	js := string(jBytes)
	if !strings.Contains(js, `"sync_duration_ms": 1234`) || !strings.Contains(js, `"sync_summary":`) {
		t.Fatalf("report.json missing sync fields:\n%s", js)
	}
	if strings.Contains(js, "secret_should_redact_123456") {
		t.Fatalf("SyncSummary secret leaked in report.json")
	}
}
