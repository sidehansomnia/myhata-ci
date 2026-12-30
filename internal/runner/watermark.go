package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
)

var (
	validGitSHARe = regexp.MustCompile(`^[0-9a-f]{40}$`)
	watermarkMu   sync.Mutex
)

func isValidGitSHA(sha string) bool {
	return validGitSHARe.MatchString(strings.ToLower(strings.TrimSpace(sha)))
}

func watermarkFilePath(ciRoot string) string {
	return filepath.Join(ciRoot, ".audit", "gitleaks-watermarks.json")
}

func loadGitleaksWatermark(ciRoot, project string) string {
	watermarkMu.Lock()
	defer watermarkMu.Unlock()

	p := watermarkFilePath(ciRoot)
	rel, err := dockerexec.AcquireFileLock(context.Background(), filepath.Join(filepath.Dir(p), ".lock-watermark"), 15*time.Second)
	if err == nil {
		defer rel()
	}

	data, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return ""
	}
	sha := strings.ToLower(strings.TrimSpace(m[project]))
	if !isValidGitSHA(sha) {
		return ""
	}
	return sha
}

func saveGitleaksWatermark(ciRoot, project, sha string) error {
	cleanSHA := strings.ToLower(strings.TrimSpace(sha))
	if !isValidGitSHA(cleanSHA) {
		return fmt.Errorf("invalid git commit SHA for watermark: %q", sha)
	}
	watermarkMu.Lock()
	defer watermarkMu.Unlock()

	p := watermarkFilePath(ciRoot)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	rel, lockErr := dockerexec.AcquireFileLock(context.Background(), filepath.Join(dir, ".lock-watermark"), 15*time.Second)
	if lockErr != nil {
		return lockErr
	}
	defer rel()

	m := make(map[string]string)
	if data, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(data, &m)
	}
	m[project] = cleanSHA
	encoded, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(dir, "gitleaks-watermarks-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()
	if _, err := tmpFile.Write(append(encoded, '\n')); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	var renameErr error
	for attempt := 0; attempt < 5; attempt++ {
		renameErr = os.Rename(tmpName, p)
		if renameErr == nil {
			return nil
		}
		time.Sleep(time.Duration(25*(attempt+1)) * time.Millisecond)
	}
	_ = os.Remove(tmpName)
	return renameErr
}
