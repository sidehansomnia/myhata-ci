package runner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestWatermarkStoreLoadSaveAndValidation(t *testing.T) {
	ciRoot := t.TempDir()

	if got := loadGitleaksWatermark(ciRoot, "acme-api"); got != "" {
		t.Fatalf("expected empty watermark on missing file, got %q", got)
	}

	for _, bad := range []string{"", "deadbeef", "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", "abc;rm -rf /", strings.Repeat("a", 41)} {
		if err := saveGitleaksWatermark(ciRoot, "acme-api", bad); err == nil {
			t.Fatalf("expected error for invalid SHA %q", bad)
		}
	}

	sha1 := strings.Repeat("a", 40)
	sha2 := strings.Repeat("b", 40)
	if err := saveGitleaksWatermark(ciRoot, "acme-api", sha1); err != nil {
		t.Fatalf("save sha1 failed: %v", err)
	}
	if err := saveGitleaksWatermark(ciRoot, "demo-web", sha2); err != nil {
		t.Fatalf("save sha2 failed: %v", err)
	}
	if got := loadGitleaksWatermark(ciRoot, "acme-api"); got != sha1 {
		t.Fatalf("acme-api watermark = %q, want %q", got, sha1)
	}
	if got := loadGitleaksWatermark(ciRoot, "demo-web"); got != sha2 {
		t.Fatalf("demo-web watermark = %q, want %q", got, sha2)
	}

	sha3 := strings.Repeat("c", 40)
	if err := saveGitleaksWatermark(ciRoot, "acme-api", sha3); err != nil {
		t.Fatalf("update sha3 failed: %v", err)
	}
	if got := loadGitleaksWatermark(ciRoot, "acme-api"); got != sha3 {
		t.Fatalf("updated watermark = %q, want %q", got, sha3)
	}
	if got := loadGitleaksWatermark(ciRoot, "demo-web"); got != sha2 {
		t.Fatalf("other project watermark lost: got %q, want %q", got, sha2)
	}

	wmPath := watermarkFilePath(ciRoot)
	if !strings.HasPrefix(wmPath, filepath.Join(ciRoot, ".audit")) {
		t.Fatalf("unexpected watermark path: %s", wmPath)
	}
}

func TestWatermarkConcurrentSavePreservesAllProjects(t *testing.T) {
	ciRoot := t.TempDir()
	const n = 16
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			proj := fmt.Sprintf("proj-%02d", idx)
			sha := fmt.Sprintf("%040x", idx+1)
			if err := saveGitleaksWatermark(ciRoot, proj, sha); err != nil {
				t.Errorf("save %s failed: %v", proj, err)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < n; i++ {
		proj := fmt.Sprintf("proj-%02d", i)
		want := fmt.Sprintf("%040x", i+1)
		if got := loadGitleaksWatermark(ciRoot, proj); got != want {
			t.Fatalf("project %s watermark = %q, want %q", proj, got, want)
		}
	}

	entries, err := os.ReadDir(filepath.Join(ciRoot, ".audit"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file in .audit: %s", e.Name())
		}
	}
}
