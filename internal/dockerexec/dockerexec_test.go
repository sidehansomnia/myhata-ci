package dockerexec

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHeadTailBufferSmallAndBoundary(t *testing.T) {
	b := newHeadTailBuffer(16, 48)
	_, _ = b.Write([]byte("hello world"))
	if got := b.String(); got != "hello world" {
		t.Fatalf("small buffer = %q, want %q", got, "hello world")
	}

	b2 := newHeadTailBuffer(16, 48)
	exact := strings.Repeat("A", 64)
	_, _ = b2.Write([]byte(exact))
	if got := b2.String(); got != exact {
		t.Fatalf("exact boundary buffer length=%d got truncation marker: %q", len(got), got)
	}
}

func TestHeadTailBufferOverflowPreservesHeadAndTail(t *testing.T) {
	const headSize = 16 * 1024
	const tailSize = 48 * 1024
	b := newHeadTailBuffer(headSize, tailSize)

	headMarker := "HEAD_START_MARKER\n"
	middle := strings.Repeat("M", 90*1024)
	tailMarker := "\nFAIL: TestCriticalBug\nTAIL_FAILURE_MARKER"
	payload := headMarker + middle + tailMarker

	// Write in varied chunk sizes to exercise wraparound logic.
	for i := 0; i < len(payload); i += 4099 {
		end := i + 4099
		if end > len(payload) {
			end = len(payload)
		}
		n, err := b.Write([]byte(payload[i:end]))
		if err != nil || n != end-i {
			t.Fatalf("Write returned (%d, %v), want (%d, nil)", n, err, end-i)
		}
	}

	got := b.String()
	if !strings.HasPrefix(got, payload[:headSize]) {
		t.Fatalf("expected exact %d-byte head preserved", headSize)
	}
	if !strings.HasSuffix(got, payload[len(payload)-tailSize:]) {
		t.Fatalf("expected exact %d-byte tail preserved", tailSize)
	}
	if !strings.Contains(got, "HEAD_START_MARKER") {
		t.Fatalf("head marker missing")
	}
	if !strings.Contains(got, "TAIL_FAILURE_MARKER") {
		t.Fatalf("tail marker missing")
	}
	omitted := len(payload) - headSize - tailSize
	wantMarker := "bytes omitted"
	if !strings.Contains(got, wantMarker) || !bytes.Contains([]byte(got), []byte(itoaForTest(omitted))) {
		t.Fatalf("expected omitted byte count %d in marker, got head/tail separator around index %d", omitted, headSize)
	}
}

func itoaForTest(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestAcquireFileLockSerializesAndRecoversStale(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, ".lock-test")

	var active int32
	var maxActive int32
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rel, err := AcquireFileLock(context.Background(), lockPath, 5*time.Second)
			if err != nil {
				t.Errorf("AcquireFileLock failed: %v", err)
				return
			}
			cur := atomic.AddInt32(&active, 1)
			for {
				prev := atomic.LoadInt32(&maxActive)
				if cur <= prev || atomic.CompareAndSwapInt32(&maxActive, prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			atomic.AddInt32(&active, -1)
			rel()
		}()
	}
	wg.Wait()
	if maxActive != 1 {
		t.Fatalf("expected strict mutual exclusion (maxActive=1), got %d", maxActive)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected lockfile removed after release, stat err=%v", err)
	}

	// Stale lock recovery (>20m old)
	if err := os.WriteFile(lockPath, []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * time.Minute)
	if err := os.Chtimes(lockPath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	rel, err := AcquireFileLock(context.Background(), lockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("expected stale lock recovery, got %v", err)
	}
	rel()

	// Context cancellation unblocks immediately
	held, err := AcquireFileLock(context.Background(), lockPath, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if _, err := AcquireFileLock(ctx, lockPath, 10*time.Second); err == nil {
		t.Fatalf("expected context cancel error while lock is held")
	}
}

func TestManagedRunArgsAddsNameAndLabel(t *testing.T) {
	got := buildManagedRunArgs("myhata-ci-test-123", []string{"--rm", "-w", "/src", "alpine", "echo", "ok"})
	wantPrefix := []string{"run", "--name", "myhata-ci-test-123", "--label", "managed-by=myhata-ci", "--rm"}
	if len(got) < len(wantPrefix) {
		t.Fatalf("short args: %v", got)
	}
	for i, w := range wantPrefix {
		if got[i] != w {
			t.Fatalf("arg[%d]=%q want %q (all=%v)", i, got[i], w, got)
		}
	}
}

func TestDockerRunManagedTimeoutRemovesContainer(t *testing.T) {
	if os.Getenv("MYHATA_CI_DOCKER_TEST") != "1" {
		t.Skip("set MYHATA_CI_DOCKER_TEST=1 to run live Docker timeout cleanup test")
	}
	const cName = "myhata-ci-timeout-probe-test"
	RemoveContainer(context.Background(), cName)
	_, err := DockerRunManaged(context.Background(), 2*time.Second, cName, "--rm", "alpine:3.21", "sleep", "60")
	if err == nil {
		t.Fatalf("expected timeout error from DockerRunManaged")
	}
	psRes, _ := Docker(context.Background(), 10*time.Second, "ps", "-a", "--filter", "name="+cName, "--format", "{{.Names}}")
	if strings.TrimSpace(psRes.Stdout) != "" {
		RemoveContainer(context.Background(), cName)
		t.Fatalf("orphan container remained after timeout: %q", psRes.Stdout)
	}
}
