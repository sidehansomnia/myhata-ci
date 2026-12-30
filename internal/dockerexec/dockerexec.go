package dockerexec

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	headCapturedBytes = 16 * 1024
	tailCapturedBytes = 48 * 1024
)

type CmdResult struct {
	ExitCode   int
	Stdout     string
	Stderr     string
	DurationMS int64
}

func (r CmdResult) Combined() string {
	s := strings.TrimSpace(r.Stdout)
	e := strings.TrimSpace(r.Stderr)
	if s == "" {
		return e
	}
	if e == "" {
		return s
	}
	return s + "\n" + e
}

// headTailBuffer retains the first headLimit bytes and the last tailLimit bytes
// so long CI logs never lose either initial context or the final failure cause.
type headTailBuffer struct {
	headLimit int
	tailLimit int
	head      bytes.Buffer
	tail      []byte
	tailPos   int
	tailFull  bool
	omitted   int64
}

func newHeadTailBuffer(headLimit, tailLimit int) *headTailBuffer {
	if headLimit < 0 {
		headLimit = 0
	}
	if tailLimit < 0 {
		tailLimit = 0
	}
	return &headTailBuffer{
		headLimit: headLimit,
		tailLimit: tailLimit,
	}
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if rem := b.headLimit - b.head.Len(); rem > 0 {
		if len(p) <= rem {
			b.head.Write(p)
			return origLen, nil
		}
		b.head.Write(p[:rem])
		p = p[rem:]
	}
	if b.tailLimit == 0 {
		b.omitted += int64(len(p))
		return origLen, nil
	}
	if len(b.tail) == 0 {
		b.tail = make([]byte, b.tailLimit)
	}
	for _, c := range p {
		if b.tailFull {
			b.omitted++
		}
		b.tail[b.tailPos] = c
		b.tailPos++
		if b.tailPos == b.tailLimit {
			b.tailPos = 0
			b.tailFull = true
		}
	}
	return origLen, nil
}

func (b *headTailBuffer) String() string {
	var out bytes.Buffer
	out.Write(b.head.Bytes())
	if b.omitted > 0 {
		fmt.Fprintf(&out, "\n...[%d bytes omitted]...\n", b.omitted)
	}
	if b.tailFull {
		out.Write(b.tail[b.tailPos:])
		out.Write(b.tail[:b.tailPos])
	} else if b.tailPos > 0 {
		out.Write(b.tail[:b.tailPos])
	}
	return out.String()
}

func DockerMountPath(winOrUnix string) string {
	abs, err := filepath.Abs(winOrUnix)
	if err != nil {
		return filepath.ToSlash(winOrUnix)
	}
	return filepath.ToSlash(abs)
}

func Run(ctx context.Context, timeout time.Duration, name string, args ...string) (CmdResult, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	start := time.Now()
	cmd := exec.CommandContext(runCtx, name, args...)
	outBuf := newHeadTailBuffer(headCapturedBytes, tailCapturedBytes)
	errBuf := newHeadTailBuffer(headCapturedBytes, tailCapturedBytes)
	cmd.Stdout = io.Writer(outBuf)
	cmd.Stderr = io.Writer(errBuf)
	err := cmd.Run()
	dur := time.Since(start).Milliseconds()
	res := CmdResult{
		Stdout:     outBuf.String(),
		Stderr:     errBuf.String(),
		DurationMS: dur,
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
			return res, err
		}
		if runCtx.Err() != nil {
			res.ExitCode = -1
			return res, fmt.Errorf("%s timed out after %s: %w", name, timeout, runCtx.Err())
		}
		res.ExitCode = -1
		return res, err
	}
	return res, nil
}

func Docker(ctx context.Context, timeout time.Duration, args ...string) (CmdResult, error) {
	return Run(ctx, timeout, "docker", args...)
}

func buildManagedRunArgs(containerName string, runArgs []string) []string {
	args := make([]string, 0, len(runArgs)+5)
	args = append(args, "run", "--name", containerName, "--label", "managed-by=myhata-ci")
	args = append(args, runArgs...)
	return args
}

// DockerRunManaged executes `docker run` with an explicit name and managed-by label.
// If the context is cancelled or times out, it forcibly removes the container so no orphan remains.
func DockerRunManaged(ctx context.Context, timeout time.Duration, containerName string, runArgs ...string) (CmdResult, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	res, err := Run(runCtx, 0, "docker", buildManagedRunArgs(containerName, runArgs)...)
	if err != nil && (ctx.Err() != nil || runCtx.Err() != nil) {
		RemoveContainer(context.Background(), containerName)
		if res.ExitCode == 0 {
			res.ExitCode = -1
		}
		if runCtx.Err() != nil && !strings.Contains(err.Error(), "timed out") {
			return res, fmt.Errorf("docker run %s timed out after %s: %w", containerName, timeout, runCtx.Err())
		}
	}
	return res, err
}

const staleLockAge = 20 * time.Minute

// AcquireFileLock acquires an exclusive cross-process lockfile using atomic O_CREATE|O_EXCL.
// Stale locks older than staleLockAge are automatically recovered.
func AcquireFileLock(ctx context.Context, lockPath string, timeout time.Duration) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(f, "pid=%d ts=%s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))
			_ = f.Close()
			return func() {
				_ = os.Remove(lockPath)
			}, nil
		}
		if !os.IsExist(err) {
			return nil, err
		}
		if fi, statErr := os.Stat(lockPath); statErr == nil && time.Since(fi.ModTime()) > staleLockAge {
			_ = os.Remove(lockPath)
			continue
		}
		if timeout > 0 && time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for lock %s after %s", lockPath, timeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

// CheckDaemon verifies that Docker Desktop / daemon is reachable before running gates.
func CheckDaemon(ctx context.Context) (string, error) {
	res, err := Docker(ctx, 8*time.Second, "info", "--format", "{{.ServerVersion}}")
	ver := strings.TrimSpace(res.Stdout)
	if err != nil || ver == "" {
		return "", fmt.Errorf("Docker daemon is unreachable (%s). Start Docker Desktop and retry", strings.TrimSpace(res.Combined()))
	}
	return ver, nil
}

func EnsureVolume(ctx context.Context, name string) error {
	_, err := Docker(ctx, 15*time.Second, "volume", "create", name)
	return err
}

func CreateNetwork(ctx context.Context, name string) error {
	_, err := Docker(ctx, 15*time.Second, "network", "create", "--label", "managed-by=myhata-ci", name)
	return err
}

func RemoveNetwork(ctx context.Context, name string) {
	_, _ = Docker(ctx, 15*time.Second, "network", "rm", name)
}

func RemoveContainer(ctx context.Context, name string) {
	_, _ = Docker(ctx, 15*time.Second, "rm", "-f", name)
}

func RemoveImage(ctx context.Context, tag string) {
	_, _ = Docker(ctx, 20*time.Second, "rmi", "-f", tag)
}

func CacheVolumeMounts() []string {
	return []string{
		"-v", "myhata-ci-go-mod:/go/pkg/mod",
		"-v", "myhata-ci-go-build:/root/.cache/go-build",
		"-v", "myhata-ci-golangci:/root/.cache/golangci-lint",
	}
}
