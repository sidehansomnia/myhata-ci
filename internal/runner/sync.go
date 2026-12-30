package runner

import (
	"context"
	"encoding/base64"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
	"github.com/sidehansomnia/myhata-ci/internal/model"
)

func sourceVolumeName(project string) string {
	return "myhata-ci-src-" + project
}

// mirrorSyncPy incrementally mirrors /hostsrc (Windows 9P bind-mount) into /volsrc (native Linux ext4 volume).
// Heavy generated dirs (node_modules, .vite, .audit, reports) are skipped anywhere.
// "dist" and "build" are skipped ONLY at repo root or alongside package.json so Go //go:embed dist dirs stay intact.
// Read-only files (e.g. 0444 git packfiles) are chmodded writable before overwrite/unlink.
// Symlinks are mirrored verbatim without dereferencing host paths outside /hostsrc.
const mirrorSyncPy = `import os, shutil, stat
SRC = "/hostsrc"
DST = "/volsrc"
ALWAYS_SKIP = {"node_modules", ".vite", ".audit", "reports"}
JS_BUILD_DIRS = {"dist", "build"}
copied = 0
removed = 0
unchanged = 0

def make_writable(path):
    try:
        st = os.lstat(path)
        if not stat.S_ISLNK(st.st_mode):
            os.chmod(path, st.st_mode | (stat.S_IWUSR | stat.S_IRUSR | (stat.S_IXUSR if stat.S_ISDIR(st.st_mode) else 0)))
    except OSError:
        pass

def on_rm_error(func, path, exc_info):
    parent = os.path.dirname(path)
    if parent:
        make_writable(parent)
    make_writable(path)
    func(path)

def force_remove(path):
    parent = os.path.dirname(path)
    if parent:
        make_writable(parent)
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path, onerror=on_rm_error)
    elif os.path.lexists(path):
        make_writable(path)
        os.unlink(path)

def should_skip_dir(parent_dir, name):
    if name in ALWAYS_SKIP:
        return True
    if name in JS_BUILD_DIRS:
        if parent_dir == SRC:
            return True
        if os.path.isfile(os.path.join(parent_dir, "package.json")):
            return True
    return False

def mirror(src_dir, dst_dir):
    global copied, removed, unchanged
    os.makedirs(dst_dir, exist_ok=True)
    make_writable(dst_dir)
    src_entries = {}
    with os.scandir(src_dir) as it:
        for e in it:
            if e.is_dir(follow_symlinks=False) and should_skip_dir(src_dir, e.name):
                continue
            src_entries[e.name] = e
    with os.scandir(dst_dir) as it:
        for d in list(it):
            if d.name not in src_entries:
                force_remove(d.path)
                removed += 1
    for name, e in src_entries.items():
        sp = e.path
        dp = os.path.join(dst_dir, name)
        st = e.stat(follow_symlinks=False)
        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(sp)
            if os.path.islink(dp) and os.readlink(dp) == target:
                unchanged += 1
                continue
            if os.path.lexists(dp):
                force_remove(dp)
            os.symlink(target, dp)
            copied += 1
        elif stat.S_ISDIR(st.st_mode):
            if os.path.lexists(dp) and (not os.path.isdir(dp) or os.path.islink(dp)):
                force_remove(dp)
            mirror(sp, dp)
        elif stat.S_ISREG(st.st_mode):
            if os.path.isfile(dp) and not os.path.islink(dp):
                dst_st = os.lstat(dp)
                if dst_st.st_size == st.st_size and int(dst_st.st_mtime) == int(st.st_mtime):
                    unchanged += 1
                    continue
                make_writable(dp)
            elif os.path.lexists(dp):
                force_remove(dp)
            shutil.copy2(sp, dp)
            copied += 1

mirror(SRC, DST)
print(f"copied={copied} unchanged={unchanged} removed={removed}")
`

func volumeIsEmpty(ctx context.Context, runID, volName string) (bool, error) {
	cName := "myhata-ci-sync-chk-" + runID
	res, err := dockerexec.DockerRunManaged(ctx, 20*time.Second, cName,
		"--rm",
		"-v", volName+":/volsrc:ro",
		GoGateImage,
		"bash", "-c", "ls -A /volsrc | head -n 1",
	)
	if err != nil {
		return false, fmt.Errorf("check volume empty: %s", res.Combined())
	}
	return strings.TrimSpace(res.Stdout) == "", nil
}

// coldSeedVolumeTar streams the repo from Windows host tar.exe into the empty ext4 volume (much faster than 9P file-by-file copies).
func coldSeedVolumeTar(ctx context.Context, runID, repoPath, volName string) error {
	seedCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cName := "myhata-ci-sync-tar-" + runID

	tarBin := "tar"
	if runtime.GOOS == "windows" {
		tarBin = "tar.exe"
	}
	tarCmd := exec.CommandContext(seedCtx, tarBin,
		"-C", repoPath,
		"--exclude=node_modules",
		"--exclude=.vite",
		"--exclude=.audit",
		"--exclude=reports",
		"--exclude=frontends/*/dist",
		"--exclude=web/dist",
		"--exclude=./dist",
		"--exclude=./build",
		"-cf", "-", ".",
	)
	dockerCmd := exec.CommandContext(seedCtx, "docker",
		"run", "--rm", "-i",
		"--name", cName,
		"--label", "managed-by=myhata-ci",
		"-v", volName+":/volsrc",
		GoGateImage,
		"tar", "-C", "/volsrc", "-xf", "-",
	)
	pipe, err := tarCmd.StdoutPipe()
	if err != nil {
		return err
	}
	dockerCmd.Stdin = pipe
	if err := tarCmd.Start(); err != nil {
		return err
	}
	if err := dockerCmd.Start(); err != nil {
		_ = pipe.Close()
		_ = tarCmd.Process.Kill()
		_ = tarCmd.Wait()
		return err
	}
	_ = pipe.Close()
	docErr := dockerCmd.Wait()
	tarErr := tarCmd.Wait()
	if seedCtx.Err() != nil {
		dockerexec.RemoveContainer(context.Background(), cName)
	}
	if tarErr != nil {
		return fmt.Errorf("host tar failed: %w", tarErr)
	}
	if docErr != nil {
		return fmt.Errorf("container untar failed: %w", docErr)
	}
	return nil
}

func syncSourceToVolume(ctx context.Context, ciRoot, runID string, p model.ProjectProfile) (volName string, summary string, durMS int64, err error) {
	volName = sourceVolumeName(p.Name)
	lockPath := filepath.Join(ciRoot, ".audit", ".lock-src-"+p.Name)
	release, lockErr := dockerexec.AcquireFileLock(ctx, lockPath, 5*time.Minute)
	if lockErr != nil {
		return "", "", 0, fmt.Errorf("lock source volume %s: %w", volName, lockErr)
	}
	defer release()

	if err = dockerexec.EnsureVolume(ctx, volName); err != nil {
		return "", "", 0, fmt.Errorf("ensure source volume %s: %w", volName, err)
	}
	start := time.Now()
	empty, emptyErr := volumeIsEmpty(ctx, runID, volName)
	if emptyErr == nil && empty {
		if seedErr := coldSeedVolumeTar(ctx, runID, p.RepoPath, volName); seedErr == nil {
			return volName, "mode=cold-tar-stream", time.Since(start).Milliseconds(), nil
		}
		// Fall through to Python mirror if host tar.exe unavailable or incomplete.
	}
	hostMount := dockerexec.DockerMountPath(p.RepoPath)
	b64 := base64.StdEncoding.EncodeToString([]byte(mirrorSyncPy))
	cName := "myhata-ci-sync-mir-" + runID
	res, runErr := dockerexec.DockerRunManaged(ctx, 5*time.Minute, cName,
		"--rm",
		"-v", hostMount+":/hostsrc:ro",
		"-v", volName+":/volsrc",
		GoGateImage,
		"bash", "-c", "echo "+b64+" | base64 -d | python3",
	)
	durMS = time.Since(start).Milliseconds()
	if runErr != nil {
		return "", "", durMS, fmt.Errorf("sync source to %s failed: %s", volName, res.Combined())
	}
	return volName, "mode=incremental " + res.Combined(), durMS, nil
}
