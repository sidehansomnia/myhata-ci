package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
	"github.com/sidehansomnia/myhata-ci/internal/model"
	"github.com/sidehansomnia/myhata-ci/internal/runner"
)

func detectCIRoot() string {
	if env := strings.TrimSpace(os.Getenv("MYHATA_CI_ROOT")); env != "" {
		return env
	}
	if exe, err := os.Executable(); err == nil {
		parent := filepath.Dir(filepath.Dir(exe))
		if _, err := os.Stat(filepath.Join(parent, "profiles")); err == nil {
			return parent
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

func resolveProfilePath(ciRoot, target string) string {
	if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
		return target
	}
	if !strings.HasSuffix(target, ".json") {
		cand := filepath.Join(ciRoot, "profiles", target+".json")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return filepath.Join(ciRoot, "profiles", target)
}

func cmdInitImages(ctx context.Context, ciRoot string) int {
	dfDir := filepath.Join(ciRoot, "images")
	dfPath := filepath.Join(dfDir, "Dockerfile.go-gate")
	fmt.Printf("Building %s from %s...\n", runner.GoGateImage, dfPath)
	res, err := dockerexec.Docker(ctx, 15*time.Minute, "build", "-f", dfPath, "-t", runner.GoGateImage, dfDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build %s failed:\n%s\n", runner.GoGateImage, res.Combined())
		return 1
	}
	fmt.Printf("Built %s (%dms)\n", runner.GoGateImage, res.DurationMS)

	imgs := []string{runner.PostgresImage, runner.NodeImage, runner.TrivyImage, runner.JavaImage}
	seen := make(map[string]bool, len(imgs))
	for _, img := range imgs {
		seen[img] = true
	}
	if entries, err := os.ReadDir(filepath.Join(ciRoot, "profiles")); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			p, pErr := model.LoadProfile(filepath.Join(ciRoot, "profiles", e.Name()))
			if pErr != nil {
				continue
			}
			extras := []string{strings.TrimSpace(p.PostgresImage), strings.TrimSpace(p.NodeImage)}
			if p.BrowserE2E != nil {
				extras = append(extras, strings.TrimSpace(p.BrowserE2E.Image))
			}
			for _, extra := range extras {
				if extra != "" && !seen[extra] {
					seen[extra] = true
					imgs = append(imgs, extra)
				}
			}
		}
	}
	for _, img := range imgs {
		fmt.Printf("Ensuring image %s...\n", img)
		if _, err := dockerexec.Docker(ctx, 20*time.Second, "image", "inspect", img); err == nil {
			fmt.Printf("  cached: %s\n", img)
			continue
		}
		pRes, pErr := dockerexec.Docker(ctx, 10*time.Minute, "pull", img)
		if pErr != nil {
			fmt.Fprintf(os.Stderr, "pull %s failed:\n%s\n", img, pRes.Combined())
			return 1
		}
		fmt.Printf("  pulled: %s (%dms)\n", img, pRes.DurationMS)
	}
	return 0
}

func cmdList(ciRoot string) int {
	entries, err := os.ReadDir(filepath.Join(ciRoot, "profiles"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "list profiles error: %v\n", err)
		return 1
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			name := strings.TrimSuffix(e.Name(), ".json")
			p, err := model.LoadProfile(filepath.Join(ciRoot, "profiles", e.Name()))
			if err != nil {
				fmt.Printf("  %-18s (invalid: %v)\n", name, err)
				continue
			}
			fmt.Printf("  %-18s %s (mode=%s port=%d)\n", p.Name, p.RepoPath, p.DockerBuildMode, p.RuntimePort)
		}
	}
	return 0
}

func resolveShipPublishGitHub(flagVal, flagSet, dryRun bool) bool {
	if flagSet {
		return flagVal
	}
	return !dryRun
}

func normalizeRunArgs(args []string) []string {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i:]...)
			break
		}
		if arg == "-layers" || arg == "--layers" || arg == "-image" || arg == "--image" {
			flagArgs = append(flagArgs, arg)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagArgs = append(flagArgs, arg)
			continue
		}
		posArgs = append(posArgs, arg)
	}
	return append(flagArgs, posArgs...)
}

func shouldFailOnWarn(strictWarnFlag, allowWarnFlag, deploy bool) bool {
	if deploy {
		return true
	}
	return strictWarnFlag && !allowWarnFlag
}

func validateRunOptions(reuseImage string, deploy, dryRun, allowWarn bool, layers map[model.LayerID]bool) error {
	if dryRun && !deploy {
		return fmt.Errorf("--dry-run requires --deploy (or use 'myhata-ci ship --dry-run <profile>')")
	}
	img := strings.TrimSpace(reuseImage)
	if deploy {
		if allowWarn {
			return fmt.Errorf("--allow-warn cannot be combined with --deploy (zero-warning deploy policy)")
		}
		if img != "" {
			return fmt.Errorf("--deploy cannot be combined with reused --image; build a fresh image via full L1-L6 run")
		}
		for _, req := range []model.LayerID{
			model.LayerL1Hygiene,
			model.LayerL2SAST,
			model.LayerL3TestRace,
			model.LayerL4Fuzz,
			model.LayerL5SupplyChain,
			model.LayerL6E2ESmoke,
		} {
			if !layers[req] {
				return fmt.Errorf("--deploy requires full L1-L6 gate run; missing layer %s", req)
			}
		}
	}
	if img != "" && layers[model.LayerL5SupplyChain] {
		return fmt.Errorf("--image cannot be combined with L5_SUPPLY_CHAIN; pass --layers L6 --image <tag>")
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: myhata-ci <init-images|list|run|ship|run-all> [options]")
		os.Exit(2)
	}
	ciRoot := detectCIRoot()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	switch os.Args[1] {
	case "init-images":
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci init-images")
			os.Exit(2)
		}
		if _, err := dockerexec.CheckDaemon(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(cmdInitImages(ctx, ciRoot))
	case "list":
		if len(os.Args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci list")
			os.Exit(2)
		}
		os.Exit(cmdList(ciRoot))
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		layersRaw := fs.String("layers", "", "comma-separated subset (e.g. L1,L2,L3,L4,L5,L6)")
		failFast := fs.Bool("fail-fast", false, "stop on first FAIL gate")
		publishGH := fs.Bool("publish-github", false, "publish commit status to GitHub (0 Actions minutes)")
		strictWarn := fs.Bool("strict-warn", true, "treat WARN overall status as failure (default true; use --allow-warn for local non-deploy debugging)")
		allowWarn := fs.Bool("allow-warn", false, "allow WARN overall status to exit 0 (local non-deploy runs only)")
		keepImage := fs.Bool("keep-image", false, "keep the built target image after the run for standalone L6 debugging")
		fullHistory := fs.Bool("full-history", false, "ignore gitleaks watermark and scan full git history")
		reuseImage := fs.String("image", "", "reuse an existing Docker image tag for standalone L6 smoke")
		deploy := fs.Bool("deploy", false, "deploy built image via SSH zero-build (--no-build) if L1-L7 PASS cleanly")
		dryRun := fs.Bool("dry-run", false, "validate deploy preconditions and render remote script without SSH/SCP")
		_ = fs.Parse(normalizeRunArgs(os.Args[2:]))
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci run <profile> [--layers ...] [--fail-fast] [--publish-github] [--allow-warn] [--keep-image] [--full-history] [--image <tag>] [--deploy] [--dry-run]")
			os.Exit(2)
		}
		layers, err := runner.ParseLayerFilter(*layersRaw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
		effectiveAllowWarn := *allowWarn || !*strictWarn
		if err := validateRunOptions(*reuseImage, *deploy, *dryRun, effectiveAllowWarn, layers); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(2)
		}
		failOnWarn := shouldFailOnWarn(*strictWarn, *allowWarn, *deploy)
		p, err := model.LoadProfile(resolveProfilePath(ciRoot, fs.Arg(0)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if *deploy && p.Deploy == nil {
			fmt.Fprintf(os.Stderr, "error: profile %q has no deploy configuration\n", p.Name)
			os.Exit(1)
		}
		rep, paths, err := runner.RunProfile(ctx, p, runner.Options{
			CIRoot:        ciRoot,
			Layers:        layers,
			FailFast:      *failFast,
			PublishGitHub: *publishGH,
			StrictWarn:    failOnWarn,
			KeepImage:     *keepImage,
			FullHistory:   *fullHistory,
			ReuseImage:    strings.TrimSpace(*reuseImage),
			Deploy:        *deploy,
			DryRun:        *dryRun,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "run error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n=== %s OVERALL: %s (%dms) ===\nReport: %s\n", rep.Project, rep.Overall, rep.DurationMS, paths.MarkdownPath)
		if rep.Overall == model.StatusFail || (failOnWarn && rep.Overall == model.StatusWarn) {
			os.Exit(1)
		}
	case "ship":
		fs := flag.NewFlagSet("ship", flag.ExitOnError)
		failFast := fs.Bool("fail-fast", false, "stop on first FAIL gate")
		publishGH := fs.Bool("publish-github", false, "publish commit status to GitHub (defaults to true unless --dry-run)")
		_ = fs.Bool("strict-warn", true, "zero-warning deploy policy (always enforced for ship)")
		keepImage := fs.Bool("keep-image", false, "keep the built target image after shipping")
		fullHistory := fs.Bool("full-history", false, "ignore gitleaks watermark and scan full git history")
		dryRun := fs.Bool("dry-run", false, "validate deploy preconditions and render remote script without SSH/SCP")
		_ = fs.Parse(normalizeRunArgs(os.Args[2:]))
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci ship <profile> [--publish-github=true|false] [--dry-run] [--keep-image] [--full-history] [--fail-fast]")
			os.Exit(2)
		}
		publishSet := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "publish-github" {
				publishSet = true
			}
		})
		effectivePublish := resolveShipPublishGitHub(*publishGH, publishSet, *dryRun)
		layers, _ := runner.ParseLayerFilter("")
		p, err := model.LoadProfile(resolveProfilePath(ciRoot, fs.Arg(0)))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		if p.Deploy == nil {
			fmt.Fprintf(os.Stderr, "error: profile %q has no deploy configuration\n", p.Name)
			os.Exit(1)
		}
		rep, paths, err := runner.RunProfile(ctx, p, runner.Options{
			CIRoot:        ciRoot,
			Layers:        layers,
			FailFast:      *failFast,
			PublishGitHub: effectivePublish,
			StrictWarn:    true,
			KeepImage:     *keepImage,
			FullHistory:   *fullHistory,
			Deploy:        true,
			DryRun:        *dryRun,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "ship error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\n=== %s OVERALL: %s (%dms) ===\nReport: %s\n", rep.Project, rep.Overall, rep.DurationMS, paths.MarkdownPath)
		if rep.Overall == model.StatusFail || rep.Overall == model.StatusWarn {
			os.Exit(1)
		}
	case "run-all":
		fs := flag.NewFlagSet("run-all", flag.ExitOnError)
		publishGH := fs.Bool("publish-github", false, "publish commit status to GitHub")
		strictWarn := fs.Bool("strict-warn", true, "treat WARN overall status as failure (default true; use --allow-warn to opt out)")
		allowWarn := fs.Bool("allow-warn", false, "allow WARN overall status to exit 0")
		fullHistory := fs.Bool("full-history", false, "ignore gitleaks watermark and scan full git history")
		_ = fs.Parse(normalizeRunArgs(os.Args[2:]))
		if fs.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci run-all [--publish-github] [--allow-warn] [--full-history]")
			os.Exit(2)
		}
		failOnWarn := shouldFailOnWarn(*strictWarn, *allowWarn, false)
		if _, err := dockerexec.CheckDaemon(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		entries, err := os.ReadDir(filepath.Join(ciRoot, "profiles"))
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		layers, _ := runner.ParseLayerFilter("")
		anyFail := false
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			p, err := model.LoadProfile(filepath.Join(ciRoot, "profiles", e.Name()))
			if err != nil {
				fmt.Fprintf(os.Stderr, "skip invalid %s: %v\n", e.Name(), err)
				anyFail = true
				continue
			}
			rep, paths, err := runner.RunProfile(ctx, p, runner.Options{
				CIRoot:        ciRoot,
				Layers:        layers,
				PublishGitHub: *publishGH,
				StrictWarn:    failOnWarn,
				FullHistory:   *fullHistory,
			})
			if err != nil {
				fmt.Fprintf(os.Stderr, "%s run error: %v\n", p.Name, err)
				anyFail = true
				continue
			}
			fmt.Printf("=== %s OVERALL: %s (%dms) | %s ===\n\n", rep.Project, rep.Overall, rep.DurationMS, paths.MarkdownPath)
			if rep.Overall == model.StatusFail || (failOnWarn && rep.Overall == model.StatusWarn) {
				anyFail = true
			}
		}
		if anyFail {
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", os.Args[1])
		os.Exit(2)
	}
}
