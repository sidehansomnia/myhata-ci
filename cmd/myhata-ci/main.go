package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/sidehansomnia/myhata-ci/internal/dockerexec"
	"github.com/sidehansomnia/myhata-ci/internal/initgen"
	"github.com/sidehansomnia/myhata-ci/internal/model"
	"github.com/sidehansomnia/myhata-ci/internal/runner"
)

// Version is injected at release build time via -ldflags "-X main.Version=...".
var Version = "dev"

var (
	runValueFlags = map[string]bool{
		"-layers": true, "--layers": true,
		"-image": true, "--image": true,
	}
	initValueFlags = map[string]bool{
		"-name": true, "--name": true,
		"-out": true, "--out": true,
	}
)

func formatVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		v = "dev"
	}
	return "myhata-ci " + v
}

func resolveGoGatePullImage() string {
	if env := strings.TrimSpace(os.Getenv("MYHATA_CI_GO_GATE_IMAGE")); env != "" {
		return env
	}
	return runner.PrebuiltGoGateImage
}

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

func cmdInitImages(ctx context.Context, ciRoot string, buildLocal bool) int {
	dfDir := filepath.Join(ciRoot, "images")
	dfPath := filepath.Join(dfDir, "Dockerfile.go-gate")
	_, dfErr := os.Stat(dfPath)
	hasLocalDF := dfErr == nil

	if buildLocal {
		if !hasLocalDF {
			fmt.Fprintf(os.Stderr, "error: --build-local requires %s\n", dfPath)
			return 1
		}
		fmt.Printf("Building %s from %s...\n", runner.GoGateImage, dfPath)
		res, err := dockerexec.Docker(ctx, 15*time.Minute, "build", "-f", dfPath, "-t", runner.GoGateImage, dfDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "build %s failed:\n%s\n", runner.GoGateImage, res.Combined())
			return 1
		}
		fmt.Printf("Built %s (%dms)\n", runner.GoGateImage, res.DurationMS)
	} else {
		pullImg := resolveGoGatePullImage()
		fmt.Printf("Pulling pre-built %s...\n", pullImg)
		pRes, pErr := dockerexec.Docker(ctx, 10*time.Minute, "pull", pullImg)
		if pErr == nil {
			tRes, tErr := dockerexec.Docker(ctx, 30*time.Second, "tag", pullImg, runner.GoGateImage)
			if tErr != nil {
				fmt.Fprintf(os.Stderr, "tag %s -> %s failed:\n%s\n", pullImg, runner.GoGateImage, tRes.Combined())
				return 1
			}
			fmt.Printf("Pulled and tagged %s (%dms)\n", runner.GoGateImage, pRes.DurationMS)
		} else if hasLocalDF {
			fmt.Printf("Pre-built pull failed (%s); falling back to local build from %s...\n", strings.TrimSpace(pRes.Stderr), dfPath)
			res, err := dockerexec.Docker(ctx, 15*time.Minute, "build", "-f", dfPath, "-t", runner.GoGateImage, dfDir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "build %s failed:\n%s\n", runner.GoGateImage, res.Combined())
				return 1
			}
			fmt.Printf("Built %s (%dms)\n", runner.GoGateImage, res.DurationMS)
		} else {
			fmt.Fprintf(os.Stderr, "pull %s failed and no local %s found:\n%s\n", pullImg, dfPath, pRes.Combined())
			return 1
		}
	}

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
			for _, cc := range p.CustomChecks {
				extras = append(extras, strings.TrimSpace(cc.Image))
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

func normalizeArgsWithValueFlags(args []string, valueFlags map[string]bool) []string {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i:]...)
			break
		}
		if valueFlags[arg] {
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

func normalizeRunArgs(args []string) []string {
	return normalizeArgsWithValueFlags(args, runValueFlags)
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
		fmt.Fprintln(os.Stderr, "usage: myhata-ci <init|init-images|list|run|ship|run-all|version> [options]")
		os.Exit(2)
	}
	ciRoot := detectCIRoot()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	switch os.Args[1] {
	case "version", "--version", "-version":
		fmt.Println(formatVersion(Version))
	case "init":
		fs := flag.NewFlagSet("init", flag.ExitOnError)
		name := fs.String("name", "", "override generated profile name slug")
		outPath := fs.String("out", "", "output JSON path (default <ci-root>/profiles/<name>.json)")
		force := fs.Bool("force", false, "overwrite existing profile file")
		printOnly := fs.Bool("print", false, "print generated JSON to stdout without writing a file")
		_ = fs.Parse(normalizeArgsWithValueFlags(os.Args[2:], initValueFlags))
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci init <repo-path> [--name <slug>] [--out <path>] [--force] [--print]")
			os.Exit(2)
		}
		res, err := initgen.Generate(initgen.Options{
			RepoPath: fs.Arg(0),
			Name:     *name,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "init error: %v\n", err)
			os.Exit(1)
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res.Profile); err != nil {
			fmt.Fprintf(os.Stderr, "init marshal error: %v\n", err)
			os.Exit(1)
		}
		encoded := buf.Bytes()
		if *printOnly {
			fmt.Print(string(encoded))
			return
		}
		target := strings.TrimSpace(*outPath)
		if target == "" {
			target = filepath.Join(ciRoot, "profiles", res.Profile.Name+".json")
		}
		if _, statErr := os.Stat(target); statErr == nil && !*force {
			fmt.Fprintf(os.Stderr, "error: profile %s already exists (use --force to overwrite or --print to preview)\n", target)
			os.Exit(1)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "init mkdir error: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(target, encoded, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "init write error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Generated profile: %s\n", target)
		if len(res.Detected) > 0 {
			fmt.Printf("Detected: %s\n", strings.Join(res.Detected, ", "))
		}
		for _, w := range res.Warnings {
			fmt.Printf("Warning: %s\n", w)
		}
		fmt.Printf("Next: myhata-ci run %s\n", res.Profile.Name)
	case "init-images":
		fs := flag.NewFlagSet("init-images", flag.ExitOnError)
		buildLocal := fs.Bool("build-local", false, "build gate image locally from images/Dockerfile.go-gate instead of pulling pre-built GHCR image")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() != 0 {
			fmt.Fprintln(os.Stderr, "usage: myhata-ci init-images [--build-local]")
			os.Exit(2)
		}
		if _, err := dockerexec.CheckDaemon(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(cmdInitImages(ctx, ciRoot, *buildLocal))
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
