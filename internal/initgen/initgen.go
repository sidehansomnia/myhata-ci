package initgen

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/sidehansomnia/myhata-ci/internal/model"
	"github.com/sidehansomnia/myhata-ci/internal/runner"
)

type Options struct {
	RepoPath string
	Name     string
}

type Result struct {
	Profile  model.ProjectProfile
	Detected []string
	Warnings []string
}

var (
	exposeRe          = regexp.MustCompile(`(?i)^\s*EXPOSE\s+(\d{1,5})(?:/(?:tcp|udp))?\b`)
	userRe            = regexp.MustCompile(`(?i)^\s*USER\s+(\S+)`)
	healthcheckPathRe = regexp.MustCompile(`https?://(?:127\.0\.0\.1|localhost)(?::\d+)?(/[A-Za-z0-9._/-]*)`)
	ghHTTPSRe         = regexp.MustCompile(`^https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$`)
	ghSSHRe           = regexp.MustCompile(`^git@github\.com:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$`)
	ghSSHProtoRe      = regexp.MustCompile(`^ssh://git@github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$`)
	slugStripRe       = regexp.MustCompile(`[^a-z0-9._-]+`)
	multiDashRe       = regexp.MustCompile(`-+`)
	nonAlnumStartRe   = regexp.MustCompile(`^[^a-z0-9]+`)
	pgvectorImageRe   = regexp.MustCompile(`(?i)\bpgvector/pgvector:[^\s"'` + "`" + `]+`)
	postgresImageRe   = regexp.MustCompile(`(?i)\bpostgres:[^\s"'` + "`" + `]+`)
)

func slugifyName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = slugStripRe.ReplaceAllString(s, "-")
	s = multiDashRe.ReplaceAllString(s, "-")
	s = nonAlnumStartRe.ReplaceAllString(s, "")
	s = strings.TrimRight(s, "-._")
	if len(s) > 48 {
		s = strings.TrimRight(s[:48], "-._")
	}
	if len(s) < 2 {
		return "app"
	}
	return s
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func detectGitHubRepo(repoPath string) string {
	data, err := os.ReadFile(filepath.Join(repoPath, ".git", "config"))
	if err != nil {
		return ""
	}
	inOrigin := false
	for _, line := range strings.Split(string(data), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			inOrigin = strings.EqualFold(trim, `[remote "origin"]`)
			continue
		}
		if !inOrigin {
			continue
		}
		if strings.HasPrefix(strings.ToLower(trim), "url") {
			parts := strings.SplitN(trim, "=", 2)
			if len(parts) != 2 {
				continue
			}
			u := strings.TrimSpace(parts[1])
			for _, re := range []*regexp.Regexp{ghHTTPSRe, ghSSHRe, ghSSHProtoRe} {
				if m := re.FindStringSubmatch(u); len(m) == 2 {
					return m[1]
				}
			}
		}
	}
	return ""
}

type dockerfileInfo struct {
	relPath    string
	port       int
	user       string
	nonRoot    bool
	healthPath string
}

func detectDockerfile(repoPath string) (dockerfileInfo, bool) {
	candidates := []string{"Dockerfile", "build/Dockerfile", "deploy/Dockerfile"}
	for _, rel := range candidates {
		full := filepath.Join(repoPath, filepath.FromSlash(rel))
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		info := dockerfileInfo{relPath: rel}
		for _, line := range strings.Split(string(data), "\n") {
			trim := strings.TrimSpace(line)
			if trim == "" || strings.HasPrefix(trim, "#") {
				continue
			}
			if m := exposeRe.FindStringSubmatch(trim); len(m) == 2 && info.port == 0 {
				if n, pErr := strconv.Atoi(m[1]); pErr == nil && n >= 1 && n <= 65535 {
					info.port = n
				}
			}
			if m := userRe.FindStringSubmatch(trim); len(m) == 2 {
				u := strings.Trim(m[1], `"'`)
				info.user = u
				low := strings.ToLower(u)
				info.nonRoot = low != "" && low != "root" && low != "0" && !strings.HasPrefix(low, "0:")
			}
			if strings.HasPrefix(strings.ToUpper(trim), "HEALTHCHECK") {
				if m := healthcheckPathRe.FindStringSubmatch(trim); len(m) == 2 && m[1] != "" {
					info.healthPath = m[1]
				}
			}
		}
		return info, true
	}
	return dockerfileInfo{relPath: "Dockerfile"}, false
}

func detectGoHealthPath(repoPath string) string {
	var foundReadyz, foundHealthz, foundHealth bool
	_ = filepath.WalkDir(repoPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "dist", "build", ".audit", "reports":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		data, rErr := os.ReadFile(path)
		if rErr != nil || len(data) > 512*1024 {
			return nil
		}
		s := string(data)
		if strings.Contains(s, `"/readyz"`) {
			foundReadyz = true
		}
		if strings.Contains(s, `"/healthz"`) {
			foundHealthz = true
		}
		if strings.Contains(s, `"/health"`) {
			foundHealth = true
		}
		return nil
	})
	switch {
	case foundReadyz:
		return "/readyz"
	case foundHealthz:
		return "/healthz"
	case foundHealth:
		return "/health"
	default:
		return "/healthz"
	}
}

func detectPostgres(repoPath string, goModText string) (needed bool, image string) {
	lowMod := strings.ToLower(goModText)
	if strings.Contains(lowMod, "jackc/pgx") || strings.Contains(lowMod, "lib/pq") || strings.Contains(lowMod, "gorm.io/driver/postgres") {
		needed = true
	}
	for _, cf := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		data, err := os.ReadFile(filepath.Join(repoPath, cf))
		if err != nil {
			continue
		}
		s := string(data)
		if m := pgvectorImageRe.FindString(s); m != "" {
			return true, m
		}
		if m := postgresImageRe.FindString(s); m != "" {
			return true, m
		}
	}
	return needed, ""
}

type pkgJSON struct {
	Scripts         map[string]string `json:"scripts"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
}

func readPackageJSON(path string) (pkgJSON, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return pkgJSON{}, false
	}
	var p pkgJSON
	if err := json.Unmarshal(data, &p); err != nil {
		return pkgJSON{}, false
	}
	return p, true
}

func hasRealTestScript(p pkgJSON) bool {
	sc := strings.TrimSpace(p.Scripts["test"])
	if sc == "" {
		return false
	}
	return !strings.Contains(sc, "no test specified")
}

func detectBrowserE2E(repoPath string) *model.BrowserE2EConfig {
	e2eDir := filepath.Join(repoPath, "e2e")
	if !dirExists(e2eDir) {
		return nil
	}
	hasCfg := false
	for _, name := range []string{"playwright.config.ts", "playwright.config.js", "playwright.config.mjs"} {
		if fileExists(filepath.Join(e2eDir, name)) {
			hasCfg = true
			break
		}
	}
	if !hasCfg {
		return nil
	}
	pkg, hasPkg := readPackageJSON(filepath.Join(e2eDir, "package.json"))
	if !hasPkg {
		return nil
	}
	cmd := "npx playwright test"
	if _, ok := pkg.Scripts["test:e2e"]; ok {
		cmd = "npm run test:e2e"
	} else if hasRealTestScript(pkg) {
		cmd = "npm test"
	}
	return &model.BrowserE2EConfig{
		Dir:            "e2e",
		Image:          runner.DefaultPlaywrightImage,
		TestCmd:        cmd,
		AuditLevel:     "moderate",
		AuditOmitDev:   false,
		TimeoutMinutes: 5,
	}
}

func detectWebSuites(repoPath string) []model.WebSuite {
	candidateSet := make(map[string]bool)
	for _, direct := range []string{"web", "frontend", "client", "ui", "app"} {
		if fileExists(filepath.Join(repoPath, direct, "package.json")) {
			candidateSet[direct] = true
		}
	}
	for _, parent := range []string{"frontends", "apps", "deploy", "worker", "workers"} {
		if fileExists(filepath.Join(repoPath, parent, "package.json")) {
			candidateSet[parent] = true
		}
		entries, err := os.ReadDir(filepath.Join(repoPath, parent))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || e.Name() == "node_modules" || e.Name() == "e2e" || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			rel := filepath.ToSlash(filepath.Join(parent, e.Name()))
			if fileExists(filepath.Join(repoPath, filepath.FromSlash(rel), "package.json")) {
				candidateSet[rel] = true
			}
		}
	}

	dirs := make([]string, 0, len(candidateSet))
	for d := range candidateSet {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var suites []model.WebSuite
	for _, rel := range dirs {
		pkg, ok := readPackageJSON(filepath.Join(repoPath, filepath.FromSlash(rel), "package.json"))
		if !ok {
			continue
		}
		name := slugifyName(strings.ReplaceAll(rel, "/", "-"))
		_, hasViteDep := pkg.Dependencies["vite"]
		_, hasViteDev := pkg.DevDependencies["vite"]
		buildScript := strings.TrimSpace(pkg.Scripts["build"])
		isVite := hasViteDep || hasViteDev || strings.Contains(buildScript, "vite")
		if isVite {
			ws := model.WebSuite{
				Name:         name,
				Dir:          rel,
				Kind:         "vite",
				BuildCmd:     "npm run build",
				AuditLevel:   "moderate",
				AuditOmitDev: false,
			}
			if _, ok := pkg.Scripts["typecheck"]; ok {
				ws.TypecheckCmd = "npm run typecheck"
			}
			if hasRealTestScript(pkg) {
				ws.TestCmd = "npm test"
			}
			suites = append(suites, ws)
			continue
		}
		if hasRealTestScript(pkg) {
			testCmd := strings.TrimSpace(pkg.Scripts["test"])
			if !strings.HasPrefix(testCmd, "node --test") {
				testCmd = "npm test"
			}
			suites = append(suites, model.WebSuite{
				Name:    name,
				Dir:     rel,
				Kind:    "node_test",
				TestCmd: testCmd,
			})
		}
	}
	return suites
}

func detectPythonSuites(repoPath string) []model.PythonSuite {
	seen := make(map[string]bool)
	_ = filepath.WalkDir(repoPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rErr := filepath.Rel(repoPath, path)
		if rErr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		depth := 0
		if relSlash != "." {
			depth = strings.Count(relSlash, "/") + 1
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "dist", "build", ".venv", "venv", "__pycache__", ".audit", "reports", "e2e":
				return filepath.SkipDir
			}
			if depth > 3 {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), "test_") && strings.HasSuffix(d.Name(), ".py") {
			dirRel := filepath.ToSlash(filepath.Dir(rel))
			if dirRel != "." {
				seen[dirRel] = true
			}
		}
		return nil
	})
	dirs := make([]string, 0, len(seen))
	for d := range seen {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	var suites []model.PythonSuite
	for _, d := range dirs {
		suites = append(suites, model.PythonSuite{
			Name:    slugifyName(strings.ReplaceAll(d, "/", "-")),
			Dir:     d,
			TestCmd: "python3 -m unittest discover -s . -p 'test_*.py' -v",
		})
	}
	return suites
}

func Generate(opts Options) (Result, error) {
	absRepo, err := filepath.Abs(strings.TrimSpace(opts.RepoPath))
	if err != nil {
		return Result{}, fmt.Errorf("resolve repo path: %w", err)
	}
	absRepo = filepath.Clean(absRepo)
	fi, err := os.Stat(absRepo)
	if err != nil || !fi.IsDir() {
		return Result{}, fmt.Errorf("repo path %q is not an accessible directory", opts.RepoPath)
	}

	rawName := strings.TrimSpace(opts.Name)
	if rawName == "" {
		rawName = filepath.Base(absRepo)
	}
	name := slugifyName(rawName)

	var detected []string
	var warnings []string

	df, hasDF := detectDockerfile(absRepo)
	if hasDF {
		detected = append(detected, fmt.Sprintf("Dockerfile (%s)", df.relPath))
	} else {
		warnings = append(warnings, "no Dockerfile found; defaulted dockerfile=\"Dockerfile\" (create one before running L1/L5)")
	}

	port := df.port
	if port == 0 {
		port = 8080
	}

	ghRepo := detectGitHubRepo(absRepo)
	if ghRepo != "" {
		detected = append(detected, "GitHub remote ("+ghRepo+")")
	}

	goModPath := filepath.Join(absRepo, "go.mod")
	hasGo := fileExists(goModPath)
	goModText := ""
	if hasGo {
		b, _ := os.ReadFile(goModPath)
		goModText = string(b)
		detected = append(detected, "Go module (go.mod)")
	}

	healthPath := df.healthPath
	if healthPath == "" {
		if hasGo {
			healthPath = detectGoHealthPath(absRepo)
		} else {
			healthPath = "/healthz"
		}
	}

	p := model.ProjectProfile{
		Name:                name,
		RepoPath:            filepath.ToSlash(absRepo),
		GitHubRepo:          ghRepo,
		Dockerfile:          df.relPath,
		DockerBuildMode:     "multistage",
		FuzzSeconds:         10,
		RuntimePort:         port,
		TrivyIgnoreUnfixed:  false,
		HealthPath:          healthPath,
		RequireNonRootImage: df.nonRoot,
		SmokeProbes: []model.SmokeProbe{
			{
				Name:         "health_ok",
				Method:       "GET",
				Path:         healthPath,
				ExpectStatus: []int{200},
			},
		},
	}
	if df.nonRoot && df.user != "" {
		p.RuntimeUser = df.user
	}

	if needsPG, pgImg := detectPostgres(absRepo, goModText); needsPG {
		p.NeedsPostgres = true
		if pgImg != "" {
			p.PostgresImage = pgImg
			detected = append(detected, "PostgreSQL ("+pgImg+")")
		} else {
			detected = append(detected, "PostgreSQL (default "+runner.PostgresImage+")")
		}
	}

	if webSuites := detectWebSuites(absRepo); len(webSuites) > 0 {
		p.WebSuites = webSuites
		names := make([]string, 0, len(webSuites))
		for _, ws := range webSuites {
			names = append(names, ws.Dir+":"+ws.Kind)
		}
		detected = append(detected, "Web suites ("+strings.Join(names, ", ")+")")
	}

	if b := detectBrowserE2E(absRepo); b != nil {
		p.BrowserE2E = b
		detected = append(detected, "Playwright E2E (e2e/)")
	}

	if pySuites := detectPythonSuites(absRepo); len(pySuites) > 0 {
		p.PythonSuites = pySuites
		dirs := make([]string, 0, len(pySuites))
		for _, ps := range pySuites {
			dirs = append(dirs, ps.Dir)
		}
		detected = append(detected, "Python suites ("+strings.Join(dirs, ", ")+")")
	}

	if fileExists(filepath.Join(absRepo, "Cargo.toml")) {
		detected = append(detected, "Rust crate (Cargo.toml)")
		p.CustomChecks = append(p.CustomChecks,
			model.CustomCheck{
				Name:           "cargo-clippy",
				Layer:          "L2",
				Image:          "rust:1.85-bookworm",
				Cmd:            "cargo clippy --all-targets -- -D warnings",
				Env:            map[string]string{"CARGO_HOME": "/cache/cargo", "CARGO_TERM_COLOR": "never"},
				CacheVolume:    "myhata-ci-cargo",
				Writable:       true,
				TimeoutMinutes: 10,
			},
			model.CustomCheck{
				Name:           "cargo-test",
				Layer:          "L3",
				Image:          "rust:1.85-bookworm",
				Cmd:            "cargo test --locked",
				Env:            map[string]string{"CARGO_HOME": "/cache/cargo", "CARGO_TERM_COLOR": "never"},
				CacheVolume:    "myhata-ci-cargo",
				Writable:       true,
				TimeoutMinutes: 10,
			},
		)
	} else if !hasGo && fileExists(filepath.Join(absRepo, "package.json")) {
		if rootPkg, ok := readPackageJSON(filepath.Join(absRepo, "package.json")); ok && hasRealTestScript(rootPkg) {
			detected = append(detected, "Node.js project (package.json)")
			cmd := "npm ci --no-audit --no-fund && npm test"
			if !fileExists(filepath.Join(absRepo, "package-lock.json")) {
				cmd = "npm install --no-audit --no-fund && npm test"
			}
			p.CustomChecks = append(p.CustomChecks, model.CustomCheck{
				Name:           "node-test",
				Layer:          "L3",
				Image:          runner.NodeImage,
				Cmd:            cmd,
				CacheVolume:    "myhata-ci-npm",
				Writable:       true,
				TimeoutMinutes: 5,
			})
		}
	}

	if err := p.Validate(); err != nil {
		return Result{}, fmt.Errorf("generated profile failed validation: %w", err)
	}
	return Result{
		Profile:  p,
		Detected: detected,
		Warnings: warnings,
	}, nil
}
