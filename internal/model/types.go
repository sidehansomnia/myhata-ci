package model

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

type LayerID string

const (
	LayerL1Hygiene     LayerID = "L1_HYGIENE"
	LayerL2SAST        LayerID = "L2_SAST"
	LayerL3TestRace    LayerID = "L3_TEST_RACE"
	LayerL4Fuzz        LayerID = "L4_FUZZ"
	LayerL5SupplyChain LayerID = "L5_SUPPLY_CHAIN"
	LayerL6E2ESmoke    LayerID = "L6_E2E_SMOKE"
	LayerL7Report      LayerID = "L7_REPORT_STATUS"
	LayerL8Deploy      LayerID = "L8_DEPLOY"
)

func AllLayers() []LayerID {
	return []LayerID{
		LayerL1Hygiene,
		LayerL2SAST,
		LayerL3TestRace,
		LayerL4Fuzz,
		LayerL5SupplyChain,
		LayerL6E2ESmoke,
		LayerL7Report,
	}
}

type GateStatus string

const (
	StatusPass    GateStatus = "PASS"
	StatusFail    GateStatus = "FAIL"
	StatusWarn    GateStatus = "WARN"
	StatusSkipped GateStatus = "SKIPPED"
)

type SmokeProbe struct {
	Name            string            `json:"name"`
	Method          string            `json:"method"`
	Path            string            `json:"path"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	RepeatBodyChar  string            `json:"repeat_body_char,omitempty"`
	RepeatBodyBytes int               `json:"repeat_body_bytes,omitempty"`
	JSONWrapKey     string            `json:"json_wrap_key,omitempty"`
	JSONBaseFields  map[string]any    `json:"json_base_fields,omitempty"`
	ExpectStatus    []int             `json:"expect_status"`
	ExpectContains  []string          `json:"expect_contains,omitempty"`
	ForbidContains  []string          `json:"forbid_contains,omitempty"`
	ExpectHeaders   map[string]string `json:"expect_headers,omitempty"`
}

type WebSuite struct {
	Name         string `json:"name"`
	Dir          string `json:"dir"`
	Kind         string `json:"kind"` // "vite" | "node_test"
	TypecheckCmd string `json:"typecheck_cmd,omitempty"`
	TestCmd      string `json:"test_cmd,omitempty"`
	BuildCmd     string `json:"build_cmd,omitempty"`
	AuditLevel   string `json:"audit_level,omitempty"` // "" | "low" | "moderate" | "high" | "critical"
	AuditOmitDev bool   `json:"audit_omit_dev,omitempty"`
}

type PythonSuite struct {
	Name    string            `json:"name"`
	Dir     string            `json:"dir"`
	TestCmd string            `json:"test_cmd,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
}

type CustomCheck struct {
	Name           string            `json:"name"`
	Layer          string            `json:"layer,omitempty"` // "L1" | "L2" | "L3" (default "L3")
	Dir            string            `json:"dir,omitempty"`
	Image          string            `json:"image"`
	Cmd            string            `json:"cmd"`
	Env            map[string]string `json:"env,omitempty"`
	TimeoutMinutes int               `json:"timeout_minutes,omitempty"`
	CacheVolume    string            `json:"cache_volume,omitempty"`
	Writable       bool              `json:"writable,omitempty"`
}

type BrowserE2EConfig struct {
	Dir            string            `json:"dir"`
	Image          string            `json:"image,omitempty"`
	TestCmd        string            `json:"test_cmd,omitempty"`
	AuditLevel     string            `json:"audit_level,omitempty"` // "" | "low" | "moderate" | "high" | "critical"
	AuditOmitDev   bool              `json:"audit_omit_dev,omitempty"`
	TimeoutMinutes int               `json:"timeout_minutes,omitempty"`
	AppEnv         map[string]string `json:"app_env,omitempty"`
	UnsetEnv       []string          `json:"unset_env,omitempty"`
}

type DeployConfig struct {
	SSHHost          string `json:"ssh_host"`
	RemoteDir        string `json:"remote_dir"`
	ComposeFile      string `json:"compose_file,omitempty"`
	Service          string `json:"service"`
	ContainerName    string `json:"container_name"`
	ImageName        string `json:"image_name"`
	RollbackTag      string `json:"rollback_tag,omitempty"`
	BackupScript     string `json:"backup_script,omitempty"`
	HealthURL        string `json:"health_url"`
	PostCheckScript  string `json:"post_check_script,omitempty"`
	RequireBranch    string `json:"require_branch,omitempty"`
	SyncGit          bool   `json:"sync_git,omitempty"`
	HealthTimeoutSec int    `json:"health_timeout_sec,omitempty"`
	MinFreeDiskGB    int    `json:"min_free_disk_gb,omitempty"`
}

type ProjectProfile struct {
	Name                      string            `json:"name"`
	RepoPath                  string            `json:"repo_path"`
	GitHubRepo                string            `json:"github_repo,omitempty"`
	Dockerfile                string            `json:"dockerfile"`
	DockerBuildMode           string            `json:"docker_build_mode"` // "multistage" | "prebuild_go_binary"
	DockerBuildTimeoutMinutes int               `json:"docker_build_timeout_minutes,omitempty"`
	GoMainPkg                 string            `json:"go_main_pkg,omitempty"`
	BinaryName                string            `json:"binary_name,omitempty"`
	GoTestFlags               []string          `json:"go_test_flags,omitempty"`
	GoTestTimeoutMinutes      int               `json:"go_test_timeout_minutes,omitempty"`
	WebDir                    string            `json:"web_dir,omitempty"`
	WebAuditLevel             string            `json:"web_audit_level,omitempty"`
	WebAuditOmitDev           *bool             `json:"web_audit_omit_dev,omitempty"`
	WebSuites                 []WebSuite        `json:"web_suites,omitempty"`
	PythonSuites              []PythonSuite     `json:"python_suites,omitempty"`
	CustomChecks              []CustomCheck     `json:"custom_checks,omitempty"`
	NodeImage                 string            `json:"node_image,omitempty"`
	AndroidDir                string            `json:"android_dir,omitempty"`
	AndroidPackage            string            `json:"android_package,omitempty"`
	AndroidTestClasses        []string          `json:"android_test_classes,omitempty"`
	WorkerFile                string            `json:"worker_file,omitempty"`
	NeedsPostgres             bool              `json:"needs_postgres,omitempty"`
	PostgresImage             string            `json:"postgres_image,omitempty"`
	PostgresDBName            string            `json:"postgres_db_name,omitempty"`
	PostgresPassword          string            `json:"postgres_password,omitempty"`
	PostgresTestEnvVars       []string          `json:"postgres_test_env_vars,omitempty"`
	MaxAdvisoryLint           *int              `json:"max_advisory_lint,omitempty"`
	FuzzSeconds               int               `json:"fuzz_seconds,omitempty"`
	RuntimePort               int               `json:"runtime_port"`
	RuntimeEnv                map[string]string `json:"runtime_env,omitempty"`
	RuntimeTmpfs              []string          `json:"runtime_tmpfs,omitempty"`
	RuntimeUser               string            `json:"runtime_user,omitempty"`
	RequireNonRootImage       bool              `json:"require_non_root_image,omitempty"`
	TrivyIgnoreUnfixed        bool              `json:"trivy_ignore_unfixed,omitempty"`
	HealthPath                string            `json:"health_path"`
	SmokeProbes               []SmokeProbe      `json:"smoke_probes,omitempty"`
	BrowserE2E                *BrowserE2EConfig `json:"browser_e2e,omitempty"`
	Deploy                    *DeployConfig     `json:"deploy,omitempty"`
}

type Finding struct {
	RuleID  string `json:"rule_id"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Message string `json:"message"`
}

type GateResult struct {
	Layer      LayerID    `json:"layer"`
	Status     GateStatus `json:"status"`
	Summary    string     `json:"summary"`
	Details    string     `json:"details,omitempty"`
	DurationMS int64      `json:"duration_ms"`
}

type RunReport struct {
	RunID          string       `json:"run_id"`
	Project        string       `json:"project"`
	RepoPath       string       `json:"repo_path"`
	CommitSHA      string       `json:"commit_sha"`
	Branch         string       `json:"branch"`
	StartedAt      time.Time    `json:"started_at"`
	DurationMS     int64        `json:"duration_ms"`
	SyncDurationMS int64        `json:"sync_duration_ms,omitempty"`
	SyncSummary    string       `json:"sync_summary,omitempty"`
	Overall        GateStatus   `json:"overall"`
	Gates          []GateResult `json:"gates"`
}

var (
	validSlugRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,47}$`)
	safeSSHHostRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$`)
	safeAbsPathRe  = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	safeServiceRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	safeImageRefRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	safeBranchRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
	safeHTTPMethod = regexp.MustCompile(`^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$`)
	safeEnvVarRe   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	safeJavaPkgRe  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
)

func isSafeContainerImage(img string) bool {
	if strings.TrimSpace(img) == "" {
		return true
	}
	return !strings.ContainsAny(img, " \t\"'`$;|&()\r\n")
}

func isValidAuditLevel(level string) bool {
	switch level {
	case "", "low", "moderate", "high", "critical":
		return true
	default:
		return false
	}
}

func isSafeRelPath(p string) bool {
	if p == "" {
		return true
	}
	clean := filepath.ToSlash(strings.TrimSpace(p))
	if strings.HasPrefix(clean, "/") || strings.Contains(clean, ":") || strings.Contains(clean, "..") {
		return false
	}
	if strings.ContainsAny(clean, "\"'`$;|&\r\n") {
		return false
	}
	return true
}

func isSafeScriptPath(p string) bool {
	s := strings.TrimSpace(p)
	if s == "" {
		return true
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, " \t\"'`$;|&()\r\n<>") {
		return false
	}
	if strings.HasPrefix(s, "/") {
		return safeAbsPathRe.MatchString(s)
	}
	return isSafeRelPath(s)
}

func (d *DeployConfig) ApplyDefaults() {
	if d == nil {
		return
	}
	if strings.TrimSpace(d.ComposeFile) == "" {
		d.ComposeFile = "docker-compose.yml"
	}
	if strings.TrimSpace(d.RollbackTag) == "" {
		img := strings.TrimSpace(d.ImageName)
		if idx := strings.LastIndex(img, ":"); idx > 0 {
			d.RollbackTag = img[:idx] + ":rollback"
		}
	}
	if strings.TrimSpace(d.RequireBranch) == "" {
		d.RequireBranch = "main"
	}
	if d.HealthTimeoutSec == 0 {
		d.HealthTimeoutSec = 60
	}
	if d.MinFreeDiskGB == 0 {
		d.MinFreeDiskGB = 4
	}
}

func (d *DeployConfig) Validate() error {
	if d == nil {
		return nil
	}
	if !safeSSHHostRe.MatchString(d.SSHHost) {
		return fmt.Errorf("deploy.ssh_host invalid: %q", d.SSHHost)
	}
	if !safeAbsPathRe.MatchString(d.RemoteDir) || strings.Contains(d.RemoteDir, "..") {
		return fmt.Errorf("deploy.remote_dir invalid: %q", d.RemoteDir)
	}
	if strings.TrimSpace(d.ComposeFile) == "" || !isSafeRelPath(d.ComposeFile) || strings.ContainsAny(d.ComposeFile, " \t()") {
		return fmt.Errorf("deploy.compose_file invalid: %q", d.ComposeFile)
	}
	if !safeServiceRe.MatchString(d.Service) {
		return fmt.Errorf("deploy.service invalid: %q", d.Service)
	}
	if !safeServiceRe.MatchString(d.ContainerName) {
		return fmt.Errorf("deploy.container_name invalid: %q", d.ContainerName)
	}
	if !safeImageRefRe.MatchString(d.ImageName) || strings.Contains(d.ImageName, "..") {
		return fmt.Errorf("deploy.image_name invalid (must include :tag): %q", d.ImageName)
	}
	if !safeImageRefRe.MatchString(d.RollbackTag) || strings.Contains(d.RollbackTag, "..") {
		return fmt.Errorf("deploy.rollback_tag invalid (must include :tag): %q", d.RollbackTag)
	}
	if !isSafeScriptPath(d.BackupScript) {
		return fmt.Errorf("deploy.backup_script invalid: %q", d.BackupScript)
	}
	if !isSafeScriptPath(d.PostCheckScript) {
		return fmt.Errorf("deploy.post_check_script invalid: %q", d.PostCheckScript)
	}
	if strings.ContainsAny(d.HealthURL, " \t\"'`$;|&()\r\n<>") {
		return fmt.Errorf("deploy.health_url invalid: %q", d.HealthURL)
	}
	u, err := url.Parse(d.HealthURL)
	if err != nil || u.Scheme != "http" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") || u.Port() == "" || u.RawQuery != "" {
		return fmt.Errorf("deploy.health_url must be http://127.0.0.1:<port>/... or http://localhost:<port>/..., got %q", d.HealthURL)
	}
	if d.HealthTimeoutSec < 10 || d.HealthTimeoutSec > 300 {
		return fmt.Errorf("deploy.health_timeout_sec must be 10..300, got %d", d.HealthTimeoutSec)
	}
	if d.MinFreeDiskGB < 1 || d.MinFreeDiskGB > 100 {
		return fmt.Errorf("deploy.min_free_disk_gb must be 1..100, got %d", d.MinFreeDiskGB)
	}
	if !safeBranchRe.MatchString(d.RequireBranch) || strings.Contains(d.RequireBranch, "..") {
		return fmt.Errorf("deploy.require_branch invalid: %q", d.RequireBranch)
	}
	return nil
}

func (p *ProjectProfile) Validate() error {
	if p == nil {
		return fmt.Errorf("nil profile")
	}
	if !validSlugRe.MatchString(strings.TrimSpace(p.Name)) {
		return fmt.Errorf("invalid profile name %q (use 2-48 lowercase chars: a-z0-9._-)", p.Name)
	}
	if strings.TrimSpace(p.RepoPath) == "" {
		return fmt.Errorf("repo_path required")
	}
	if !isSafeRelPath(p.Dockerfile) || strings.TrimSpace(p.Dockerfile) == "" {
		return fmt.Errorf("invalid dockerfile path %q", p.Dockerfile)
	}
	if !isSafeRelPath(p.WebDir) {
		return fmt.Errorf("invalid web_dir %q", p.WebDir)
	}
	if !isSafeRelPath(p.AndroidDir) {
		return fmt.Errorf("invalid android_dir %q", p.AndroidDir)
	}
	if pkg := strings.TrimSpace(p.AndroidPackage); pkg != "" && !safeJavaPkgRe.MatchString(pkg) {
		return fmt.Errorf("invalid android_package %q", p.AndroidPackage)
	}
	if !isSafeRelPath(p.WorkerFile) {
		return fmt.Errorf("invalid worker_file %q", p.WorkerFile)
	}
	switch p.DockerBuildMode {
	case "multistage":
	case "prebuild_go_binary":
		if strings.TrimSpace(p.GoMainPkg) == "" || strings.TrimSpace(p.BinaryName) == "" {
			return fmt.Errorf("go_main_pkg and binary_name required for prebuild_go_binary")
		}
		if strings.ContainsAny(p.BinaryName, `/\`) || strings.Contains(p.BinaryName, "..") {
			return fmt.Errorf("invalid binary_name %q", p.BinaryName)
		}
	default:
		return fmt.Errorf("unsupported docker_build_mode %q", p.DockerBuildMode)
	}
	if p.RuntimePort < 1 || p.RuntimePort > 65535 {
		return fmt.Errorf("invalid runtime_port %d", p.RuntimePort)
	}
	if p.FuzzSeconds < 0 || p.FuzzSeconds > 120 {
		return fmt.Errorf("fuzz_seconds must be 0..120")
	}
	if p.GoTestTimeoutMinutes < 0 || p.GoTestTimeoutMinutes > 60 {
		return fmt.Errorf("go_test_timeout_minutes must be 0..60")
	}
	if p.DockerBuildTimeoutMinutes < 0 || p.DockerBuildTimeoutMinutes > 60 {
		return fmt.Errorf("docker_build_timeout_minutes must be 0..60")
	}
	if !isSafeContainerImage(p.PostgresImage) {
		return fmt.Errorf("invalid postgres_image %q", p.PostgresImage)
	}
	if !isSafeContainerImage(p.NodeImage) {
		return fmt.Errorf("invalid node_image %q", p.NodeImage)
	}
	if !isValidAuditLevel(p.WebAuditLevel) {
		return fmt.Errorf("web_audit_level unsupported: %q", p.WebAuditLevel)
	}
	if p.MaxAdvisoryLint != nil && *p.MaxAdvisoryLint < 0 {
		return fmt.Errorf("max_advisory_lint must be >= 0, got %d", *p.MaxAdvisoryLint)
	}
	for i, envName := range p.PostgresTestEnvVars {
		if !safeEnvVarRe.MatchString(envName) {
			return fmt.Errorf("postgres_test_env_vars[%d] invalid env var name: %q", i, envName)
		}
	}
	for i, ps := range p.PythonSuites {
		if strings.TrimSpace(ps.Name) == "" {
			return fmt.Errorf("python_suites[%d].name required", i)
		}
		if strings.TrimSpace(ps.Dir) == "" || !isSafeRelPath(ps.Dir) {
			return fmt.Errorf("python_suites[%d].dir invalid: %q", i, ps.Dir)
		}
		if strings.ContainsAny(ps.TestCmd, "\r\n\x00") {
			return fmt.Errorf("python_suites[%d].test_cmd contains forbidden control character", i)
		}
		for k, v := range ps.Env {
			if !safeEnvVarRe.MatchString(k) {
				return fmt.Errorf("python_suites[%d].env key invalid: %q", i, k)
			}
			if strings.ContainsRune(v, '\x00') {
				return fmt.Errorf("python_suites[%d].env[%s] contains NUL byte", i, k)
			}
		}
	}
	for i, cc := range p.CustomChecks {
		if strings.TrimSpace(cc.Name) == "" || strings.ContainsAny(cc.Name, "\r\n\x00") {
			return fmt.Errorf("custom_checks[%d].name invalid: %q", i, cc.Name)
		}
		layer := strings.ToUpper(strings.TrimSpace(cc.Layer))
		if layer != "" && layer != "L1" && layer != "L2" && layer != "L3" {
			return fmt.Errorf("custom_checks[%d].layer unsupported: %q (valid: L1, L2, L3)", i, cc.Layer)
		}
		if !isSafeRelPath(cc.Dir) {
			return fmt.Errorf("custom_checks[%d].dir invalid: %q", i, cc.Dir)
		}
		if strings.TrimSpace(cc.Image) == "" || !isSafeContainerImage(cc.Image) {
			return fmt.Errorf("custom_checks[%d].image invalid: %q", i, cc.Image)
		}
		if strings.TrimSpace(cc.Cmd) == "" || strings.ContainsAny(cc.Cmd, "\r\n\x00") {
			return fmt.Errorf("custom_checks[%d].cmd invalid", i)
		}
		if cc.TimeoutMinutes < 0 || cc.TimeoutMinutes > 30 {
			return fmt.Errorf("custom_checks[%d].timeout_minutes must be 0..30", i)
		}
		if cc.CacheVolume != "" && !validSlugRe.MatchString(cc.CacheVolume) {
			return fmt.Errorf("custom_checks[%d].cache_volume invalid: %q", i, cc.CacheVolume)
		}
		for k, v := range cc.Env {
			if !safeEnvVarRe.MatchString(k) {
				return fmt.Errorf("custom_checks[%d].env key invalid: %q", i, k)
			}
			if strings.ContainsRune(v, '\x00') {
				return fmt.Errorf("custom_checks[%d].env[%s] contains NUL byte", i, k)
			}
		}
	}
	for i, ws := range p.WebSuites {
		if strings.TrimSpace(ws.Name) == "" {
			return fmt.Errorf("web_suites[%d].name required", i)
		}
		if strings.TrimSpace(ws.Dir) == "" || !isSafeRelPath(ws.Dir) {
			return fmt.Errorf("web_suites[%d].dir invalid: %q", i, ws.Dir)
		}
		switch ws.Kind {
		case "vite", "node_test":
		default:
			return fmt.Errorf("web_suites[%d].kind unsupported: %q", i, ws.Kind)
		}
		if !isValidAuditLevel(ws.AuditLevel) {
			return fmt.Errorf("web_suites[%d].audit_level unsupported: %q", i, ws.AuditLevel)
		}
		for _, cmd := range []string{ws.TypecheckCmd, ws.TestCmd, ws.BuildCmd} {
			if strings.ContainsAny(cmd, "\r\n\x00") {
				return fmt.Errorf("web_suites[%d] command contains forbidden control character", i)
			}
		}
	}
	if p.BrowserE2E != nil {
		b := p.BrowserE2E
		if strings.TrimSpace(b.Dir) == "" || !isSafeRelPath(b.Dir) {
			return fmt.Errorf("browser_e2e.dir invalid: %q", b.Dir)
		}
		if !isSafeContainerImage(b.Image) {
			return fmt.Errorf("browser_e2e.image invalid: %q", b.Image)
		}
		if strings.ContainsAny(b.TestCmd, "\r\n\x00") {
			return fmt.Errorf("browser_e2e.test_cmd contains forbidden control character")
		}
		if !isValidAuditLevel(b.AuditLevel) {
			return fmt.Errorf("browser_e2e.audit_level unsupported: %q", b.AuditLevel)
		}
		if b.TimeoutMinutes < 0 || b.TimeoutMinutes > 30 {
			return fmt.Errorf("browser_e2e.timeout_minutes must be 0..30")
		}
		for i, envName := range b.UnsetEnv {
			if !safeEnvVarRe.MatchString(envName) {
				return fmt.Errorf("browser_e2e.unset_env[%d] invalid env var name: %q", i, envName)
			}
		}
	}
	for i, pr := range p.SmokeProbes {
		if strings.TrimSpace(pr.Name) == "" {
			return fmt.Errorf("smoke_probes[%d].name required", i)
		}
		if !strings.HasPrefix(strings.TrimSpace(pr.Path), "/") {
			return fmt.Errorf("smoke_probes[%d].path must start with '/': %q", i, pr.Path)
		}
		if m := strings.ToUpper(strings.TrimSpace(pr.Method)); m != "" && !safeHTTPMethod.MatchString(m) {
			return fmt.Errorf("smoke_probes[%d].method invalid: %q", i, pr.Method)
		}
		if len(pr.ExpectStatus) == 0 {
			return fmt.Errorf("smoke_probes[%d].expect_status required", i)
		}
		for _, code := range pr.ExpectStatus {
			if code < 100 || code > 599 {
				return fmt.Errorf("smoke_probes[%d].expect_status invalid HTTP code: %d", i, code)
			}
		}
		if pr.RepeatBodyBytes < 0 || pr.RepeatBodyBytes > 10*1024*1024 {
			return fmt.Errorf("smoke_probes[%d].repeat_body_bytes out of range (0..10485760): %d", i, pr.RepeatBodyBytes)
		}
	}
	if p.Deploy != nil {
		if err := p.Deploy.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func LoadProfile(path string) (ProjectProfile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ProjectProfile{}, err
	}
	var p ProjectProfile
	if err := json.Unmarshal(b, &p); err != nil {
		return ProjectProfile{}, fmt.Errorf("decode profile %s: %w", path, err)
	}
	if p.FuzzSeconds == 0 {
		p.FuzzSeconds = 10
	}
	if strings.TrimSpace(p.HealthPath) == "" {
		p.HealthPath = "/healthz"
	}
	if p.Deploy != nil {
		p.Deploy.ApplyDefaults()
	}
	if err := p.Validate(); err != nil {
		return ProjectProfile{}, fmt.Errorf("invalid profile %s: %w", path, err)
	}
	return p, nil
}
