package secrules

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/sidehansomnia/myhata-ci/internal/model"
)

var (
	httpClientBareRe = regexp.MustCompile(`&http\.Client\s*\{\s*\}`)
	unalignedAuthRe  = regexp.MustCompile(`strings\.Contains\s*\([^)]*"(?:dkim=pass|spf=pass)"`)
	osReadFileRe     = regexp.MustCompile(`\bos\.ReadFile\s*\(`)
	dockerfileUserRe = regexp.MustCompile(`(?im)^\s*USER\s+(\S+)`)
	goFuncNameRe     = regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?([A-Za-z0-9_]+)`)

	secretRedactPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(gh[pousr]_[A-Za-z0-9]{20,})`),
		regexp.MustCompile(`(?i)\b(github_pat_[A-Za-z0-9_]{20,})`),
		regexp.MustCompile(`\b((?:sk|pk)_(?:live|test)_[A-Za-z0-9_-]{8,})`),
		regexp.MustCompile(`(?i)((?:postgres(?:ql)?|mysql|redis|https?)://[^/\s:@]+:)[^@\s/]+(@)`),
		regexp.MustCompile(`(?i)((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,}`),
		regexp.MustCompile(`(?i)(\b[A-Z0-9_]*(?:API_KEY|WEBHOOK_SECRET|INGEST_TOKEN|PASSWORD|KS_PASS|SECRET|TOKEN|HMAC_KEY|AEAD_KEY|ENCRYPTION_KEY|SIGNING_KEY|PRIVATE_KEY)\s*[=:]\s*)[^\s"',;]{8,}`),
	}
)

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"build":        true,
	"dist":         true,
	".audit":       true,
	"reports":      true,
	"bin":          true,
	".keys":        true,
	"vendor":       true,
}

func RedactSecrets(s string) string {
	out := s
	for i, re := range secretRedactPatterns {
		switch i {
		case 0, 1, 2:
			out = re.ReplaceAllString(out, "[REDACTED]")
		case 3:
			out = re.ReplaceAllString(out, "${1}[REDACTED]${2}")
		default:
			out = re.ReplaceAllString(out, "${1}[REDACTED]")
		}
	}
	return out
}

func ScanDir(root string) ([]model.Finding, error) {
	var findings []model.Finding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		relSlash := filepath.ToSlash(rel)
		lowName := strings.ToLower(name)
		ext := strings.ToLower(filepath.Ext(name))

		data, rErr := os.ReadFile(path)
		if rErr != nil || len(data) > 2*1024*1024 {
			return nil
		}

		// 1. LF line endings check on shell scripts, CI YAML, Dockerfiles, Makefiles
		if ext == ".sh" || ext == ".yml" || ext == ".yaml" || lowName == "dockerfile" || strings.HasPrefix(lowName, "dockerfile.") || lowName == "makefile" {
			if bytes.Contains(data, []byte("\r\n")) {
				findings = append(findings, model.Finding{
					RuleID:  "CRLF_LINE_ENDINGS",
					File:    relSlash,
					Line:    1,
					Message: "file contains CRLF line endings (must be pure LF)",
				})
			}
		}

		// 2. Dockerfile non-root USER check
		if lowName == "dockerfile" || strings.HasPrefix(lowName, "dockerfile.") {
			matches := dockerfileUserRe.FindAllStringSubmatch(string(data), -1)
			if len(matches) == 0 {
				findings = append(findings, model.Finding{
					RuleID:  "DOCKERFILE_NO_USER",
					File:    relSlash,
					Line:    1,
					Message: "Dockerfile has no explicit non-root USER directive",
				})
			} else {
				lastUser := strings.ToLower(strings.TrimSpace(matches[len(matches)-1][1]))
				if lastUser == "root" || lastUser == "0" || lastUser == "0:0" {
					findings = append(findings, model.Finding{
						RuleID:  "DOCKERFILE_ROOT_USER",
						File:    relSlash,
						Line:    1,
						Message: "Dockerfile final stage runs as root",
					})
				}
			}
		}

		// 3. Go domain anti-patterns (skip test files)
		if ext == ".go" && !strings.HasSuffix(lowName, "_test.go") {
			lines := strings.Split(string(data), "\n")
			inDownloadFn := false
			pendingEmptyClientLine := 0
			for i, line := range lines {
				ln := i + 1
				trim := strings.TrimSpace(line)
				if strings.HasPrefix(trim, "//") {
					continue
				}
				if pendingEmptyClientLine > 0 {
					if trim == "}" {
						findings = append(findings, model.Finding{
							RuleID:  "HTTP_CLIENT_NO_TIMEOUT",
							File:    relSlash,
							Line:    pendingEmptyClientLine,
							Message: "http.Client{} instantiated without Timeout",
						})
						pendingEmptyClientLine = 0
					} else if trim != "" {
						pendingEmptyClientLine = 0
					}
				}
				if line == "}" || strings.HasPrefix(line, "} //") {
					inDownloadFn = false
				}
				if strings.HasPrefix(trim, "func ") {
					inDownloadFn = false
					if m := goFuncNameRe.FindStringSubmatch(trim); len(m) == 2 {
						lowFn := strings.ToLower(m[1])
						inDownloadFn = (strings.Contains(lowFn, "handle") || strings.Contains(lowFn, "serve")) &&
							(strings.Contains(lowFn, "download") || strings.Contains(lowFn, "apk"))
					}
				}
				if httpClientBareRe.MatchString(line) {
					findings = append(findings, model.Finding{
						RuleID:  "HTTP_CLIENT_NO_TIMEOUT",
						File:    relSlash,
						Line:    ln,
						Message: "http.Client{} instantiated without Timeout",
					})
				} else if strings.HasSuffix(trim, "&http.Client{") {
					pendingEmptyClientLine = ln
				}
				if unalignedAuthRe.MatchString(line) {
					findings = append(findings, model.Finding{
						RuleID:  "UNALIGNED_AUTH_RESULTS",
						File:    relSlash,
						Line:    ln,
						Message: "substring check for dkim=pass/spf=pass without RFC 8601 domain alignment",
					})
				}
				if inDownloadFn && osReadFileRe.MatchString(line) {
					findings = append(findings, model.Finding{
						RuleID:  "APK_OS_READFILE",
						File:    relSlash,
						Line:    ln,
						Message: "os.ReadFile used inside download/APK handler (risks OOM; stream with http.ServeContent)",
					})
				}
			}
		}

		return nil
	})
	return findings, err
}
