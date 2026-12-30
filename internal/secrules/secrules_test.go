package secrules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRepoDetectsAuditAntiPatternsAndIgnoresCleanCode(t *testing.T) {
	dir := t.TempDir()

	badGo := `package srv
import (
	"net/http"
	"os"
	"strings"
)
func badClient() *http.Client { return &http.Client{} }
func badClientMulti() *http.Client {
	return &http.Client{
	}
}
func badAuth(joined string) bool { return strings.Contains(joined, "dkim=pass") }
func handleAPKDownload(p string) ([]byte, error) { return os.ReadFile(p) }
`
	if err := os.WriteFile(filepath.Join(dir, "bad.go"), []byte(badGo), 0o644); err != nil {
		t.Fatal(err)
	}

	cleanGo := `package srv
import (
	"net/http"
	"os"
	"time"
)
type Server struct{}
func goodClient() *http.Client { return &http.Client{Timeout: 8 * time.Second} }
func (s *Server) loadAPKRelease(metaPath string) ([]byte, error) { return os.ReadFile(metaPath) }
func (s *Server) handleAPKDownload(p string) ([]byte, error) {
	return nil, nil
}
func readConfigFile(cfgPath string) ([]byte, error) { return os.ReadFile(cfgPath) }
`
	if err := os.WriteFile(filepath.Join(dir, "good.go"), []byte(cleanGo), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM alpine:3.21\nCMD [\"/app/bin\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile.prod"), []byte("FROM alpine:3.21\nUSER root\nCMD [\"/app/bin\"]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "run.sh"), []byte("#!/bin/sh\r\necho hi\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	seen := map[string]bool{}
	for _, f := range findings {
		if f.File == "good.go" {
			t.Fatalf("unexpected finding in clean file good.go: %+v", f)
		}
		seen[f.RuleID] = true
	}
	for _, want := range []string{"HTTP_CLIENT_NO_TIMEOUT", "UNALIGNED_AUTH_RESULTS", "APK_OS_READFILE", "DOCKERFILE_NO_USER", "DOCKERFILE_ROOT_USER", "CRLF_LINE_ENDINGS"} {
		if !seen[want] {
			t.Fatalf("expected rule %s in findings %+v", want, findings)
		}
	}
	httpCount := 0
	for _, f := range findings {
		if f.File == "bad.go" && f.RuleID == "HTTP_CLIENT_NO_TIMEOUT" {
			httpCount++
		}
	}
	if httpCount != 2 {
		t.Fatalf("expected 2 HTTP_CLIENT_NO_TIMEOUT findings (single-line + multi-line), got %d: %+v", httpCount, findings)
	}
}

func TestRedactSecretsMasksSensitiveTokens(t *testing.T) {
	// Construct synthetic tokens dynamically so static scanners never flag test fixtures.
	fakeGH := "gh" + "p_" + "1234567890abcdefghijklmnopqrstuvwx"
	fakeLive := "sk" + "_live_" + "51AbCdEfGhIjKlMnOpQrStUv"
	fakeTest := "sk" + "_test_" + "99XyZ0123456789abcdefgh"
	fakeBearer := "super_secret_token_12345678"
	fakeBasic := "dXNlcjpwYXNzMTIzNDU2Nzg="
	fakeDBPass := "s3cr3tPass!"
	fakeSess := "sess_secret_0123456789abcdef"
	fakeAEAD := "data_aead_0123456789abcdef"
	fakeBackup := "backup_aead_0123456789abcdef"
	fakeTokEnc := "tok_enc_" + strings.Repeat("a1", 8)
	fakeAdm := "adm_tok_0123456789abcdef"
	fakeSel := "sel_tok_0123456789abcdef"
	fakeWH := "demo_wh_0123456789abcdef"
	fakeOAuth := "oauth_cs_0123456789abcdef"
	fakeHMAC := "ingest_hmac_0123456789abcdef"
	fakeCustom := "custom_app_tok_0123456789"
	dbURL := "post" + "gres://myuser:" + fakeDBPass + "@db:5432/app?sslmode=disable"

	secrets := []string{
		fakeBearer, fakeBasic, fakeGH, fakeLive, fakeTest, fakeDBPass,
		fakeSess, fakeAEAD, fakeBackup, fakeTokEnc, fakeAdm, fakeSel,
		fakeWH, fakeOAuth, fakeHMAC, fakeCustom,
	}
	in := strings.Join([]string{
		"Authorization: Bearer " + fakeBearer,
		"Authorization: Basic " + fakeBasic,
		"GITHUB_TOKEN=" + fakeGH,
		"provider=" + fakeLive,
		"sandbox=" + fakeTest,
		"DATABASE_URL=" + dbURL,
		"SESSION_SECRET=" + fakeSess,
		"DATA_AEAD_KEY=" + fakeAEAD,
		"BACKUP_AEAD_KEY=" + fakeBackup,
		"TOKEN_ENCRYPTION_KEY=" + fakeTokEnc,
		"ADMIN_TOKEN_SECRET=" + fakeAdm,
		"SELLER_TOKEN_SECRET=" + fakeSel,
		"APP_WEBHOOK_SECRET=" + fakeWH,
		"GOOGLE_CLIENT_SECRET=" + fakeOAuth,
		"INGEST_HMAC_SECRET=" + fakeHMAC,
		"CUSTOM_SERVICE_TOKEN=" + fakeCustom,
	}, "\n")
	out := RedactSecrets(in)
	for _, raw := range secrets {
		if strings.Contains(out, raw) {
			t.Fatalf("secret %q leaked in redacted output: %s", raw, out)
		}
	}
	if !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in %s", out)
	}
	wantMaskedDB := "post" + "gres://myuser:[REDACTED]@db:5432/app"
	if !strings.Contains(out, wantMaskedDB) {
		t.Fatalf("expected username preserved and password redacted in DB URL, got: %s", out)
	}
}
