package main

import (
	"flag"
	"reflect"
	"testing"

	"github.com/sidehansomnia/myhata-ci/internal/model"
	"github.com/sidehansomnia/myhata-ci/internal/runner"
)

func TestNormalizeRunArgs(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "trailing flags with layers value",
			in:   []string{"acme-api", "--layers", "L1,L2", "--publish-github"},
			want: []string{"--layers", "L1,L2", "--publish-github", "acme-api"},
		},
		{
			name: "mixed equals and trailing bool flag",
			in:   []string{"--layers=L1", "acme-api", "--fail-fast"},
			want: []string{"--layers=L1", "--fail-fast", "acme-api"},
		},
		{
			name: "bool equals and single-dash layers",
			in:   []string{"acme-api", "--fail-fast=true", "-layers", "L3"},
			want: []string{"--fail-fast=true", "-layers", "L3", "acme-api"},
		},
		{
			name: "double-dash stops reordering",
			in:   []string{"acme-api", "--fail-fast", "--", "--layers", "L1"},
			want: []string{"--fail-fast", "acme-api", "--", "--layers", "L1"},
		},
		{
			name: "strict-warn keep-image and trailing image value",
			in:   []string{"demo-web", "--strict-warn", "--keep-image", "--image", "myhata-ci-target-demo-web:123"},
			want: []string{"--strict-warn", "--keep-image", "--image", "myhata-ci-target-demo-web:123", "demo-web"},
		},
		{
			name: "image equals before profile and single-dash image after",
			in:   []string{"--image=tag-a", "demo-web", "-image", "tag-b", "--strict-warn"},
			want: []string{"--image=tag-a", "-image", "tag-b", "--strict-warn", "demo-web"},
		},
		{
			name: "full-history trailing flag",
			in:   []string{"acme-api", "--layers", "L1", "--full-history"},
			want: []string{"--layers", "L1", "--full-history", "acme-api"},
		},
		{
			name: "deploy and dry-run trailing flags",
			in:   []string{"acme-worker", "--deploy", "--dry-run"},
			want: []string{"--deploy", "--dry-run", "acme-worker"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeRunArgs(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("normalizeRunArgs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestParseNormalizedRunFlags(t *testing.T) {
	cases := []struct {
		name            string
		args            []string
		wantLayers      string
		wantFF          bool
		wantGH          bool
		wantStrictWarn  bool
		wantKeepImage   bool
		wantFullHistory bool
		wantImage       string
		wantArg0        string
	}{
		{
			name:       "profile then layers and publish-github",
			args:       []string{"acme-api", "--layers", "L1,L2", "--publish-github"},
			wantLayers: "L1,L2",
			wantFF:     false,
			wantGH:     true,
			wantArg0:   "acme-api",
		},
		{
			name:       "layers equals then profile then fail-fast",
			args:       []string{"--layers=L1", "acme-api", "--fail-fast"},
			wantLayers: "L1",
			wantFF:     true,
			wantGH:     false,
			wantArg0:   "acme-api",
		},
		{
			name:       "profile then fail-fast equals and layers",
			args:       []string{"acme-api", "--fail-fast=true", "--layers", "L3"},
			wantLayers: "L3",
			wantFF:     true,
			wantGH:     false,
			wantArg0:   "acme-api",
		},
		{
			name:            "strict-warn keep-image full-history and image tag",
			args:            []string{"demo-web", "--layers", "L6", "--strict-warn", "--keep-image", "--full-history", "--image", "myhata-ci-target-demo-web:123"},
			wantLayers:      "L6",
			wantStrictWarn:  true,
			wantKeepImage:   true,
			wantFullHistory: true,
			wantImage:       "myhata-ci-target-demo-web:123",
			wantArg0:        "demo-web",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("run", flag.ContinueOnError)
			layersRaw := fs.String("layers", "", "")
			failFast := fs.Bool("fail-fast", false, "")
			publishGH := fs.Bool("publish-github", false, "")
			strictWarn := fs.Bool("strict-warn", false, "")
			keepImage := fs.Bool("keep-image", false, "")
			fullHistory := fs.Bool("full-history", false, "")
			reuseImage := fs.String("image", "", "")
			if err := fs.Parse(normalizeRunArgs(tc.args)); err != nil {
				t.Fatalf("fs.Parse failed: %v", err)
			}
			if *layersRaw != tc.wantLayers {
				t.Fatalf("layers = %q, want %q", *layersRaw, tc.wantLayers)
			}
			if *failFast != tc.wantFF {
				t.Fatalf("failFast = %v, want %v", *failFast, tc.wantFF)
			}
			if *publishGH != tc.wantGH {
				t.Fatalf("publishGH = %v, want %v", *publishGH, tc.wantGH)
			}
			if *strictWarn != tc.wantStrictWarn {
				t.Fatalf("strictWarn = %v, want %v", *strictWarn, tc.wantStrictWarn)
			}
			if *keepImage != tc.wantKeepImage {
				t.Fatalf("keepImage = %v, want %v", *keepImage, tc.wantKeepImage)
			}
			if *fullHistory != tc.wantFullHistory {
				t.Fatalf("fullHistory = %v, want %v", *fullHistory, tc.wantFullHistory)
			}
			if *reuseImage != tc.wantImage {
				t.Fatalf("image = %q, want %q", *reuseImage, tc.wantImage)
			}
			if fs.NArg() != 1 || fs.Arg(0) != tc.wantArg0 {
				t.Fatalf("args = %v, want [%q]", fs.Args(), tc.wantArg0)
			}
		})
	}
}

func TestResolveShipPublishGitHub(t *testing.T) {
	if got := resolveShipPublishGitHub(false, false, false); !got {
		t.Fatalf("real ship default should publish GitHub status")
	}
	if got := resolveShipPublishGitHub(false, false, true); got {
		t.Fatalf("dry-run ship default should NOT publish GitHub status")
	}
	if got := resolveShipPublishGitHub(false, true, false); got {
		t.Fatalf("explicit --publish-github=false must override real ship default")
	}
	if got := resolveShipPublishGitHub(true, true, true); !got {
		t.Fatalf("explicit --publish-github=true must override dry-run default")
	}
}

func TestValidateRunOptions(t *testing.T) {
	all, _ := runner.ParseLayerFilter("")
	l5l6, _ := runner.ParseLayerFilter("L5,L6")
	l6Only, _ := runner.ParseLayerFilter("L6")

	if err := validateRunOptions("", false, false, false, all); err != nil {
		t.Fatalf("full run should pass: %v", err)
	}
	if err := validateRunOptions("mytag:1", false, false, false, l6Only); err != nil {
		t.Fatalf("standalone L6 --image should pass: %v", err)
	}
	if err := validateRunOptions("", true, true, false, all); err != nil {
		t.Fatalf("full deploy dry-run should pass: %v", err)
	}
	if err := validateRunOptions("", false, false, true, all); err != nil {
		t.Fatalf("non-deploy --allow-warn should pass: %v", err)
	}
	bad := []struct {
		name      string
		image     string
		deploy    bool
		dryRun    bool
		allowWarn bool
		layers    map[model.LayerID]bool
	}{
		{"dry-run without deploy", "", false, true, false, all},
		{"image with L5 enabled", "mytag:1", false, false, false, l5l6},
		{"deploy with partial layers", "", true, true, false, l5l6},
		{"deploy with reused image", "mytag:1", true, true, false, all},
		{"deploy with allow-warn", "", true, true, true, all},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateRunOptions(tc.image, tc.deploy, tc.dryRun, tc.allowWarn, tc.layers); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestShouldFailOnWarn(t *testing.T) {
	if !shouldFailOnWarn(true, false, false) {
		t.Fatalf("default strict-warn run must fail on WARN")
	}
	if shouldFailOnWarn(true, true, false) {
		t.Fatalf("explicit --allow-warn non-deploy run may pass on WARN")
	}
	if shouldFailOnWarn(false, false, false) {
		t.Fatalf("explicit --strict-warn=false non-deploy run may pass on WARN")
	}
	if !shouldFailOnWarn(false, true, true) {
		t.Fatalf("deploy must ALWAYS fail on WARN regardless of allow-warn/strict-warn")
	}
}

func TestNormalizeInitArgs(t *testing.T) {
	in := []string{"./my-repo", "--name", "demo-app", "--out", "profiles/demo.json", "--force", "--print"}
	want := []string{"--name", "demo-app", "--out", "profiles/demo.json", "--force", "--print", "./my-repo"}
	got := normalizeArgsWithValueFlags(in, initValueFlags)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeArgsWithValueFlags(%v) = %v, want %v", in, got, want)
	}
}

func TestResolveGoGatePullImageAndVersion(t *testing.T) {
	t.Setenv("MYHATA_CI_GO_GATE_IMAGE", "")
	if got := resolveGoGatePullImage(); got != runner.PrebuiltGoGateImage {
		t.Fatalf("default pull image = %q, want %q", got, runner.PrebuiltGoGateImage)
	}
	t.Setenv("MYHATA_CI_GO_GATE_IMAGE", "registry.example.com/team/go-gate:1.27")
	if got := resolveGoGatePullImage(); got != "registry.example.com/team/go-gate:1.27" {
		t.Fatalf("override pull image = %q", got)
	}
	if got := formatVersion("v1.0.0"); got != "myhata-ci v1.0.0" {
		t.Fatalf("formatVersion = %q, want %q", got, "myhata-ci v1.0.0")
	}
}
