package config_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SuperMarioYL/benchgate/internal/config"
	"github.com/SuperMarioYL/benchgate/internal/detect"
)

// m7 acceptance: a compose config that declares the same variable in two
// services must be scanned by every occurrence, not by the collapsed Env
// map. The main service's credential is reported even when a later-sorting
// sidecar overrides the name with a placeholder, and the reverse order is
// covered too.
func TestScanLoadedComposeConfigPerServiceEnvOccurrences(t *testing.T) {
	const (
		credential  = "sk-or-v1-0123456789abcdef0123456789abcdef"
		placeholder = "placeholder"
	)
	cases := []struct {
		name       string
		mainVal    string
		sidecarVal string
	}{
		{"main credential masked by zsidecar", credential, placeholder},
		{"sidecar credential masked by main placeholder", placeholder, credential},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "compose.yaml")
			body := `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + tc.mainVal + `"
  zsidecar:
    environment:
      OPENROUTER_AUTH: "` + tc.sidecarVal + `"
`
			if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.EnvOccurrences) != 2 {
				t.Fatalf("EnvOccurrences = %+v, want both service occurrences", cfg.EnvOccurrences)
			}
			exposures := detect.ScanEnvOccurrences(cfg.AllEnvOccurrences())
			if len(exposures) != 1 {
				t.Fatalf("exposures = %+v, want one value_shape finding", exposures)
			}
			ex := exposures[0]
			if ex.Path != "OPENROUTER_AUTH" || ex.Source != detect.SourceValueShape || ex.Gateway != detect.GatewayOpenRouter {
				t.Errorf("exposure = %+v, want value_shape OPENROUTER_AUTH for openrouter", ex)
			}
		})
	}
}

// An env_file credential in the main service remains visible to detection
// when another service overrides the same variable inline.
func TestScanLoadedComposeConfigEnvFileOccurrenceNotMasked(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.env"),
		[]byte("OPENROUTER_AUTH=sk-or-v1-0123456789abcdef0123456789abcdef\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(path, []byte(`
services:
  main:
    env_file: ./main.env
  zsidecar:
    environment:
      OPENROUTER_AUTH: "placeholder"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	exposures := detect.ScanEnvOccurrences(cfg.AllEnvOccurrences())
	if len(exposures) != 1 || exposures[0].Source != detect.SourceValueShape || exposures[0].Gateway != detect.GatewayOpenRouter {
		t.Fatalf("exposures = %+v, want one value_shape openrouter finding", exposures)
	}
}
