package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// runRoot executes the root command with the given args, stubbing the
// process exit hook so tests can observe exit codes without dying.
func runRoot(t *testing.T, args ...string) (string, *int, error) {
	t.Helper()
	var code *int
	old := exitFunc
	exitFunc = func(c int) { cc := c; code = &cc }
	defer func() { exitFunc = old }()

	root := newRootCmd()
	var buf bytes.Buffer
	root.SetOut(&buf)
	root.SetErr(&buf)
	root.SetArgs(args)
	err := root.Execute()
	return buf.String(), code, err
}

// runRootSplit is runRoot with independent stdout and stderr buffers so
// tests can assert both streams separately.
func runRootSplit(t *testing.T, args ...string) (string, string, *int, error) {
	t.Helper()
	var code *int
	old := exitFunc
	exitFunc = func(c int) { cc := c; code = &cc }
	defer func() { exitFunc = old }()

	var outBuf, errBuf bytes.Buffer
	root := newRootCmd()
	root.SetOut(&outBuf)
	root.SetErr(&errBuf)
	root.SetArgs(args)
	err := root.Execute()
	return outBuf.String(), errBuf.String(), code, err
}

const dirtyTaskTOML = `
schema_version = "1.1"

[task]
name = "demo-task"

[environment]
network_mode = "public"

[environment.env]
OPENROUTER_API_KEY = "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef"
OPENAI_BASE_URL = "https://openrouter.ai/api/v1"
`

func writeDirtyConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "task.toml")
	if err := os.WriteFile(path, []byte(dirtyTaskTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// m2 acceptance: the example task reports the OpenRouter key exposure
// and exits 1; the cleaned variant exits 0. --offline keeps the tests
// hermetic (the live check would call the real gateway).
func TestAuditDirtyExitsOne(t *testing.T) {
	path := writeDirtyConfig(t)
	out, code, err := runRoot(t, "audit", "--offline", path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1", code)
	}
	if !strings.Contains(out, "OPENROUTER_API_KEY") || !strings.Contains(out, "openrouter") {
		t.Errorf("audit output missing the finding:\n%s", out)
	}
	// The no-value contract: the key value must not appear anywhere.
	if strings.Contains(out, "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Errorf("audit output leaked the credential value:\n%s", out)
	}
	if !strings.Contains(out, "sha256:") {
		t.Errorf("audit output missing fingerprint:\n%s", out)
	}
}

func TestAuditCleanExitsZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.yaml")
	if err := os.WriteFile(path, []byte(`
environment:
  network_mode: public
  env:
    OPENAI_BASE_URL: "https://openrouter.ai/api/v1"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code, err := runRoot(t, "audit", "--offline", path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want clean return", *code)
	}
	if !strings.Contains(out, "findings: 0") {
		t.Errorf("audit output missing clean summary:\n%s", out)
	}
}

func TestAuditJSONFlag(t *testing.T) {
	path := writeDirtyConfig(t)
	out, code, err := runRoot(t, "audit", "--json", "--offline", path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1", code)
	}
	var doc struct {
		Summary struct {
			Total int `json:"total"`
		} `json:"summary"`
		Findings []struct {
			Path    string `json:"path"`
			Gateway string `json:"gateway"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, out)
	}
	if doc.Summary.Total != 1 || len(doc.Findings) != 1 || doc.Findings[0].Path != "OPENROUTER_API_KEY" {
		t.Errorf("unexpected JSON report: %s", out)
	}
}

func TestAuditOutputFile(t *testing.T) {
	path := writeDirtyConfig(t)
	reportPath := filepath.Join(t.TempDir(), "report.md")
	out, code, err := runRoot(t, "audit", "--offline", "--output", reportPath, path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1", code)
	}
	blob, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), "# BenchGate exposure ledger") {
		t.Errorf("markdown report missing header:\n%s", blob)
	}
}

// m8: --json and --output compose. The file is written regardless of the
// stdout format, carries the same JSON printed to stdout, and findings
// still exit 1 with the written path reported on stderr.
func TestAuditJSONAndOutputWritesFile(t *testing.T) {
	path := writeDirtyConfig(t)
	reportPath := filepath.Join(t.TempDir(), "report.json")
	stdout, stderr, code, err := runRootSplit(t, "audit", "--offline", "--json", "--output", reportPath, path)
	if err != nil {
		t.Fatalf("audit failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1", code)
	}
	if !strings.Contains(stderr, "report written to "+reportPath) {
		t.Errorf("stderr missing the written path %q:\n%s", reportPath, stderr)
	}
	fileBlob, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("--output did not write %s: %v", reportPath, err)
	}
	var fileDoc, stdoutDoc map[string]any
	if err := json.Unmarshal(fileBlob, &fileDoc); err != nil {
		t.Fatalf("report file is not valid JSON: %v\n%s", err, fileBlob)
	}
	if err := json.Unmarshal([]byte(stdout), &stdoutDoc); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, stdout)
	}
	if !reflect.DeepEqual(fileDoc, stdoutDoc) {
		t.Errorf("report file and stdout JSON differ:\nfile:\n%s\nstdout:\n%s", fileBlob, stdout)
	}
}

// m8: the same combined invocation on a clean config exits 0 and still
// writes the JSON report file.
func TestAuditJSONAndOutputCleanWritesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.yaml")
	if err := os.WriteFile(path, []byte(`
environment:
  network_mode: public
  env:
    OPENAI_BASE_URL: "https://openrouter.ai/api/v1"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(t.TempDir(), "report.json")
	stdout, stderr, code, err := runRootSplit(t, "audit", "--offline", "--json", "--output", reportPath, path)
	if err != nil {
		t.Fatalf("audit failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want clean return", *code)
	}
	fileBlob, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("--output did not write %s: %v", reportPath, err)
	}
	var doc struct {
		Summary struct {
			Total int `json:"total"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(fileBlob, &doc); err != nil {
		t.Fatalf("report file is not valid JSON: %v\n%s", err, fileBlob)
	}
	if doc.Summary.Total != 0 {
		t.Errorf("report summary.total = %d, want 0", doc.Summary.Total)
	}
}

// m8: a write failure on the requested output path fails the run with an
// error naming the path instead of reporting success.
func TestAuditOutputWriteFailureReturnsError(t *testing.T) {
	path := writeDirtyConfig(t)
	dirPath := t.TempDir()
	stdout, stderr, _, err := runRootSplit(t, "audit", "--offline", "--output", dirPath, path)
	if err == nil {
		t.Fatalf("want error when --output names a directory, got none\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if !strings.Contains(err.Error(), dirPath) {
		t.Errorf("error %q does not name the output path %q", err, dirPath)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Errorf("audit printed a report after a failed --output write:\n%s", stdout)
	}
}

func TestAuditBadConfig(t *testing.T) {
	out, _, err := runRoot(t, "audit", "/nonexistent/task.toml")
	if err == nil {
		t.Errorf("want error for missing config, got none\n%s", out)
	}
}

// An allowlist config whose key value is a host-side template still names
// its gateway. The ledger must attribute it, match the allowlist entry and
// never print an empty host in the evidence.
func TestAuditAllowlistTemplateCredentialIsReachable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "allow.toml")
	if err := os.WriteFile(path, []byte(`
schema_version = "1.1"

[agent]
network_mode = "allowlist"
allowed_hosts = ["openrouter.ai"]

[environment.env]
OPENROUTER_API_KEY = "${OPENROUTER_API_KEY}"
`), 0o644); err != nil {
		t.Fatal(err)
	}

	out, code, err := runRoot(t, "audit", "--json", "--offline", path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1", code)
	}
	var doc struct {
		Findings []struct {
			Path      string `json:"path"`
			Gateway   string `json:"gateway"`
			Reachable bool   `json:"reachable"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("stdout is not valid JSON: %v\n%s", err, out)
	}
	if len(doc.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", doc.Findings)
	}
	if doc.Findings[0].Gateway != "openrouter" || !doc.Findings[0].Reachable {
		t.Errorf("finding = %+v, want gateway=openrouter reachable=true", doc.Findings[0])
	}
	if strings.Contains(out, `covers \"\"`) || strings.Contains(out, `covers ""`) {
		t.Errorf("evidence leaked an empty host:\n%s", out)
	}
}

// m7: a compose service that masks the same variable with a benign value
// must not hide a credential declared in another service, regardless of
// service name or ordering. Both inline value-shape variants are covered.
func TestAuditComposeMaskedEnvCredentialFails(t *testing.T) {
	const credential = "sk-or-v1-0123456789abcdef0123456789abcdef"
	cases := []struct {
		name    string
		body    string
		finding string
	}{
		{
			name: "main credential with zsidecar placeholder",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
  zsidecar:
    environment:
      OPENROUTER_AUTH: "placeholder"
`,
			finding: "OPENROUTER_AUTH",
		},
		{
			name: "main placeholder with zsidecar credential",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "placeholder"
  zsidecar:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
`,
			finding: "OPENROUTER_AUTH",
		},
		{
			name: "main credential masked by metrics",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
  metrics:
    environment:
      OPENROUTER_AUTH: ""
`,
			finding: "OPENROUTER_AUTH",
		},
		{
			name: "main credential masked by ametrics",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
  ametrics:
    environment:
      OPENROUTER_AUTH: "placeholder"
`,
			finding: "OPENROUTER_AUTH",
		},
		{
			name: "main credential masked by asidecar",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
  asidecar:
    environment:
      OPENROUTER_AUTH: "placeholder"
`,
			finding: "OPENROUTER_AUTH",
		},
		{
			name: "main credential with masking service removed",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
`,
			finding: "OPENROUTER_AUTH",
		},
		{
			name: "bearer auth header masked by metrics",
			body: `
services:
  main:
    environment:
      AUTH_HEADER: "Bearer ` + credential + `"
  metrics:
    environment:
      AUTH_HEADER: ""
`,
			finding: "AUTH_HEADER",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "compose.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			out, code, err := runRoot(t, "audit", "--json", "--offline", path)
			if err != nil {
				t.Fatalf("audit failed: %v\n%s", err, out)
			}
			if code == nil || *code != 1 {
				t.Fatalf("exit code = %v, want 1\n%s", code, out)
			}
			var doc struct {
				Findings []struct {
					Path   string `json:"path"`
					Source string `json:"source"`
				} `json:"findings"`
			}
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("stdout is not valid JSON: %v\n%s", err, out)
			}
			if len(doc.Findings) != 1 || doc.Findings[0].Path != tc.finding || doc.Findings[0].Source != "value_shape" {
				t.Errorf("findings = %+v, want one value_shape %s", doc.Findings, tc.finding)
			}
			if strings.Contains(out, credential) {
				t.Errorf("audit leaked the credential value:\n%s", out)
			}
		})
	}
}

// m7: env_file-sourced credentials stay visible to the audit when another
// service overrides the same variable with a benign inline value.
func TestAuditComposeEnvFileCredentialMaskedBySidecar(t *testing.T) {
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
	out, code, err := runRoot(t, "audit", "--json", "--offline", path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1\n%s", code, out)
	}
	if !strings.Contains(out, "OPENROUTER_AUTH") {
		t.Errorf("audit did not report the masked env_file credential:\n%s", out)
	}
}

// A compose service that parks the gateway key in env_file must be
// audited like an inline environment key: reported and exit 1.
func TestAuditComposeEnvFileCredentialFails(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gw.env"),
		[]byte("MODELSCOPE_SDK_TOKEN=ms-11111111-2222-3333-4444-555555555555\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(path, []byte(`
services:
  main:
    env_file: ./gw.env
`), 0o644); err != nil {
		t.Fatal(err)
	}

	out, code, err := runRoot(t, "audit", "--offline", path)
	if err != nil {
		t.Fatalf("audit failed: %v\n%s", err, out)
	}
	if code == nil || *code != 1 {
		t.Fatalf("exit code = %v, want 1\n%s", code, out)
	}
	if !strings.Contains(out, "MODELSCOPE_SDK_TOKEN") {
		t.Errorf("audit did not report the env_file credential:\n%s", out)
	}
	if strings.Contains(out, "ms-11111111-2222-3333-4444-555555555555") {
		t.Errorf("audit leaked the credential value:\n%s", out)
	}
}
