package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/SuperMarioYL/benchgate/internal/mocks"
)

// m3 gate flow: mock injected, re-verified, eval executed, config
// restored byte-for-byte.
func TestGateRunsCommandAndRestoresConfig(t *testing.T) {
	path := writeDirtyConfig(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(t.TempDir(), "ran.txt")
	out, code, err := runRoot(t, "gate", path, "--", "sh", "-c", "echo ok > "+marker)
	if err != nil {
		t.Fatalf("gate failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}

	if _, err := os.Stat(marker); err != nil {
		t.Errorf("eval command did not run: %v", err)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Error("gate did not restore the original config")
	}
	if _, err := os.Stat(path + backupSuffix); !os.IsNotExist(err) {
		t.Error("backup file left behind after clean gate run")
	}
	// Gate output must not leak the real key value either.
	if strings.Contains(out, "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Errorf("gate output leaked the credential value:\n%s", out)
	}
	if !strings.Contains(out, "re-verified") {
		t.Errorf("gate output missing re-verification line:\n%s", out)
	}
}

// The eval sees the mock URL through BENCHGATE_MOCK_URL and the mock
// answers; while the eval runs, the config on disk is the patched one.
func TestGateEvalHitsMockGateway(t *testing.T) {
	path := writeDirtyConfig(t)

	// The eval script calls the mock through the injected URL and
	// snapshots the config file it would be loaded from.
	dir := t.TempDir()
	mockRespFile := filepath.Join(dir, "mock-response.txt")
	snapshotFile := filepath.Join(dir, "snapshot.toml")
	script := "curl -s \"$BENCHGATE_MOCK_URL/models\" > " + mockRespFile + "; cat " + path + " > " + snapshotFile
	out, code, err := runRoot(t, "gate", path, "--", "sh", "-c", script)
	if err != nil {
		t.Fatalf("gate failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}

	blob, err := os.ReadFile(mockRespFile)
	if err != nil {
		t.Fatalf("eval did not reach the mock gateway: %v\n%s", err, out)
	}
	if !strings.Contains(string(blob), "benchgate-mock/mock-model") {
		t.Errorf("mock gateway response unexpected: %s", blob)
	}

	snapshot, err := os.ReadFile(snapshotFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(snapshot), "OPENROUTER_API_KEY = 'benchgate-mock-key'") {
		t.Errorf("patched config during eval missing mock key:\n%s", snapshot)
	}
	if !strings.Contains(string(snapshot), "http://127.0.0.1:") || strings.Contains(string(snapshot), "https://openrouter.ai") {
		t.Errorf("patched config during eval still references the real gateway:\n%s", snapshot)
	}

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restored), "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Error("original config not restored after gate run")
	}
}

// --dry-run applies and verifies the rewrite, then restores; nothing
// executes.
func TestGateDryRun(t *testing.T) {
	path := writeDirtyConfig(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err != nil {
		t.Fatalf("gate dry-run failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Error("dry run did not restore the original config")
	}
	if !strings.Contains(out, "mock key") || !strings.Contains(out, "re-verified") {
		t.Errorf("dry-run output missing rewrite summary:\n%s", out)
	}
	if strings.Contains(out, "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef") {
		t.Errorf("dry-run output leaked the credential value:\n%s", out)
	}
}

// Gate on an already-clean config runs the eval ungated.
func TestGateCleanConfigPassthrough(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clean.yaml")
	if err := os.WriteFile(path, []byte("environment:\n  env:\n    MODEL_PORT: \"8080\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, code, err := runRoot(t, "gate", path, "--", "true")
	if err != nil {
		t.Fatalf("gate failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	if !strings.Contains(out, "nothing to mock") {
		t.Errorf("gate output missing nothing-to-mock line:\n%s", out)
	}
}

func TestGateRequiresEvalCommand(t *testing.T) {
	path := writeDirtyConfig(t)
	_, _, err := runRoot(t, "gate", path)
	if err == nil || !strings.Contains(err.Error(), "--dry-run") {
		t.Errorf("err = %v, want missing-eval-command error", err)
	}
}

// The eval's own exit code becomes the gate's exit code.
func TestGatePropagatesEvalExitCode(t *testing.T) {
	path := writeDirtyConfig(t)
	out, code, err := runRoot(t, "gate", path, "--", "sh", "-c", "exit 3")
	if err != nil {
		t.Fatalf("gate failed: %v\n%s", err, out)
	}
	if code == nil || *code != 3 {
		t.Fatalf("exit code = %v, want 3", code)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(restored), "sk-or-v1-") {
		t.Error("config not restored after failing eval")
	}
}

// A credential that lives in a bind-mounted file cannot be rewritten, so
// gate must refuse instead of declaring the config clean and running the
// eval with the real bytes still readable by the model.
func TestGateRefusesMountedCredential(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(path, []byte(`
services:
  main:
    environment:
      HARMLESS: "1"
    volumes:
      - "./.env:/app/.env:ro"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(dir, "eval-ran")
	out, code, err := runRoot(t, "gate", path, "--", "sh", "-c", "echo ran > "+marker)
	if err == nil {
		t.Fatalf("gate accepted a mounted credential surface:\n%s", out)
	}
	if !strings.Contains(err.Error(), "bind-mounted credential file") {
		t.Errorf("err = %v, want a mount refusal", err)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want a pre-flight error", *code)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Error("eval ran even though the gate refused")
	}
	if strings.Contains(out, "nothing to mock") {
		t.Errorf("refusal printed the nothing-to-mock message:\n%s", out)
	}
	unchanged, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != string(original) {
		t.Error("refused gate modified the config")
	}
}

// env_file values are not in the config document, so gate cannot rewrite
// them either; the refusal must name the surface before the mock starts.
func TestGateRefusesEnvFileCredential(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gw.env"),
		[]byte("OPENROUTER_API_KEY=sk-or-v1-0123456789abcdef0123456789abcdef\n"), 0o644); err != nil {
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

	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err == nil {
		t.Fatalf("gate accepted an env_file credential:\n%s", out)
	}
	if !strings.Contains(err.Error(), "env_file") {
		t.Errorf("err = %v, want an env_file refusal", err)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want a pre-flight error", *code)
	}
	if !strings.Contains(out, "env_file") {
		t.Errorf("refusal not reported:\n%s", out)
	}
}

// The refusal must not weaken the ordinary env-credential path.
func TestGateStillGatesEnvCredentials(t *testing.T) {
	path := writeDirtyConfig(t)
	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err != nil {
		t.Fatalf("gate dry-run failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	if !strings.Contains(out, "re-verified") {
		t.Errorf("gate did not re-verify the rewritten config:\n%s", out)
	}
}

// --container-reachable writes a URL a container can dial, not loopback,
// and binds all interfaces by default.
func TestGateContainerReachableDryRun(t *testing.T) {
	if _, ok := mocks.HostGatewayHost(); !ok {
		t.Skip("no non-loopback host address on this machine")
	}
	path := writeDirtyConfig(t)
	out, code, err := runRoot(t, "gate", "--container-reachable", "--dry-run", path)
	if err != nil {
		t.Fatalf("gate failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	if strings.Contains(out, "mock gateway at http://127.0.0.1") ||
		strings.Contains(out, "mock gateway at http://localhost") {
		t.Errorf("--container-reachable advertised a loopback URL:\n%s", out)
	}
	if !strings.Contains(out, "gate: mock gateway at http://") {
		t.Errorf("missing mock gateway line:\n%s", out)
	}
	if !strings.Contains(out, "re-verified") {
		t.Errorf("gate did not re-verify the rewritten config:\n%s", out)
	}
}

// A loopback-only listen can never be reached by a container, so the
// combination is rejected instead of silently writing an unreachable URL.
func TestGateContainerReachableRejectsLoopbackListen(t *testing.T) {
	_, _, err := runRoot(t, "gate", "--container-reachable", "--listen", "127.0.0.1:0", "--dry-run", writeDirtyConfig(t))
	if err == nil || !strings.Contains(err.Error(), "container-reachable") {
		t.Errorf("err = %v, want a container-reachable listen refusal", err)
	}
}

// m7: gate must rewrite every inline occurrence of a credential name,
// even when another service masks it in the compatibility map, and the
// eval must observe the mock key at every occurrence.
func TestGateComposeMaskedOccurrencesRewrittenAtEverySite(t *testing.T) {
	const credential = "sk-or-v1-0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	path := filepath.Join(dir, "compose.yaml")
	body := `
services:
  main:
    environment:
      OPENROUTER_AUTH: "` + credential + `"
  zsidecar:
    environment:
      OPENROUTER_AUTH: "placeholder"
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}

	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err != nil {
		t.Fatalf("gate dry-run failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	if strings.Contains(out, "nothing to mock") {
		t.Errorf("gate treated the masked credential as nothing to mock:\n%s", out)
	}
	if !strings.Contains(out, "OPENROUTER_AUTH") || !strings.Contains(out, "re-verified") {
		t.Errorf("dry-run output missing rewrite summary:\n%s", out)
	}

	snapshot := filepath.Join(dir, "snapshot.yaml")
	out, code, err = runRoot(t, "gate", path, "--", "sh", "-c", "cat "+path+" > "+snapshot)
	if err != nil {
		t.Fatalf("gate failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	blob, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), credential) {
		t.Errorf("patched config during eval still contains the real credential:\n%s", blob)
	}
	if got := strings.Count(string(blob), "benchgate-mock-key"); got != 2 {
		t.Errorf("patched config has %d mock keys, want 2:\n%s", got, blob)
	}
}

// m7: an env_file credential masked by another service's inline value
// must still trigger the pre-flight refusal before mock or eval start.
func TestGateRefusesMaskedEnvFileCredential(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "main env_file masked by zsidecar",
			body: `
services:
  main:
    env_file: ./main.env
  zsidecar:
    environment:
      OPENROUTER_AUTH: "placeholder"
`,
		},
		{
			name: "zsidecar env_file masked by main",
			body: `
services:
  main:
    environment:
      OPENROUTER_AUTH: "placeholder"
  zsidecar:
    env_file: ./main.env
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "main.env"),
				[]byte("OPENROUTER_AUTH=sk-or-v1-0123456789abcdef0123456789abcdef\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "compose.yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(dir, "eval-ran")
			out, _, err := runRoot(t, "gate", path, "--", "sh", "-c", "echo ran > "+marker)
			if err == nil {
				t.Fatalf("gate accepted a masked env_file credential:\n%s", out)
			}
			if !strings.Contains(err.Error(), "env_file") {
				t.Errorf("err = %v, want an env_file refusal", err)
			}
			if strings.Contains(out, "nothing to mock") {
				t.Errorf("refusal printed the nothing-to-mock message:\n%s", out)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Error("eval ran even though the gate refused")
			}
			unchanged, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(unchanged) != string(original) {
				t.Error("refused gate modified the config")
			}
		})
	}
}

// m6: a compose mount whose host source uses a braced default such as
// ${HOME:-/root}/.env must stay in the mount list and trigger the same
// unmockable mounted-credential refusal.
func TestGateRefusesBracedDefaultMount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "compose.yaml")
	if err := os.WriteFile(path, []byte(`
services:
  main:
    environment:
      HARMLESS: "1"
    volumes:
      - "${HOME:-/root}/.env:/app/.env:ro"
`), 0o644); err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err == nil {
		t.Fatalf("gate accepted a braced-default mounted credential:\n%s", out)
	}
	if !strings.Contains(err.Error(), "bind-mounted credential file") {
		t.Errorf("err = %v, want a mounted-credential refusal", err)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want a pre-flight error", *code)
	}
	if strings.Contains(out, "nothing to mock") {
		t.Errorf("refusal printed the nothing-to-mock message:\n%s", out)
	}
	unchanged, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(unchanged) != string(original) {
		t.Error("refused gate modified the config")
	}
}

// m9: a gateway base URL given as a host-side ${VAR} template is listed
// as a gateway_url replacement, re-verified, rewritten to the current
// mock address, and the gated eval actually reaches the mock.
func TestGateTemplatedGatewayURLRewrittenAndReached(t *testing.T) {
	const credential = "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		name    string
		file    string
		body    string
		baseVar string
	}{
		{
			name: "task toml",
			file: "task.toml",
			body: `
[environment.env]
OPENROUTER_API_KEY = "` + credential + `"
OPENROUTER_BASE_URL = "${OPENROUTER_BASE_URL}"
`,
			baseVar: "OPENROUTER_BASE_URL",
		},
		{
			name: "job yaml",
			file: "config.yaml",
			body: `
environment:
  env:
    OPENROUTER_API_KEY: "` + credential + `"
    OPENAI_BASE_URL: "${OPENROUTER_BASE_URL}"
`,
			baseVar: "OPENAI_BASE_URL",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, tc.file)
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}

			out, code, err := runRoot(t, "gate", "--dry-run", path)
			if err != nil {
				t.Fatalf("gate dry-run failed: %v\n%s", err, out)
			}
			if code != nil {
				t.Fatalf("exit hook called with %d, want clean return", *code)
			}
			if !strings.Contains(out, tc.baseVar) || !strings.Contains(out, "gateway_url") {
				t.Errorf("dry-run did not list the base-URL replacement for %s:\n%s", tc.baseVar, out)
			}
			if !strings.Contains(out, "re-verified") {
				t.Errorf("dry-run did not re-verify:\n%s", out)
			}

			snapshot := filepath.Join(dir, "snapshot")
			resp := filepath.Join(dir, "resp.json")
			script := fmt.Sprintf(`cat %s > %s; url=$(grep -o "http://[^ ]*" %s | head -n1 | tr -d "\047\""); curl -s "$url/models" > %s`,
				shellQuote(path), shellQuote(snapshot), shellQuote(path), shellQuote(resp))
			out, code, err = runRoot(t, "gate", path, "--", "sh", "-c", script)
			if err != nil {
				t.Fatalf("gate failed: %v\n%s", err, out)
			}
			if code != nil {
				t.Fatalf("exit hook called with %d, want clean return", *code)
			}
			blob, err := os.ReadFile(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(blob), "${") {
				t.Errorf("patched config during eval still contains an unresolved template:\n%s", blob)
			}
			if strings.Contains(string(blob), credential) {
				t.Errorf("patched config during eval still contains the real credential:\n%s", blob)
			}
			body, err := os.ReadFile(resp)
			if err != nil {
				t.Fatalf("eval did not reach the mock gateway: %v\n%s", err, out)
			}
			if !strings.Contains(string(body), "benchgate-mock/mock-model") {
				t.Errorf("mock gateway response unexpected: %s", body)
			}
			restored, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(restored) != string(original) {
				t.Errorf("templated-gateway gate did not restore the original config:\n%s", restored)
			}
		})
	}
}

// m10: a crash backup from an interrupted gate run is the authoritative
// original. The rerun restores it first, gates from the real config,
// refreshes the stale mock URL, reaches the new mock, and only then
// removes the backup.
func TestGateRecoversExistingBackupOnRerun(t *testing.T) {
	const credential = "sk-or-v1-0123456789abcdef0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	original := []byte(`
environment:
  network_mode: public
  env:
    OPENROUTER_API_KEY: "` + credential + `"
    OPENAI_BASE_URL: "https://openrouter.ai/api/v1"
`)
	patchedCrash := []byte(`
environment:
  network_mode: public
  env:
    OPENROUTER_API_KEY: "benchgate-mock-key"
    OPENAI_BASE_URL: "http://127.0.0.1:39123/api/v1"
`)
	if err := os.WriteFile(path, patchedCrash, 0o644); err != nil {
		t.Fatal(err)
	}
	backupPath := path + backupSuffix
	if err := os.WriteFile(backupPath, original, 0o644); err != nil {
		t.Fatal(err)
	}

	snapshot := filepath.Join(dir, "snapshot.yaml")
	resp := filepath.Join(dir, "resp.json")
	script := fmt.Sprintf(`cat %s > %s; url=$(grep -o "http://[^ ]*" %s | head -n1 | tr -d "\047\""); curl -s "$url/models" > %s`,
		shellQuote(path), shellQuote(snapshot), shellQuote(path), shellQuote(resp))
	out, code, err := runRoot(t, "gate", path, "--", "sh", "-c", script)
	if err != nil {
		t.Fatalf("gate rerun failed: %v\n%s", err, out)
	}
	if code != nil {
		t.Fatalf("exit hook called with %d, want clean return", *code)
	}
	if strings.Contains(out, "benchgate-mock-key; ") || strings.Contains(out, "OpenRouter key") {
		// The old patched config must not have been treated as original.
		t.Errorf("gate output suggests the patched config was read as original:\n%s", out)
	}

	blob, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	state := string(blob)
	if !strings.Contains(state, "benchgate-mock-key") {
		t.Errorf("patched config during rerun missing the mock key:\n%s", state)
	}
	if strings.Contains(state, "39123") {
		t.Errorf("patched config during rerun kept the stale mock port:\n%s", state)
	}
	if !strings.Contains(state, "http://127.0.0.1:") {
		t.Errorf("patched config during rerun has no current mock URL:\n%s", state)
	}
	if strings.Contains(state, credential) {
		t.Errorf("patched config during rerun still contains the real credential:\n%s", state)
	}
	body, err := os.ReadFile(resp)
	if err != nil {
		t.Fatalf("eval did not reach the rerun mock: %v\n%s", err, out)
	}
	if !strings.Contains(string(body), "benchgate-mock/mock-model") {
		t.Errorf("mock response unexpected: %s", body)
	}
	if !strings.Contains(out, "served 1 request(s)") {
		t.Errorf("rerun mock did not record the eval request:\n%s", out)
	}

	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(restored) != string(original) {
		t.Errorf("rerun did not restore the crash backup original:\n%s", restored)
	}
	if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
		t.Error("backup was not removed after the successful rerun restore")
	}
}

// m10: an existing backup that cannot be restored into the config path
// is a hard error naming the backup path; the backup bytes stay intact.
func TestGateExistingBackupRestoreFailureNamesBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	original := []byte("OPENROUTER_API_KEY = \"sk-or-v1-0123456789abcdef0123456789abcdef\"\n")
	backupPath := path + backupSuffix
	if err := os.WriteFile(backupPath, original, 0o644); err != nil {
		t.Fatal(err)
	}

	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err == nil {
		t.Fatalf("gate accepted an unrestorable existing backup:\n%s", out)
	}
	if !strings.Contains(err.Error(), backupPath) && !strings.Contains(out, backupPath) {
		t.Errorf("error does not name backup %s: err=%v\nout=%s", backupPath, err, out)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want pre-flight error", *code)
	}
	kept, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("backup missing after recovery failure: %v", err)
	}
	if string(kept) != string(original) {
		t.Errorf("backup bytes changed after recovery failure: %q", kept)
	}
}

// m11: when the eval replaces the config path with a directory, restore
// fails, gate exits non-zero naming the backup, prints no success
// message, and keeps the backup with the real original bytes.
func TestGateRestoreFailureKeepsBackup(t *testing.T) {
	path := writeDirtyConfig(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	backupPath := path + backupSuffix

	out, code, err := runRoot(t, "gate", path, "--", "sh", "-c", `rm -f "$1" && mkdir "$1"`, "sh", path)
	if err == nil {
		t.Fatalf("gate reported success although the config could not be restored:\n%s", out)
	}
	if !strings.Contains(err.Error(), backupPath) && !strings.Contains(out, backupPath) {
		t.Errorf("restore error does not name backup %s: err=%v\nout=%s", backupPath, err, out)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want returned restore error", *code)
	}
	if strings.Contains(out, "config restored") {
		t.Errorf("failed restore printed a success message:\n%s", out)
	}
	kept, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("backup missing after failed restore: %v", err)
	}
	if string(kept) != string(original) {
		t.Errorf("backup bytes changed after failed restore:\n%s", kept)
	}
}

// m11 unit: the restore helper writes original bytes, verifies them, and
// removes the backup only on success.
func TestRestoreConfig(t *testing.T) {
	original := []byte("original bytes\n")

	t.Run("success writes original and removes backup", func(t *testing.T) {
		dir := t.TempDir()
		configPath := filepath.Join(dir, "config.yaml")
		backupPath := configPath + backupSuffix
		if err := os.WriteFile(configPath, []byte("patched bytes\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, original, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := restoreConfig(configPath, backupPath, original); err != nil {
			t.Fatalf("restoreConfig failed: %v", err)
		}
		got, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, original) {
			t.Errorf("restored bytes = %q, want %q", got, original)
		}
		if _, err := os.Stat(backupPath); !os.IsNotExist(err) {
			t.Error("backup left behind after successful restore")
		}
	})

	t.Run("directory config path fails and leaves backup", func(t *testing.T) {
		dir := t.TempDir()
		configPath := filepath.Join(dir, "config.yaml")
		if err := os.Mkdir(configPath, 0o755); err != nil {
			t.Fatal(err)
		}
		backupPath := configPath + backupSuffix
		if err := os.WriteFile(backupPath, original, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := restoreConfig(configPath, backupPath, original); err == nil {
			t.Fatal("restoreConfig(directory) = nil, want error")
		}
		got, err := os.ReadFile(backupPath)
		if err != nil {
			t.Fatalf("backup missing after failed restore: %v", err)
		}
		if !bytes.Equal(got, original) {
			t.Errorf("backup bytes = %q, want %q", got, original)
		}
	})

	t.Run("unwritable config path fails and leaves backup", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can write read-only files")
		}
		dir := t.TempDir()
		configPath := filepath.Join(dir, "config.yaml")
		backupPath := configPath + backupSuffix
		if err := os.WriteFile(configPath, []byte("patched bytes\n"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, original, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := restoreConfig(configPath, backupPath, original); err == nil {
			t.Fatal("restoreConfig(read-only file) = nil, want error")
		}
		got, err := os.ReadFile(backupPath)
		if err != nil {
			t.Fatalf("backup missing after failed restore: %v", err)
		}
		if !bytes.Equal(got, original) {
			t.Errorf("backup bytes = %q, want %q", got, original)
		}
		_ = os.Chmod(configPath, 0o644)
	})
}

// m11: a rewrite failure after the backup was created still attempts the
// restore and propagates a restore error, keeping the backup intact.
func TestGateRewriteFailureKeepsBackupWhenRestoreFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write read-only files")
	}
	path := writeDirtyConfig(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	backupPath := path + backupSuffix
	defer os.Chmod(path, 0o644)

	out, code, err := runRoot(t, "gate", "--dry-run", path)
	if err == nil {
		t.Fatalf("gate succeeded although rewrite and restore should fail:\n%s", out)
	}
	if !strings.Contains(err.Error(), backupPath) && !strings.Contains(out, backupPath) {
		t.Errorf("error does not name backup %s: err=%v\nout=%s", backupPath, err, out)
	}
	if code != nil {
		t.Errorf("exit hook called with %d, want returned error", *code)
	}
	if strings.Contains(out, "config restored") {
		t.Errorf("failed restore printed a success message:\n%s", out)
	}
	kept, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("backup missing after rewrite failure: %v", err)
	}
	if !bytes.Equal(kept, original) {
		t.Errorf("backup bytes changed after rewrite failure:\n%s", kept)
	}
}

// shellQuote renders s as a single-quoted POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// gateHelperArgsEnv carries the CLI arguments for the re-entered test
// binary used by signal tests.
const gateHelperArgsEnv = "BENCHGATE_GATE_HELPER_ARGS"

// TestGateHelperProcess is not a real test: signal tests run the CLI in
// a child process so they can signal the gate process directly.
func TestGateHelperProcess(t *testing.T) {
	raw := os.Getenv(gateHelperArgsEnv)
	if raw == "" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		fmt.Fprintln(os.Stderr, "helper args:", err)
		os.Exit(2)
	}
	root := newRootCmd()
	root.SetArgs(args)
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

type gateChild struct {
	cmd *exec.Cmd
	out bytes.Buffer
}

func startGateChild(t *testing.T, args []string) *gateChild {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestGateHelperProcess$")
	cmd.Env = append(os.Environ(), gateHelperArgsEnv+"="+string(raw))
	// A signal test may leave a killed child's pipe open briefly; do not let
	// Wait block on it after the gate process itself has exited.
	cmd.WaitDelay = 2 * time.Second
	p := &gateChild{cmd: cmd}
	cmd.Stdout = &p.out
	cmd.Stderr = &p.out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *gateChild) waitForExit(timeout time.Duration) (int, string, bool) {
	done := make(chan error, 1)
	go func() { done <- p.cmd.Wait() }()
	select {
	case err := <-done:
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		return code, p.out.String(), false
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		<-done
		return -1, p.out.String(), true
	}
}

func waitForGateCondition(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// m12: two SIGINTs or two SIGTERMs one second apart make the gate restore
// the config promptly and exit non-zero even though the eval ignores the
// other signal and loops forever.
func TestGateRepeatedSignalsRestoreAndExitPromptly(t *testing.T) {
	cases := []struct {
		name   string
		sig    os.Signal
		trap   string
		ignore string
	}{
		{"SIGINT", os.Interrupt, "INT", "TERM"},
		{"SIGTERM", syscall.SIGTERM, "TERM", "INT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeDirtyConfig(t)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			marker := filepath.Join(dir, "signal-marker")
			started := filepath.Join(dir, "started")
			script := fmt.Sprintf("trap \"echo got >> '%s'\" %s; trap '' %s; touch '%s'; while :; do sleep 0.1; done",
				marker, tc.trap, tc.ignore, started)

			p := startGateChild(t, []string{"gate", path, "--", "sh", "-c", script, "sh"})
			waitForGateCondition(t, 5*time.Second, "eval started", func() bool {
				_, err := os.Stat(started)
				return err == nil
			})

			if err := p.cmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("send first %s: %v", tc.name, err)
			}
			waitForGateCondition(t, 3*time.Second, "first signal reaching the eval", func() bool {
				b, err := os.ReadFile(marker)
				return err == nil && strings.Contains(string(b), "got")
			})
			time.Sleep(1100 * time.Millisecond)
			if err := p.cmd.Process.Signal(tc.sig); err != nil {
				t.Fatalf("send second %s: %v", tc.name, err)
			}

			code, output, timedOut := p.waitForExit(6 * time.Second)
			if timedOut {
				t.Fatalf("gate did not exit promptly after a repeated %s:\n%s", tc.name, output)
			}
			if code == 0 {
				t.Fatalf("gate exited 0 after a repeated %s:\n%s", tc.name, output)
			}
			restored, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(restored, original) {
				t.Errorf("config not restored after repeated %s:\n%s", tc.name, restored)
			}
			if _, err := os.Stat(path + backupSuffix); !os.IsNotExist(err) {
				t.Errorf("backup left behind after successful restore on repeated %s", tc.name)
			}
		})
	}
}

// m12: if restore fails on the repeated-signal path, gate still exits
// non-zero and preserves the backup with the original bytes.
func TestGateRepeatedSignalRestoreFailureKeepsBackup(t *testing.T) {
	path := writeDirtyConfig(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "signal-marker")
	ready := filepath.Join(dir, "ready")
	script := fmt.Sprintf("trap \"echo got >> '%s'\" INT; trap '' TERM; rm -f '%s'; mkdir '%s'; touch '%s'; while :; do sleep 0.1; done",
		marker, path, path, ready)

	p := startGateChild(t, []string{"gate", path, "--", "sh", "-c", script, "sh"})
	waitForGateCondition(t, 5*time.Second, "eval replacing the config path", func() bool {
		_, err := os.Stat(ready)
		return err == nil
	})
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("send first SIGINT: %v", err)
	}
	waitForGateCondition(t, 3*time.Second, "first signal reaching the eval", func() bool {
		b, err := os.ReadFile(marker)
		return err == nil && strings.Contains(string(b), "got")
	})
	time.Sleep(1100 * time.Millisecond)
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("send second SIGINT: %v", err)
	}

	code, output, timedOut := p.waitForExit(6 * time.Second)
	if timedOut {
		t.Fatalf("gate did not exit promptly after repeated SIGINT:\n%s", output)
	}
	if code == 0 {
		t.Fatalf("gate exited 0 although restore failed:\n%s", output)
	}
	backupPath := path + backupSuffix
	kept, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("backup missing after repeated-signal restore failure: %v", err)
	}
	if !bytes.Equal(kept, original) {
		t.Errorf("backup bytes changed after repeated-signal restore failure:\n%s", kept)
	}
}

// m12 non-regression: a responsive eval interrupted by one SIGINT exits
// promptly, restores byte-for-byte, and removes the backup.
func TestGateSingleSignalRestoresConfig(t *testing.T) {
	path := writeDirtyConfig(t)
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	started := filepath.Join(dir, "started")
	script := fmt.Sprintf("touch '%s'; sleep 60", started)

	p := startGateChild(t, []string{"gate", path, "--", "sh", "-c", script, "sh"})
	waitForGateCondition(t, 5*time.Second, "eval started", func() bool {
		_, err := os.Stat(started)
		return err == nil
	})
	if err := p.cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatalf("send SIGINT: %v", err)
	}
	code, output, timedOut := p.waitForExit(5 * time.Second)
	if timedOut {
		t.Fatalf("gate did not exit promptly after one SIGINT:\n%s", output)
	}
	if code == 0 {
		t.Fatalf("gate exited 0 after one SIGINT:\n%s", output)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, original) {
		t.Errorf("config not restored after one SIGINT:\n%s", restored)
	}
	if _, err := os.Stat(path + backupSuffix); !os.IsNotExist(err) {
		t.Error("backup left behind after one-SIGINT restore")
	}
}
