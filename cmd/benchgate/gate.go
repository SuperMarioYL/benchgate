package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/SuperMarioYL/benchgate/internal/config"
	"github.com/SuperMarioYL/benchgate/internal/detect"
	"github.com/SuperMarioYL/benchgate/internal/mocks"
)

// gateOptions carries the gate command flags.
type gateOptions struct {
	DryRun             bool
	Listen             string
	ContainerReachable bool
}

// backupSuffix is the crash-safety copy of the original config: if the
// gate process is killed hard (SIGKILL, power loss) mid-eval, the
// operator still has the unmodified config on disk.
const backupSuffix = ".benchgate.bak"

// signalGracePeriod is how long an eval gets to exit after the first
// forwarded SIGINT/SIGTERM before the gate restores the config and exits.
const signalGracePeriod = 3 * time.Second

func newGateCmd() *cobra.Command {
	var opts gateOptions
	cmd := &cobra.Command{
		Use:   "gate <config> -- <eval command>",
		Short: "Swap real gateway credentials for a local mock, then run the eval",
		Long: `Start a local mock gateway, rewrite the sandbox config so every real
credential value and gateway URL points at it, re-verify that no real
credential shape or real gateway reference remains, then run the eval
command. Afterwards the original config is restored.

The gate does not rely on network isolation: even with default public
egress, the model can only ever reach the mock, so no real quota is
spent and scores stay clean.

The gate refuses to run when a credential surface cannot be rewritten:
bind-mounted credential files and credentials injected by a compose
env_file. Remove the mount or inline the key so the gate can replace it.

Use --dry-run to apply, verify and restore without starting the eval.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = true
			return runGate(cmd, args[0], args[1:], opts)
		},
	}
	cmd.Flags().BoolVar(&opts.DryRun, "dry-run", false, "apply and verify the mock rewrite, restore the config, and exit without running the eval")
	cmd.Flags().StringVar(&opts.Listen, "listen", "127.0.0.1:0", "address for the mock gateway to listen on")
	cmd.Flags().BoolVar(&opts.ContainerReachable, "container-reachable", false, "bind the mock on all interfaces and write a base URL that containers can reach")
	return cmd
}

// runGate is the m3 milestone: mock injection, config rewrite, re-verify
// zero real egress surfaces, then hand control to the eval.
func runGate(cmd *cobra.Command, configPath string, evalCmd []string, opts gateOptions) error {
	if !opts.DryRun && len(evalCmd) == 0 {
		return fmt.Errorf("gate needs the eval command after `--`, or --dry-run")
	}

	// A backup left behind by an interrupted gate run holds the real
	// original bytes. Never treat the patched config as the original:
	// recover from that backup first and use it as this run's copy.
	backupPath := configPath + backupSuffix
	var original []byte
	recoveredFromBackup := false
	if backupBytes, err := os.ReadFile(backupPath); err == nil {
		if restoreErr := restoreConfig(configPath, "", backupBytes); restoreErr != nil {
			return fmt.Errorf("recover config %s from existing backup %s: %w; backup left intact", configPath, backupPath, restoreErr)
		}
		original = backupBytes
		recoveredFromBackup = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("existing backup %s cannot be read: %w; fix or remove it before gating", backupPath, err)
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	if blocked := unmockableSurfaces(cfg); len(blocked) > 0 {
		return fmt.Errorf("gate cannot remove credentials it cannot rewrite: %s; remove the mount or inline the key, then re-run", strings.Join(blocked, "; "))
	}

	envExposures := detect.ScanEnvOccurrences(cfg.AllEnvOccurrences())
	if len(envExposures) == 0 {
		fmt.Fprintln(out, "gate: no credential findings in the config; nothing to mock")
		if recoveredFromBackup {
			if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove recovered backup %s: %w", backupPath, err)
			}
		}
		if opts.DryRun {
			return nil
		}
		code, runErr, interrupted := runEval(evalCmd, nil)
		if interrupted {
			return errors.New("eval interrupted by repeated termination signal")
		}
		if runErr != nil {
			return runErr
		}
		return finishEval(cmd, code, runErr)
	}

	listen := opts.Listen
	if opts.ContainerReachable && !cmd.Flags().Changed("listen") {
		listen = "0.0.0.0:0"
	}
	if opts.ContainerReachable && !containerReachableListen(listen) {
		return fmt.Errorf("--container-reachable needs a listen address a container can dial, got %q (try --listen 0.0.0.0:0)", listen)
	}

	gw, err := mocks.StartGateway(listen)
	if err != nil {
		return fmt.Errorf("start mock gateway: %w", err)
	}
	stop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = gw.Stop(ctx)
	}

	mockURL := gw.BaseURL()
	if opts.ContainerReachable {
		host, ok := mocks.HostGatewayHost()
		if !ok {
			stop()
			return fmt.Errorf("--container-reachable: no non-loopback host address found to advertise to containers")
		}
		mockURL = gw.BaseURLForHost(host)
	}

	replacements := mocks.PlanRewrite(cfg, mockURL)

	if !recoveredFromBackup {
		original, err = os.ReadFile(configPath)
		if err != nil {
			stop()
			return fmt.Errorf("read config for backup: %w", err)
		}
		if err := writeBackup(backupPath, original); err != nil {
			stop()
			return fmt.Errorf("write backup %s: %w", backupPath, err)
		}
	}

	restoreDone := false
	var restoreErr error
	restore := func() error {
		if restoreDone {
			return restoreErr
		}
		restoreDone = true
		restoreErr = restoreConfig(configPath, backupPath, original)
		if restoreErr != nil {
			restoreErr = fmt.Errorf("restore original config %s failed; backup kept at %s: %w", configPath, backupPath, restoreErr)
		}
		return restoreErr
	}
	// Restore on every return path; exit paths call restore explicitly
	// first because os.Exit would skip defers.
	defer func() { _ = restore() }()

	failAfterBackup := func(primary error, restoredNote string) error {
		if rerr := restore(); rerr != nil {
			return fmt.Errorf("%w; additionally failed to restore the original config: %w", primary, rerr)
		}
		if restoredNote != "" {
			return fmt.Errorf("%w; %s", primary, restoredNote)
		}
		return primary
	}

	if err := mocks.RewriteFile(configPath, configPath, replacements, mockURL); err != nil {
		stop()
		return failAfterBackup(fmt.Errorf("rewrite config for mock gateway: %w", err), "original config restored")
	}

	patched, err := config.Load(configPath)
	if err != nil {
		stop()
		return failAfterBackup(fmt.Errorf("re-parse patched config: %w", err), "original config restored")
	}
	if problems := mocks.VerifyPatched(patched); len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(cmd.ErrOrStderr(), "gate: re-verify failed: %s\n", p)
		}
		stop()
		return failAfterBackup(errors.New("patched config still exposes real credentials"), "original config restored")
	}

	fmt.Fprintf(out, "gate: mock gateway at %s\n", mockURL)
	for _, r := range replacements {
		fmt.Fprintf(out, "  %-28s %s -> %s  (%s)\n", r.EnvVar, r.Kind, r.To, r.From)
	}
	fmt.Fprintln(out, "gate: re-verified — no real credential shapes and no real gateway endpoints remain in the patched config")

	if opts.DryRun {
		stop()
		if rerr := restore(); rerr != nil {
			return rerr
		}
		fmt.Fprintln(out, "gate: dry run complete — config restored, eval not started")
		return nil
	}

	code, runErr, interrupted := runEval(evalCmd, []string{"BENCHGATE_MOCK_URL=" + mockURL})
	if interrupted {
		stop()
		if rerr := restore(); rerr != nil {
			return fmt.Errorf("eval interrupted by repeated termination signal; %w", rerr)
		}
		return errors.New("eval interrupted by repeated termination signal; original config restored")
	}
	if runErr != nil {
		stop()
		return failAfterBackup(runErr, "original config restored")
	}

	fmt.Fprintf(out, "gate: eval exited with code %d; mock gateway served %d request(s) during the eval\n", code, len(gw.Requests()))
	stop()
	if rerr := restore(); rerr != nil {
		if code != 0 {
			return fmt.Errorf("eval exited with code %d; %w", code, rerr)
		}
		return rerr
	}
	return finishEval(cmd, code, runErr)
}

// finishEval maps an eval result to the benchgate exit code.
func finishEval(cmd *cobra.Command, code int, runErr error) error {
	if runErr != nil {
		return runErr
	}
	if code != 0 {
		exitFunc(code)
	}
	return nil
}

// writeBackup creates the crash-safety copy without ever clobbering an
// existing backup. O_EXCL makes the existence check race-free.
func writeBackup(path string, original []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(original); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// restoreConfig atomically writes the original bytes back to configPath
// and verifies them on disk. Only after that succeeds is backupPath
// removed; a failed restore leaves the backup in place. An empty
// backupPath means the caller keeps the backup (recovery from an
// existing crash backup).
func restoreConfig(configPath, backupPath string, original []byte) error {
	mode := os.FileMode(0o644)
	if info, err := os.Stat(configPath); err == nil {
		if info.IsDir() {
			return fmt.Errorf("config path %s is a directory", configPath)
		}
		if info.Mode().Perm()&0o222 == 0 {
			return fmt.Errorf("config path %s is not writable (mode %#o)", configPath, info.Mode().Perm())
		}
		mode = info.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat config %s: %w", configPath, err)
	}

	dir := filepath.Dir(configPath)
	tmp, err := os.CreateTemp(dir, ".benchgate-restore-*")
	if err != nil {
		return fmt.Errorf("create temp restore file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(original); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp restore file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp restore file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp restore file: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("chmod temp restore file: %w", err)
	}
	if err := os.Rename(tmpPath, configPath); err != nil {
		return fmt.Errorf("replace config %s: %w", configPath, err)
	}
	cleanup = false

	got, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("verify restored config %s: %w", configPath, err)
	}
	if !bytes.Equal(got, original) {
		return fmt.Errorf("restored config %s does not match the original bytes", configPath)
	}
	if backupPath != "" {
		if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("config %s restored and verified, but removing backup %s failed: %w", configPath, backupPath, err)
		}
	}
	return nil
}

// unmockableSurfaces lists the credential surfaces gate cannot rewrite:
// bind-mounted credential files (their bytes stay readable in the
// container) and credentials injected through a compose env_file (their
// values are not in the config document). Running the eval behind any of
// them would make the gate's promise false, so the command refuses.
func unmockableSurfaces(cfg *config.SandboxConfig) []string {
	var blocked []string
	for _, ex := range detect.ScanMounts(cfg.Mounts) {
		blocked = append(blocked, fmt.Sprintf("bind-mounted credential file %s", ex.Path))
	}
	var envFileOccurrences []config.EnvOccurrence
	for _, occ := range cfg.AllEnvOccurrences() {
		if occ.Origin == config.EnvOriginEnvFile {
			envFileOccurrences = append(envFileOccurrences, occ)
		}
	}
	for _, ex := range detect.ScanEnvOccurrences(envFileOccurrences) {
		blocked = append(blocked, fmt.Sprintf("credential %s injected by env_file", ex.Path))
	}
	return blocked
}

// runEval execs the eval command with stdio passed through, forwarding
// SIGINT/SIGTERM so an interrupted eval does not leave the config
// patched behind a dead benchgate process. The first signal is forwarded
// to the eval process group; a second signal, or the grace period after
// the first, kills the eval and reports interrupted so the caller can
// restore the config and exit non-zero.
func runEval(evalCmd []string, extraEnv []string) (int, error, bool) {
	c := exec.Command(evalCmd[0], evalCmd[1:]...)
	c.Stdin = os.Stdin
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	// Put the eval in its own process group so a forwarded signal reaches
	// descendants too, not just the immediate child shell.
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if len(extraEnv) > 0 {
		c.Env = append(os.Environ(), extraEnv...)
	}

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)

	if err := c.Start(); err != nil {
		return 0, fmt.Errorf("start eval command: %w", err), false
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- c.Wait() }()

	var gotFirst bool
	var graceTimer *time.Timer
	var graceC <-chan time.Time
	stopGrace := func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}

	for {
		select {
		case sig := <-sigs:
			if !gotFirst {
				gotFirst = true
				forwardSignal(c, sig)
				graceTimer = time.NewTimer(signalGracePeriod)
				graceC = graceTimer.C
				continue
			}
			// Second termination signal: stop swallowing signals, stop the
			// eval, and let the caller restore and exit non-zero.
			signal.Stop(sigs)
			graceC = nil
			stopGrace()
			killEval(c)
			waitForChild(waitCh)
			return 0, nil, true
		case <-graceC:
			graceC = nil
			stopGrace()
			signal.Stop(sigs)
			killEval(c)
			waitForChild(waitCh)
			return 0, nil, true
		case err := <-waitCh:
			graceC = nil
			stopGrace()
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				// The eval's own exit code is the gate's exit code.
				return exitErr.ExitCode(), nil, false
			}
			if err != nil {
				return 0, fmt.Errorf("run eval command: %w", err), false
			}
			return 0, nil, false
		}
	}
}

// forwardSignal delivers sig to the eval's process group, falling back to
// the direct child if the group is gone.
func forwardSignal(c *exec.Cmd, sig os.Signal) {
	if c.Process == nil {
		return
	}
	if s, ok := sig.(syscall.Signal); ok {
		if err := syscall.Kill(-c.Process.Pid, s); err == nil {
			return
		}
	}
	_ = c.Process.Signal(sig)
}

// killEval force-stops the eval process group.
func killEval(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	if err := syscall.Kill(-c.Process.Pid, syscall.SIGKILL); err != nil {
		_ = c.Process.Kill()
	}
}

// waitForChild waits briefly for a killed eval to be reaped.
func waitForChild(waitCh <-chan error) {
	select {
	case <-waitCh:
	case <-time.After(2 * time.Second):
	}
}

// containerReachableListen reports whether addr binds an interface a
// container network can reach. A loopback-only mock would be written into
// the config and silently never answer, so --container-reachable rejects
// it up front.
func containerReachableListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	switch host {
	case "", "0.0.0.0", "::":
		return true
	case "localhost":
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && !ip.IsLoopback()
}
