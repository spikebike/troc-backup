package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"p2p-backup/internal/config"
)

// DefaultBackupHookTimeout is the default per-command timeout for backup hooks
// when hooks.timeout is omitted in client.yaml.
const DefaultBackupHookTimeout = 1 * time.Hour

// BackupHookPhase identifies which lifecycle stage is invoking a hook command.
type BackupHookPhase string

const (
	HookPhasePreBackup  BackupHookPhase = "pre_backup"
	HookPhasePostBackup BackupHookPhase = "post_backup"
	HookPhaseOnError    BackupHookPhase = "on_error"
	HookPhaseFinally    BackupHookPhase = "finally"
)

// BackupHookEnv supplies read-only backup metadata exposed to hook subprocesses
// via TBR_* environment variables. Secret keys (mnemonic, host_key, shared_key,
// MasterKey) are intentionally excluded.
type BackupHookEnv struct {
	BackupDirs    []string
	DBPath        string
	ConfigPath    string
	HostName      string
	BackupID      int64
	BackupStatus  string
	FilesTotal    int64
	FilesChanged  int64
	FilesUploaded int64
	BytesUploaded int64
	HookError     string
}

// ParseHookTimeout parses hooks.timeout from client.yaml.
// Empty string defaults to DefaultBackupHookTimeout (1h); "0" disables timeouts.
func ParseHookTimeout(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultBackupHookTimeout, nil
	}
	if trimmed == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("invalid hooks.timeout %q: %w (examples: 30m, 1h, 120s, or 0 for unlimited)", raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("invalid hooks.timeout %q: duration cannot be negative", raw)
	}
	return d, nil
}

func cleanHookCommands(lists ...[]string) []string {
	var out []string
	for _, list := range lists {
		for _, raw := range list {
			if cmd := strings.TrimSpace(raw); cmd != "" {
				out = append(out, cmd)
			}
		}
	}
	return out
}

// MergeBackupHooks combines client.yaml hooks with CLI --*-hook flags.
// When disableAll is true (--no-hooks), an empty HooksConfig is returned.
func MergeBackupHooks(base config.HooksConfig, cliPre, cliPost, cliOnError, cliFinally []string, disableAll bool) config.HooksConfig {
	if disableAll {
		return config.HooksConfig{}
	}
	return config.HooksConfig{
		PreBackup:          cleanHookCommands(base.PreBackup, cliPre),
		PostBackup:         cleanHookCommands(base.PostBackup, cliPost),
		OnError:            cleanHookCommands(base.OnError, cliOnError),
		Finally:            cleanHookCommands(base.Finally, cliFinally),
		Timeout:            strings.TrimSpace(base.Timeout),
		ContinueOnPreError: base.ContinueOnPreError,
	}
}

func buildHookEnviron(phase BackupHookPhase, env BackupHookEnv) []string {
	base := os.Environ()
	overrides := map[string]string{
		"TBR_HOOK_PHASE":    string(phase),
		"TBR_BACKUP_DIRS":   strings.Join(env.BackupDirs, string(os.PathListSeparator)),
		"TBR_DB_PATH":       env.DBPath,
		"TBR_CONFIG_PATH":   env.ConfigPath,
		"TBR_HOST_NAME":     env.HostName,
		"TBR_BACKUP_ID":     strconv.FormatInt(env.BackupID, 10),
		"TBR_BACKUP_STATUS": env.BackupStatus,
		"TBR_FILES_TOTAL":   strconv.FormatInt(env.FilesTotal, 10),
		"TBR_FILES_CHANGED": strconv.FormatInt(env.FilesChanged, 10),
		"TBR_FILES_UPLOADED": strconv.FormatInt(env.FilesUploaded, 10),
		"TBR_BYTES_UPLOADED": strconv.FormatInt(env.BytesUploaded, 10),
		"TBR_HOOK_ERROR":    env.HookError,
	}

	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			if _, replaced := overrides[kv[:eq]]; replaced {
				continue
			}
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

// HookRunner executes pre_backup, post_backup, on_error, and finally shell commands.
type HookRunner struct {
	Hooks   config.HooksConfig
	Timeout time.Duration
	Output  io.Writer
	Verbose bool
}

// NewHookRunner validates hooks.Timeout and returns a configured HookRunner.
func NewHookRunner(hooks config.HooksConfig, out io.Writer, verbose bool) (*HookRunner, error) {
	timeout, err := ParseHookTimeout(hooks.Timeout)
	if err != nil {
		return nil, err
	}
	return &HookRunner{
		Hooks:   hooks,
		Timeout: timeout,
		Output:  out,
		Verbose: verbose,
	}, nil
}

func (r *HookRunner) output() io.Writer {
	if r != nil && r.Output != nil {
		return r.Output
	}
	return os.Stderr
}

func (r *HookRunner) runSingleHook(ctx context.Context, phase BackupHookPhase, idx, total int, cmdStr string, env BackupHookEnv) error {
	if ctx == nil {
		ctx = context.Background()
	}
	cmdCtx := ctx
	var cancel context.CancelFunc
	if r.Timeout > 0 {
		cmdCtx, cancel = context.WithTimeout(ctx, r.Timeout)
		defer cancel()
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(cmdCtx, "cmd.exe", "/C", cmdStr)
	} else {
		cmd = exec.CommandContext(cmdCtx, "sh", "-c", cmdStr)
	}
	cmd.Env = buildHookEnviron(phase, env)
	cmd.Stdout = r.output()
	cmd.Stderr = r.output()
	cmd.WaitDelay = 5 * time.Second
	configureHookProcessGroup(cmd)

	start := time.Now()
	log.Printf("[hook:%s %d/%d] Running: %s", phase, idx, total, cmdStr)
	err := cmd.Run()
	elapsed := time.Since(start).Round(time.Millisecond)
	if err != nil {
		if r.Timeout > 0 && errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%s hook %d/%d timed out after %s: %w", phase, idx, total, r.Timeout, err)
		}
		return fmt.Errorf("%s hook %d/%d failed after %s: %w", phase, idx, total, elapsed, err)
	}
	if r.Verbose {
		log.Printf("[hook:%s %d/%d] Completed in %s.", phase, idx, total, elapsed)
	}
	return nil
}

// RunPreBackup executes pre_backup commands sequentially before crawling starts.
// By default (ContinueOnPreError == false), it stops on the first error so the
// backup aborts rather than archiving a partial database dump or unmounted snapshot.
func (r *HookRunner) RunPreBackup(ctx context.Context, env BackupHookEnv) error {
	if r == nil || len(r.Hooks.PreBackup) == 0 {
		return nil
	}
	total := len(r.Hooks.PreBackup)
	for i, cmdStr := range r.Hooks.PreBackup {
		if err := r.runSingleHook(ctx, HookPhasePreBackup, i+1, total, cmdStr, env); err != nil {
			if r.Hooks.ContinueOnPreError {
				log.Printf("Warning: %v (continue_on_pre_error=true, continuing)", err)
				continue
			}
			return err
		}
	}
	return nil
}

// RunPostBackup executes post_backup commands sequentially after a clean backup
// completes, failing fast on the first non-zero exit.
func (r *HookRunner) RunPostBackup(ctx context.Context, env BackupHookEnv) error {
	if r == nil || len(r.Hooks.PostBackup) == 0 {
		return nil
	}
	total := len(r.Hooks.PostBackup)
	for i, cmdStr := range r.Hooks.PostBackup {
		if err := r.runSingleHook(ctx, HookPhasePostBackup, i+1, total, cmdStr, env); err != nil {
			return err
		}
	}
	return nil
}

// RunOnError executes all on_error commands best-effort so one failing alert
// channel does not suppress subsequent notifications.
func (r *HookRunner) RunOnError(ctx context.Context, env BackupHookEnv) error {
	if r == nil || len(r.Hooks.OnError) == 0 {
		return nil
	}
	total := len(r.Hooks.OnError)
	var errs []error
	for i, cmdStr := range r.Hooks.OnError {
		if err := r.runSingleHook(ctx, HookPhaseOnError, i+1, total, cmdStr, env); err != nil {
			log.Printf("Warning: %v", err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// RunFinally executes all finally cleanup commands best-effort regardless of
// earlier failures.
func (r *HookRunner) RunFinally(ctx context.Context, env BackupHookEnv) error {
	if r == nil || len(r.Hooks.Finally) == 0 {
		return nil
	}
	total := len(r.Hooks.Finally)
	var errs []error
	for i, cmdStr := range r.Hooks.Finally {
		if err := r.runSingleHook(ctx, HookPhaseFinally, i+1, total, cmdStr, env); err != nil {
			log.Printf("Warning: %v", err)
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
