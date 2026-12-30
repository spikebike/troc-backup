package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"p2p-backup/internal/config"
)

func TestParseHookTimeoutAndMerge(t *testing.T) {
	if d, err := ParseHookTimeout(""); err != nil || d != DefaultBackupHookTimeout {
		t.Fatalf("ParseHookTimeout('') = (%v, %v), want (%v, nil)", d, err, DefaultBackupHookTimeout)
	}
	if d, err := ParseHookTimeout("0"); err != nil || d != 0 {
		t.Fatalf("ParseHookTimeout('0') = (%v, %v), want (0, nil)", d, err)
	}
	if d, err := ParseHookTimeout("15m"); err != nil || d != 15*time.Minute {
		t.Fatalf("ParseHookTimeout('15m') = (%v, %v), want (15m, nil)", d, err)
	}
	if _, err := ParseHookTimeout("-5s"); err == nil {
		t.Fatal("expected error for negative hooks.timeout")
	}
	if _, err := ParseHookTimeout("not-a-duration"); err == nil {
		t.Fatal("expected error for invalid hooks.timeout")
	}

	base := config.HooksConfig{
		PreBackup:          []string{"echo pre1", "  "},
		PostBackup:         []string{"echo post1"},
		OnError:            []string{"echo err1"},
		Finally:            []string{"echo fin1"},
		Timeout:            "10m",
		ContinueOnPreError: true,
	}
	merged := MergeBackupHooks(base, []string{"echo pre2"}, []string{"echo post2"}, []string{"echo err2"}, []string{"echo fin2"}, false)
	if !reflect.DeepEqual(merged.PreBackup, []string{"echo pre1", "echo pre2"}) {
		t.Fatalf("PreBackup = %v", merged.PreBackup)
	}
	if !reflect.DeepEqual(merged.PostBackup, []string{"echo post1", "echo post2"}) {
		t.Fatalf("PostBackup = %v", merged.PostBackup)
	}
	if !reflect.DeepEqual(merged.OnError, []string{"echo err1", "echo err2"}) {
		t.Fatalf("OnError = %v", merged.OnError)
	}
	if !reflect.DeepEqual(merged.Finally, []string{"echo fin1", "echo fin2"}) {
		t.Fatalf("Finally = %v", merged.Finally)
	}
	if merged.Timeout != "10m" || !merged.ContinueOnPreError {
		t.Fatalf("expected timeout/continue_on_pre_error preserved, got %+v", merged)
	}

	disabled := MergeBackupHooks(base, []string{"echo pre2"}, []string{"echo post2"}, nil, nil, true)
	if disabled.HasAny() {
		t.Fatalf("expected --no-hooks to clear all hooks, got %+v", disabled)
	}
}

func TestHookRunnerPhasesOrderEnvAndSecrets(t *testing.T) {
	tmp := t.TempDir()
	logFile := filepath.Join(tmp, "order.log")

	var out bytes.Buffer
	runner, err := NewHookRunner(config.HooksConfig{
		PreBackup: []string{
			`printf "pre1:%s:%s:%s\n" "$TBR_HOOK_PHASE" "$TBR_BACKUP_STATUS" "$TBR_HOST_NAME" >> ` + logFile,
			`printf "pre2:%s\n" "$TBR_BACKUP_DIRS" >> ` + logFile,
		},
		PostBackup: []string{
			`printf "post:%s:%s:%s:%s:%s\n" "$TBR_HOOK_PHASE" "$TBR_BACKUP_ID" "$TBR_BACKUP_STATUS" "$TBR_FILES_CHANGED" "$TBR_BYTES_UPLOADED" >> ` + logFile,
		},
		OnError: []string{
			`printf "onerror:%s\n" "$TBR_HOOK_ERROR" >> ` + logFile,
		},
		Finally: []string{
			`printf "finally:%s:%s\n" "$TBR_HOOK_PHASE" "$TBR_BACKUP_ID" >> ` + logFile,
		},
		Timeout: "30s",
	}, &out, true)
	if err != nil {
		t.Fatalf("NewHookRunner: %v", err)
	}

	env := BackupHookEnv{
		BackupDirs:    []string{"/data/a", "/data/b"},
		DBPath:        filepath.Join(tmp, "backup.db"),
		ConfigPath:    filepath.Join(tmp, "client.yaml"),
		HostName:      "web-01",
		BackupStatus:  "running",
	}

	// Verify buildHookEnviron includes TBR_* metadata and never injects key material.
	builtEnv := buildHookEnviron(HookPhasePreBackup, env)
	joined := strings.Join(builtEnv, "\n")
	if !strings.Contains(joined, "TBR_HOOK_PHASE=pre_backup") || !strings.Contains(joined, "TBR_HOST_NAME=web-01") {
		t.Fatalf("expected TBR_* vars in hook env")
	}
	for _, forbidden := range []string{"TBR_MNEMONIC=", "TBR_HOST_KEY=", "TBR_SHARED_KEY=", "TBR_MASTER_KEY="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("hook env must never expose secret %s", forbidden)
		}
	}

	ctx := context.Background()
	if err := runner.RunPreBackup(ctx, env); err != nil {
		t.Fatalf("RunPreBackup: %v", err)
	}

	env.BackupID = 42
	env.BackupStatus = "completed"
	env.FilesTotal = 100
	env.FilesChanged = 7
	env.FilesUploaded = 5
	env.BytesUploaded = 123456
	if err := runner.RunPostBackup(ctx, env); err != nil {
		t.Fatalf("RunPostBackup: %v", err)
	}
	if err := runner.RunFinally(ctx, env); err != nil {
		t.Fatalf("RunFinally: %v", err)
	}

	gotBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read order.log: %v", err)
	}
	wantLines := []string{
		"pre1:pre_backup:running:web-01",
		"pre2:/data/a" + string(os.PathListSeparator) + "/data/b",
		"post:post_backup:42:completed:7:123456",
		"finally:finally:42",
	}
	gotLines := strings.Split(strings.TrimSpace(string(gotBytes)), "\n")
	if !reflect.DeepEqual(gotLines, wantLines) {
		t.Fatalf("hook execution log:\ngot:  %v\nwant: %v", gotLines, wantLines)
	}
}

func TestHookRunnerFailFastContinueAndBestEffort(t *testing.T) {
	tmp := t.TempDir()
	marker := filepath.Join(tmp, "marker.log")

	// 1. Default pre_backup fails fast on first error (second pre command does not run).
	runner, err := NewHookRunner(config.HooksConfig{
		PreBackup: []string{
			`echo "pre1" >> ` + marker + ` && exit 9`,
			`echo "pre2_should_not_run" >> ` + marker,
		},
		OnError: []string{
			`echo "err1:$TBR_HOOK_ERROR" >> ` + marker + ` && exit 2`,
			`echo "err2_still_runs" >> ` + marker,
		},
		Finally: []string{
			`echo "fin1" >> ` + marker + ` && exit 3`,
			`echo "fin2_still_runs" >> ` + marker,
		},
	}, &bytes.Buffer{}, false)
	if err != nil {
		t.Fatalf("NewHookRunner: %v", err)
	}

	preErr := runner.RunPreBackup(context.Background(), BackupHookEnv{BackupStatus: "running"})
	if preErr == nil {
		t.Fatal("expected RunPreBackup to fail when first command exits 9")
	}
	env := BackupHookEnv{BackupStatus: "failed", HookError: preErr.Error()}
	if onErr := runner.RunOnError(context.Background(), env); onErr == nil {
		t.Fatal("expected RunOnError to report failing first on_error command while still running second")
	}
	if finErr := runner.RunFinally(context.Background(), env); finErr == nil {
		t.Fatal("expected RunFinally to report failing first finally command while still running second")
	}

	content, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	s := string(content)
	if strings.Contains(s, "pre2_should_not_run") {
		t.Fatalf("pre2 should not have executed after pre1 failed:\n%s", s)
	}
	if !strings.Contains(s, "err2_still_runs") {
		t.Fatalf("expected second on_error command to run best-effort:\n%s", s)
	}
	if !strings.Contains(s, "fin2_still_runs") {
		t.Fatalf("expected second finally command to run best-effort:\n%s", s)
	}

	// 2. continue_on_pre_error: true continues past failing pre_backup command.
	marker2 := filepath.Join(tmp, "marker2.log")
	contRunner, err := NewHookRunner(config.HooksConfig{
		PreBackup: []string{
			`exit 5`,
			`echo "pre2_ran" >> ` + marker2,
		},
		ContinueOnPreError: true,
	}, &bytes.Buffer{}, false)
	if err != nil {
		t.Fatalf("NewHookRunner continue: %v", err)
	}
	if err := contRunner.RunPreBackup(context.Background(), BackupHookEnv{}); err != nil {
		t.Fatalf("expected RunPreBackup with continue_on_pre_error=true to return nil, got: %v", err)
	}
	c2, err := os.ReadFile(marker2)
	if err != nil || !strings.Contains(string(c2), "pre2_ran") {
		t.Fatalf("expected second pre_backup command to run with continue_on_pre_error=true, got %q err=%v", string(c2), err)
	}
}

func TestHookRunnerTimeout(t *testing.T) {
	runner, err := NewHookRunner(config.HooksConfig{
		PreBackup: []string{"sleep 10"},
		Timeout:   "150ms",
	}, &bytes.Buffer{}, false)
	if err != nil {
		t.Fatalf("NewHookRunner: %v", err)
	}

	start := time.Now()
	err = runner.RunPreBackup(context.Background(), BackupHookEnv{})
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("hook timeout took too long: %v", elapsed)
	}
}
