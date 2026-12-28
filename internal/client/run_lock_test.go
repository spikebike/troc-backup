package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunLockContentionWaitHandoffSymlinkGuardAnd0600(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "backup.db")

	// 1. In-memory DB paths are no-ops.
	if p := RunLockPath(":memory:"); p != "" {
		t.Fatalf("expected empty lock path for :memory:, got %q", p)
	}
	memLock, err := AcquireRunLock(ctx, ":memory:", "backup", 0)
	if err != nil {
		t.Fatalf("AcquireRunLock(:memory:): %v", err)
	}
	_ = memLock.Release()

	// 2. Acquire primary lock and verify 0600 permissions + diagnostic metadata.
	lock1, err := AcquireRunLock(ctx, dbPath, "backup", 0)
	if err != nil {
		t.Fatalf("AcquireRunLock #1: %v", err)
	}
	defer lock1.Release()

	fi, err := os.Lstat(lock1.Path)
	if err != nil {
		t.Fatalf("lstat lockfile: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected 0600 permissions on %s, got %04o", lock1.Path, perm)
	}

	// 3. Immediate contender (waitTimeout=0) fails fast with ErrRunLocked + holder PID/command.
	_, err = AcquireRunLock(ctx, dbPath, "prune", 0)
	if err == nil || !errors.Is(err, ErrRunLocked) {
		t.Fatalf("expected ErrRunLocked on immediate contention, got: %v", err)
	}
	pidStr := fmt.Sprintf("pid %d", os.Getpid())
	if !strings.Contains(err.Error(), pidStr) || !strings.Contains(err.Error(), `"backup"`) {
		t.Fatalf("expected diagnostic PID (%s) and holder command in error, got: %v", pidStr, err)
	}

	// 4. Context cancellation aborts a waiting contender promptly.
	cancelCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	_, err = AcquireRunLock(cancelCtx, dbPath, "prune", 5*time.Second)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded when wait cancelled, got: %v", err)
	}

	// 5. --wait-lock handoff: contender waits while lock1 is held and acquires as soon as lock1 releases.
	go func() {
		time.Sleep(150 * time.Millisecond)
		_ = lock1.Release()
	}()
	lock2, err := AcquireRunLock(ctx, dbPath, "prune", 3*time.Second)
	if err != nil {
		t.Fatalf("expected waiting contender to acquire lock after release, got: %v", err)
	}
	if lock2.Info.Command != "prune" {
		t.Fatalf("expected lock2 command='prune', got %+v", lock2.Info)
	}
	if err := lock2.Release(); err != nil {
		t.Fatalf("lock2.Release: %v", err)
	}
	// Double Release is idempotent.
	if err := lock2.Release(); err != nil {
		t.Fatalf("idempotent lock2.Release: %v", err)
	}

	// 6. O_NOFOLLOW guard: refuse a symlinked .lock path without touching target.
	symDBPath := filepath.Join(tmp, "sym.db")
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatalf("write victim: %v", err)
	}
	if err := os.Symlink(victim, symDBPath+".lock"); err != nil {
		t.Fatalf("symlink .lock: %v", err)
	}
	if _, err := AcquireRunLock(ctx, symDBPath, "backup", 0); err == nil {
		t.Fatalf("expected AcquireRunLock to reject terminal symlink at .lock")
	}
	gotVictim, _ := os.ReadFile(victim)
	if string(gotVictim) != "untouched" {
		t.Fatalf("symlink target was modified: %q", string(gotVictim))
	}
}
