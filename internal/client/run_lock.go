package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrRunLocked indicates another mutating client process currently holds the
// exclusive kernel flock on backup.db.lock.
var ErrRunLocked = errors.New("another client operation is already holding the database lock")

// RunLockInfo stores diagnostic metadata inside backup.db.lock while held so
// contending processes can report the active holder's PID, command, and start time.
type RunLockInfo struct {
	PID       int    `json:"pid"`
	Command   string `json:"command"`
	Hostname  string `json:"hostname,omitempty"`
	StartedAt string `json:"started_at"`
}

// RunLock holds an exclusive kernel-managed flock(2) on <sqlite_path>.lock.
// If the process crashes or receives SIGKILL, the kernel automatically releases
// the lock as soon as the file descriptor is closed.
type RunLock struct {
	Path string
	Info RunLockInfo

	mu   sync.Mutex
	file *os.File
}

// RunLockPath returns the canonical ".lock" sidecar path for dbPath, or "" for
// in-memory SQLite databases.
func RunLockPath(dbPath string) string {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, "file:") || strings.Contains(trimmed, "mode=memory") {
		return ""
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		absPath = filepath.Clean(trimmed)
	}
	return absPath + ".lock"
}

func openPrivateLockFile(lockPath string) (*os.File, error) {
	if parent := filepath.Dir(lockPath); parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0700); err != nil {
			return nil, fmt.Errorf("create lockfile directory %s: %w", parent, err)
		}
	}
	var fd int
	var err error
	for {
		fd, err = syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: lockPath, Err: err}
	}
	f := os.NewFile(uintptr(fd), lockPath)
	_ = f.Chmod(0600)
	return f, nil
}

func readLockHolderInfo(f *os.File) (RunLockInfo, bool) {
	var buf [2048]byte
	n, _ := f.ReadAt(buf[:], 0)
	if n <= 0 {
		return RunLockInfo{}, false
	}
	var info RunLockInfo
	if err := json.Unmarshal(buf[:n], &info); err != nil || info.PID <= 0 {
		return RunLockInfo{}, false
	}
	return info, true
}

// AcquireRunLock acquires an exclusive kernel flock(2) for dbPath. When
// waitTimeout <= 0, it fails immediately with an error wrapping ErrRunLocked if
// another process holds the lock; when waitTimeout > 0, it polls until the lock
// becomes available, waitTimeout elapses, or ctx is cancelled.
func AcquireRunLock(ctx context.Context, dbPath string, command string, waitTimeout time.Duration) (*RunLock, error) {
	lockPath := RunLockPath(dbPath)
	if lockPath == "" {
		return &RunLock{}, nil
	}

	f, err := openPrivateLockFile(lockPath)
	if err != nil {
		return nil, fmt.Errorf("open lockfile %s: %w", lockPath, err)
	}

	var deadline time.Time
	if waitTimeout > 0 {
		deadline = time.Now().Add(waitTimeout)
	}

	for {
		flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if flockErr == nil {
			break
		}
		if flockErr == syscall.EINTR {
			continue
		}
		if !errors.Is(flockErr, syscall.EWOULDBLOCK) && !errors.Is(flockErr, syscall.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("flock %s: %w", lockPath, flockErr)
		}

		if waitTimeout <= 0 || time.Now().After(deadline) {
			holder, ok := readLockHolderInfo(f)
			_ = f.Close()
			if ok {
				hostNote := ""
				if holder.Hostname != "" {
					hostNote = " on " + holder.Hostname
				}
				return nil, fmt.Errorf("%w: cannot run %q on %s (held by pid %d%s running %q since %s); pass --wait-lock <duration> to wait",
					ErrRunLocked, command, dbPath, holder.PID, hostNote, holder.Command, holder.StartedAt)
			}
			return nil, fmt.Errorf("%w: cannot run %q on %s (lockfile %s is held by another client process); pass --wait-lock <duration> to wait",
				ErrRunLocked, command, dbPath, lockPath)
		}

		sleepDur := 100 * time.Millisecond
		if rem := time.Until(deadline); rem > 0 && rem < sleepDur {
			sleepDur = rem
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, ctx.Err()
		case <-time.After(sleepDur):
		}
	}

	host, _ := os.Hostname()
	info := RunLockInfo{
		PID:       os.Getpid(),
		Command:   command,
		Hostname:  strings.TrimSpace(host),
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if raw, jErr := json.Marshal(info); jErr == nil {
		_ = f.Truncate(0)
		_, _ = f.WriteAt(raw, 0)
		_ = f.Sync()
	}

	return &RunLock{
		Path: lockPath,
		Info: info,
		file: f,
	}, nil
}

// Release clears diagnostic metadata, unlocks the kernel flock, and closes the
// descriptor. The empty 0600 lockfile inode is intentionally left on disk so
// concurrent waiters never race across unlink + re-create on distinct inodes.
func (l *RunLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	_ = f.Truncate(0)
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return f.Close()
}
