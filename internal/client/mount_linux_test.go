//go:build linux

package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"lukechampine.com/blake3"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/db"
)

func TestRunMountLinuxE2E(t *testing.T) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("skipping FUSE mount test: /dev/fuse unavailable: %v", err)
	}
	if _, err := exec.LookPath("fusermount3"); err != nil {
		if _, err2 := exec.LookPath("fusermount"); err2 != nil {
			t.Skip("skipping FUSE mount test: neither fusermount3 nor fusermount found in PATH")
		}
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "source")
	mountDir := filepath.Join(tmp, "mnt")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	if err := os.MkdirAll(mountDir, 0755); err != nil {
		t.Fatalf("mkdir mountDir: %v", err)
	}

	key := bytes.Repeat([]byte{0x33}, crypto.KeySize)
	dbPath := filepath.Join(tmp, "backup.db")
	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	mockRPC := newCountingMountRPCClient(0)

	runBackup := func(backupID int64, blockSize int) {
		dbJobChan := make(chan db.DBJob, 256)
		dbDone := db.StartDBWriter(database, dbJobChan)
		resCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "INSERT INTO backups (id, start_time, status) VALUES (?, CURRENT_TIMESTAMP, 'running')",
			Args:       []any{backupID},
			ResultChan: resCh,
		}
		if res := <-resCh; res.Err != nil {
			t.Fatalf("insert backup %d: %v", backupID, res.Err)
		}

		jobChan := make(chan FileJob, 64)
		uploadChan := make(chan UploadJob, 64)
		archiveChan := make(chan FileArchive, 64)
		stats := NewBackupStats()
		uploader := NewUploader(dbJobChan, uploadChan, mockRPC, 2, 16, false, false, backupID, stats)
		sm := NewStateManager(database, dbJobChan, archiveChan, false)
		cp := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 16, 2)
		cp.SetBlockSize(blockSize)
		crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 2, false)

		go sm.Start()
		uploader.Start()
		cp.Start(jobChan)
		crawler.Start(backupID)
		cp.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		sm.Wait()

		finCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
			Args:       []any{backupID},
			ResultChan: finCh,
		}
		if res := <-finCh; res.Err != nil {
			t.Fatalf("complete backup %d: %v", backupID, res.Err)
		}
		close(dbJobChan)
		<-dbDone
	}

	// --- Snapshot #1 fixture (64 KiB blocks) ---
	subDir := filepath.Join(srcDir, "sub")
	emptyDir := filepath.Join(srcDir, "empty_dir")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.MkdirAll(emptyDir, 0750); err != nil {
		t.Fatalf("mkdir empty_dir: %v", err)
	}
	_ = os.Chmod(emptyDir, 0750)

	bigV1 := make([]byte, 300*1024) // ~5 chunks at 64 KiB
	_, _ = rand.Read(bigV1)
	if err := os.WriteFile(filepath.Join(srcDir, "big.bin"), bigV1, 0644); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}
	hlContent := []byte("shared hardlink payload for FUSE inode test")
	hlA := filepath.Join(srcDir, "hl_a.txt")
	hlB := filepath.Join(subDir, "hl_b.txt")
	if err := os.WriteFile(hlA, hlContent, 0640); err != nil {
		t.Fatalf("write hl_a.txt: %v", err)
	}
	if err := os.Link(hlA, hlB); err != nil {
		t.Fatalf("link hl_b.txt: %v", err)
	}
	if err := os.Symlink("../big.bin", filepath.Join(subDir, "link_to_big")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "deleted_in_v2.txt"), []byte("only in v1"), 0644); err != nil {
		t.Fatalf("write deleted_in_v2.txt: %v", err)
	}

	runBackup(1, 64*1024)

	// --- Snapshot #2 fixture (128 KiB blocks) ---
	bigV2 := make([]byte, 320*1024)
	_, _ = rand.Read(bigV2)
	if err := os.WriteFile(filepath.Join(srcDir, "big.bin"), bigV2, 0644); err != nil {
		t.Fatalf("write big.bin v2: %v", err)
	}
	futureTS := time.Now().Add(10 * time.Second)
	_ = os.Chtimes(filepath.Join(srcDir, "big.bin"), futureTS, futureTS)
	if err := os.Remove(filepath.Join(srcDir, "deleted_in_v2.txt")); err != nil {
		t.Fatalf("remove deleted_in_v2.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "added_in_v2.txt"), []byte("hello from v2"), 0644); err != nil {
		t.Fatalf("write added_in_v2.txt: %v", err)
	}

	runBackup(2, 128*1024)

	// Insert an in-flight backup #3 ('running') to verify it is hidden until completed.
	if _, err := database.Exec(`INSERT INTO backups (id, start_time, status) VALUES (3, CURRENT_TIMESTAMP, 'running')`); err != nil {
		t.Fatalf("insert running backup #3: %v", err)
	}

	roDB, err := db.OpenClientDBReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenClientDBReadOnly: %v", err)
	}
	defer roDB.Close()

	mountCtx, cancelMount := context.WithCancel(context.Background())
	readyCh := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- RunMount(mountCtx, MountOptions{
			DB:         roDB,
			RPCClient:  mockRPC,
			DataKey:    key,
			MountPoint: mountDir,
			CacheMB:    32,
			Verbose:    true,
			Ready:      readyCh,
		})
	}()

	select {
	case <-readyCh:
	case err := <-errCh:
		if err != nil && (strings.Contains(err.Error(), "permission denied") || strings.Contains(err.Error(), "operation not permitted") || strings.Contains(err.Error(), "fusermount")) {
			t.Skipf("skipping FUSE E2E test in restricted environment: %v", err)
		}
		t.Fatalf("RunMount failed to start: %v", err)
	case <-time.After(10 * time.Second):
		cancelMount()
		t.Fatal("timed out waiting for FUSE mount to become ready")
	}

	defer func() {
		cancelMount()
		select {
		case err := <-errCh:
			if err != nil {
				t.Errorf("RunMount returned error on unmount: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("timed out waiting for RunMount to unmount cleanly")
		}
	}()

	relSrc := strings.TrimPrefix(filepath.Clean(srcDir), "/")
	snap1Root := filepath.Join(mountDir, "by-id", "1", relSrc)
	snap2Root := filepath.Join(mountDir, "by-id", "2", relSrc)

	// 1. Verify top-level layout: by-id/1, by-id/2, latest -> by-id/2 (running #3 hidden), by-date/*_id1 & *_id2.
	latestTarget, err := os.Readlink(filepath.Join(mountDir, "latest"))
	if err != nil {
		t.Fatalf("readlink latest: %v", err)
	}
	if latestTarget != "by-id/2" {
		t.Fatalf("latest symlink = %q, want %q", latestTarget, "by-id/2")
	}
	if _, err := os.Stat(filepath.Join(mountDir, "by-id", "3")); !os.IsNotExist(err) {
		t.Fatalf("expected in-flight backup #3 to be hidden, got err=%v", err)
	}

	dateEntries, err := os.ReadDir(filepath.Join(mountDir, "by-date"))
	if err != nil {
		t.Fatalf("readdir by-date: %v", err)
	}
	if len(dateEntries) != 2 {
		t.Fatalf("expected 2 by-date entries, got %d", len(dateEntries))
	}
	// Resolve file through by-date symlink to confirm relative ../by-id/<id> link works.
	viaDateData, err := os.ReadFile(filepath.Join(mountDir, "by-date", dateEntries[1].Name(), relSrc, "added_in_v2.txt"))
	if err != nil {
		t.Fatalf("read via by-date symlink: %v", err)
	}
	if string(viaDateData) != "hello from v2" {
		t.Fatalf("via by-date content = %q, want %q", string(viaDateData), "hello from v2")
	}

	// 2. Verify point-in-time snapshot isolation (deleted_in_v2.txt in #1 only; added_in_v2.txt in #2 only).
	if got, err := os.ReadFile(filepath.Join(snap1Root, "deleted_in_v2.txt")); err != nil || string(got) != "only in v1" {
		t.Fatalf("snap1 deleted_in_v2.txt = %q, err=%v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(snap2Root, "deleted_in_v2.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected deleted_in_v2.txt to be absent in snap2, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(snap1Root, "added_in_v2.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected added_in_v2.txt to be absent in snap1, err=%v", err)
	}

	// 3. Verify random-access ReadAt across chunk boundaries and full BLAKE3 integrity on both snapshots (mixed block sizes).
	verifyBigFile := func(path string, want []byte) {
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("open %s: %v", path, err)
		}
		defer f.Close()

		// Cross-chunk random-access ReadAt
		sliceBuf := make([]byte, 4096)
		off := int64(64*1024 - 1024)
		n, err := f.ReadAt(sliceBuf, off)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("ReadAt(%s, %d): %v", path, off, err)
		}
		if !bytes.Equal(sliceBuf[:n], want[off:off+int64(n)]) {
			t.Fatalf("ReadAt(%s, %d) content mismatch", path, off)
		}

		// Full sequential read + BLAKE3 check
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatalf("seek 0: %v", err)
		}
		all, err := io.ReadAll(f)
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", path, err)
		}
		if blake3.Sum256(all) != blake3.Sum256(want) {
			t.Fatalf("BLAKE3 mismatch for %s (got %d bytes, want %d)", path, len(all), len(want))
		}
	}
	verifyBigFile(filepath.Join(snap1Root, "big.bin"), bigV1)
	verifyBigFile(filepath.Join(snap2Root, "big.bin"), bigV2)

	// Re-reading big.bin in snap1 should hit the in-memory chunk LRU / page cache with zero extra RPC calls.
	downloadsBefore := mockRPC.downloadHits.Load()
	if _, err := os.ReadFile(filepath.Join(snap1Root, "big.bin")); err != nil {
		t.Fatalf("cached re-read of big.bin failed: %v", err)
	}
	if mockRPC.downloadHits.Load() != downloadsBefore {
		t.Fatalf("expected 0 additional RPC downloads on cached re-read, got %d", mockRPC.downloadHits.Load()-downloadsBefore)
	}

	// 4. Verify hardlink inode preservation (os.SameFile == true).
	fiA, err := os.Stat(filepath.Join(snap1Root, "hl_a.txt"))
	if err != nil {
		t.Fatalf("stat hl_a.txt: %v", err)
	}
	fiB, err := os.Stat(filepath.Join(snap1Root, "sub", "hl_b.txt"))
	if err != nil {
		t.Fatalf("stat sub/hl_b.txt: %v", err)
	}
	if !os.SameFile(fiA, fiB) {
		t.Fatalf("expected hardlink peers hl_a.txt and sub/hl_b.txt to share identical st_ino in FUSE mount")
	}

	// 5. Verify symlink and empty directory mode preservation.
	gotLink, err := os.Readlink(filepath.Join(snap1Root, "sub", "link_to_big"))
	if err != nil || gotLink != "../big.bin" {
		t.Fatalf("readlink link_to_big = %q, err=%v", gotLink, err)
	}
	fiEmpty, err := os.Stat(filepath.Join(snap1Root, "empty_dir"))
	if err != nil || !fiEmpty.IsDir() {
		t.Fatalf("stat empty_dir failed: fi=%v err=%v", fiEmpty, err)
	}
	if fiEmpty.Mode().Perm() != 0750 {
		t.Fatalf("empty_dir perm = %04o, want 0750", fiEmpty.Mode().Perm())
	}

	// 6. Verify strict read-only mount enforcement (EROFS).
	if err := os.WriteFile(filepath.Join(snap2Root, "mutate.txt"), []byte("nope"), 0644); err == nil {
		t.Fatal("expected WriteFile inside read-only FUSE mount to fail")
	} else if !errors.Is(err, syscall.EROFS) && !errors.Is(err, syscall.EACCES) {
		t.Fatalf("expected EROFS on write inside mount, got %v", err)
	}
	if err := os.Remove(filepath.Join(snap2Root, "added_in_v2.txt")); err == nil {
		t.Fatal("expected Remove inside read-only FUSE mount to fail")
	}

	// 7. Verify live WAL visibility: completing backup #3 while mounted exposes by-id/3 dynamically.
	if _, err := database.Exec(`UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = 3`); err != nil {
		t.Fatalf("complete backup #3: %v", err)
	}
	// Wait past the 1s dynamic entry/attr timeout on root/by-id.
	time.Sleep(1200 * time.Millisecond)
	if _, err := os.Stat(filepath.Join(mountDir, "by-id", "3")); err != nil {
		t.Fatalf("expected newly completed backup #3 to appear live under by-id/3, got: %v", err)
	}
	latestTargetAfter, err := os.Readlink(filepath.Join(mountDir, "latest"))
	if err != nil {
		t.Fatalf("readlink latest after #3: %v", err)
	}
	if latestTargetAfter != "by-id/3" {
		t.Fatalf("expected latest symlink to advance to by-id/3, got %q", latestTargetAfter)
	}
}
