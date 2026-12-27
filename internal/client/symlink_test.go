package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type memBlobRPC struct {
	MockRPCClient
	mu    sync.Mutex
	blobs map[string][]byte
}

func newMemBlobRPC() *memBlobRPC {
	return &memBlobRPC{blobs: make(map[string][]byte)}
}

func (m *memBlobRPC) OfferItems(ctx context.Context, items []rpc.Metadata) (rpc.UploadPlan, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var plan rpc.UploadPlan
	for i, it := range items {
		if _, ok := m.blobs[it.Hash]; !ok {
			plan.NeededIndices = append(plan.NeededIndices, int32(i))
		}
	}
	return plan, nil
}

func (m *memBlobRPC) UploadItemsStreamed(ctx context.Context, items []rpc.StreamItem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, it := range items {
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(it.Data); err != nil {
			return err
		}
		m.blobs[hex.EncodeToString(it.Header.Hash[:])] = buf.Bytes()
	}
	return nil
}

func (m *memBlobRPC) DownloadItems(ctx context.Context, hashes []string) ([]rpc.ItemData, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found []rpc.ItemData
	var missing []string
	for _, h := range hashes {
		if data, ok := m.blobs[h]; ok {
			found = append(found, rpc.ItemData{Meta: rpc.Metadata{Hash: h, Size: int64(len(data))}, Data: data})
		} else {
			missing = append(missing, h)
		}
	}
	return found, missing, nil
}

func TestSymlinkBackupRestoreVerifyAndSkipFIFO(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	subDir := filepath.Join(srcDir, "sub")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	// Regular file + 3 symlinks (to file, to dir, broken/dangling) + FIFO named pipe!
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("hello symlinks"), 0644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	if err := os.Symlink("hello.txt", filepath.Join(srcDir, "link_file")); err != nil {
		t.Fatalf("symlink file: %v", err)
	}
	if err := os.Symlink("sub", filepath.Join(srcDir, "link_dir")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if err := os.Symlink("/nonexistent/target/path", filepath.Join(srcDir, "link_broken")); err != nil {
		t.Fatalf("symlink broken: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(srcDir, "pipe.fifo"), 0600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	database, err := db.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	memRPC := newMemBlobRPC()
	key := bytes.Repeat([]byte{0x42}, 32)

	runBackup := func(backupID int64) {
		dbJobChan := make(chan db.DBJob, 100)
		dbDone := db.StartDBWriter(database, dbJobChan)
		resCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "INSERT INTO backups (id, start_time, status) VALUES (?, CURRENT_TIMESTAMP, 'running')",
			Args:       []any{backupID},
			ResultChan: resCh,
		}
		if r := <-resCh; r.Err != nil {
			t.Fatalf("insert backup %d: %v", backupID, r.Err)
		}

		jobChan := make(chan FileJob, 100)
		uploadChan := make(chan UploadJob, 100)
		archiveChan := make(chan FileArchive, 100)
		stats := NewBackupStats()

		crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 2, false)
		uploader := NewUploader(dbJobChan, uploadChan, memRPC, 1, 10, false, false, backupID, stats)
		stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
		cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 10, 1)

		go stateManager.Start()
		uploader.Start()
		cryptoPool.Start(jobChan)
		crawler.Start(backupID)
		cryptoPool.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		stateManager.Wait()
		close(dbJobChan)
		<-dbDone
	}

	// 1. Backup succeeds without hanging on pipe.fifo or failing on dir/dangling symlinks.
	runBackup(1)

	// Only 1 blob (hello.txt) should have been uploaded; 0 blobs for the 3 symlinks!
	memRPC.mu.Lock()
	blobCount := len(memRPC.blobs)
	memRPC.mu.Unlock()
	if blobCount != 1 {
		t.Fatalf("expected strictly 1 uploaded blob (regular file only, 0 for symlinks), got %d", blobCount)
	}

	// 2. ListBackedUpFiles reports the 4 entries (skipping pipe.fifo) with SymlinkTarget populated.
	entries, err := ListBackedUpFiles(database, ctx, "", 0, false)
	if err != nil {
		t.Fatalf("ListBackedUpFiles: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 backed-up entries (1 file + 3 symlinks, FIFO skipped), got %d: %+v", len(entries), entries)
	}

	// 3. Restore entire directory into fresh destination and verify every symlink target!
	restoreDir := filepath.Join(tmpDir, "restored")
	restorer := NewRestorer(database, memRPC, key, restoreDir, false)
	if err := restorer.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	gotFile, err := os.ReadFile(filepath.Join(restoreDir, "hello.txt"))
	if err != nil || string(gotFile) != "hello symlinks" {
		t.Fatalf("restored hello.txt mismatch: %q (err=%v)", string(gotFile), err)
	}
	for name, wantTarget := range map[string]string{
		"link_file":   "hello.txt",
		"link_dir":    "sub",
		"link_broken": "/nonexistent/target/path",
	} {
		p := filepath.Join(restoreDir, name)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("lstat restored %s: %v", name, err)
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected restored %s to be a symlink, got mode %v", name, fi.Mode())
		}
		gotTarget, err := os.Readlink(p)
		if err != nil || gotTarget != wantTarget {
			t.Fatalf("restored %s target = %q, want %q (err=%v)", name, gotTarget, wantTarget, err)
		}
	}

	// 4. VerifyBackupAgainstDir passes cleanly against BOTH original srcDir (with FIFO) and restoreDir!
	for _, checkDir := range []string{srcDir, restoreDir} {
		rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
			BackupRoot: srcDir,
			LocalDir:   checkDir,
		})
		if err != nil {
			t.Fatalf("VerifyBackupAgainstDir(%s): %v", checkDir, err)
		}
		if rep.IdenticalCount != 4 || rep.MissingCount != 0 || rep.ChangedCount != 0 || rep.ExtraCount != 0 {
			t.Fatalf("verify(%s) unexpected diff: identical=%d missing=%d changed=%d extra=%d diffs=%+v",
				checkDir, rep.IdenticalCount, rep.MissingCount, rep.ChangedCount, rep.ExtraCount, rep.Diffs)
		}
	}

	// 5. Mutate symlink target on disk (within the same second!) -> Verify catches it AND backup #2 picks it up!
	_ = os.Remove(filepath.Join(srcDir, "link_broken"))
	if err := os.Symlink("/new/target/path", filepath.Join(srcDir, "link_broken")); err != nil {
		t.Fatalf("recreate symlink: %v", err)
	}
	repDiff, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{BackupRoot: srcDir, LocalDir: srcDir})
	if err != nil || repDiff.ChangedCount != 1 {
		t.Fatalf("expected Verify to detect 1 symlink target mismatch, got changed=%d err=%v", repDiff.ChangedCount, err)
	}

	runBackup(2)
	repAfter, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{BackupRoot: srcDir, LocalDir: srcDir})
	if err != nil || repAfter.IdenticalCount != 4 || repAfter.ChangedCount != 0 {
		t.Fatalf("expected backup #2 to capture updated symlink target cleanly, got %+v (err=%v)", repAfter, err)
	}

	// 6. Security check: ensureNoSymlinkParent rejects writing through a symlinked parent dir.
	escapeDir := filepath.Join(tmpDir, "outside")
	_ = os.MkdirAll(escapeDir, 0755)
	_ = os.Symlink(escapeDir, filepath.Join(restoreDir, "evil_parent"))
	if err := ensureNoSymlinkParent(restoreDir, filepath.Join(restoreDir, "evil_parent", "pwn.txt")); err == nil {
		t.Fatalf("expected ensureNoSymlinkParent to reject writing through symlinked parent dir")
	}
}
