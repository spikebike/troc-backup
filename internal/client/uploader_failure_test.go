package client

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"p2p-backup/internal/crypto"
	clientdb "p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type faultyMemRPC struct {
	*memBlobRPC
	mu                  sync.Mutex
	offerFailRemaining  int
	offerErr            error
	uploadFailRemaining int
	uploadErr           error
	failUploadHashes    map[string]error
	offerCalls          atomic.Int64
	uploadCalls         atomic.Int64
	onUploadFail        func(hash string)
}

func newFaultyMemRPC() *faultyMemRPC {
	return &faultyMemRPC{
		memBlobRPC:       newMemBlobRPC(),
		failUploadHashes: make(map[string]error),
	}
}

func (f *faultyMemRPC) OfferItems(ctx context.Context, items []rpc.Metadata) (rpc.UploadPlan, error) {
	f.offerCalls.Add(1)
	f.mu.Lock()
	if f.offerFailRemaining > 0 {
		f.offerFailRemaining--
		err := f.offerErr
		f.mu.Unlock()
		if err == nil {
			err = errors.New("transient offer error")
		}
		return rpc.UploadPlan{}, err
	}
	f.mu.Unlock()
	return f.memBlobRPC.OfferItems(ctx, items)
}

func (f *faultyMemRPC) UploadItemsStreamed(ctx context.Context, items []rpc.StreamItem) error {
	f.uploadCalls.Add(1)
	f.mu.Lock()
	if f.uploadFailRemaining > 0 {
		f.uploadFailRemaining--
		err := f.uploadErr
		cb := f.onUploadFail
		f.mu.Unlock()
		if err == nil {
			err = errors.New("transient stream error")
		}
		if cb != nil && len(items) > 0 {
			cb(hex.EncodeToString(items[0].Header.Hash[:]))
		}
		return err
	}
	for _, it := range items {
		h := hex.EncodeToString(it.Header.Hash[:])
		if err, bad := f.failUploadHashes[h]; bad {
			cb := f.onUploadFail
			f.mu.Unlock()
			if cb != nil {
				cb(h)
			}
			return err
		}
	}
	f.mu.Unlock()
	return f.memBlobRPC.UploadItemsStreamed(ctx, items)
}

func runControlledBackup(
	t *testing.T,
	database *sql.DB,
	rpcClient RPCClient,
	key []byte,
	srcDir string,
	blockSize int,
	backupID int64,
	compress bool,
	batchSize int,
	maxRetries int,
) (rolledBack int64, failedBatches int64, failedHashes []string) {
	t.Helper()
	dbJobChan := make(chan clientdb.DBJob, 512)
	dbDone := clientdb.StartDBWriter(database, dbJobChan)

	resCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "INSERT INTO backups (id, start_time, status) VALUES (?, CURRENT_TIMESTAMP, 'running')",
		Args:       []any{backupID},
		ResultChan: resCh,
	}
	if r := <-resCh; r.Err != nil {
		t.Fatalf("insert backup %d: %v", backupID, r.Err)
	}

	jobChan := make(chan FileJob, 64)
	uploadChan := make(chan UploadJob, 256)
	archiveChan := make(chan FileArchive, 64)
	stats := NewBackupStats()

	crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 1, false)
	uploader := NewUploader(dbJobChan, uploadChan, rpcClient, 1, batchSize, false, false, backupID, stats)
	uploader.MaxRetries = maxRetries
	uploader.RetryBackoff = -1 // Zero sleep in unit tests
	stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
	cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, compress, stats, batchSize, 1)
	cryptoPool.SetBlockSize(blockSize)

	go stateManager.Start()
	uploader.Start()
	cryptoPool.Start(jobChan)
	crawler.Start(backupID)
	cryptoPool.Wait()
	close(uploadChan)
	close(archiveChan)
	uploader.Wait()
	stateManager.Wait()

	var rbErr error
	rolledBack, rbErr = uploader.RollbackFailedUploads()
	if rbErr != nil {
		t.Fatalf("RollbackFailedUploads backup %d: %v", backupID, rbErr)
	}
	failedBatches = uploader.FailedBatches()
	failedHashes = uploader.FailedHashes()

	status := "completed"
	if failedBatches > 0 || len(failedHashes) > 0 {
		status = "completed_with_errors"
	}
	finCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = ? WHERE id = ?",
		Args:       []any{status, backupID},
		ResultChan: finCh,
	}
	if r := <-finCh; r.Err != nil {
		t.Fatalf("finalize backup %d: %v", backupID, r.Err)
	}
	close(dbJobChan)
	<-dbDone
	return rolledBack, failedBatches, failedHashes
}

func TestUploaderRetriesTransientOfferAndStreamErrors(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	wantA := bytes.Repeat([]byte("retry-file-a-"), 200)
	wantB := bytes.Repeat([]byte("retry-file-b-"), 200)
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), wantA, 0644); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "b.txt"), wantB, 0644); err != nil {
		t.Fatalf("write b.txt: %v", err)
	}

	database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	key := bytes.Repeat([]byte{0x33}, 32)
	faulty := newFaultyMemRPC()
	faulty.offerFailRemaining = 2
	faulty.offerErr = errors.New("connection reset by peer")
	faulty.uploadFailRemaining = 2
	faulty.uploadErr = errors.New("unexpected EOF on stream")

	rolledBack, failedBatches, failedHashes := runControlledBackup(t, database, faulty, key, srcDir, 64*1024, 1, true, 10, 3)
	if rolledBack != 0 || failedBatches != 0 || len(failedHashes) != 0 {
		t.Fatalf("expected transient errors to succeed via retries, got rolledBack=%d failedBatches=%d failedHashes=%v",
			rolledBack, failedBatches, failedHashes)
	}
	if faulty.offerCalls.Load() < 3 || faulty.uploadCalls.Load() < 3 {
		t.Fatalf("expected >=3 offer and upload attempts, got offer=%d upload=%d",
			faulty.offerCalls.Load(), faulty.uploadCalls.Load())
	}

	restoreDir := filepath.Join(tmpDir, "restored")
	if err := NewRestorer(database, faulty, key, restoreDir, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore after retried upload failed: %v", err)
	}
	for name, want := range map[string][]byte{"a.txt": wantA, "b.txt": wantB} {
		got, err := os.ReadFile(filepath.Join(restoreDir, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("restored %s mismatch: err=%v len=%d want=%d", name, err, len(got), len(want))
		}
	}
}

func TestUploadFailureRollsBackNewAndModifiedFilesIncludingSessionDedupAndRecoversNextBackup(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	key := bytes.Repeat([]byte{0x71}, 32)
	keepV1 := []byte("v1-good-content-stored-in-backup-1")
	healthyData := []byte("healthy-untouched-file")
	keepPath := filepath.Join(srcDir, "keep.txt")
	if err := os.WriteFile(keepPath, keepV1, 0644); err != nil {
		t.Fatalf("write keep.txt v1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "healthy.txt"), healthyData, 0644); err != nil {
		t.Fatalf("write healthy.txt: %v", err)
	}

	database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	faulty := newFaultyMemRPC()

	// Backup #1 (healthy): both keep.txt (v1) and healthy.txt succeed.
	rb1, fb1, fh1 := runControlledBackup(t, database, faulty, key, srcDir, 64*1024, 1, false, 1, 3)
	if rb1 != 0 || fb1 != 0 || len(fh1) != 0 {
		t.Fatalf("backup #1 unexpectedly failed: rb=%d fb=%d fh=%v", rb1, fb1, fh1)
	}

	// Prepare Backup #2:
	// - keep.txt modified to sharedFailPayload (newer mtime)
	// - new_failed.txt created with IDENTICAL sharedFailPayload (hits sessionDedupCache!)
	// - new_ok.txt created with independent payload (uploads cleanly!)
	sharedFailPayload := []byte("v2-shared-chunk-payload-whose-upload-fails")
	newOkPayload := []byte("independent-good-file-succeeds-in-backup-2")

	ctFail, err := crypto.Encrypt(key, sharedFailPayload)
	if err != nil {
		t.Fatalf("precompute failed chunk ciphertext: %v", err)
	}
	failHash := hex.EncodeToString(crypto.Hash(ctFail))

	if err := os.WriteFile(keepPath, sharedFailPayload, 0644); err != nil {
		t.Fatalf("write keep.txt v2: %v", err)
	}
	futureTime := time.Now().Add(5 * time.Second)
	if err := os.Chtimes(keepPath, futureTime, futureTime); err != nil {
		t.Fatalf("chtimes keep.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "new_failed.txt"), sharedFailPayload, 0644); err != nil {
		t.Fatalf("write new_failed.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "new_ok.txt"), newOkPayload, 0644); err != nil {
		t.Fatalf("write new_ok.txt: %v", err)
	}

	faulty.mu.Lock()
	faulty.failUploadHashes[failHash] = errors.New("simulated persistent storage I/O error")
	faulty.mu.Unlock()

	// Backup #2 (partial failure, BatchUploadSize=1 so new_ok.txt succeeds independently)
	rb2, fb2, fh2 := runControlledBackup(t, database, faulty, key, srcDir, 64*1024, 2, false, 1, 2)
	if rb2 != 2 {
		t.Fatalf("expected 2 rolled-back versions (keep.txt v2 + new_failed.txt), got %d", rb2)
	}
	if fb2 == 0 || len(fh2) != 1 || fh2[0] != failHash {
		t.Fatalf("expected failed batch for %s, got fb=%d fh=%v", failHash, fb2, fh2)
	}

	// Verify DB state after partial failure rollback:
	// - healthy.txt, keep.txt (reverted to v1), and new_ok.txt are present
	// - new_failed.txt is completely absent (no dangling files row)
	listed, err := ListBackedUpFiles(database, ctx, "", 0, false)
	if err != nil {
		t.Fatalf("ListBackedUpFiles after backup #2: %v", err)
	}
	listedMap := make(map[string]BackedUpFileEntry, len(listed))
	for _, e := range listed {
		listedMap[filepath.Base(e.FullPath)] = e
	}
	if _, exists := listedMap["new_failed.txt"]; exists {
		t.Fatalf("expected new_failed.txt to be rolled back from files table, still present: %+v", listedMap["new_failed.txt"])
	}
	if _, exists := listedMap["new_ok.txt"]; !exists {
		t.Fatalf("expected new_ok.txt to be preserved in backup.db")
	}
	if keepEntry, ok := listedMap["keep.txt"]; !ok || keepEntry.BackupID != 1 || keepEntry.Size != int64(len(keepV1)) {
		t.Fatalf("expected keep.txt to remain at backup #1 v1, got %+v", keepEntry)
	}

	// Restore right now (before Backup #3) MUST succeed cleanly, returning keep.txt v1 + new_ok.txt + healthy.txt!
	restoreAfterFail := filepath.Join(tmpDir, "restore_after_fail")
	if err := NewRestorer(database, faulty, key, restoreAfterFail, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore after rollback failed: %v", err)
	}
	for name, want := range map[string][]byte{
		"healthy.txt": healthyData,
		"keep.txt":    keepV1,
		"new_ok.txt":  newOkPayload,
	} {
		got, err := os.ReadFile(filepath.Join(restoreAfterFail, name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("post-rollback restored %s mismatch: err=%v got=%q want=%q", name, err, string(got), string(want))
		}
	}

	// Backup #3 (fault cleared — NO client reset, NO file edits on disk!):
	// Crawler must automatically detect keep.txt (changed) and new_failed.txt (new).
	faulty.mu.Lock()
	delete(faulty.failUploadHashes, failHash)
	faulty.mu.Unlock()

	rb3, fb3, fh3 := runControlledBackup(t, database, faulty, key, srcDir, 64*1024, 3, false, 10, 3)
	if rb3 != 0 || fb3 != 0 || len(fh3) != 0 {
		t.Fatalf("backup #3 recovery unexpectedly failed: rb=%d fb=%d fh=%v", rb3, fb3, fh3)
	}

	restoreRecovered := filepath.Join(tmpDir, "restore_recovered")
	if err := NewRestorer(database, faulty, key, restoreRecovered, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore after backup #3 recovery failed: %v", err)
	}
	rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
		BackupRoot: srcDir,
		LocalDir:   restoreRecovered,
	})
	if err != nil {
		t.Fatalf("VerifyBackupAgainstDir: %v", err)
	}
	if rep.IdenticalCount != 4 || rep.ChangedCount != 0 || rep.MissingCount != 0 || rep.ExtraCount != 0 {
		t.Fatalf("expected all 4 files identical after automatic incremental recovery, got %+v", rep)
	}
}

func TestOfferItemsPermanentFailureRollsBackAndRecoversNextBackup(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	payload := bytes.Repeat([]byte("offer-fail-payload-"), 128)
	if err := os.WriteFile(filepath.Join(srcDir, "doc.txt"), payload, 0644); err != nil {
		t.Fatalf("write doc.txt: %v", err)
	}

	database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	key := bytes.Repeat([]byte{0x88}, 32)
	faulty := newFaultyMemRPC()
	// Quota error is non-retryable -> should fail immediately on attempt 1 without wasting retries.
	faulty.offerFailRemaining = 10
	faulty.offerErr = errors.New("client quota exceeded: 1024/1024 MB")

	rb1, fb1, fh1 := runControlledBackup(t, database, faulty, key, srcDir, 64*1024, 1, true, 10, 3)
	if rb1 != 1 || fb1 != 1 || len(fh1) != 1 {
		t.Fatalf("expected 1 rolled back version on OfferItems failure, got rb=%d fb=%d fh=%v", rb1, fb1, fh1)
	}
	if calls := faulty.offerCalls.Load(); calls != 1 {
		t.Fatalf("expected non-retryable quota error to fail fast on 1 attempt, got %d OfferItems calls", calls)
	}

	for _, table := range []string{"files", "file_versions", "file_blobs"} {
		var count int
		if err := database.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("expected 0 rows in %s after rollback, got %d", table, count)
		}
	}

	// Clear quota block and re-run without client reset -> file backs up and restores cleanly.
	faulty.mu.Lock()
	faulty.offerFailRemaining = 0
	faulty.mu.Unlock()

	rb2, fb2, fh2 := runControlledBackup(t, database, faulty, key, srcDir, 64*1024, 2, true, 10, 3)
	if rb2 != 0 || fb2 != 0 || len(fh2) != 0 {
		t.Fatalf("backup #2 unexpectedly failed: rb=%d fb=%d fh=%v", rb2, fb2, fh2)
	}

	restoreDir := filepath.Join(tmpDir, "restored")
	if err := NewRestorer(database, faulty, key, restoreDir, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore after recovery failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(restoreDir, "doc.txt"))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("restored doc.txt mismatch: err=%v len=%d want=%d", err, len(got), len(payload))
	}
}

func TestOnFailEvictsSessionCacheAllowingSameRunSelfHealing(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	// Two full-size all-zero files exercise BOTH sessionDedupCache AND zeroChunk fast-path eviction.
	const blockSize = 64 * 1024
	zeros := make([]byte, blockSize)
	if err := os.WriteFile(filepath.Join(srcDir, "z1.raw"), zeros, 0644); err != nil {
		t.Fatalf("write z1.raw: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "z2.raw"), zeros, 0644); err != nil {
		t.Fatalf("write z2.raw: %v", err)
	}

	database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	dbJobChan := make(chan clientdb.DBJob, 128)
	dbDone := clientdb.StartDBWriter(database, dbJobChan)
	resCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "INSERT INTO backups (id, start_time, status) VALUES (1, CURRENT_TIMESTAMP, 'running')",
		ResultChan: resCh,
	}
	if r := <-resCh; r.Err != nil {
		t.Fatalf("insert backup: %v", r.Err)
	}

	key := bytes.Repeat([]byte{0x9A}, 32)
	faulty := newFaultyMemRPC()
	// Fail strictly the first upload batch (with MaxRetries=1 so Batch 1 fails permanently and triggers OnFail).
	faulty.uploadFailRemaining = 1
	faulty.uploadErr = errors.New("first batch upload failed")

	jobChan := make(chan FileJob, 16)
	uploadChan := make(chan UploadJob, 16)
	archiveChan := make(chan FileArchive, 16)

	uploader := NewUploader(dbJobChan, uploadChan, faulty, 1, 1, false, false, 1, NewBackupStats())
	uploader.MaxRetries = 1
	uploader.RetryBackoff = -1
	stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
	pool := NewCryptoPool(key, 1, uploadChan, archiveChan, false, false, NewBackupStats(), 1, 1)
	pool.SetBlockSize(blockSize)

	go stateManager.Start()
	uploader.Start()
	pool.Start(jobChan)

	// Enqueue z1.raw first and wait until Batch 1 fails and OnFail evicts both caches.
	jobChan <- FileJob{DirPath: srcDir, FileName: "z1.raw", BackupID: 1}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if uploader.FailedBatches() >= 1 && pool.sessionCache.len() == 0 && pool.zeroChunk.Load() == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if uploader.FailedBatches() < 1 || pool.sessionCache.len() != 0 || pool.zeroChunk.Load() != nil {
		t.Fatalf("expected OnFail to evict both sessionCache and zeroChunk after Batch 1 failure (failedBatches=%d cacheLen=%d zeroChunk=%v)",
			uploader.FailedBatches(), pool.sessionCache.len(), pool.zeroChunk.Load())
	}

	// Enqueue z2.raw (identical zero chunk). Because caches were evicted, CryptoPool re-uploads it,
	// Batch 2 succeeds, and recordBatchSuccess clears the hash from FailedHashes()!
	jobChan <- FileJob{DirPath: srcDir, FileName: "z2.raw", BackupID: 1}
	close(jobChan)

	pool.Wait()
	close(uploadChan)
	close(archiveChan)
	uploader.Wait()
	stateManager.Wait()

	if fh := uploader.FailedHashes(); len(fh) != 0 {
		t.Fatalf("expected self-healed chunk hash to be cleared from FailedHashes, got %v", fh)
	}
	rolledBack, err := uploader.RollbackFailedUploads()
	if err != nil || rolledBack != 0 {
		t.Fatalf("expected 0 rolled back versions after same-run self-healing, got rolledBack=%d err=%v", rolledBack, err)
	}

	close(dbJobChan)
	<-dbDone

	restoreDir := filepath.Join(tmpDir, "restored")
	if err := NewRestorer(database, faulty, key, restoreDir, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore of both self-healed files failed: %v", err)
	}
	for _, name := range []string{"z1.raw", "z2.raw"} {
		got, err := os.ReadFile(filepath.Join(restoreDir, name))
		if err != nil || !bytes.Equal(got, zeros) {
			t.Fatalf("restored %s mismatch: err=%v len=%d want=%d", name, err, len(got), len(zeros))
		}
	}
}
