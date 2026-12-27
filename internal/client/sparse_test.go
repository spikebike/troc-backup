package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"

	"p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type countingMemRPC struct {
	*memBlobRPC
	downloadCalls atomic.Int64
	hashesFetched atomic.Int64
}

func (c *countingMemRPC) DownloadItems(ctx context.Context, hashes []string) ([]rpc.ItemData, []string, error) {
	c.downloadCalls.Add(1)
	c.hashesFetched.Add(int64(len(hashes)))
	return c.memBlobRPC.DownloadItems(ctx, hashes)
}

func TestSparseFileBackupRestorePreservesHolesAndDedupsDownloads(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	// Create a 32 MiB sparse file with 256 KiB chunk size (= 128 chunks):
	// - Chunk 0: non-zero header data (4 KiB)
	// - Chunks 1..63: 15.75 MiB interior zero hole
	// - Chunk 64: non-zero middle block (4 KiB)
	// - Chunks 65..127: 15.75 MiB trailing zero hole!
	const (
		blockSize = 256 * 1024
		totalSize = 32 * 1024 * 1024
	)
	sparsePath := filepath.Join(srcDir, "vm.raw")
	f, err := os.Create(sparsePath)
	if err != nil {
		t.Fatalf("create sparse file: %v", err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xDE}, 4096), 0); err != nil {
		t.Fatalf("write header: %v", err)
	}
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xAD}, 4096), 64*blockSize); err != nil {
		t.Fatalf("write middle: %v", err)
	}
	if err := f.Truncate(totalSize); err != nil {
		t.Fatalf("truncate sparse file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close sparse file: %v", err)
	}

	database, err := db.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	rpcMock := &countingMemRPC{memBlobRPC: newMemBlobRPC()}
	key := bytes.Repeat([]byte{0x77}, 32)

	dbJobChan := make(chan db.DBJob, 512)
	dbDone := db.StartDBWriter(database, dbJobChan)
	resCh := make(chan db.DBResult, 1)
	dbJobChan <- db.DBJob{
		Query:      "INSERT INTO backups (id, start_time, status) VALUES (1, CURRENT_TIMESTAMP, 'running')",
		ResultChan: resCh,
	}
	if r := <-resCh; r.Err != nil {
		t.Fatalf("insert backup: %v", r.Err)
	}

	jobChan := make(chan FileJob, 16)
	uploadChan := make(chan UploadJob, 256)
	archiveChan := make(chan FileArchive, 16)
	stats := NewBackupStats()

	crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 1, false)
	uploader := NewUploader(dbJobChan, uploadChan, rpcMock, 1, 20, false, false, 1, stats)
	stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
	cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 20, 1)
	cryptoPool.SetBlockSize(blockSize)

	go stateManager.Start()
	uploader.Start()
	cryptoPool.Start(jobChan)
	crawler.Start(1)
	cryptoPool.Wait()
	close(uploadChan)
	close(archiveChan)
	uploader.Wait()
	stateManager.Wait()
	close(dbJobChan)
	<-dbDone

	// 1. Only 3 unique blobs should exist on the server (chunk 0, chunk 64, and ONE shared zero chunk)!
	rpcMock.mu.Lock()
	uniqueBlobs := len(rpcMock.blobs)
	rpcMock.mu.Unlock()
	if uniqueBlobs != 3 {
		t.Fatalf("expected 3 unique blobs for sparse file (header + middle + 1 shared zero chunk), got %d", uniqueBlobs)
	}

	// 2. Restore into a fresh directory.
	restoreDir := filepath.Join(tmpDir, "restored")
	restorer := NewRestorer(database, rpcMock, key, restoreDir, false)
	if err := restorer.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	// 3. Repeated zero chunk was cached -> strictly 3 total hashes fetched (NOT 128)!
	if fetched := rpcMock.hashesFetched.Load(); fetched != 3 {
		t.Fatalf("expected strictly 3 chunk hashes downloaded (zero chunk cached across 126 holes), got %d", fetched)
	}

	// 4. Verify logical size == 32 MiB AND actual on-disk allocated blocks << 32 MiB (true sparse holes)!
	restoredPath := filepath.Join(restoreDir, "vm.raw")
	info, err := os.Stat(restoredPath)
	if err != nil {
		t.Fatalf("stat restored sparse file: %v", err)
	}
	if info.Size() != totalSize {
		t.Fatalf("restored size = %d, want %d", info.Size(), totalSize)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		allocatedBytes := st.Blocks * 512
		if allocatedBytes >= totalSize/4 {
			t.Fatalf("expected restored sparse file to preserve holes (allocated << %d), got %d bytes on disk", totalSize, allocatedBytes)
		}
	}

	// 5. Full byte-for-byte BLAKE3 verification via VerifyBackupAgainstDir must report identical!
	rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
		BackupRoot: srcDir,
		LocalDir:   restoreDir,
	})
	if err != nil {
		t.Fatalf("VerifyBackupAgainstDir: %v", err)
	}
	if rep.IdenticalCount != 1 || rep.ChangedCount != 0 || rep.MissingCount != 0 {
		t.Fatalf("expected sparse restored file to verify identical, got %+v", rep)
	}
}
