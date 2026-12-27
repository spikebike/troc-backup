package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"p2p-backup/internal/db"
)

func TestQueryPreviousBackupCountsAndFormatProgressLine(t *testing.T) {
	database, err := db.InitClientDB(":memory:")
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	// Empty DB -> no baseline (first run).
	empty := QueryPreviousBackupCounts(database, []string{"/data/photos"})
	if empty.HasBaseline() || empty.Dirs != 0 || empty.Files != 0 {
		t.Fatalf("expected zero baseline on fresh DB, got %+v", empty)
	}

	// Seed two trees: /data/photos (2 dirs, 3 live files + 1 deleted file) and
	// /data/photos2 (1 dir, 2 live files) to verify prefix boundary does NOT match /data/photos2!
	_, err = database.Exec(`
		INSERT INTO directories (id, full_path, first_seen, last_seen) VALUES
			(1, '/data/photos', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			(2, '/data/photos/2026', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			(3, '/data/photos2', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
		INSERT INTO files (dir_id, filename, deleted) VALUES
			(1, 'a.jpg', 0),
			(1, 'b.jpg', 0),
			(2, 'c.jpg', 0),
			(2, 'old.jpg', 1),
			(3, 'other1.jpg', 0),
			(3, 'other2.jpg', 0);
	`)
	if err != nil {
		t.Fatalf("seed backup.db: %v", err)
	}

	got := QueryPreviousBackupCounts(database, []string{"/data/photos"})
	if got.Dirs != 2 || got.Files != 3 {
		t.Fatalf("expected baseline dirs=2 files=3 (excluding deleted and /data/photos2), got %+v", got)
	}

	// First-run formatting omits percentages.
	m := CrawlMetrics{
		DirsWalked:     1,
		UnchangedFiles: 0,
		NewFiles:       2,
		NewBytes:       2 * 1024 * 1024,
		ChangedFiles:   1,
		ChangedBytes:   1024 * 1024,
	}
	firstLine := FormatBackupProgressLine(time.Minute, m, PreviousBackupCounts{}, 12, 4, 2, 2*1024*1024)
	if strings.Contains(firstLine, "%") {
		t.Fatalf("first-run progress line should not include percentages: %s", firstLine)
	}
	for _, want := range []string{"elapsed=1m0s", "dirs=1", "files=3 (3.00 MB)", "changed=3 (3.00 MB)", "encrypt=12", "upload=4", "uploaded=2 files"} {
		if !strings.Contains(firstLine, want) {
			t.Fatalf("first-run progress line missing %q: %s", want, firstLine)
		}
	}

	// Incremental-run formatting includes dir and file percentages.
	mInc := CrawlMetrics{
		DirsWalked:     1,
		UnchangedFiles: 1,
		UnchangedBytes: 1024 * 1024,
		ChangedFiles:   1,
		ChangedBytes:   512 * 1024,
		DeletedFiles:   1,
	}
	incLine := FormatBackupProgressLine(2*time.Minute, mInc, got, 0, 1, 1, 512*1024)
	for _, want := range []string{"dirs=1/2 (50.0%)", "files=2/3 (66.7%", "changed=1 (512.00 KB) deleted=1", "uploaded=1 files"} {
		if !strings.Contains(incLine, want) {
			t.Fatalf("incremental progress line missing %q: %s", want, incLine)
		}
	}
}

func TestMultiChunkFileCountsAsOneFileUploaded(t *testing.T) {
	dir := t.TempDir()
	// Create a 3-chunk file (3 * 64 KiB = 192 KiB with 64 KiB blocks) and a 1-chunk file (10 KiB).
	bigPath := filepath.Join(dir, "big.bin")
	bigData := make([]byte, 192*1024)
	for i := range bigData {
		bigData[i] = byte((i*37 + i/251) & 0xff)
	}
	if err := os.WriteFile(bigPath, bigData, 0600); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}
	smallPath := filepath.Join(dir, "small.bin")
	if err := os.WriteFile(smallPath, bytes.Repeat([]byte{0x5a}, 10*1024), 0600); err != nil {
		t.Fatalf("write small.bin: %v", err)
	}

	stats := NewBackupStats()
	jobChan := make(chan FileJob, 10)
	uploadChan := make(chan UploadJob, 32)
	archiveChan := make(chan FileArchive, 10)
	dbJobChan := make(chan db.DBJob, 64)

	// Drain dbJobChan & archiveChan in background.
	go func() {
		for range dbJobChan {
		}
	}()
	go func() {
		for range archiveChan {
		}
	}()

	key := bytes.Repeat([]byte{0x99}, 32)
	mockRPC := NewMockRPCClient(nil) // Accepts all offered items as needed.
	uploader := NewUploader(dbJobChan, uploadChan, mockRPC, 2, 10, false, false, 1, stats)
	pool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, false, stats, 10, 2)
	pool.SetBlockSize(64 * 1024)
	pool.LargeFileThreshold = 128 * 1024 // Force big.bin through parallel chunk workers!

	uploader.Start()
	pool.Start(jobChan)

	jobChan <- FileJob{DirPath: dir, FileName: "big.bin", BackupID: 1}
	jobChan <- FileJob{DirPath: dir, FileName: "small.bin", BackupID: 1}
	close(jobChan)

	pool.Wait()
	close(uploadChan)
	uploader.Wait()
	close(archiveChan)
	close(dbJobChan)

	// 2 files were uploaded (even though big.bin produced 3 chunks + small.bin produced 1 = 4 chunks!).
	if got := stats.FilesUploaded.Load(); got != 2 {
		t.Fatalf("expected FilesUploaded=2 (files, not chunks), got %d", got)
	}
	if got := stats.FilesQueuedUpload.Load(); got != 0 {
		t.Fatalf("expected FilesQueuedUpload=0 after completion, got %d", got)
	}
	if got := stats.BytesUploaded.Load(); got <= 0 {
		t.Fatalf("expected BytesUploaded > 0, got %d", got)
	}
}

func TestStartBackupProgressReporterEmitsBaselineAndTick(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	logf := func(format string, args ...any) {
		mu.Lock()
		lines = append(lines, strings.TrimSpace(format))
		mu.Unlock()
	}

	stats := NewBackupStats()
	jobChan := make(chan FileJob, 10)
	baseline := PreviousBackupCounts{Dirs: 10, Files: 100}

	stop := StartBackupProgressReporter(context.Background(), 20*time.Millisecond, nil, baseline, jobChan, stats, logf)
	time.Sleep(65 * time.Millisecond)
	stop()

	mu.Lock()
	defer mu.Unlock()
	if len(lines) < 2 {
		t.Fatalf("expected baseline notice + at least 1 progress tick, got %d lines: %v", len(lines), lines)
	}
	if !strings.Contains(lines[0], "percentages based on previous backup") {
		t.Fatalf("expected first log line to explain percentages based on previous backup, got %q", lines[0])
	}
}
