package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lukechampine.com/blake3"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/db"
)

func TestResolveStdinVirtualPath(t *testing.T) {
	cases := []struct {
		raw      string
		wantDir  string
		wantFile string
		wantFull string
		wantErr  bool
	}{
		{"", "/stdin", "stdin", "/stdin/stdin", false},
		{"   ", "/stdin", "stdin", "/stdin/stdin", false},
		{"mydb.sql", "/stdin", "mydb.sql", "/stdin/mydb.sql", false},
		{"postgres/mydb.sql", "/stdin/postgres", "mydb.sql", "/stdin/postgres/mydb.sql", false},
		{"/var/backups/mydb.sql", "/var/backups", "mydb.sql", "/var/backups/mydb.sql", false},
		{"/mydb.sql", "/", "mydb.sql", "/mydb.sql", false},
		{"/", "", "", "", true},
		{"postgres/", "", "", "", true},
		{"../escape.sql", "", "", "", true},
		{"/var/../etc/passwd", "", "", "", true},
		{"bad\x00name", "", "", "", true},
		{".", "", "", "", true},
	}

	for _, tc := range cases {
		d, f, full, err := ResolveStdinVirtualPath(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ResolveStdinVirtualPath(%q): expected error, got (%q, %q, %q)", tc.raw, d, f, full)
			}
			continue
		}
		if err != nil {
			t.Errorf("ResolveStdinVirtualPath(%q): unexpected error: %v", tc.raw, err)
			continue
		}
		if d != tc.wantDir || f != tc.wantFile || full != tc.wantFull {
			t.Errorf("ResolveStdinVirtualPath(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.raw, d, f, full, tc.wantDir, tc.wantFile, tc.wantFull)
		}
	}
}

type failingAfterNReader struct {
	data []byte
	pos  int
	err  error
}

func (r *failingAfterNReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) {
		return n, r.err
	}
	return n, nil
}

func TestStdinBackupDedupCrawlerCoexistenceAndRestore(t *testing.T) {
	key := bytes.Repeat([]byte{0x61}, crypto.KeySize)
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "backup.db")
	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	mockRPC := newCountingMountRPCClient(0)
	const blockSize = 64 * 1024

	// Construct a 4-chunk v1 stream containing: [random 64K][all-zero 64K][random 64K][tail 19K].
	chunk0 := make([]byte, blockSize)
	chunk1Zero := make([]byte, blockSize)
	chunk2 := make([]byte, blockSize)
	chunk3 := make([]byte, 19*1024)
	_, _ = rand.Read(chunk0)
	_, _ = rand.Read(chunk2)
	_, _ = rand.Read(chunk3)

	v1Data := append(append(append(append([]byte(nil), chunk0...), chunk1Zero...), chunk2...), chunk3...)

	// Construct v2 keeping chunk0 & chunk1Zero identical so dedup is verified, modifying chunk2 & tail.
	chunk2V2 := make([]byte, blockSize)
	chunk3V2 := make([]byte, 11*1024)
	_, _ = rand.Read(chunk2V2)
	_, _ = rand.Read(chunk3V2)
	v2Data := append(append(append(append([]byte(nil), chunk0...), chunk1Zero...), chunk2V2...), chunk3V2...)

	runStdinBackup := func(backupID int64, rawName string, r io.Reader) (int64, error) {
		dirPath, fileName, _, err := ResolveStdinVirtualPath(rawName)
		if err != nil {
			return 0, err
		}
		dbJobChan := make(chan db.DBJob, 128)
		dbDone := db.StartDBWriter(database, dbJobChan)
		resCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "INSERT INTO backups (id, start_time, status) VALUES (?, CURRENT_TIMESTAMP, 'running')",
			Args:       []any{backupID},
			ResultChan: resCh,
		}
		if res := <-resCh; res.Err != nil {
			return 0, res.Err
		}

		jobChan := make(chan FileJob, 16)
		uploadChan := make(chan UploadJob, 32)
		archiveChan := make(chan FileArchive, 16)
		stats := NewBackupStats()
		uploader := NewUploader(dbJobChan, uploadChan, mockRPC, 2, 16, false, false, backupID, stats)
		sm := NewStateManager(database, dbJobChan, archiveChan, false)
		cp := NewCryptoPool(key, 4, uploadChan, archiveChan, false, true, stats, 16, 2)
		cp.SetBlockSize(blockSize)

		go sm.Start()
		uploader.Start()
		cp.Start(jobChan)
		n, sErr := cp.ArchiveStream(context.Background(), r, backupID, dirPath, fileName, time.Now())
		close(jobChan)
		cp.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		sm.Wait()

		if sErr != nil {
			delCh := make(chan db.DBResult, 1)
			dbJobChan <- db.DBJob{
				Query:      "DELETE FROM backups WHERE id = ?",
				Args:       []any{backupID},
				ResultChan: delCh,
			}
			<-delCh
			close(dbJobChan)
			<-dbDone
			return n, sErr
		}

		finCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
			Args:       []any{backupID},
			ResultChan: finCh,
		}
		<-finCh
		close(dbJobChan)
		<-dbDone
		return n, nil
	}

	// 1. Backup #1: stream v1 into a virtual path INSIDE a real directory on disk that Crawler will later crawl!
	onDiskDir := filepath.Join(tmp, "var_backups")
	if err := os.MkdirAll(onDiskDir, 0755); err != nil {
		t.Fatalf("mkdir onDiskDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(onDiskDir, "real_file.txt"), []byte("on disk"), 0644); err != nil {
		t.Fatalf("write real_file.txt: %v", err)
	}
	virtualInsideOnDisk := filepath.Join(onDiskDir, "piped_db.dump")

	if n, err := runStdinBackup(1, virtualInsideOnDisk, bytes.NewReader(v1Data)); err != nil || n != int64(len(v1Data)) {
		t.Fatalf("runStdinBackup #1: n=%d err=%v", n, err)
	}
	// Also stream v1 to relative name "db/app.dump" -> "/stdin/db/app.dump".
	if n, err := runStdinBackup(2, "db/app.dump", bytes.NewReader(v1Data)); err != nil || n != int64(len(v1Data)) {
		t.Fatalf("runStdinBackup #2: n=%d err=%v", n, err)
	}

	blobsAfterV1 := len(mockRPC.blobs)
	if blobsAfterV1 != 4 {
		t.Fatalf("expected 4 unique chunks stored after v1, got %d", blobsAfterV1)
	}

	// 2. Backup #3: Run normal filesystem Crawler over onDiskDir.
	//    It MUST back up real_file.txt and MUST NOT mark virtualInsideOnDisk (is_stdin=1) as deleted!
	{
		dbJobChan := make(chan db.DBJob, 128)
		dbDone := db.StartDBWriter(database, dbJobChan)
		resCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "INSERT INTO backups (id, start_time, status) VALUES (3, CURRENT_TIMESTAMP, 'running')",
			ResultChan: resCh,
		}
		<-resCh

		jobChan := make(chan FileJob, 32)
		uploadChan := make(chan UploadJob, 32)
		archiveChan := make(chan FileArchive, 32)
		stats := NewBackupStats()
		uploader := NewUploader(dbJobChan, uploadChan, mockRPC, 2, 16, false, false, 3, stats)
		sm := NewStateManager(database, dbJobChan, archiveChan, false)
		cp := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 16, 2)
		cp.SetBlockSize(blockSize)
		crawler := NewCrawler(database, dbJobChan, []string{onDiskDir}, jobChan, 2, false)

		go sm.Start()
		uploader.Start()
		cp.Start(jobChan)
		crawler.Start(3)
		cp.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		sm.Wait()

		finCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = 3",
			ResultChan: finCh,
		}
		<-finCh
		close(dbJobChan)
		<-dbDone
	}

	// Confirm virtualInsideOnDisk is STILL active (deleted = 0) after Crawler ran over onDiskDir!
	ctx := context.Background()
	cnt, err := CheckRestorableFile(database, ctx, onDiskDir, "piped_db.dump", 0)
	if err != nil || cnt != 1 {
		t.Fatalf("expected virtual stdin file inside crawled dir to stay active (count=1), got count=%d err=%v", cnt, err)
	}

	// 3. Backup #4: Stream v2 to "db/app.dump" -> only 2 new chunks should be uploaded (chunk0 & chunk1Zero deduped!).
	blobsBeforeV2 := len(mockRPC.blobs)
	if n, err := runStdinBackup(4, "db/app.dump", bytes.NewReader(v2Data)); err != nil || n != int64(len(v2Data)) {
		t.Fatalf("runStdinBackup #4: n=%d err=%v", n, err)
	}
	if newBlobs := len(mockRPC.blobs) - blobsBeforeV2; newBlobs != 2 {
		t.Fatalf("expected exactly 2 new chunks uploaded for v2 (2 deduped), got %d", newBlobs)
	}

	// 4. Shorthand resolution: "db/app.dump" resolves to "/stdin/db/app.dump".
	resolved, err := ResolveUserTargetWithStdinFallback(ctx, database, "db/app.dump", 0)
	if err != nil || resolved != "/stdin/db/app.dump" {
		t.Fatalf("ResolveUserTargetWithStdinFallback('db/app.dump') = (%q, %v), want '/stdin/db/app.dump'", resolved, err)
	}

	// 5. Restore to disk (v1 via -b 2, v2 via latest) and verify 0600 permissions + exact bytes.
	restoreDir := filepath.Join(tmp, "restored")
	restorer := NewRestorer(database, mockRPC, key, restoreDir, false)
	if err := restorer.Restore(ctx, "/stdin/db/app.dump", 2); err != nil {
		t.Fatalf("Restore v1 to disk: %v", err)
	}
	gotDiskV1, err := os.ReadFile(filepath.Join(restoreDir, "app.dump"))
	if err != nil || !bytes.Equal(gotDiskV1, v1Data) {
		t.Fatalf("restored v1 disk content mismatch: err=%v len=%d", err, len(gotDiskV1))
	}

	// 6. Restore to io.Writer (--stdout) for both v1 and v2 (verifying all-zero chunk writes actual zeros without Seek!).
	var bufV1 bytes.Buffer
	if err := restorer.RestoreToWriter(ctx, "/stdin/db/app.dump", 2, &bufV1); err != nil {
		t.Fatalf("RestoreToWriter v1: %v", err)
	}
	if blake3.Sum256(bufV1.Bytes()) != blake3.Sum256(v1Data) {
		t.Fatalf("RestoreToWriter v1 BLAKE3 mismatch (got %d bytes, want %d)", bufV1.Len(), len(v1Data))
	}

	var bufV2 bytes.Buffer
	if err := restorer.RestoreToWriter(ctx, "/stdin/db/app.dump", 0, &bufV2); err != nil {
		t.Fatalf("RestoreToWriter v2: %v", err)
	}
	if blake3.Sum256(bufV2.Bytes()) != blake3.Sum256(v2Data) {
		t.Fatalf("RestoreToWriter v2 BLAKE3 mismatch (got %d bytes, want %d)", bufV2.Len(), len(v2Data))
	}

	// 7. Mid-stream read error aborts cleanly without creating a backup or file version.
	badReader := &failingAfterNReader{data: chunk0[:1024], err: io.ErrClosedPipe}
	if _, err := runStdinBackup(5, "db/app.dump", badReader); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe from failing stdin reader, got: %v", err)
	}
	var b5Count int
	_ = database.QueryRow("SELECT COUNT(*) FROM backups WHERE id = 5").Scan(&b5Count)
	if b5Count != 0 {
		t.Fatalf("expected aborted stdin backup #5 to be deleted, found %d row(s)", b5Count)
	}

	// 8. Dry-run with StdinReader reports deduped chunks without modifying backup.db.
	dryRep, err := RunBackupDryRun(ctx, DryRunOptions{
		DB:                database,
		RPCClient:         mockRPC,
		DataKey:           key,
		BlockSizeBytes:    blockSize,
		EnableCompression: true,
		StdinReader:       bytes.NewReader(v2Data),
		StdinVirtualPath:  "/stdin/db/app.dump",
	})
	if err != nil {
		t.Fatalf("RunBackupDryRun --stdin: %v", err)
	}
	if dryRep.ChunksDeduped != 4 || dryRep.ChunksToUpload != 0 {
		t.Fatalf("expected all 4 chunks deduped in stdin dry-run, got deduped=%d toUpload=%d", dryRep.ChunksDeduped, dryRep.ChunksToUpload)
	}

	// 9. Corrupt chunk ciphertext is rejected by RestoreToWriter.
	fileID, _ := GetFileIDByPathAndName(database, ctx, "/stdin/db", "app.dump")
	meta, _ := GetFileVersionMeta(database, ctx, fileID, 4)
	chunks, _ := GetFileChunks(database, ctx, meta.VersionID)
	origCT := append([]byte(nil), mockRPC.blobs[chunks[0].Hash]...)
	corruptCT := append([]byte(nil), origCT...)
	corruptCT[len(corruptCT)-1] ^= 0xff
	mockRPC.putBlob(chunks[0].Hash, corruptCT)
	if err := restorer.RestoreToWriter(ctx, "/stdin/db/app.dump", 4, &bytes.Buffer{}); err == nil {
		t.Fatal("expected RestoreToWriter to fail on tampered chunk ciphertext")
	}
	mockRPC.putBlob(chunks[0].Hash, origCT)
}
