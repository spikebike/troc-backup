package client

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"p2p-backup/internal/config"
	"p2p-backup/internal/crypto"
	clientdb "p2p-backup/internal/db"
)

func TestResolveRestorePath(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "restore-root")

	goodCases := []struct {
		rel  string
		base string
		want string
	}{
		{"/home/alice/docs/report.pdf", "/home/alice", filepath.Join(outDir, "docs", "report.pdf")},
		{"/home/alice/docs/report.pdf", "/home/alice/docs/report.pdf", filepath.Join(outDir, "report.pdf")},
		{"/etc/hosts", "", filepath.Join(outDir, "etc", "hosts")},
		{"subdir/file.txt", "", filepath.Join(outDir, "subdir", "file.txt")},
		{`C:\Users\Alice\notes.txt`, "", filepath.Join(outDir, "Users", "Alice", "notes.txt")},
	}

	for _, tc := range goodCases {
		got, err := ResolveRestorePath(outDir, tc.rel, tc.base)
		if err != nil {
			t.Fatalf("ResolveRestorePath(%q, %q) unexpected error: %v", tc.rel, tc.base, err)
		}
		if got != tc.want {
			t.Fatalf("ResolveRestorePath(%q, %q) = %q, want %q", tc.rel, tc.base, got, tc.want)
		}
	}

	badCases := []struct {
		rel  string
		base string
	}{
		{"../../etc/passwd", ""},
		{"/home/alice/../../../etc/passwd", "/home/alice"},
		{"subdir/../../escape.txt", ""},
		{`..\..\Windows\System32\evil.dll`, ""},
		{"foo\x00bar", ""},
		{"", ""},
		{".", ""},
		{"..", ""},
		{"/", ""},
	}

	for _, tc := range badCases {
		if got, err := ResolveRestorePath(outDir, tc.rel, tc.base); err == nil {
			t.Fatalf("ResolveRestorePath(%q, %q) succeeded with %q, expected traversal/invalid path rejection", tc.rel, tc.base, got)
		}
	}
}

func FuzzResolveRestorePath(f *testing.F) {
	f.Add("/home/user/file.txt", "/home/user")
	f.Add("../../etc/passwd", "")
	f.Add(`..\..\etc\shadow`, "")
	f.Add("/a/b/../../../c", "/a")
	f.Add("dir/./sub/../file", "")
	f.Add("C:\\Users\\..\\..\\pwn", "")
	f.Add("\x00/etc/passwd", "")

	outDir := filepath.Join(f.TempDir(), "out")
	absRoot, err := filepath.Abs(outDir)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, rel, base string) {
		got, err := ResolveRestorePath(outDir, rel, base)
		if err != nil {
			return
		}
		absGot, err := filepath.Abs(got)
		if err != nil {
			t.Fatalf("filepath.Abs(%q): %v", got, err)
		}
		r, err := filepath.Rel(absRoot, absGot)
		if err != nil {
			t.Fatalf("filepath.Rel(%q, %q): %v", absRoot, absGot, err)
		}
		if r == "." || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
			t.Fatalf("ResolveRestorePath escaped root! rel=%q base=%q -> %q (rel=%q)", rel, base, absGot, r)
		}
	})
}

func TestListBackedUpFiles(t *testing.T) {
	ctx := context.Background()
	database, err := clientdb.InitClientDB(filepath.Join(t.TempDir(), "client.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	// Seed 2 backups, 2 directories, 3 files (one updated in backup #2, one deleted in backup #2)
	_, err = database.Exec(`
		INSERT INTO backups (id, start_time, status) VALUES
		  (1, '2026-12-01 10:00:00', 'completed'),
		  (2, '2026-12-02 10:00:00', 'completed');
		INSERT INTO directories (id, full_path, first_seen, last_seen) VALUES
		  (1, '/home/alice/docs',   '2026-12-01 10:00:00', '2026-12-02 10:00:00'),
		  (2, '/home/alice/photos', '2026-12-02 10:00:00', '2026-12-02 10:00:00');
		INSERT INTO files (id, dir_id, filename, deleted) VALUES
		  (1, 1, 'notes.txt', 0),
		  (2, 1, 'old.txt', 1),
		  (3, 2, 'cat.jpg', 0);
		INSERT INTO file_versions (id, file_id, backup_id, mtime, size, hash_plain) VALUES
		  (1, 1, 1, 1700000100, 100, 'h1'),
		  (2, 1, 2, 1700000200, 250, 'h2'),
		  (3, 2, 1, 1700000100, 50,  'h3'),
		  (4, 3, 2, 1700000200, 999, 'h4');
	`)
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	// 1. Latest active files (excludes deleted old.txt)
	latest, err := ListBackedUpFiles(database, ctx, "", 0, false)
	if err != nil {
		t.Fatalf("ListBackedUpFiles latest: %v", err)
	}
	if len(latest) != 2 {
		t.Fatalf("expected 2 active files, got %d: %+v", len(latest), latest)
	}
	if latest[0].FullPath != "/home/alice/docs/notes.txt" || latest[0].Size != 250 || latest[0].VersionCount != 2 || latest[0].BackupID != 2 {
		t.Fatalf("unexpected notes.txt entry: %+v", latest[0])
	}
	if latest[1].FullPath != "/home/alice/photos/cat.jpg" || latest[1].Size != 999 || latest[1].VersionCount != 1 {
		t.Fatalf("unexpected cat.jpg entry: %+v", latest[1])
	}

	// 2. Include deleted (-a)
	withDel, err := ListBackedUpFiles(database, ctx, "", 0, true)
	if err != nil {
		t.Fatalf("ListBackedUpFiles includeDeleted: %v", err)
	}
	if len(withDel) != 3 {
		t.Fatalf("expected 3 files with includeDeleted=true, got %d", len(withDel))
	}

	// 3. Point-in-time Backup #1 (-b 1): notes.txt at v1 (size 100), old.txt present, cat.jpg absent
	b1, err := ListBackedUpFiles(database, ctx, "", 1, false)
	if err != nil {
		t.Fatalf("ListBackedUpFiles backup 1: %v", err)
	}
	if len(b1) != 2 {
		t.Fatalf("expected 2 files as of backup #1, got %d: %+v", len(b1), b1)
	}
	if b1[0].FullPath != "/home/alice/docs/notes.txt" || b1[0].Size != 100 || b1[0].VersionCount != 1 || b1[0].BackupID != 1 {
		t.Fatalf("unexpected backup #1 notes.txt entry: %+v", b1[0])
	}
	if b1[1].FullPath != "/home/alice/docs/old.txt" {
		t.Fatalf("expected old.txt in backup #1, got %+v", b1[1])
	}

	// 4. Path prefix filter
	filtered, err := ListBackedUpFiles(database, ctx, "/home/alice/photos", 0, false)
	if err != nil {
		t.Fatalf("ListBackedUpFiles prefix: %v", err)
	}
	if len(filtered) != 1 || filtered[0].FullPath != "/home/alice/photos/cat.jpg" {
		t.Fatalf("unexpected prefix result: %+v", filtered)
	}
}

func TestFindRestorablePathsExactBoundaryAndBackupID(t *testing.T) {
	ctx := context.Background()
	database, err := clientdb.InitClientDB(":memory:")
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	_, err = database.Exec(`
		INSERT INTO backups (id, start_time, status) VALUES
		  (1, '2026-12-01 10:00:00', 'completed'),
		  (2, '2026-12-02 10:00:00', 'completed');
		INSERT INTO directories (id, full_path, first_seen, last_seen) VALUES
		  (1, '/data/photos',          '2026-12-01 10:00:00', '2026-12-02 10:00:00'),
		  (2, '/data/photos/2026',     '2026-12-01 10:00:00', '2026-12-02 10:00:00'),
		  (3, '/data/photos_old',      '2026-12-01 10:00:00', '2026-12-02 10:00:00'),
		  (4, '/mnt/data/photos',      '2026-12-01 10:00:00', '2026-12-02 10:00:00');
		INSERT INTO files (id, dir_id, filename, deleted) VALUES
		  (1, 1, 'a.jpg', 0),
		  (2, 2, 'b.jpg', 0),
		  (3, 2, 'later.jpg', 0),
		  (4, 3, 'sibling.jpg', 0),
		  (5, 4, 'other_mount.jpg', 0);
		INSERT INTO file_versions (id, file_id, backup_id, mtime, size, hash_plain) VALUES
		  (1, 1, 1, 100, 10, 'h1'),
		  (2, 2, 1, 100, 10, 'h2'),
		  (3, 3, 2, 200, 10, 'h3'),
		  (4, 4, 1, 100, 10, 'h4'),
		  (5, 5, 1, 100, 10, 'h5');
	`)
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	// Latest restore of /data/photos must NOT include /data/photos_old or /mnt/data/photos.
	gotLatest, err := FindRestorablePaths(database, ctx, "/data/photos", 0)
	if err != nil {
		t.Fatalf("FindRestorablePaths latest: %v", err)
	}
	wantLatest := []string{"/data/photos/a.jpg", "/data/photos/2026/b.jpg", "/data/photos/2026/later.jpg"}
	if len(gotLatest) != len(wantLatest) {
		t.Fatalf("latest paths = %v, want %v", gotLatest, wantLatest)
	}
	for i := range wantLatest {
		if gotLatest[i] != wantLatest[i] {
			t.Fatalf("latest[%d] = %q, want %q", i, gotLatest[i], wantLatest[i])
		}
	}

	// Point-in-time restore (-b 1) must also exclude later.jpg (created only in backup #2).
	gotB1, err := FindRestorablePaths(database, ctx, "/data/photos", 1)
	if err != nil {
		t.Fatalf("FindRestorablePaths b1: %v", err)
	}
	wantB1 := []string{"/data/photos/a.jpg", "/data/photos/2026/b.jpg"}
	if len(gotB1) != len(wantB1) || gotB1[0] != wantB1[0] || gotB1[1] != wantB1[1] {
		t.Fatalf("backup #1 paths = %v, want %v", gotB1, wantB1)
	}

	// CheckRestorableFile respects exact dir path and targetBackupID.
	if cnt, _ := CheckRestorableFile(database, ctx, "/data/photos/2026", "later.jpg", 1); cnt != 0 {
		t.Fatalf("expected later.jpg not restorable at backup #1, got count=%d", cnt)
	}
	if cnt, _ := CheckRestorableFile(database, ctx, "/data/photos/2026", "later.jpg", 2); cnt != 1 {
		t.Fatalf("expected later.jpg restorable at backup #2, got count=%d", cnt)
	}
	if cnt, _ := CheckRestorableFile(database, ctx, "/data/photos", "other_mount.jpg", 0); cnt != 0 {
		t.Fatalf("expected exact dir check not to match /mnt/data/photos, got count=%d", cnt)
	}
}

func runTestBackupCycle(t *testing.T, database *sql.DB, rpcMock RPCClient, key []byte, srcDir string, blockSize int, backupID int64, compress bool) {
	t.Helper()
	dbJobChan := make(chan clientdb.DBJob, 512)
	dbDone := clientdb.StartDBWriter(database, dbJobChan)

	resCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "INSERT INTO backups (id, start_time, status) VALUES (?, CURRENT_TIMESTAMP, 'running')",
		Args:       []interface{}{backupID},
		ResultChan: resCh,
	}
	if r := <-resCh; r.Err != nil {
		t.Fatalf("insert backup %d: %v", backupID, r.Err)
	}

	jobChan := make(chan FileJob, 32)
	uploadChan := make(chan UploadJob, 256)
	archiveChan := make(chan FileArchive, 32)
	stats := NewBackupStats()

	crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 1, false)
	uploader := NewUploader(dbJobChan, uploadChan, rpcMock, 1, 20, false, false, backupID, stats)
	stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
	cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, compress, stats, 20, 1)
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
	if _, err := uploader.RollbackFailedUploads(); err != nil {
		t.Fatalf("RollbackFailedUploads backup %d: %v", backupID, err)
	}

	finCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
		Args:       []interface{}{backupID},
		ResultChan: finCh,
	}
	if r := <-finCh; r.Err != nil {
		t.Fatalf("complete backup %d: %v", backupID, r.Err)
	}
	close(dbJobChan)
	<-dbDone
}

func TestBackupAndRestoreUncompressedAndMixedCompression(t *testing.T) {
	ctx := context.Background()
	const blockSize = 64 * 1024
	key := bytes.Repeat([]byte{0x42}, 32)

	makeZstBytes := func(t *testing.T, payload []byte) []byte {
		t.Helper()
		enc, err := zstd.NewWriter(nil)
		if err != nil {
			t.Fatalf("zstd.NewWriter: %v", err)
		}
		defer enc.Close()
		out := enc.EncodeAll(payload, nil)
		zstdMagic := []byte{0x28, 0xB5, 0x2F, 0xFD}
		if !bytes.HasPrefix(out, zstdMagic) {
			t.Fatalf("expected zstd magic prefix %x, got %x", zstdMagic, out[:min(4, len(out))])
		}
		return out
	}

	t.Run("uncompressed_backup_and_restore_including_zst_and_sparse", func(t *testing.T) {
		tmpDir := t.TempDir()
		srcDir := filepath.Join(tmpDir, "src")
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			t.Fatalf("mkdir src: %v", err)
		}

		// 1. Multi-chunk incompressible binary file (4 chunks)
		binData := make([]byte, 3*blockSize+137)
		var state uint64 = 0x9e3779b97f4a7c15
		for i := range binData {
			state ^= state >> 12
			state ^= state << 25
			state ^= state >> 27
			binData[i] = byte((state * 0x2545f4914f6cdd1d) >> 56)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "random.bin"), binData, 0644); err != nil {
			t.Fatalf("write random.bin: %v", err)
		}

		// 2. Small text file
		textData := []byte("plain uncompressed text content\n")
		if err := os.WriteFile(filepath.Join(srcDir, "notes.txt"), textData, 0644); err != nil {
			t.Fatalf("write notes.txt: %v", err)
		}

		// 3. Sparse file with interior and trailing zero holes
		sparsePath := filepath.Join(srcDir, "sparse.raw")
		sf, err := os.Create(sparsePath)
		if err != nil {
			t.Fatalf("create sparse.raw: %v", err)
		}
		if _, err := sf.WriteAt(bytes.Repeat([]byte{0xAB}, 1024), 0); err != nil {
			t.Fatalf("write sparse header: %v", err)
		}
		if _, err := sf.WriteAt(bytes.Repeat([]byte{0xCD}, 1024), 4*blockSize); err != nil {
			t.Fatalf("write sparse middle: %v", err)
		}
		if err := sf.Truncate(8 * blockSize); err != nil {
			t.Fatalf("truncate sparse.raw: %v", err)
		}
		if err := sf.Close(); err != nil {
			t.Fatalf("close sparse.raw: %v", err)
		}
		sparseExpected, err := os.ReadFile(sparsePath)
		if err != nil {
			t.Fatalf("read sparse.raw: %v", err)
		}

		// 4. Genuine .zst archive file (must NOT be decompressed on restore!)
		zstArchiveData := makeZstBytes(t, bytes.Repeat([]byte("keep this .zst archive compressed on disk! "), 64))
		if err := os.WriteFile(filepath.Join(srcDir, "archive.zst"), zstArchiveData, 0644); err != nil {
			t.Fatalf("write archive.zst: %v", err)
		}

		database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
		if err != nil {
			t.Fatalf("InitClientDB: %v", err)
		}
		defer database.Close()

		rpcMock := newMemBlobRPC()
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 1, false)

		var compressedRows int
		if err := database.QueryRow("SELECT COUNT(*) FROM file_blobs WHERE compressed != 0").Scan(&compressedRows); err != nil {
			t.Fatalf("query file_blobs compressed count: %v", err)
		}
		if compressedRows != 0 {
			t.Fatalf("expected all file_blobs rows to have compressed=0, found %d with compressed!=0", compressedRows)
		}

		restoreDir := filepath.Join(tmpDir, "restored")
		restorer := NewRestorer(database, rpcMock, key, restoreDir, false)
		if err := restorer.Restore(ctx, srcDir, 0); err != nil {
			t.Fatalf("Restore (compress=false) failed: %v", err)
		}

		expectedFiles := map[string][]byte{
			"random.bin":  binData,
			"notes.txt":   textData,
			"sparse.raw":  sparseExpected,
			"archive.zst": zstArchiveData,
		}
		for name, want := range expectedFiles {
			got, err := os.ReadFile(filepath.Join(restoreDir, name))
			if err != nil {
				t.Fatalf("read restored %s: %v", name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("restored %s content mismatch (got %d bytes, want %d bytes)", name, len(got), len(want))
			}
		}

		rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
			BackupRoot: srcDir,
			LocalDir:   restoreDir,
		})
		if err != nil {
			t.Fatalf("VerifyBackupAgainstDir: %v", err)
		}
		if rep.IdenticalCount != 4 || rep.ChangedCount != 0 || rep.MissingCount != 0 || rep.ExtraCount != 0 {
			t.Fatalf("unexpected verify report: %+v", rep)
		}
	})

	t.Run("mixed_compression_across_backups", func(t *testing.T) {
		tmpDir := t.TempDir()
		srcDir := filepath.Join(tmpDir, "src")
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			t.Fatalf("mkdir src: %v", err)
		}

		unchangedData := bytes.Repeat([]byte("compressed-in-backup-1-only-"), 3000)
		evolvingV1 := bytes.Repeat([]byte("version-one-compressed-"), 4000)
		if err := os.WriteFile(filepath.Join(srcDir, "unchanged.txt"), unchangedData, 0644); err != nil {
			t.Fatalf("write unchanged.txt: %v", err)
		}
		evolvingPath := filepath.Join(srcDir, "evolving.bin")
		if err := os.WriteFile(evolvingPath, evolvingV1, 0644); err != nil {
			t.Fatalf("write evolving.bin v1: %v", err)
		}

		database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
		if err != nil {
			t.Fatalf("InitClientDB: %v", err)
		}
		defer database.Close()

		rpcMock := newMemBlobRPC()

		// Backup #1: enable_compression = true
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 1, true)

		// Modify evolving.bin with a strictly newer mtime and add a raw .zst archive.
		evolvingV2 := bytes.Repeat([]byte("version-two-uncompressed-payload!"), 3500)
		if err := os.WriteFile(evolvingPath, evolvingV2, 0644); err != nil {
			t.Fatalf("write evolving.bin v2: %v", err)
		}
		futureTime := time.Now().Add(5 * time.Second)
		if err := os.Chtimes(evolvingPath, futureTime, futureTime); err != nil {
			t.Fatalf("chtimes evolving.bin: %v", err)
		}

		addedZst := makeZstBytes(t, []byte("nested zstd payload added in backup #2 with compress=false"))
		if err := os.WriteFile(filepath.Join(srcDir, "added.zst"), addedZst, 0644); err != nil {
			t.Fatalf("write added.zst: %v", err)
		}

		// Backup #2: enable_compression = false on the same backup.db & server
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 2, false)

		// Restore snapshot #1 (all compressed)
		restoreB1 := filepath.Join(tmpDir, "restore_b1")
		if err := NewRestorer(database, rpcMock, key, restoreB1, false).Restore(ctx, srcDir, 1); err != nil {
			t.Fatalf("Restore backup #1 failed: %v", err)
		}
		for name, want := range map[string][]byte{
			"unchanged.txt": unchangedData,
			"evolving.bin":  evolvingV1,
		} {
			got, err := os.ReadFile(filepath.Join(restoreB1, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("backup #1 %s mismatch: err=%v len=%d want=%d", name, err, len(got), len(want))
			}
		}
		if _, err := os.Stat(filepath.Join(restoreB1, "added.zst")); !os.IsNotExist(err) {
			t.Fatalf("expected added.zst absent in backup #1 restore, stat err=%v", err)
		}

		// Restore latest snapshot (unchanged.txt compressed from #1 + evolving.bin & added.zst uncompressed from #2)
		restoreLatest := filepath.Join(tmpDir, "restore_latest")
		if err := NewRestorer(database, rpcMock, key, restoreLatest, false).Restore(ctx, srcDir, 0); err != nil {
			t.Fatalf("Restore latest (mixed compression) failed: %v", err)
		}
		for name, want := range map[string][]byte{
			"unchanged.txt": unchangedData,
			"evolving.bin":  evolvingV2,
			"added.zst":     addedZst,
		} {
			got, err := os.ReadFile(filepath.Join(restoreLatest, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("latest %s mismatch: err=%v len=%d want=%d", name, err, len(got), len(want))
			}
		}

		rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
			BackupRoot: srcDir,
			LocalDir:   restoreLatest,
		})
		if err != nil {
			t.Fatalf("VerifyBackupAgainstDir latest: %v", err)
		}
		if rep.IdenticalCount != 3 || rep.ChangedCount != 0 || rep.MissingCount != 0 || rep.ExtraCount != 0 {
			t.Fatalf("unexpected mixed-compression verify report: %+v", rep)
		}
	})
}

func TestRestoreVerifiesWholeFilePlainHashAndSize(t *testing.T) {
	ctx := context.Background()
	const blockSize = 64 * 1024
	key := bytes.Repeat([]byte{0x5A}, 32)

	lookupVersionID := func(t *testing.T, database *sql.DB, dirPath, fileName string) int64 {
		t.Helper()
		fileID, err := GetFileIDByPathAndName(database, ctx, dirPath, fileName)
		if err != nil {
			t.Fatalf("GetFileIDByPathAndName(%s/%s): %v", dirPath, fileName, err)
		}
		meta, err := GetFileVersionMeta(database, ctx, fileID, 0)
		if err != nil {
			t.Fatalf("GetFileVersionMeta(%s/%s): %v", dirPath, fileName, err)
		}
		return meta.VersionID
	}

	t.Run("rejects_swapped_chunks_with_identical_total_size", func(t *testing.T) {
		tmpDir := t.TempDir()
		srcDir := filepath.Join(tmpDir, "src")
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			t.Fatalf("mkdir src: %v", err)
		}

		// Two distinct full-size chunks so swapping them preserves exact OriginalSize (128 KiB)
		// while every individual chunk still passes Stage 4 (AEAD) and Stage 5 (hash_encrypted).
		twoChunks := append(bytes.Repeat([]byte{'A'}, blockSize), bytes.Repeat([]byte{'B'}, blockSize)...)
		if err := os.WriteFile(filepath.Join(srcDir, "two.bin"), twoChunks, 0644); err != nil {
			t.Fatalf("write two.bin: %v", err)
		}

		database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
		if err != nil {
			t.Fatalf("InitClientDB: %v", err)
		}
		defer database.Close()

		rpcMock := newMemBlobRPC()
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 1, true)

		verID := lookupVersionID(t, database, srcDir, "two.bin")
		// Swap sequence 0 and sequence 1 in file_blobs via temporary sequence -1.
		for _, q := range []string{
			"UPDATE file_blobs SET sequence = -1 WHERE version_id = ? AND sequence = 0",
			"UPDATE file_blobs SET sequence = 0 WHERE version_id = ? AND sequence = 1",
			"UPDATE file_blobs SET sequence = 1 WHERE version_id = ? AND sequence = -1",
		} {
			if _, err := database.Exec(q, verID); err != nil {
				t.Fatalf("swap chunk sequence (%s): %v", q, err)
			}
		}

		restoreDir := filepath.Join(tmpDir, "restored")
		err = NewRestorer(database, rpcMock, key, restoreDir, false).Restore(ctx, srcDir, 0)
		if err == nil {
			t.Fatal("expected Restore to fail on swapped chunk sequence, got nil")
		}
		if !strings.Contains(err.Error(), "plaintext checksum") {
			t.Fatalf("expected plaintext checksum verification error, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(restoreDir, "two.bin")); !os.IsNotExist(statErr) {
			t.Fatalf("expected corrupt restored file to be removed, statErr=%v", statErr)
		}
	})

	t.Run("rejects_truncated_file_blobs_missing_final_chunk", func(t *testing.T) {
		tmpDir := t.TempDir()
		srcDir := filepath.Join(tmpDir, "src")
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			t.Fatalf("mkdir src: %v", err)
		}

		threeChunks := bytes.Repeat([]byte("chunk-data-"), 15000) // ~150 KiB = 3 chunks at 64 KiB
		if err := os.WriteFile(filepath.Join(srcDir, "three.bin"), threeChunks, 0644); err != nil {
			t.Fatalf("write three.bin: %v", err)
		}

		database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
		if err != nil {
			t.Fatalf("InitClientDB: %v", err)
		}
		defer database.Close()

		rpcMock := newMemBlobRPC()
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 1, true)

		verID := lookupVersionID(t, database, srcDir, "three.bin")
		if _, err := database.Exec("DELETE FROM file_blobs WHERE version_id = ? AND sequence = 2", verID); err != nil {
			t.Fatalf("delete final chunk row: %v", err)
		}

		restoreDir := filepath.Join(tmpDir, "restored")
		err = NewRestorer(database, rpcMock, key, restoreDir, false).Restore(ctx, srcDir, 0)
		if err == nil {
			t.Fatal("expected Restore to fail on truncated file_blobs, got nil")
		}
		if !strings.Contains(err.Error(), "size mismatch") {
			t.Fatalf("expected size mismatch error, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(restoreDir, "three.bin")); !os.IsNotExist(statErr) {
			t.Fatalf("expected truncated restored file to be removed, statErr=%v", statErr)
		}
	})

	t.Run("rejects_missing_all_file_blobs_for_non_empty_file", func(t *testing.T) {
		tmpDir := t.TempDir()
		srcDir := filepath.Join(tmpDir, "src")
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			t.Fatalf("mkdir src: %v", err)
		}

		if err := os.WriteFile(filepath.Join(srcDir, "nonempty.txt"), []byte("must have at least one chunk"), 0644); err != nil {
			t.Fatalf("write nonempty.txt: %v", err)
		}

		database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
		if err != nil {
			t.Fatalf("InitClientDB: %v", err)
		}
		defer database.Close()

		rpcMock := newMemBlobRPC()
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 1, true)

		verID := lookupVersionID(t, database, srcDir, "nonempty.txt")
		if _, err := database.Exec("DELETE FROM file_blobs WHERE version_id = ?", verID); err != nil {
			t.Fatalf("delete all file_blobs: %v", err)
		}

		restoreDir := filepath.Join(tmpDir, "restored")
		err = NewRestorer(database, rpcMock, key, restoreDir, false).Restore(ctx, srcDir, 0)
		if err == nil {
			t.Fatal("expected Restore to fail when all file_blobs are missing, got nil")
		}
		if !strings.Contains(err.Error(), "size mismatch") {
			t.Fatalf("expected size mismatch error, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(restoreDir, "nonempty.txt")); !os.IsNotExist(statErr) {
			t.Fatalf("expected no 0-byte file on disk when chunks missing, statErr=%v", statErr)
		}
	})

	t.Run("verifies_empty_and_sparse_files_and_rejects_tampered_hash_plain", func(t *testing.T) {
		tmpDir := t.TempDir()
		srcDir := filepath.Join(tmpDir, "src")
		if err := os.MkdirAll(srcDir, 0755); err != nil {
			t.Fatalf("mkdir src: %v", err)
		}

		if err := os.WriteFile(filepath.Join(srcDir, "empty.txt"), nil, 0644); err != nil {
			t.Fatalf("write empty.txt: %v", err)
		}
		sparsePath := filepath.Join(srcDir, "sparse.raw")
		sf, err := os.Create(sparsePath)
		if err != nil {
			t.Fatalf("create sparse.raw: %v", err)
		}
		if _, err := sf.WriteAt(bytes.Repeat([]byte{0x11}, 512), 0); err != nil {
			t.Fatalf("write sparse header: %v", err)
		}
		if _, err := sf.WriteAt(bytes.Repeat([]byte{0x22}, 512), 4*blockSize); err != nil {
			t.Fatalf("write sparse middle: %v", err)
		}
		if err := sf.Truncate(8 * blockSize); err != nil {
			t.Fatalf("truncate sparse.raw: %v", err)
		}
		if err := sf.Close(); err != nil {
			t.Fatalf("close sparse.raw: %v", err)
		}

		database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
		if err != nil {
			t.Fatalf("InitClientDB: %v", err)
		}
		defer database.Close()

		rpcMock := newMemBlobRPC()
		runTestBackupCycle(t, database, rpcMock, key, srcDir, blockSize, 1, true)

		// 1. Intact restore of both empty.txt and multi-hole sparse.raw succeeds.
		okDir := filepath.Join(tmpDir, "restored_ok")
		if err := NewRestorer(database, rpcMock, key, okDir, false).Restore(ctx, srcDir, 0); err != nil {
			t.Fatalf("intact Restore of empty + sparse failed: %v", err)
		}

		// 2. Tamper hash_plain on empty.txt -> rejected before creating file.
		emptyVerID := lookupVersionID(t, database, srcDir, "empty.txt")
		if _, err := database.Exec("UPDATE file_versions SET hash_plain = 'deadbeef' WHERE id = ?", emptyVerID); err != nil {
			t.Fatalf("tamper empty.txt hash_plain: %v", err)
		}
		badEmptyDir := filepath.Join(tmpDir, "restored_bad_empty")
		err = NewRestorer(database, rpcMock, key, badEmptyDir, false).RestoreFile(ctx, filepath.Join(srcDir, "empty.txt"), 0, srcDir)
		if err == nil || !strings.Contains(err.Error(), "plaintext checksum") {
			t.Fatalf("expected plaintext checksum error for tampered empty.txt, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(badEmptyDir, "empty.txt")); !os.IsNotExist(statErr) {
			t.Fatalf("expected tampered empty.txt not to exist on disk, statErr=%v", statErr)
		}

		// 3. Tamper hash_plain on sparse.raw -> rejected and partial file deleted.
		sparseVerID := lookupVersionID(t, database, srcDir, "sparse.raw")
		if _, err := database.Exec("UPDATE file_versions SET hash_plain = 'cafebabe' WHERE id = ?", sparseVerID); err != nil {
			t.Fatalf("tamper sparse.raw hash_plain: %v", err)
		}
		badSparseDir := filepath.Join(tmpDir, "restored_bad_sparse")
		err = NewRestorer(database, rpcMock, key, badSparseDir, false).RestoreFile(ctx, filepath.Join(srcDir, "sparse.raw"), 0, srcDir)
		if err == nil || !strings.Contains(err.Error(), "plaintext checksum") {
			t.Fatalf("expected plaintext checksum error for tampered sparse.raw, got: %v", err)
		}
		if _, statErr := os.Stat(filepath.Join(badSparseDir, "sparse.raw")); !os.IsNotExist(statErr) {
			t.Fatalf("expected tampered sparse.raw to be removed from disk, statErr=%v", statErr)
		}
	})
}

// streamingMemRPC wraps memBlobRPC and implements StreamingDownloader using a
// single reusable buffer per call that is poisoned with 0xFF immediately after
// onBlob returns, proving Restorer never retains a borrowed buffer slice.
type streamingMemRPC struct {
	*memBlobRPC
	reverseOrder bool
	streamCalls  atomic.Int64
	activeCalls  atomic.Int64
	maxParallel  atomic.Int64
}

func (s *streamingMemRPC) DownloadItemsStreamed(ctx context.Context, hashes []string, onBlob func(hash string, data []byte) error) ([]string, error) {
	s.streamCalls.Add(1)
	cur := s.activeCalls.Add(1)
	for {
		prev := s.maxParallel.Load()
		if cur <= prev || s.maxParallel.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer s.activeCalls.Add(-1)

	type kv struct {
		hash string
		data []byte
	}
	s.mu.Lock()
	var found []kv
	var missing []string
	for _, h := range hashes {
		if b, ok := s.blobs[h]; ok {
			found = append(found, kv{hash: h, data: b})
		} else {
			missing = append(missing, h)
		}
	}
	s.mu.Unlock()

	if s.reverseOrder {
		for i, j := 0, len(found)-1; i < j; i, j = i+1, j-1 {
			found[i], found[j] = found[j], found[i]
		}
	}

	var reusedBuf []byte
	for _, item := range found {
		if cap(reusedBuf) < len(item.data) {
			reusedBuf = make([]byte, len(item.data))
		}
		buf := reusedBuf[:len(item.data)]
		copy(buf, item.data)
		if err := onBlob(item.hash, buf); err != nil {
			return nil, err
		}
		// Poison the shared buffer right after onBlob returns to catch aliasing bugs.
		for k := range buf {
			buf[k] = 0xFF
		}
	}
	return missing, nil
}

func TestRestorerConcurrentMultiFileAndStreamingEdgeCases(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	const blockSize = 64 * 1024
	key := bytes.Repeat([]byte{0x4B}, 32)

	// Create 12 multi-chunk files (mix of nested, compressed, empty, symlink, and
	// a file with >4 distinct repeated non-zero chunks in the same batch so chunkCache fills up).
	var repeatedFile bytes.Buffer
	distinctBlocks := make([][]byte, 6)
	for i := range distinctBlocks {
		b := make([]byte, blockSize)
		for j := range b {
			b[j] = byte((i*37 + j*13 + 7) & 0xff)
		}
		distinctBlocks[i] = b
	}
	// Batch 0 has 10 chunks: [B0, B1, B2, B3, B4, B5, B5, B4, B0, B1] -> B4/B5 exceed maxNonZeroCached=4!
	for _, idx := range []int{0, 1, 2, 3, 4, 5, 5, 4, 0, 1, 2, 3, 4, 5} {
		repeatedFile.Write(distinctBlocks[idx])
	}
	if err := os.WriteFile(filepath.Join(srcDir, "repeated_full_cache.bin"), repeatedFile.Bytes(), 0644); err != nil {
		t.Fatalf("write repeated_full_cache.bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "empty.txt"), nil, 0644); err != nil {
		t.Fatalf("write empty.txt: %v", err)
	}
	if err := os.Symlink("empty.txt", filepath.Join(srcDir, "link_empty")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	for i := 0; i < 10; i++ {
		sub := srcDir
		if i%2 == 0 {
			sub = filepath.Join(srcDir, "sub")
		}
		payload := bytes.Repeat([]byte(fmt.Sprintf("file-%02d-content-block-", i)), 12*1024)
		if err := os.WriteFile(filepath.Join(sub, fmt.Sprintf("file_%02d.dat", i)), payload, 0644); err != nil {
			t.Fatalf("write file_%02d: %v", i, err)
		}
	}

	database, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	baseRPC := newMemBlobRPC()
	// Backup 1: compressed=true; Backup 2: add an uncompressed file too (mixed mode).
	runTestBackupCycle(t, database, baseRPC, key, srcDir, blockSize, 1, true)
	rawPayload := bytes.Repeat([]byte("UNCOMPRESSED-MULTI-CHUNK-"), 15*1024)
	if err := os.WriteFile(filepath.Join(srcDir, "raw_uncompressed.bin"), rawPayload, 0644); err != nil {
		t.Fatalf("write raw_uncompressed.bin: %v", err)
	}
	runTestBackupCycle(t, database, baseRPC, key, srcDir, blockSize, 2, false)

	for _, reverse := range []bool{false, true} {
		name := "in_order"
		if reverse {
			name = "out_of_order"
		}
		t.Run(name, func(t *testing.T) {
			streamRPC := &streamingMemRPC{memBlobRPC: baseRPC, reverseOrder: reverse}
			restoreDir := filepath.Join(tmpDir, "restored_"+name)
			restorer := NewRestorer(database, streamRPC, key, restoreDir, false)
			restorer.SetWorkers(4)
			if err := restorer.Restore(ctx, srcDir, 0); err != nil {
				t.Fatalf("Restore (%s): %v", name, err)
			}
			if streamRPC.streamCalls.Load() == 0 {
				t.Fatalf("expected Restorer to use StreamingDownloader fast path")
			}

			rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
				BackupRoot: srcDir,
				LocalDir:   restoreDir,
			})
			if err != nil {
				t.Fatalf("VerifyBackupAgainstDir (%s): %v", name, err)
			}
			if rep.ChangedCount != 0 || rep.MissingCount != 0 || rep.ExtraCount != 0 || rep.IdenticalCount != 14 {
				t.Fatalf("expected 14 identical restored entries (%s), got %+v", name, rep)
			}
		})
	}
}

type inspectMidStreamPermRPC struct {
	*memBlobRPC
	watchPath   string
	midReadPerm atomic.Uint32
}

func (m *inspectMidStreamPermRPC) DownloadItemsStreamed(ctx context.Context, hashes []string, onBlob func(hash string, data []byte) error) ([]string, error) {
	if fi, err := os.Lstat(m.watchPath); err == nil {
		m.midReadPerm.Store(uint32(fi.Mode().Perm()))
	}
	var missing []string
	for _, h := range hashes {
		m.mu.Lock()
		data, ok := m.blobs[h]
		m.mu.Unlock()
		if !ok {
			missing = append(missing, h)
			continue
		}
		if err := onBlob(h, data); err != nil {
			return nil, err
		}
	}
	return missing, nil
}

func TestWriteClientConfigEnforces0600AndRejectsSymlink(t *testing.T) {
	tmp := t.TempDir()

	// 1. Overwriting a pre-existing 0644 client.yaml must tighten permissions to 0600.
	cfgPath := filepath.Join(tmp, "client.yaml")
	if err := os.WriteFile(cfgPath, []byte("old: true\n"), 0644); err != nil {
		t.Fatalf("seed 0644 client.yaml: %v", err)
	}
	if err := os.Chmod(cfgPath, 0644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}

	if err := WriteClientConfig(cfgPath, &config.ClientConfig{Mnemonic: "test mnemonic phrase"}); err != nil {
		t.Fatalf("WriteClientConfig: %v", err)
	}
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat client.yaml: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected client.yaml tightened to 0600, got %04o", perm)
	}

	// 2. Writing to a symlink path must be rejected (O_NOFOLLOW) without writing secrets to target.
	outsideTarget := filepath.Join(tmp, "target.txt")
	if err := os.WriteFile(outsideTarget, []byte("untouched"), 0644); err != nil {
		t.Fatalf("write outsideTarget: %v", err)
	}
	linkCfg := filepath.Join(tmp, "symlink_client.yaml")
	if err := os.Symlink(outsideTarget, linkCfg); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := WriteClientConfig(linkCfg, &config.ClientConfig{Mnemonic: "secret mnemonic"}); err == nil {
		t.Fatalf("expected WriteClientConfig to reject terminal symlink")
	}
	gotTarget, _ := os.ReadFile(outsideTarget)
	if string(gotTarget) != "untouched" {
		t.Fatalf("expected symlink target untouched, got %q", string(gotTarget))
	}
}

func TestRestorerPrivate0600CreationAndZstdDecompressionCap(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	key := bytes.Repeat([]byte{0x5A}, 32)
	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	baseRPC := newMemBlobRPC()

	// Back up a real 0644 file so we can verify it is created 0600 while streaming
	// and only chmodded to 0644 after full checksum verification succeeds.
	pubFile := filepath.Join(srcDir, "public_after_verify.txt")
	pubPayload := []byte("hello defense-in-depth restore permissions")
	if err := os.WriteFile(pubFile, pubPayload, 0644); err != nil {
		t.Fatalf("write pubFile: %v", err)
	}
	if err := os.Chmod(pubFile, 0644); err != nil {
		t.Fatalf("chmod pubFile: %v", err)
	}
	runTestBackupCycle(t, database, baseRPC, key, srcDir, 64*1024, 1, true)

	restoreDir := filepath.Join(tmp, "restored")
	destPubPath := filepath.Join(restoreDir, "public_after_verify.txt")
	// Pre-plant a terminal symlink at destPubPath pointing outside restoreDir to prove
	// createPrivateRestoreFile removes it instead of following it outside restoreDir!
	outsideVictim := filepath.Join(tmp, "outside_victim.txt")
	if err := os.WriteFile(outsideVictim, []byte("DO_NOT_OVERWRITE"), 0600); err != nil {
		t.Fatalf("write outsideVictim: %v", err)
	}
	if err := os.MkdirAll(restoreDir, 0755); err != nil {
		t.Fatalf("mkdir restoreDir: %v", err)
	}
	if err := os.Symlink(outsideVictim, destPubPath); err != nil {
		t.Fatalf("symlink destPubPath: %v", err)
	}

	watchRPC := &inspectMidStreamPermRPC{memBlobRPC: baseRPC, watchPath: destPubPath}
	restorer := NewRestorer(database, watchRPC, key, restoreDir, false)
	if err := restorer.RestoreFile(ctx, pubFile, 0, srcDir); err != nil {
		t.Fatalf("RestoreFile: %v", err)
	}

	// 1. Outside symlink target was never touched.
	victimBytes, _ := os.ReadFile(outsideVictim)
	if string(victimBytes) != "DO_NOT_OVERWRITE" {
		t.Fatalf("terminal symlink target outside restoreDir was overwritten: %q", string(victimBytes))
	}
	// 2. While streaming chunks, the file on disk was strictly 0600 (never world-readable).
	if mid := os.FileMode(watchRPC.midReadPerm.Load()); mid != 0600 {
		t.Fatalf("expected 0600 permissions while streaming restore, observed %04o", mid)
	}
	// 3. After verification passed, applyMetadata restored the recorded 0644 mode.
	fi, err := os.Lstat(destPubPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0644 {
		t.Fatalf("expected verified regular file with restored 0644 mode, got info=%v err=%v", fi, err)
	}

	// 4. Legacy row with mode=0 stays strictly 0600 after restore (not 0644).
	if _, err := database.Exec("UPDATE file_versions SET mode = 0 WHERE file_id = (SELECT id FROM files WHERE filename = 'public_after_verify.txt')"); err != nil {
		t.Fatalf("set mode=0: %v", err)
	}
	legacyOutDir := filepath.Join(tmp, "restored_legacy")
	if err := NewRestorer(database, baseRPC, key, legacyOutDir, false).RestoreFile(ctx, pubFile, 0, srcDir); err != nil {
		t.Fatalf("RestoreFile legacy mode=0: %v", err)
	}
	legacyFI, err := os.Stat(filepath.Join(legacyOutDir, "public_after_verify.txt"))
	if err != nil || legacyFI.Mode().Perm() != 0600 {
		t.Fatalf("expected legacy mode=0 restored file to stay 0600, got info=%v err=%v", legacyFI, err)
	}

	// 5. Zstandard decompression bomb exceeding MaxChunkBytes is rejected immediately
	// without allocating unbounded RAM or leaving a partial output file behind.
	const testCap = 256 * 1024 // 256 KiB cap
	bombPlain := bytes.Repeat([]byte("Z"), 2*1024*1024) // 2 MiB -> compresses to ~200 bytes
	zenc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	compressedBomb := zenc.EncodeAll(bombPlain, nil)
	zenc.Close()

	bombCipher, err := crypto.Encrypt(key, compressedBomb)
	if err != nil {
		t.Fatalf("encrypt bomb: %v", err)
	}
	bombHash := hex.EncodeToString(crypto.Hash(bombCipher))
	baseRPC.mu.Lock()
	baseRPC.blobs[bombHash] = bombCipher
	baseRPC.mu.Unlock()

	bombPlainHash := hex.EncodeToString(crypto.Hash(bombPlain))
	if _, err := database.Exec(`INSERT INTO files (id, dir_id, filename, deleted) VALUES (99, 1, 'bomb.bin', 0)`); err != nil {
		t.Fatalf("insert bomb file: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO file_versions (id, file_id, backup_id, mtime, size, hash_plain, mode) VALUES (99, 99, 1, 1700000000, ?, ?, 384)`, len(bombPlain), bombPlainHash); err != nil {
		t.Fatalf("insert bomb version: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO file_blobs (version_id, hash_encrypted, size, sequence, compressed) VALUES (99, ?, ?, 0, 1)`, bombHash, len(bombCipher)); err != nil {
		t.Fatalf("insert bomb blob: %v", err)
	}

	bombOutDir := filepath.Join(tmp, "restored_bomb")
	cappedRestorer := NewRestorer(database, baseRPC, key, bombOutDir, false)
	cappedRestorer.SetMaxChunkBytes(testCap)
	err = cappedRestorer.RestoreFile(ctx, filepath.Join(srcDir, "bomb.bin"), 0, srcDir)
	if err == nil || !strings.Contains(err.Error(), "failed to decompress chunk 0") {
		t.Fatalf("expected Zstd decompression cap rejection, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(bombOutDir, "bomb.bin")); !os.IsNotExist(statErr) {
		t.Fatalf("expected partial bomb.bin removed after decompression cap rejection, statErr=%v", statErr)
	}
}

func TestEmptyDirectoriesReadOnlyDirAndPointInTimeRestore(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0700)
			}
			return nil
		})
	})

	srcDir := filepath.Join(tmp, "src")
	emptyVault := filepath.Join(srcDir, "empty_vault_0700")
	nestedEmpty := filepath.Join(srcDir, "nested_0750", "leaf_empty")
	ephemeralEmpty := filepath.Join(srcDir, "ephemeral_empty")
	roDir := filepath.Join(srcDir, "readonly_0500")

	for _, d := range []string{emptyVault, nestedEmpty, ephemeralEmpty, roDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	roFile := filepath.Join(roDir, "locked.txt")
	if err := os.WriteFile(roFile, []byte("inside-0500-directory"), 0400); err != nil {
		t.Fatalf("write locked.txt: %v", err)
	}

	if err := os.Chmod(emptyVault, 0700); err != nil {
		t.Fatalf("chmod emptyVault: %v", err)
	}
	if err := os.Chmod(filepath.Dir(nestedEmpty), 0750); err != nil {
		t.Fatalf("chmod nested_0750: %v", err)
	}
	if err := os.Chmod(nestedEmpty, 0700); err != nil {
		t.Fatalf("chmod leaf_empty: %v", err)
	}
	if err := os.Chmod(ephemeralEmpty, 0755); err != nil {
		t.Fatalf("chmod ephemeralEmpty: %v", err)
	}
	tVaultV1 := time.Unix(1700001001, 123456789)
	tRoDir := time.Unix(1700001002, 987654321)
	if err := os.Chtimes(emptyVault, tVaultV1, tVaultV1); err != nil {
		t.Fatalf("chtimes emptyVault: %v", err)
	}
	if err := os.Chtimes(roDir, tRoDir, tRoDir); err != nil {
		t.Fatalf("chtimes roDir: %v", err)
	}
	// Lock roDir down to 0500 (no write bit) AFTER creating locked.txt and setting mtime.
	if err := os.Chmod(roDir, 0500); err != nil {
		t.Fatalf("chmod roDir 0500: %v", err)
	}

	key := bytes.Repeat([]byte{0x6C}, 32)
	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()
	rpc := newMemBlobRPC()

	// Backup #1: initial snapshot.
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 1, true)

	var snapCountAfterB1 int
	if err := database.QueryRow("SELECT COUNT(*) FROM directory_backups").Scan(&snapCountAfterB1); err != nil {
		t.Fatalf("count directory_backups B1: %v", err)
	}
	if snapCountAfterB1 != 6 {
		t.Fatalf("expected 6 directory_backups rows after Backup #1, got %d", snapCountAfterB1)
	}

	// Backup #2: zero changes -> must NOT insert redundant directory_backups rows.
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 2, true)
	var snapCountAfterB2 int
	if err := database.QueryRow("SELECT COUNT(*) FROM directory_backups").Scan(&snapCountAfterB2); err != nil {
		t.Fatalf("count directory_backups B2: %v", err)
	}
	if snapCountAfterB2 != snapCountAfterB1 {
		t.Fatalf("expected unchanged directories to incur 0 extra directory_backups rows (got %d vs %d)", snapCountAfterB2, snapCountAfterB1)
	}

	// Backup #3: rmdir ephemeral_empty and chmod + touch empty_vault_0700 -> 0750.
	if err := os.Remove(ephemeralEmpty); err != nil {
		t.Fatalf("rmdir ephemeralEmpty: %v", err)
	}
	if err := os.Chmod(emptyVault, 0750); err != nil {
		t.Fatalf("chmod emptyVault 0750: %v", err)
	}
	tVaultV3 := time.Unix(1700002002, 555444333)
	if err := os.Chtimes(emptyVault, tVaultV3, tVaultV3); err != nil {
		t.Fatalf("chtimes emptyVault v3: %v", err)
	}
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 3, true)

	// 1. Restore latest (Backup #3): ephemeral_empty absent, empty_vault_0700 has 0750 + tVaultV3,
	//    readonly_0500 has locked.txt AND exact 0500 mode + tRoDir nanosecond mtime!
	outLatest := filepath.Join(tmp, "out_latest")
	if err := NewRestorer(database, rpc, key, outLatest, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore latest: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outLatest, "ephemeral_empty")); !os.IsNotExist(err) {
		t.Fatalf("expected deleted empty dir ephemeral_empty to be absent in latest restore, err=%v", err)
	}
	fiVaultLatest, err := os.Lstat(filepath.Join(outLatest, "empty_vault_0700"))
	if err != nil || !fiVaultLatest.IsDir() || fiVaultLatest.Mode().Perm() != 0750 || !fiVaultLatest.ModTime().Equal(tVaultV3) {
		t.Fatalf("unexpected empty_vault_0700 in latest restore: info=%v perm=%04o mtime=%v (want 0750, %v)",
			fiVaultLatest, fiVaultLatest.Mode().Perm(), fiVaultLatest.ModTime(), tVaultV3)
	}
	fiRoDir, err := os.Lstat(filepath.Join(outLatest, "readonly_0500"))
	if err != nil || !fiRoDir.IsDir() || fiRoDir.Mode().Perm() != 0500 || !fiRoDir.ModTime().Equal(tRoDir) {
		t.Fatalf("unexpected readonly_0500 in latest restore: err=%v perm=%04o mtime=%v (want 0500, %v)",
			err, fiRoDir.Mode().Perm(), fiRoDir.ModTime(), tRoDir)
	}
	gotLocked, err := os.ReadFile(filepath.Join(outLatest, "readonly_0500", "locked.txt"))
	if err != nil || string(gotLocked) != "inside-0500-directory" {
		t.Fatalf("unexpected locked.txt inside 0500 dir: err=%v data=%q", err, string(gotLocked))
	}

	// 2. Re-restoring over an already-locked 0500 output directory must also succeed cleanly.
	if err := NewRestorer(database, rpc, key, outLatest, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("re-restore over existing 0500 directory failed: %v", err)
	}

	// 3. Point-in-time restore of Backup #1: ephemeral_empty IS restored and empty_vault_0700 has 0700 + tVaultV1!
	outV1 := filepath.Join(tmp, "out_v1")
	if err := NewRestorer(database, rpc, key, outV1, false).Restore(ctx, srcDir, 1); err != nil {
		t.Fatalf("Restore v1: %v", err)
	}
	fiEphV1, err := os.Lstat(filepath.Join(outV1, "ephemeral_empty"))
	if err != nil || !fiEphV1.IsDir() || fiEphV1.Mode().Perm() != 0755 {
		t.Fatalf("expected ephemeral_empty (0755) in Backup #1 restore, err=%v info=%v", err, fiEphV1)
	}
	fiVaultV1, err := os.Lstat(filepath.Join(outV1, "empty_vault_0700"))
	if err != nil || fiVaultV1.Mode().Perm() != 0700 || !fiVaultV1.ModTime().Equal(tVaultV1) {
		t.Fatalf("expected empty_vault_0700 mode=0700 mtime=%v in Backup #1 restore, got perm=%04o mtime=%v",
			tVaultV1, fiVaultV1.Mode().Perm(), fiVaultV1.ModTime())
	}

	// 4. Restoring a subtree that consists ONLY of empty directories (0 files) succeeds!
	outPureEmpty := filepath.Join(tmp, "out_pure_empty")
	if err := NewRestorer(database, rpc, key, outPureEmpty, false).Restore(ctx, filepath.Join(srcDir, "nested_0750"), 0); err != nil {
		t.Fatalf("Restore pure empty subtree: %v", err)
	}
	fiPureLeaf, err := os.Lstat(filepath.Join(outPureEmpty, "leaf_empty"))
	if err != nil || !fiPureLeaf.IsDir() || fiPureLeaf.Mode().Perm() != 0700 {
		t.Fatalf("expected pure-empty leaf_empty (0700) restored, err=%v info=%v", err, fiPureLeaf)
	}

	// 5. Retention cleanup expires deleted empty directory once older than KeepDeletedDays.
	plan, err := PlanRetention(ctx, database, RetentionPolicy{KeepLast: 1, KeepDeletedDays: 7}, time.Now().UTC().Add(30*24*time.Hour))
	if err != nil {
		t.Fatalf("PlanRetention: %v", err)
	}
	if len(plan.ExpiredDeletedDirIDs) != 1 {
		t.Fatalf("expected 1 expired deleted directory (ephemeral_empty), got %d", len(plan.ExpiredDeletedDirIDs))
	}
	if err := ApplyRetentionPlan(ctx, database, plan); err != nil {
		t.Fatalf("ApplyRetentionPlan: %v", err)
	}
	var remainingDeletedDirs int
	if err := database.QueryRow("SELECT COUNT(*) FROM directories WHERE deleted = 1").Scan(&remainingDeletedDirs); err != nil {
		t.Fatalf("query remaining deleted dirs: %v", err)
	}
	if remainingDeletedDirs != 0 {
		t.Fatalf("expected expired deleted directory purged by retention, got %d remaining", remainingDeletedDirs)
	}
}

func TestHardlinkBackupReadDedupSingleDownloadAndRestore(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	for _, sub := range []string{"dirA", "dirB/nested"} {
		if err := os.MkdirAll(filepath.Join(srcDir, sub), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", sub, err)
		}
	}

	const blockSize = 64 * 1024
	const fileSize = 4 * blockSize // 256 KiB (4 chunks)
	payload := make([]byte, fileSize)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xff)
	}

	originPath := filepath.Join(srcDir, "dirA", "origin.bin")
	if err := os.WriteFile(originPath, payload, 0640); err != nil {
		t.Fatalf("write origin.bin: %v", err)
	}
	tFixed := time.Unix(1700012345, 654321987)
	if err := os.Chtimes(originPath, tFixed, tFixed); err != nil {
		t.Fatalf("chtimes origin.bin: %v", err)
	}

	linkRels := []string{
		"dirA/origin.bin",
		"dirA/link_1.bin",
		"dirA/link_2.bin",
		"dirB/link_3.bin",
		"dirB/nested/link_4.bin",
	}
	for _, rel := range linkRels[1:] {
		if err := os.Link(originPath, filepath.Join(srcDir, rel)); err != nil {
			t.Fatalf("os.Link %s: %v", rel, err)
		}
	}

	key := bytes.Repeat([]byte{0x7D}, 32)
	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	baseRPC := newMemBlobRPC()

	// Run Backup #1 manually with BackupStats so we can assert CryptoPool read the
	// 5-way hardlinked 256 KiB file from disk ONLY ONCE (BytesRead == 256 KiB, FilesRead == 5).
	dbJobChan := make(chan clientdb.DBJob, 256)
	dbDone := clientdb.StartDBWriter(database, dbJobChan)
	resCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "INSERT INTO backups (id, start_time, status) VALUES (1, CURRENT_TIMESTAMP, 'running')",
		ResultChan: resCh,
	}
	if r := <-resCh; r.Err != nil {
		t.Fatalf("insert backup 1: %v", r.Err)
	}
	jobChan := make(chan FileJob, 32)
	uploadChan := make(chan UploadJob, 64)
	archiveChan := make(chan FileArchive, 32)
	stats := NewBackupStats()

	crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 2, false)
	uploader := NewUploader(dbJobChan, uploadChan, baseRPC, 1, 10, false, false, 1, stats)
	stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
	cryptoPool := NewCryptoPool(key, 4, uploadChan, archiveChan, false, true, stats, 10, 1)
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
	finCh := make(chan clientdb.DBResult, 1)
	dbJobChan <- clientdb.DBJob{
		Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = 1",
		ResultChan: finCh,
	}
	<-finCh
	close(dbJobChan)
	<-dbDone

	if stats.FilesRead.Load() != int64(len(linkRels)) {
		t.Fatalf("expected FilesRead=%d, got %d", len(linkRels), stats.FilesRead.Load())
	}
	if stats.BytesRead.Load() != fileSize {
		t.Fatalf("expected hardlink read dedup to read %d bytes once from disk, got %d bytes", fileSize, stats.BytesRead.Load())
	}

	// Restore full tree via streamingMemRPC and verify:
	// 1. Chunks were downloaded only ONCE (1 batch call for 4 chunks, not 5 calls).
	// 2. All 5 restored paths share the exact same inode and nlink == 5.
	streamRPC := &streamingMemRPC{memBlobRPC: baseRPC}
	outTree := filepath.Join(tmp, "restored_tree")
	restorer := NewRestorer(database, streamRPC, key, outTree, false)
	restorer.SetWorkers(4)
	if err := restorer.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore tree: %v", err)
	}
	if streamRPC.streamCalls.Load() != 1 {
		t.Fatalf("expected primary hardlink downloaded once (1 stream call), got %d calls", streamRPC.streamCalls.Load())
	}

	var expectedIno uint64
	for i, rel := range linkRels {
		p := filepath.Join(outTree, rel)
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("lstat restored %s: %v", rel, err)
		}
		_, ino, nlink := extractDevInoNlink(fi)
		if ino == 0 {
			t.Fatalf("expected non-zero inode for %s", rel)
		}
		if nlink != uint64(len(linkRels)) {
			t.Fatalf("expected nlink=%d on %s, got %d", len(linkRels), rel, nlink)
		}
		if i == 0 {
			expectedIno = ino
		} else if ino != expectedIno {
			t.Fatalf("expected %s to share inode %d with primary link, got %d", rel, expectedIno, ino)
		}
		gotBytes, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(gotBytes, payload) {
			t.Fatalf("content mismatch on restored hardlink %s (err=%v)", rel, err)
		}
	}

	// VerifyBackupAgainstDir passes on the restored hardlink tree.
	rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
		BackupRoot: srcDir,
		LocalDir:   outTree,
	})
	if err != nil {
		t.Fatalf("VerifyBackupAgainstDir: %v", err)
	}
	if rep.IdenticalCount != len(linkRels) || rep.ChangedCount != 0 || rep.MissingCount != 0 || rep.ExtraCount != 0 {
		t.Fatalf("unexpected verify report: %+v", rep)
	}

	// Single-file restore of any individual hardlink peer works standalone too.
	outSingle := filepath.Join(tmp, "restored_single")
	singleTarget := filepath.Join(srcDir, "dirB/nested/link_4.bin")
	if err := NewRestorer(database, baseRPC, key, outSingle, false).Restore(ctx, singleTarget, 0); err != nil {
		t.Fatalf("single-file restore of hardlink peer failed: %v", err)
	}
	gotSingle, err := os.ReadFile(filepath.Join(outSingle, "link_4.bin"))
	if err != nil || !bytes.Equal(gotSingle, payload) {
		t.Fatalf("single-file restored content mismatch (err=%v)", err)
	}
}

func TestSpecialPermissionBitsSetuidSetgidStickyAndChownGuard(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	stickyDir := filepath.Join(srcDir, "sticky_1777")
	setgidDir := filepath.Join(srcDir, "setgid_2770")
	for _, d := range []string{stickyDir, setgidDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.Chmod(stickyDir, os.ModeSticky|0777); err != nil {
		t.Fatalf("chmod stickyDir: %v", err)
	}
	if err := os.Chmod(setgidDir, os.ModeSetgid|0770); err != nil {
		t.Fatalf("chmod setgidDir: %v", err)
	}

	writeSpecial := func(name string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(srcDir, name)
		if err := os.WriteFile(p, []byte("payload-"+name), 0600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatalf("chmod %s (%v): %v", name, mode, err)
		}
		tFixed := time.Unix(1700050000, 123456789)
		if err := os.Chtimes(p, tFixed, tFixed); err != nil {
			t.Fatalf("chtimes %s: %v", name, err)
		}
		return p
	}

	writeSpecial("sticky_1755.bin", os.ModeSticky|0755)
	writeSpecial("suid_4755.bin", os.ModeSetuid|0755)
	writeSpecial("sgid_2750.bin", os.ModeSetgid|0750)
	writeSpecial("suid_sgid_6755.bin", os.ModeSetuid|os.ModeSetgid|0755)
	chmodOnlyFile := writeSpecial("chmod_only.bin", 0755)

	key := bytes.Repeat([]byte{0x3E}, 32)
	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()
	rpc := newMemBlobRPC()

	// Backup #1: baseline snapshot.
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 1, true)

	// Verify 12-bit POSIX modes are stored directly as portable octal masks in backup.db.
	var storedSuidMode uint32
	if err := database.QueryRow(`
		SELECT v.mode FROM file_versions v
		JOIN files f ON f.id = v.file_id
		WHERE f.filename = 'suid_4755.bin'
	`).Scan(&storedSuidMode); err != nil {
		t.Fatalf("query suid_4755.bin mode: %v", err)
	}
	if storedSuidMode != 0o4755 {
		t.Fatalf("expected stored 12-bit POSIX mode 04755, got %04o", storedSuidMode)
	}

	// Backup #2: change ONLY permission bits via chmod (mtime and size unchanged!)
	// to verify incremental Crawler detects mode/special-bit changes.
	if err := os.Chmod(chmodOnlyFile, os.ModeSetuid|0755); err != nil {
		t.Fatalf("chmod chmod_only.bin 04755: %v", err)
	}
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 2, true)

	assertMode := func(label, path string, want uint32) {
		t.Helper()
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("%s: lstat %s: %v", label, path, err)
		}
		_, _, got := extractOwnerAndMode(fi)
		if got != want {
			t.Fatalf("%s: %s mode = %04o, want %04o", label, filepath.Base(path), got, want)
		}
	}

	// 1. Default restore (PreserveSetuid=false):
	//    - Sticky dir (01777), setgid dir (02770), and sticky file (01755) are preserved.
	//    - Regular-file setuid/setgid bits are stripped when running as non-root.
	outDefault := filepath.Join(tmp, "out_default")
	if err := NewRestorer(database, rpc, key, outDefault, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore default: %v", err)
	}
	assertMode("default", filepath.Join(outDefault, "sticky_1777"), 0o1777)
	assertMode("default", filepath.Join(outDefault, "setgid_2770"), 0o2770)
	assertMode("default", filepath.Join(outDefault, "sticky_1755.bin"), 0o1755)
	if os.Geteuid() != 0 {
		assertMode("default-nonroot", filepath.Join(outDefault, "suid_4755.bin"), 0o0755)
		assertMode("default-nonroot", filepath.Join(outDefault, "sgid_2750.bin"), 0o0750)
		assertMode("default-nonroot", filepath.Join(outDefault, "suid_sgid_6755.bin"), 0o0755)
		assertMode("default-nonroot", filepath.Join(outDefault, "chmod_only.bin"), 0o0755)
	}

	// 2. Opt-in PreserveSetuid=true (--preserve-suid) restores full 12-bit modes when ownership matches,
	//    and point-in-time Backup #1 restore gives chmod_only.bin its pre-chmod 0755 mode.
	outPreserve := filepath.Join(tmp, "out_preserve_v2")
	rPreserve := NewRestorer(database, rpc, key, outPreserve, false)
	rPreserve.SetPreserveSetuid(true)
	if err := rPreserve.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore preserve-suid v2: %v", err)
	}
	assertMode("preserve-v2", filepath.Join(outPreserve, "sticky_1777"), 0o1777)
	assertMode("preserve-v2", filepath.Join(outPreserve, "setgid_2770"), 0o2770)
	assertMode("preserve-v2", filepath.Join(outPreserve, "sticky_1755.bin"), 0o1755)
	assertMode("preserve-v2", filepath.Join(outPreserve, "suid_4755.bin"), 0o4755)
	assertMode("preserve-v2", filepath.Join(outPreserve, "sgid_2750.bin"), 0o2750)
	assertMode("preserve-v2", filepath.Join(outPreserve, "suid_sgid_6755.bin"), 0o6755)
	assertMode("preserve-v2", filepath.Join(outPreserve, "chmod_only.bin"), 0o4755)

	outPreserveV1 := filepath.Join(tmp, "out_preserve_v1")
	rPreserveV1 := NewRestorer(database, rpc, key, outPreserveV1, false)
	rPreserveV1.SetPreserveSetuid(true)
	if err := rPreserveV1.Restore(ctx, srcDir, 1); err != nil {
		t.Fatalf("Restore preserve-suid v1: %v", err)
	}
	assertMode("preserve-v1", filepath.Join(outPreserveV1, "chmod_only.bin"), 0o0755)

	// 3. Chown failure guard: if recorded UID cannot be applied by Chown, setuid/setgid MUST
	//    still be stripped even when PreserveSetuid=true.
	if os.Geteuid() != 0 {
		foreignUID := os.Geteuid() + 42424
		if _, err := database.Exec(`
			UPDATE file_versions SET uid = ?
			WHERE file_id = (SELECT id FROM files WHERE filename = 'suid_4755.bin')
		`, foreignUID); err != nil {
			t.Fatalf("update foreign uid: %v", err)
		}
		outForeign := filepath.Join(tmp, "out_foreign_uid")
		rForeign := NewRestorer(database, rpc, key, outForeign, false)
		rForeign.SetPreserveSetuid(true)
		if err := rForeign.RestoreFile(ctx, filepath.Join(srcDir, "suid_4755.bin"), 0, srcDir); err != nil {
			t.Fatalf("RestoreFile foreign uid: %v", err)
		}
		assertMode("foreign-uid-guard", filepath.Join(outForeign, "suid_4755.bin"), 0o0755)
	}
}

func TestRestorerIncludeAndExcludeFiltersWithDirsAndHardlinks(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")

	writeF := func(rel string, data string) string {
		t.Helper()
		full := filepath.Join(srcDir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		return full
	}

	// Build a tree with globs, nested directories (including 0700 private dir and empty dir),
	// and a 3-way hardlink group whose lexicographically FIRST link is an excluded *.iso!
	firstISO := writeF("00_first.iso", "shared-hardlink-payload")
	if err := os.Link(firstISO, filepath.Join(srcDir, "keep_link_1.dat")); err != nil {
		t.Fatalf("link 1: %v", err)
	}
	if err := os.Link(firstISO, filepath.Join(srcDir, "keep_link_2.dat")); err != nil {
		t.Fatalf("link 2: %v", err)
	}

	writeF("root_note.pdf", "root-pdf")
	writeF("docs/2026/tax.pdf", "tax-2026-pdf")
	writeF("docs/readme.md", "docs-readme")
	writeF("docs/scratch.tmp", "docs-tmp")
	writeF("web/node_modules/pkg/index.js", "bundled-js")
	writeF("trash/old.iso", "trash-iso")

	if err := os.Chmod(filepath.Join(srcDir, "docs", "2026"), 0700); err != nil {
		t.Fatalf("chmod docs/2026: %v", err)
	}
	emptyKeep := filepath.Join(srcDir, "empty_keep_0700")
	if err := os.MkdirAll(emptyKeep, 0700); err != nil {
		t.Fatalf("mkdir empty_keep_0700: %v", err)
	}
	if err := os.Chmod(emptyKeep, 0700); err != nil {
		t.Fatalf("chmod empty_keep_0700: %v", err)
	}

	key := bytes.Repeat([]byte{0x88}, 32)
	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()
	rpc := newMemBlobRPC()

	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 1, true)

	// 1. Exclude-only restore (--exclude '*.iso' --exclude '**/node_modules' --exclude 'trash'):
	//    - 00_first.iso, web/node_modules/, and trash/ are absent (no empty dir shells!)
	//    - keep_link_1.dat and keep_link_2.dat are promoted & linked together (nlink == 2)
	//    - empty_keep_0700 is restored with mode 0700
	outExcl := filepath.Join(tmp, "out_excl")
	rExcl := NewRestorer(database, rpc, key, outExcl, false)
	rExcl.SetExcludes([]string{"*.iso", "**/node_modules", "trash"})
	if err := rExcl.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore exclude-only: %v", err)
	}
	for _, absent := range []string{"00_first.iso", "web/node_modules", "trash"} {
		if _, err := os.Lstat(filepath.Join(outExcl, absent)); !os.IsNotExist(err) {
			t.Fatalf("expected %s excluded from restore, stat err=%v", absent, err)
		}
	}
	fi1, err := os.Lstat(filepath.Join(outExcl, "keep_link_1.dat"))
	if err != nil {
		t.Fatalf("lstat keep_link_1.dat: %v", err)
	}
	fi2, err := os.Lstat(filepath.Join(outExcl, "keep_link_2.dat"))
	if err != nil {
		t.Fatalf("lstat keep_link_2.dat: %v", err)
	}
	_, ino1, nlink1 := extractDevInoNlink(fi1)
	_, ino2, _ := extractDevInoNlink(fi2)
	if ino1 == 0 || ino1 != ino2 || nlink1 != 2 {
		t.Fatalf("expected remaining hardlinks to share inode with nlink=2 (ino1=%d ino2=%d nlink=%d)", ino1, ino2, nlink1)
	}
	fiEmpty, err := os.Lstat(filepath.Join(outExcl, "empty_keep_0700"))
	if err != nil || !fiEmpty.IsDir() || fiEmpty.Mode().Perm() != 0700 {
		t.Fatalf("expected empty_keep_0700 restored with 0700, info=%v err=%v", fiEmpty, err)
	}

	// 2. Include-only restore (--include '*.pdf'):
	//    - ONLY root_note.pdf and docs/2026/tax.pdf are restored
	//    - Ancestor docs/2026 still receives its recorded 0700 mode
	//    - Unrelated directories (empty_keep_0700, web, trash) are NOT created!
	outIncl := filepath.Join(tmp, "out_incl")
	rIncl := NewRestorer(database, rpc, key, outIncl, false)
	rIncl.SetIncludes([]string{"*.pdf"})
	if err := rIncl.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore include-only: %v", err)
	}
	for _, present := range []string{"root_note.pdf", "docs/2026/tax.pdf"} {
		if _, err := os.Lstat(filepath.Join(outIncl, present)); err != nil {
			t.Fatalf("expected %s restored under --include '*.pdf': %v", present, err)
		}
	}
	for _, absent := range []string{"docs/readme.md", "keep_link_1.dat", "empty_keep_0700", "web", "trash"} {
		if _, err := os.Lstat(filepath.Join(outIncl, absent)); !os.IsNotExist(err) {
			t.Fatalf("expected %s omitted under --include '*.pdf', err=%v", absent, err)
		}
	}
	fiDocs2026, err := os.Lstat(filepath.Join(outIncl, "docs", "2026"))
	if err != nil || fiDocs2026.Mode().Perm() != 0700 {
		t.Fatalf("expected ancestor dir docs/2026 to preserve 0700 mode, info=%v err=%v", fiDocs2026, err)
	}

	// 3. Combined --include 'docs' --exclude '*.tmp' (excludes override includes).
	outCombo := filepath.Join(tmp, "out_combo")
	rCombo := NewRestorer(database, rpc, key, outCombo, false)
	rCombo.SetIncludes([]string{"docs"})
	rCombo.SetExcludes([]string{"*.tmp"})
	if err := rCombo.Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore include+exclude: %v", err)
	}
	for _, present := range []string{"docs/2026/tax.pdf", "docs/readme.md"} {
		if _, err := os.Lstat(filepath.Join(outCombo, present)); err != nil {
			t.Fatalf("expected %s restored: %v", present, err)
		}
	}
	for _, absent := range []string{"docs/scratch.tmp", "root_note.pdf", "empty_keep_0700"} {
		if _, err := os.Lstat(filepath.Join(outCombo, absent)); !os.IsNotExist(err) {
			t.Fatalf("expected %s omitted: %v", absent, err)
		}
	}

	// 4. Zero-match filter returns a descriptive error.
	rNone := NewRestorer(database, rpc, key, filepath.Join(tmp, "out_none"), false)
	rNone.SetIncludes([]string{"*.does_not_exist"})
	if err := rNone.Restore(ctx, srcDir, 0); err == nil || !strings.Contains(err.Error(), "include/exclude filters") {
		t.Fatalf("expected zero-match filter error, got: %v", err)
	}
}
