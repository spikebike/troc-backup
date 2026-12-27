package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"p2p-backup/internal/config"
	"p2p-backup/internal/db"
)

func TestCrawlerExcludeSQLiteDB(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "backup.db")

	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB failed: %v", err)
	}
	defer database.Close()

	// Create a normal file plus a -journal file alongside the live WAL-mode backup.db
	// (backup.db, backup.db-wal, and backup.db-shm already exist in dir from InitClientDB).
	for _, name := range []string{"keep.txt", "backup.db-journal"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("data"), 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	jobChan := make(chan FileJob, 16)
	dbJobChan := make(chan db.DBJob, 16)
	crawler := NewCrawler(database, dbJobChan, []string{dir}, jobChan, 1, false)
	crawler.ExcludeSQLiteDB(dbPath)

	crawler.Start(1)

	var seen []string
	for job := range jobChan {
		seen = append(seen, job.FileName)
	}
	if len(seen) != 1 || seen[0] != "keep.txt" {
		t.Fatalf("expected only [keep.txt] to be crawled, got %v", seen)
	}
}

func TestMatchExcludePattern(t *testing.T) {
	cases := []struct {
		path    string
		pattern string
		want    bool
	}{
		// Literal directory & descendant matching without sibling prefix bug
		{"/home/bill/models", "/home/bill/models", true},
		{"/home/bill/models/llama.gguf", "/home/bill/models", true},
		{"/home/bill/models_backup/a.txt", "/home/bill/models", false},

		// Basename globs
		{"/home/bill/docs/file.tmp", "*.tmp", true},
		{"/home/bill/docs/file.txt", "*.tmp", false},

		// Recursive ** patterns (matching real desktop browser caches)
		{"/home/bill/.cache/google-chrome/Default/Cache", "**/.cache", true},
		{"/home/bill/snap/firefox/common/.cache", "**/.cache", true},
		{"/home/bill/.config/google-chrome/Default/Service Worker/CacheStorage/foo", "**/CacheStorage", true},
		{"/home/bill/.cache/google-chrome/Default/Code Cache/js/abc", "**/Code Cache", true},
		{"/home/bill/snap/firefox/common/.mozilla/firefox/prof/storage/default/https+++teams.cloud.microsoft/cache", "**/storage/default/*/cache", true},
		{"/home/bill/snap/firefox/common/.mozilla/firefox/prof/storage/default/https+++teams.cloud.microsoft/cache/morgue/1", "**/storage/default/*/cache", true},
		// Should NOT match unrelated developer "cache" directories
		{"/home/bill/code/myproj/cache/main.go", "**/storage/default/*/cache", false},
		{"/home/bill/code/myproj/cache/main.go", "**/Cache", false},

		// Anchored glob with wildcard segment
		{"/home/bill/projects/app1/tmp/out.log", "/home/bill/projects/*/tmp", true},
		{"/home/bill/other/app1/tmp/out.log", "/home/bill/projects/*/tmp", false},
	}

	for _, tc := range cases {
		if got := MatchExcludePattern(tc.path, tc.pattern); got != tc.want {
			t.Errorf("MatchExcludePattern(%q, %q) = %v, want %v", tc.path, tc.pattern, got, tc.want)
		}
	}
}

func TestCrawlerCacheTagsGlobsAndChurn(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "backup.db")

	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB failed: %v", err)
	}
	defer database.Close()

	mustWrite := func(rel string, data string) {
		t.Helper()
		full := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	// Normal directories (one with many small files, one with one big file)
	mustWrite("docs/a.txt", "a")
	mustWrite("docs/b.txt", "b")
	mustWrite("docs/c.txt", "c")
	mustWrite("media/big.bin", string(make([]byte, 4096)))

	// Valid CACHEDIR.TAG directory -> should be skipped when ExcludeCaches=true
	mustWrite("valid_cache/CACHEDIR.TAG", "Signature: 8a477f597d28d172789f06886806bc55\n# created by app\n")
	mustWrite("valid_cache/junk.dat", "ignored")

	// Invalid CACHEDIR.TAG directory -> must NOT be skipped
	mustWrite("bogus_tag/CACHEDIR.TAG", "not a valid signature")
	mustWrite("bogus_tag/real.txt", "keepme")

	// .nobackup marker directory -> should be skipped when ExcludeCaches=true
	mustWrite("scratch/.nobackup", "")
	mustWrite("scratch/temp.dat", "ignored")

	// Browser cache matching DefaultDesktopCacheExcludes
	mustWrite("snap/firefox/common/.mozilla/firefox/abc/storage/default/https+++teams.cloud.microsoft/cache/blob1", "junk")
	mustWrite(".config/google-chrome/Default/Service Worker/CacheStorage/item1", "junk")
	mustWrite("docs/ignore.tmp", "tmpfile")

	runCrawl := func(excludeCaches bool) ([]string, CrawlMetrics, []DirChurnStat, []DirChurnStat) {
		jobChan := make(chan FileJob, 64)
		dbJobChan := make(chan db.DBJob, 64)
		done := db.StartDBWriter(database, dbJobChan)

		c := NewCrawler(database, dbJobChan, []string{root}, jobChan, 1, false)
		c.ExcludeCaches = excludeCaches
		c.AddGlobalExcludes(config.DefaultDesktopCacheExcludes())
		c.AddGlobalExcludes([]string{"*.tmp"})
		c.Start(1)

		var rels []string
		for job := range jobChan {
			rel, _ := filepath.Rel(root, filepath.Join(job.DirPath, job.FileName))
			rels = append(rels, filepath.ToSlash(rel))
		}
		close(dbJobChan)
		<-done
		sort.Strings(rels)
		byFiles, byBytes := c.TopChurnDirs(5)
		return rels, c.Metrics(), byFiles, byBytes
	}

	got, metrics, byFiles, byBytes := runCrawl(true)
	want := []string{
		"bogus_tag/CACHEDIR.TAG",
		"bogus_tag/real.txt",
		"docs/a.txt",
		"docs/b.txt",
		"docs/c.txt",
		"media/big.bin",
	}
	if len(got) != len(want) {
		t.Fatalf("crawled files = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("crawled[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
		}
	}
	if metrics.SkippedCacheDirs != 2 {
		t.Fatalf("expected SkippedCacheDirs=2 (valid_cache + scratch), got %d", metrics.SkippedCacheDirs)
	}
	if len(byFiles) == 0 || byFiles[0].Dir != filepath.Join(root, "docs") || byFiles[0].Files != 3 {
		t.Fatalf("expected top churn dir by files to be docs (3 files), got %+v", byFiles)
	}
	if len(byBytes) == 0 || byBytes[0].Dir != filepath.Join(root, "media") || byBytes[0].Bytes != 4096 {
		t.Fatalf("expected top churn dir by bytes to be media (4096 bytes), got %+v", byBytes)
	}

	// Disabling ExcludeCaches should crawl valid_cache and scratch too.
	gotAll, metricsNoCache, _, _ := runCrawl(false)
	if metricsNoCache.SkippedCacheDirs != 0 {
		t.Fatalf("expected SkippedCacheDirs=0 when ExcludeCaches=false, got %d", metricsNoCache.SkippedCacheDirs)
	}
	foundJunk := false
	foundScratch := false
	for _, r := range gotAll {
		if r == "valid_cache/junk.dat" {
			foundJunk = true
		}
		if r == "scratch/temp.dat" {
			foundScratch = true
		}
	}
	if !foundJunk || !foundScratch {
		t.Fatalf("expected cache-tagged dirs to be crawled when ExcludeCaches=false, got %v", gotAll)
	}
}

func TestQueryHistoricalChurn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "backup.db")
	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	// Seed 2 recent backups and 1 old backup (60 days ago).
	_, err = database.Exec(`
		INSERT INTO backups (id, start_time, status) VALUES
			(1, datetime('now', '-60 days'), 'completed'),
			(2, datetime('now', '-2 days'), 'completed'),
			(3, datetime('now', '-1 days'), 'completed');
		INSERT INTO directories (id, full_path, first_seen, last_seen) VALUES
			(1, '/home/alice/.cache/noisy', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			(2, '/home/alice/videos', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
			(3, '/home/alice/archive', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
		INSERT INTO files (id, dir_id, filename) VALUES
			(1, 1, 'f1'), (2, 1, 'f2'), (3, 1, 'f3'),
			(4, 2, 'movie.mp4'),
			(5, 3, 'old.tar');
		INSERT INTO file_versions (file_id, backup_id, mtime, size, hash_plain) VALUES
			(1, 2, 1, 100, 'h1'), (1, 3, 2, 100, 'h2'),
			(2, 2, 1, 100, 'h3'), (2, 3, 2, 100, 'h4'),
			(3, 3, 2, 100, 'h5'),
			(4, 3, 2, 500000, 'h6'),
			(5, 1, 1, 900000, 'h7');
	`)
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	ctx := context.Background()
	byVer, byBytes, err := QueryHistoricalChurn(database, ctx, "/home/alice", 30, 10)
	if err != nil {
		t.Fatalf("QueryHistoricalChurn(30d): %v", err)
	}
	if len(byVer) != 2 {
		t.Fatalf("expected 2 dirs within 30 days (old excluded), got %+v", byVer)
	}
	if byVer[0].Dir != "/home/alice/.cache/noisy" || byVer[0].Versions != 5 || byVer[0].UniqueFiles != 3 {
		t.Fatalf("unexpected top by versions: %+v", byVer[0])
	}
	if byBytes[0].Dir != "/home/alice/videos" || byBytes[0].TotalBytes != 500000 {
		t.Fatalf("unexpected top by bytes: %+v", byBytes[0])
	}

	// days=0 should include the 60-day-old archive directory.
	_, byBytesAll, err := QueryHistoricalChurn(database, ctx, "", 0, 10)
	if err != nil {
		t.Fatalf("QueryHistoricalChurn(all): %v", err)
	}
	if len(byBytesAll) != 3 || byBytesAll[0].Dir != "/home/alice/archive" {
		t.Fatalf("expected /home/alice/archive at top with days=0, got %+v", byBytesAll)
	}
}

func TestCrawlerDetectsSizeOlderMtimeSubSecondAndTypeChanges(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	writeWithTime := func(name string, data []byte, mod time.Time) {
		t.Helper()
		p := filepath.Join(srcDir, name)
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if err := os.Chtimes(p, mod, mod); err != nil {
			t.Fatalf("chtimes %s: %v", name, err)
		}
	}

	tBase := time.Unix(1700003600, 0)
	tExact := time.Unix(1700000400, 250_000_000)
	tSubsec1 := time.Unix(1700000500, 100_000_000)
	tSubsec2 := time.Unix(1700000500, 750_000_000)
	tLegacy := time.Unix(1700000600, 456_789_000)

	writeWithTime("unchanged.txt", []byte("stay-same"), tExact)
	writeWithTime("older_mtime.txt", []byte("AAAA"), tBase)
	writeWithTime("size_only.txt", []byte("1234"), tExact)
	writeWithTime("subsec_same_size.txt", []byte("aaaa"), tSubsec1)
	writeWithTime("file_to_link.txt", []byte("regular"), tExact)
	writeWithTime("legacy_migrated.txt", []byte("legacy"), tLegacy)

	database, err := db.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	key := bytes.Repeat([]byte{0x61}, 32)
	rpcMock := newMemBlobRPC()

	// Backup #1: capture baseline snapshot.
	runTestBackupCycle(t, database, rpcMock, key, srcDir, 64*1024, 1, true)

	// Simulate a pre-migration file_versions row (mtime_ns = -1) for legacy_migrated.txt
	// while leaving the file on disk untouched with non-zero nanoseconds.
	if _, err := database.Exec(`
		UPDATE file_versions SET mtime_ns = -1
		WHERE file_id = (SELECT id FROM files WHERE filename = 'legacy_migrated.txt')
	`); err != nil {
		t.Fatalf("simulate legacy mtime_ns=-1: %v", err)
	}

	// Mutate 4 files in distinct edge cases while leaving unchanged.txt & legacy_migrated.txt intact:
	// 1. Same size, OLDER mtime (e.g. tar -xf / cp -p / git checkout)
	writeWithTime("older_mtime.txt", []byte("BBBB"), tBase.Add(-time.Hour))
	// 2. Different size, IDENTICAL mtime + mtime_ns
	writeWithTime("size_only.txt", []byte("12345678"), tExact)
	// 3. Same size, SAME Unix second, different nanosecond
	writeWithTime("subsec_same_size.txt", []byte("bbbb"), tSubsec2)
	// 4. Regular file replaced with a symlink
	linkPath := filepath.Join(srcDir, "file_to_link.txt")
	if err := os.Remove(linkPath); err != nil {
		t.Fatalf("remove file_to_link.txt: %v", err)
	}
	if err := os.Symlink("unchanged.txt", linkPath); err != nil {
		t.Fatalf("symlink file_to_link.txt: %v", err)
	}

	// Run Backup #2 and inspect exact Crawler metrics.
	dbJobChan := make(chan db.DBJob, 512)
	dbDone := db.StartDBWriter(database, dbJobChan)
	resCh := make(chan db.DBResult, 1)
	dbJobChan <- db.DBJob{
		Query:      "INSERT INTO backups (id, start_time, status) VALUES (2, CURRENT_TIMESTAMP, 'running')",
		ResultChan: resCh,
	}
	if r := <-resCh; r.Err != nil {
		t.Fatalf("insert backup 2: %v", r.Err)
	}

	jobChan := make(chan FileJob, 32)
	uploadChan := make(chan UploadJob, 64)
	archiveChan := make(chan FileArchive, 32)
	stats := NewBackupStats()

	crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 1, false)
	uploader := NewUploader(dbJobChan, uploadChan, rpcMock, 1, 10, false, false, 2, stats)
	stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
	cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 10, 1)
	cryptoPool.SetBlockSize(64 * 1024)

	go stateManager.Start()
	uploader.Start()
	cryptoPool.Start(jobChan)
	crawler.Start(2)
	cryptoPool.Wait()
	close(uploadChan)
	close(archiveChan)
	uploader.Wait()
	stateManager.Wait()
	if _, err := uploader.RollbackFailedUploads(); err != nil {
		t.Fatalf("RollbackFailedUploads: %v", err)
	}
	finCh := make(chan db.DBResult, 1)
	dbJobChan <- db.DBJob{
		Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = 2",
		ResultChan: finCh,
	}
	if r := <-finCh; r.Err != nil {
		t.Fatalf("complete backup 2: %v", r.Err)
	}
	close(dbJobChan)
	<-dbDone

	m := crawler.Metrics()
	if m.UnchangedFiles != 2 || m.ChangedFiles != 4 || m.NewFiles != 0 || m.DeletedFiles != 0 {
		t.Fatalf("unexpected crawl metrics: unchanged=%d (want 2), changed=%d (want 4), new=%d (want 0), deleted=%d (want 0)",
			m.UnchangedFiles, m.ChangedFiles, m.NewFiles, m.DeletedFiles)
	}

	// Restore Backup #2 and confirm all 6 entries match disk and sub-second mtime is preserved.
	restoreDir := filepath.Join(tmpDir, "restored")
	if err := NewRestorer(database, rpcMock, key, restoreDir, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore backup #2 failed: %v", err)
	}

	rep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{
		BackupRoot: srcDir,
		LocalDir:   restoreDir,
	})
	if err != nil {
		t.Fatalf("VerifyBackupAgainstDir: %v", err)
	}
	if rep.IdenticalCount != 6 || rep.ChangedCount != 0 || rep.MissingCount != 0 || rep.ExtraCount != 0 {
		t.Fatalf("expected all 6 restored entries identical, got %+v", rep)
	}

	st, err := os.Stat(filepath.Join(restoreDir, "subsec_same_size.txt"))
	if err != nil {
		t.Fatalf("stat restored subsec_same_size.txt: %v", err)
	}
	if st.ModTime().Unix() != tSubsec2.Unix() || st.ModTime().Nanosecond() != tSubsec2.Nanosecond() {
		t.Fatalf("restored sub-second mtime = %v, want %v", st.ModTime(), tSubsec2)
	}
}

func TestDeletedSubdirectoriesAndPointInTimeSnapshotLifecycle(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	nestedDir := filepath.Join(srcDir, "removed_dir", "nested")
	swappedDir := filepath.Join(srcDir, "swapped_dir")
	excludedDir := filepath.Join(srcDir, "excluded_later")
	for _, d := range []string{srcDir, nestedDir, swappedDir, excludedDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	writeF := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatalf("mkdir parent of %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(s), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	keepPath := filepath.Join(srcDir, "keep.txt")
	lifePath := filepath.Join(srcDir, "lifecycle.txt")
	deepPath := filepath.Join(nestedDir, "deep.txt")
	swappedChild := filepath.Join(swappedDir, "child.txt")
	excludedSafe := filepath.Join(excludedDir, "safe.txt")

	writeF(keepPath, "always-here")
	writeF(lifePath, "v1-initial")
	writeF(deepPath, "deep-secret-v1")
	writeF(swappedChild, "inside-swapped-dir")
	writeF(excludedSafe, "excluded-must-stay-active")

	database, err := db.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	rpcMock := newMemBlobRPC()
	key := bytes.Repeat([]byte{0x6C}, 32)

	runCycleWithExcludes := func(backupID int64, excludes []string) CrawlMetrics {
		dbJobChan := make(chan db.DBJob, 256)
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

		jobChan := make(chan FileJob, 32)
		uploadChan := make(chan UploadJob, 64)
		archiveChan := make(chan FileArchive, 32)
		stats := NewBackupStats()

		crawler := NewCrawler(database, dbJobChan, []string{srcDir}, jobChan, 2, false)
		if len(excludes) > 0 {
			crawler.SetExcludes(srcDir, excludes)
		}
		uploader := NewUploader(dbJobChan, uploadChan, rpcMock, 1, 10, false, false, backupID, stats)
		stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
		cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 10, 1)
		cryptoPool.SetBlockSize(64 * 1024)

		go stateManager.Start()
		uploader.Start()
		cryptoPool.Start(jobChan)
		crawler.Start(backupID)
		cryptoPool.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		stateManager.Wait()
		finCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
			Args:       []any{backupID},
			ResultChan: finCh,
		}
		<-finCh
		close(dbJobChan)
		<-dbDone
		return crawler.Metrics()
	}

	// Backup #1: all 5 files backed up.
	m1 := runCycleWithExcludes(1, nil)
	if m1.NewFiles != 5 {
		t.Fatalf("Backup #1 expected 5 new files, got %+v", m1)
	}

	// Backup #2:
	// - remove lifecycle.txt (direct file delete)
	// - rm -rf removed_dir (nested subdirectory delete — Bug B!)
	// - replace swapped_dir directory with a symlink to keep.txt (dir -> symlink swap!)
	// - exclude excluded_later (must NOT mark excluded_later/safe.txt as deleted!)
	if err := os.Remove(lifePath); err != nil {
		t.Fatalf("remove lifecycle.txt: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(srcDir, "removed_dir")); err != nil {
		t.Fatalf("remove removed_dir: %v", err)
	}
	if err := os.RemoveAll(swappedDir); err != nil {
		t.Fatalf("remove swapped_dir: %v", err)
	}
	if err := os.Symlink("keep.txt", swappedDir); err != nil {
		t.Fatalf("symlink swapped_dir: %v", err)
	}

	m2 := runCycleWithExcludes(2, []string{excludedDir})
	if m2.DeletedFiles != 3 {
		t.Fatalf("Backup #2 expected 3 deleted files (lifecycle.txt + deep.txt + child.txt), got %+v", m2)
	}

	// Verify excluded_later/safe.txt was NOT marked deleted!
	var safeDeleted int
	if err := database.QueryRow(`SELECT deleted FROM files WHERE filename = 'safe.txt'`).Scan(&safeDeleted); err != nil {
		t.Fatalf("query safe.txt: %v", err)
	}
	if safeDeleted != 0 {
		t.Fatalf("excluded directory file safe.txt was falsely marked deleted!")
	}

	// Backup #3: no changes (deleted files must NOT trigger duplicate delete jobs).
	m3 := runCycleWithExcludes(3, []string{excludedDir})
	if m3.DeletedFiles != 0 || m3.ChangedFiles != 0 || m3.NewFiles != 0 {
		t.Fatalf("Backup #3 expected 0 changes/deletes, got %+v", m3)
	}

	// Backup #4: re-create lifecycle.txt and removed_dir/nested/deep.txt with new contents.
	writeF(lifePath, "v4-reborn")
	writeF(deepPath, "deep-reborn-v4")
	m4 := runCycleWithExcludes(4, []string{excludedDir})
	if m4.NewFiles != 2 {
		t.Fatalf("Backup #4 expected 2 re-created files as new, got %+v", m4)
	}

	// --- Point-in-Time Verification across Backups #1, #2, #3, #4 (Bug C!) ---

	// 1. Snapshot #1: all 5 original files present; swapped_dir was a directory with child.txt.
	r1 := filepath.Join(tmpDir, "restore_b1")
	if err := NewRestorer(database, rpcMock, key, r1, false).Restore(ctx, srcDir, 1); err != nil {
		t.Fatalf("Restore -b 1: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(r1, "lifecycle.txt")); err != nil || string(b) != "v1-initial" {
		t.Fatalf("b1 lifecycle.txt = %q, err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(r1, "removed_dir", "nested", "deep.txt")); err != nil || string(b) != "deep-secret-v1" {
		t.Fatalf("b1 deep.txt = %q, err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(r1, "swapped_dir", "child.txt")); err != nil || string(b) != "inside-swapped-dir" {
		t.Fatalf("b1 child.txt = %q, err=%v", b, err)
	}
	vRep1, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{BackupID: 1, BackupRoot: srcDir, LocalDir: r1})
	if err != nil || vRep1.IdenticalCount != 5 || vRep1.MissingCount != 0 || vRep1.ChangedCount != 0 || vRep1.ExtraCount != 0 {
		t.Fatalf("Verify -b 1 mismatch: rep=%+v err=%v", vRep1, err)
	}

	// 2. Snapshots #2 and #3: deleted files MUST NOT be resurrected!
	for _, bid := range []int64{2, 3} {
		rDir := filepath.Join(tmpDir, "restore_b"+string(rune('0'+bid)))
		if err := NewRestorer(database, rpcMock, key, rDir, false).Restore(ctx, srcDir, bid); err != nil {
			t.Fatalf("Restore -b %d: %v", bid, err)
		}
		for _, mustNotExist := range []string{
			filepath.Join(rDir, "lifecycle.txt"),
			filepath.Join(rDir, "removed_dir", "nested", "deep.txt"),
		} {
			if _, statErr := os.Lstat(mustNotExist); !os.IsNotExist(statErr) {
				t.Fatalf("Backup #%d falsely resurrected deleted file %s (err=%v)", bid, mustNotExist, statErr)
			}
		}
		// Direct RestoreFile on a deleted file as of Backup #2/#3 must error (never create a 0-byte empty file).
		directDir := filepath.Join(tmpDir, "direct_b"+string(rune('0'+bid)))
		if err := NewRestorer(database, rpcMock, key, directDir, false).RestoreFile(ctx, lifePath, bid, srcDir); err == nil {
			t.Fatalf("expected direct RestoreFile of deleted lifecycle.txt at -b %d to fail", bid)
		}

		// ListBackedUpFiles without -a at -b 2/#3 must show strictly 3 active entries (keep.txt, swapped_dir symlink, excluded_later/safe.txt).
		activeEntries, err := ListBackedUpFiles(database, ctx, srcDir, bid, false)
		if err != nil || len(activeEntries) != 3 {
			t.Fatalf("ls -b %d expected 3 active entries, got %d (err=%v): %+v", bid, len(activeEntries), err, activeEntries)
		}
		// ListBackedUpFiles WITH -a at -b 2/#3 must show all 6 entries (3 active + 3 deleted with real last size > 0).
		allEntries, err := ListBackedUpFiles(database, ctx, srcDir, bid, true)
		if err != nil || len(allEntries) != 6 {
			t.Fatalf("ls -a -b %d expected 6 entries, got %d (err=%v)", bid, len(allEntries), err)
		}
		for _, e := range allEntries {
			if filepath.Base(e.FullPath) == "lifecycle.txt" && (!e.Deleted || e.Size != int64(len("v1-initial"))) {
				t.Fatalf("ls -a -b %d expected lifecycle.txt deleted with last size %d, got %+v", bid, len("v1-initial"), e)
			}
		}

		vRep, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{BackupID: bid, BackupRoot: srcDir, LocalDir: rDir})
		if err != nil || vRep.IdenticalCount != 3 || vRep.MissingCount != 0 || vRep.ChangedCount != 0 || vRep.ExtraCount != 0 {
			t.Fatalf("Verify -b %d mismatch: rep=%+v err=%v", bid, vRep, err)
		}
	}

	// 3. Snapshot #4 (and latest 0): re-created files restore their v4 contents!
	r4 := filepath.Join(tmpDir, "restore_b4")
	if err := NewRestorer(database, rpcMock, key, r4, false).Restore(ctx, srcDir, 0); err != nil {
		t.Fatalf("Restore latest (b4): %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(r4, "lifecycle.txt")); err != nil || string(b) != "v4-reborn" {
		t.Fatalf("b4 lifecycle.txt = %q, err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(r4, "removed_dir", "nested", "deep.txt")); err != nil || string(b) != "deep-reborn-v4" {
		t.Fatalf("b4 deep.txt = %q, err=%v", b, err)
	}
	vRep4, err := VerifyBackupAgainstDir(ctx, database, VerifyOptions{BackupID: 4, BackupRoot: srcDir, LocalDir: r4})
	if err != nil || vRep4.IdenticalCount != 5 || vRep4.MissingCount != 0 || vRep4.ChangedCount != 0 || vRep4.ExtraCount != 0 {
		t.Fatalf("Verify -b 4 mismatch: rep=%+v err=%v", vRep4, err)
	}
}

func TestCrawlerOneFileSystemPerDirAndPerRunAndPreservesSkippedMounts(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Check EffectiveOneFileSystem config precedence: CLI -x -> per-dir -> top-level -> false.
	boolPtr := func(b bool) *bool { return &b }
	cfgOff := &config.ClientConfig{OneFileSystem: false}
	cfgOn := &config.ClientConfig{OneFileSystem: true}
	if cfgOff.EffectiveOneFileSystem(config.BackupSource{}, false) {
		t.Fatalf("expected default false")
	}
	if !cfgOn.EffectiveOneFileSystem(config.BackupSource{}, false) {
		t.Fatalf("expected top-level true inherited")
	}
	if cfgOn.EffectiveOneFileSystem(config.BackupSource{OneFileSystem: boolPtr(false)}, false) {
		t.Fatalf("expected per-dir false to override top-level true")
	}
	if !cfgOn.EffectiveOneFileSystem(config.BackupSource{OneFileSystem: boolPtr(false)}, true) {
		t.Fatalf("expected CLI -x true to override per-dir false")
	}

	rootA := filepath.Join(tmpDir, "rootA")
	mountedHome := filepath.Join(rootA, "mounted_home")
	mntNAS := filepath.Join(rootA, "mnt_nas")
	mntUSB := filepath.Join(mountedHome, "user", "mnt_usb")
	rootB := filepath.Join(tmpDir, "rootB")
	rootBCross := filepath.Join(rootB, "cross_mount_allowed")

	writeF := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}

	sameDevFile := filepath.Join(rootA, "same_dev", "keep.txt")
	nasFile := filepath.Join(mntNAS, "remote.txt")
	nasNewLater := filepath.Join(mntNAS, "added_while_skipped.txt")
	bindFile := filepath.Join(rootA, "bind_file.img")
	homeDoc := filepath.Join(mountedHome, "user", "doc.txt")
	homeEphemeral := filepath.Join(mountedHome, "user", "ephemeral_in_home.txt")
	usbFile := filepath.Join(mntUSB, "usb.txt")
	rootBLocal := filepath.Join(rootB, "local.txt")
	rootBShared := filepath.Join(rootBCross, "shared.txt")

	writeF(sameDevFile, "rootA-same-fs")
	writeF(nasFile, "nas-fs-v1")
	writeF(bindFile, "bind-mounted-file-v1")
	writeF(homeDoc, "home-partition-doc")
	writeF(homeEphemeral, "home-deleted-in-b2")
	writeF(usbFile, "usb-mount-v1")
	writeF(rootBLocal, "rootB-local")
	writeF(rootBShared, "rootB-cross-mount")

	// Simulate distinct st_dev mountpoints deterministically without requiring CAP_SYS_ADMIN:
	//   rootA          -> dev 10
	//   mntNAS         -> dev 20
	//   bindFile       -> dev 30 (single-file bind mount inside rootA)
	//   mountedHome    -> dev 40 (separate partition also configured as an explicit root!)
	//   mntUSB         -> dev 50 (nested mount inside mountedHome)
	//   rootB          -> dev 60
	//   rootBCross     -> dev 70
	fakeDevLookup := func(path string, _ os.FileInfo) uint64 {
		clean := filepath.Clean(path)
		switch {
		case clean == bindFile:
			return 30
		case isSameOrDescendant(clean, mntUSB):
			return 50
		case isSameOrDescendant(clean, mountedHome):
			return 40
		case isSameOrDescendant(clean, mntNAS):
			return 20
		case isSameOrDescendant(clean, rootA):
			return 10
		case isSameOrDescendant(clean, rootBCross):
			return 70
		case isSameOrDescendant(clean, rootB):
			return 60
		default:
			return 1
		}
	}

	database, err := db.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	rpcMock := newMemBlobRPC()
	key := bytes.Repeat([]byte{0x51}, 32)

	runMountBackup := func(backupID int64, roots []string, defaultOneFS bool, perRoot map[string]bool) CrawlMetrics {
		t.Helper()
		dbJobChan := make(chan db.DBJob, 256)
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

		jobChan := make(chan FileJob, 64)
		uploadChan := make(chan UploadJob, 64)
		archiveChan := make(chan FileArchive, 64)
		stats := NewBackupStats()

		crawler := NewCrawler(database, dbJobChan, roots, jobChan, 2, false)
		crawler.OneFileSystem = defaultOneFS
		crawler.devLookup = fakeDevLookup
		for r, en := range perRoot {
			crawler.SetOneFileSystem(r, en)
		}

		uploader := NewUploader(dbJobChan, uploadChan, rpcMock, 1, 10, false, false, backupID, stats)
		stateManager := NewStateManager(database, dbJobChan, archiveChan, false)
		cryptoPool := NewCryptoPool(key, 2, uploadChan, archiveChan, false, true, stats, 10, 1)
		cryptoPool.SetBlockSize(64 * 1024)

		go stateManager.Start()
		uploader.Start()
		cryptoPool.Start(jobChan)
		crawler.Start(backupID)
		cryptoPool.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		stateManager.Wait()
		finCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
			Args:       []any{backupID},
			ResultChan: finCh,
		}
		<-finCh
		close(dbJobChan)
		<-dbDone
		return crawler.Metrics()
	}

	// 1. Backup #1 with OneFileSystem=false: crawls across all mount boundaries (8 files).
	m1 := runMountBackup(1, []string{rootA, rootB}, false, nil)
	if m1.NewFiles != 8 || m1.SkippedMountDirs != 0 {
		t.Fatalf("Backup #1 expected 8 new files and 0 skipped mounts, got %+v", m1)
	}

	// Before Backup #2:
	// - Add a brand-new file inside skipped mntNAS (must NOT be crawled when rootA has one_file_system=true)
	// - Add a brand-new file inside rootBCross (MUST be crawled because rootB has per-dir one_file_system=false!)
	// - Delete homeEphemeral inside mountedHome (MUST be marked deleted because mountedHome is an explicit root!)
	writeF(nasNewLater, "must-be-skipped-by-one-file-system")
	rootBNewCross := filepath.Join(rootBCross, "new_in_b2.txt")
	writeF(rootBNewCross, "allowed-by-per-dir-override")
	if err := os.Remove(homeEphemeral); err != nil {
		t.Fatalf("remove homeEphemeral: %v", err)
	}

	// 2. Backup #2: global OneFileSystem=true, mountedHome explicitly included as its own root,
	//    and rootB overridden per-directory to one_file_system=false!
	m2 := runMountBackup(2, []string{rootA, mountedHome, rootB}, true, map[string]bool{
		rootB: false,
	})
	// Skipped mount dirs: mnt_nas (under rootA) and mnt_usb (under mountedHome) = 2!
	// (mountedHome is NOT counted as a skipped mount because it is an active root itself!)
	if m2.SkippedMountDirs != 2 {
		t.Fatalf("Backup #2 expected SkippedMountDirs=2 (mnt_nas + mnt_usb), got %+v", m2)
	}
	if m2.NewFiles != 1 {
		t.Fatalf("Backup #2 expected exactly 1 new file (rootBCross/new_in_b2.txt), got %+v", m2)
	}
	if m2.DeletedFiles != 1 {
		t.Fatalf("Backup #2 expected exactly 1 deleted file (homeEphemeral) and 0 false deletions on skipped mounts, got %+v", m2)
	}

	// Verify backup.db state after Backup #2:
	// - nasNewLater was NOT backed up
	// - previously backed-up nasFile, usbFile, and bindFile remain active (NOT falsely marked deleted!)
	// - homeEphemeral WAS marked deleted
	// - rootBNewCross WAS backed up
	activeEntries, err := ListBackedUpFiles(database, ctx, tmpDir, 0, false)
	if err != nil {
		t.Fatalf("ListBackedUpFiles: %v", err)
	}
	activeSet := make(map[string]bool, len(activeEntries))
	for _, e := range activeEntries {
		activeSet[e.FullPath] = true
	}
	for _, mustStayActive := range []string{sameDevFile, nasFile, bindFile, homeDoc, usbFile, rootBLocal, rootBShared, rootBNewCross} {
		if !activeSet[mustStayActive] {
			t.Fatalf("expected %s to remain active in backup.db, active=%v", mustStayActive, activeSet)
		}
	}
	for _, mustBeAbsent := range []string{nasNewLater, homeEphemeral} {
		if activeSet[mustBeAbsent] {
			t.Fatalf("expected %s NOT to be active in backup.db", mustBeAbsent)
		}
	}

	// 3. Backup #3: CLI -x override forces rootB onto one_file_system=true as well -> skips rootBCross too!
	m3 := runMountBackup(3, []string{rootA, mountedHome, rootB}, true, map[string]bool{
		rootB: true,
	})
	if m3.SkippedMountDirs != 3 || m3.DeletedFiles != 0 {
		t.Fatalf("Backup #3 expected SkippedMountDirs=3 (mnt_nas + mnt_usb + cross_mount_allowed) and 0 deletions, got %+v", m3)
	}
}
