package client

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"p2p-backup/internal/config"
	"p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type fakePruneRPCClient struct {
	RPCClient
	serverHashes []string
	deleted      []string
	deleteErr    error
	deleteCalls  int
}

func (f *fakePruneRPCClient) ListAllItems(ctx context.Context) ([]string, error) {
	return append([]string{}, f.serverHashes...), nil
}

func (f *fakePruneRPCClient) DeleteItems(ctx context.Context, hashes []string) error {
	f.deleteCalls++
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, hashes...)
	return nil
}

// Keep unused import check satisfied if RPCClient methods aren't called directly.
var _ rpc.Metadata

func seedDailyFileDB(t *testing.T, days int, now time.Time) (*sql.DB, int64, []string) {
	t.Helper()
	database, err := db.InitClientDB(filepath.Join(t.TempDir(), "client.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	res, err := database.Exec("INSERT INTO directories (full_path, first_seen, last_seen) VALUES ('/data', ?, ?)", now, now)
	if err != nil {
		t.Fatalf("insert dir: %v", err)
	}
	dirID, _ := res.LastInsertId()

	res, err = database.Exec("INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted) VALUES (?, 'A.txt', ?, ?, 0)", dirID, now.AddDate(0, 0, -days), now)
	if err != nil {
		t.Fatalf("insert file: %v", err)
	}
	fileID, _ := res.LastInsertId()

	// Insert one shared chunk across all versions + one unique chunk per daily version.
	const sharedHash = "shared-chunk-hash"

	serverHashes := []string{sharedHash, "truly-orphaned-blob"}
	for d := days - 1; d >= 0; d-- {
		ts := now.AddDate(0, 0, -d)
		bRes, err := database.Exec("INSERT INTO backups (start_time, end_time, status) VALUES (?, ?, 'completed')", ts.Format(time.RFC3339), ts.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("insert backup day %d: %v", d, err)
		}
		backupID, _ := bRes.LastInsertId()

		vRes, err := database.Exec("INSERT INTO file_versions (file_id, backup_id, mtime, size, hash_plain, created_at) VALUES (?, ?, ?, 8192, ?, ?)",
			fileID, backupID, ts.Unix(), fmt.Sprintf("plain-%d", d), ts.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("insert version day %d: %v", d, err)
		}
		verID, _ := vRes.LastInsertId()

		uniqHash := fmt.Sprintf("enc-day-%03d", d)
		_, _ = database.Exec("INSERT INTO file_blobs (version_id, hash_encrypted, size, sequence) VALUES (?, ?, 4096, 0)", verID, sharedHash)
		_, _ = database.Exec("INSERT INTO file_blobs (version_id, hash_encrypted, size, sequence) VALUES (?, ?, 4096, 1)", verID, uniqHash)
		serverHashes = append(serverHashes, uniqHash)
	}
	return database, fileID, serverHashes
}

func TestRetentionGFS400DailyVersions(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	database, _, serverHashes := seedDailyFileDB(t, 400, now)

	policy := RetentionPolicyFromConfig(&config.ClientConfig{})
	fakeRPC := &fakePruneRPCClient{serverHashes: serverHashes}

	// 1. Dry-run previews exact numbers without deleting on server or mutating backup.db.
	dryRes, err := ExecutePrune(ctx, database, fakeRPC, policy, PruneOptions{DryRun: true, Now: now})
	if err != nil {
		t.Fatalf("dry-run ExecutePrune: %v", err)
	}
	if fakeRPC.deleteCalls != 0 {
		t.Fatalf("dry-run must not call DeleteItems, got %d calls", fakeRPC.deleteCalls)
	}
	// Default 1/7/4/12/3 over 400 daily versions keeps ~21-24 versions (7 daily + extra weekly + extra monthly + extra yearly).
	if dryRes.KeptVersions < 18 || dryRes.KeptVersions > 28 {
		t.Fatalf("expected ~21 kept GFS versions out of 400 daily edits, got %d (expired=%d)", dryRes.KeptVersions, dryRes.ExpiredVersions)
	}
	if dryRes.KeptVersions+dryRes.ExpiredVersions != 400 {
		t.Fatalf("kept(%d) + expired(%d) != 400", dryRes.KeptVersions, dryRes.ExpiredVersions)
	}
	// Orphans must equal expired unique daily chunks + 1 truly-orphaned-blob (shared-chunk-hash stays alive!).
	if dryRes.OrphanBlobsToDelete != dryRes.ExpiredVersions+1 {
		t.Fatalf("expected %d orphan blobs, got %d", dryRes.ExpiredVersions+1, dryRes.OrphanBlobsToDelete)
	}

	// Verify backup.db was not mutated by dry-run.
	var verCount int
	_ = database.QueryRow("SELECT COUNT(*) FROM file_versions").Scan(&verCount)
	if verCount != 400 {
		t.Fatalf("dry-run mutated file_versions: got %d, want 400", verCount)
	}

	// 2. Real prune marks orphans deleted on server and cascades local file_versions/file_blobs.
	res, err := ExecutePrune(ctx, database, fakeRPC, policy, PruneOptions{Now: now})
	if err != nil {
		t.Fatalf("ExecutePrune: %v", err)
	}
	if res.DeletedServerBlobs != dryRes.OrphanBlobsToDelete {
		t.Fatalf("DeletedServerBlobs=%d, want %d", res.DeletedServerBlobs, dryRes.OrphanBlobsToDelete)
	}
	for _, h := range fakeRPC.deleted {
		if h == "shared-chunk-hash" || h == "enc-day-000" {
			t.Fatalf("prune deleted active/latest chunk %q!", h)
		}
	}

	_ = database.QueryRow("SELECT COUNT(*) FROM file_versions").Scan(&verCount)
	if verCount != res.KeptVersions {
		t.Fatalf("remaining file_versions=%d, want %d", verCount, res.KeptVersions)
	}
	var blobRows int
	_ = database.QueryRow("SELECT COUNT(*) FROM file_blobs").Scan(&blobRows)
	if blobRows != res.KeptVersions*2 { // each kept version has 1 shared + 1 unique chunk row
		t.Fatalf("remaining file_blobs=%d, want %d", blobRows, res.KeptVersions*2)
	}
}

func TestRetentionLiveSafetyFloorDeletedFilesAndServerRejectSafety(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	database, err := db.InitClientDB(filepath.Join(t.TempDir(), "client.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	res, _ := database.Exec("INSERT INTO directories (full_path, first_seen, last_seen) VALUES ('/data', ?, ?)", now, now)
	dirID, _ := res.LastInsertId()

	// 1. Live file (last modified 5 years ago) — must NEVER lose its latest version even with all 0 rules.
	liveRes, _ := database.Exec("INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted) VALUES (?, 'live.txt', ?, ?, 0)", dirID, now.AddDate(-5, 0, 0), now)
	liveID, _ := liveRes.LastInsertId()

	// 2. Recently deleted file (10 days ago) — kept under keep_deleted_days=30.
	recentDelRes, _ := database.Exec("INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted, deleted_at) VALUES (?, 'recent_del.txt', ?, ?, 1, ?)", dirID, now.AddDate(0, 0, -20), now.AddDate(0, 0, -10), now.AddDate(0, 0, -10))
	recentDelID, _ := recentDelRes.LastInsertId()

	// 3. Old deleted file (45 days ago) — expired & removed under keep_deleted_days=30.
	oldDelRes, _ := database.Exec("INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted, deleted_at) VALUES (?, 'old_del.txt', ?, ?, 1, ?)", dirID, now.AddDate(0, 0, -60), now.AddDate(0, 0, -45), now.AddDate(0, 0, -45))
	oldDelID, _ := oldDelRes.LastInsertId()

	addVer := func(fileID int64, ts time.Time, hash string) {
		bRes, _ := database.Exec("INSERT INTO backups (start_time, end_time, status) VALUES (?, ?, 'completed')", ts.Format(time.RFC3339), ts.Format(time.RFC3339))
		bid, _ := bRes.LastInsertId()
		vRes, _ := database.Exec("INSERT INTO file_versions (file_id, backup_id, mtime, size, hash_plain, created_at) VALUES (?, ?, ?, 100, ?, ?)", fileID, bid, ts.Unix(), "p-"+hash, ts.Format(time.RFC3339))
		vid, _ := vRes.LastInsertId()
		_, _ = database.Exec("INSERT INTO file_blobs (version_id, hash_encrypted, size, sequence) VALUES (?, ?, 100, 0)", vid, hash)
	}

	addVer(liveID, now.AddDate(-5, 0, 0), "live-v1")
	addVer(liveID, now.AddDate(-4, 0, 0), "live-v2-latest")
	addVer(recentDelID, now.AddDate(0, 0, -10), "recent-del-v1")
	addVer(oldDelID, now.AddDate(0, 0, -45), "old-del-v1")

	zeroPolicy := RetentionPolicy{KeepLast: 0, KeepDaily: 0, KeepWeekly: 0, KeepMonthly: 0, KeepYearly: 0, KeepDeletedDays: 30}
	plan, err := PlanRetention(ctx, database, zeroPolicy, now)
	if err != nil {
		t.Fatalf("PlanRetention: %v", err)
	}
	if !plan.RemainingActiveHashes["live-v2-latest"] {
		t.Fatalf("safety floor violated: live file's latest version was expired!")
	}
	if plan.RemainingActiveHashes["live-v1"] {
		t.Fatalf("expected older live-v1 to expire under all-zero rules")
	}

	// With keep_last=1, recent-del-v1 is kept (10d <= 30d), while old-del-v1 (45d > 30d) is expired + file row removed.
	stdPolicy := RetentionPolicy{KeepLast: 1, KeepDeletedDays: 30}

	// First test server rejection safety (e.g. disable_client_delete=true): backup.db MUST remain untouched!
	rejectRPC := &fakePruneRPCClient{
		serverHashes: []string{"live-v1", "live-v2-latest", "recent-del-v1", "old-del-v1"},
		deleteErr:    errors.New("server rejected delete: client deletion is disabled"),
	}
	if _, err := ExecutePrune(ctx, database, rejectRPC, stdPolicy, PruneOptions{Now: now}); err == nil {
		t.Fatalf("expected ExecutePrune to fail when server rejects DeleteItems")
	}
	var totalVers int
	_ = database.QueryRow("SELECT COUNT(*) FROM file_versions").Scan(&totalVers)
	if totalVers != 4 {
		t.Fatalf("backup.db was mutated despite server DeleteItems rejection: file_versions=%d, want 4", totalVers)
	}

	// Now allow server DeleteItems and verify exact outcome.
	okRPC := &fakePruneRPCClient{
		serverHashes: []string{"live-v1", "live-v2-latest", "recent-del-v1", "old-del-v1"},
	}
	pruneRes, err := ExecutePrune(ctx, database, okRPC, stdPolicy, PruneOptions{Now: now})
	if err != nil {
		t.Fatalf("ExecutePrune: %v", err)
	}
	if pruneRes.KeptVersions != 2 || pruneRes.ExpiredVersions != 2 || pruneRes.ExpiredDeletedFiles != 1 || pruneRes.DeletedServerBlobs != 2 {
		t.Fatalf("unexpected prune result: %+v", pruneRes)
	}

	var oldFileExists int
	_ = database.QueryRow("SELECT COUNT(*) FROM files WHERE id = ?", oldDelID).Scan(&oldFileExists)
	if oldFileExists != 0 {
		t.Fatalf("expected expired deleted file row to be removed")
	}
	var recentFileExists int
	_ = database.QueryRow("SELECT COUNT(*) FROM files WHERE id = ?", recentDelID).Scan(&recentFileExists)
	if recentFileExists != 1 {
		t.Fatalf("expected recently deleted file (10d <= 30d) to remain")
	}
}

func TestRetentionKeepAllPreservesHistoryAndPrunesOrphansOnly(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	database, _, serverHashes := seedDailyFileDB(t, 20, now)

	fakeRPC := &fakePruneRPCClient{serverHashes: serverHashes}
	res, err := ExecutePrune(ctx, database, fakeRPC, RetentionPolicy{KeepAll: true}, PruneOptions{Now: now})
	if err != nil {
		t.Fatalf("ExecutePrune keep_all: %v", err)
	}
	if res.KeptVersions != 20 || res.ExpiredVersions != 0 || res.DeletedServerBlobs != 1 {
		t.Fatalf("expected keep_all to keep all 20 versions and delete only 1 orphan blob, got %+v", res)
	}
}

func TestRetentionRecentlyDeletedOldFileRetainedFullWindow(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	srcDir := filepath.Join(tmpDir, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	filePath := filepath.Join(srcDir, "tax_return_old.pdf")
	if err := os.WriteFile(filePath, []byte("important unmodified tax return"), 0600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	database, err := db.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	rpcMock := newMemBlobRPC()
	key := bytes.Repeat([]byte{0x3A}, 32)

	// Backup #1: back up the file, then backdate first_seen, last_seen, backup start_time,
	// and version created_at by 90 days to simulate a 90-day-old untouched file.
	runTestBackupCycle(t, database, rpcMock, key, srcDir, 64*1024, 1, true)
	ninetyDaysAgo := time.Now().UTC().AddDate(0, 0, -90).Format(time.RFC3339)
	if _, err := database.Exec(`UPDATE files SET first_seen = ?, last_seen = ?`, ninetyDaysAgo, ninetyDaysAgo); err != nil {
		t.Fatalf("backdate files: %v", err)
	}
	if _, err := database.Exec(`UPDATE backups SET start_time = ?, end_time = ? WHERE id = 1`, ninetyDaysAgo, ninetyDaysAgo); err != nil {
		t.Fatalf("backdate backups: %v", err)
	}
	if _, err := database.Exec(`UPDATE file_versions SET created_at = ? WHERE backup_id = 1`, ninetyDaysAgo); err != nil {
		t.Fatalf("backdate file_versions: %v", err)
	}

	// User accidentally deletes the 90-day-old file TODAY, and Backup #2 runs with auto_prune (keep_deleted_days=30).
	if err := os.Remove(filePath); err != nil {
		t.Fatalf("remove file: %v", err)
	}
	runTestBackupCycle(t, database, rpcMock, key, srcDir, 64*1024, 2, true)

	rpcMock.mu.Lock()
	var serverHashes []string
	for h := range rpcMock.blobs {
		serverHashes = append(serverHashes, h)
	}
	rpcMock.mu.Unlock()
	if len(serverHashes) != 1 {
		t.Fatalf("expected 1 uploaded blob for tax_return_old.pdf, got %d", len(serverHashes))
	}

	// 1. Prune immediately after Backup #2 (Day 0 of deletion) MUST retain the file's
	// content version and delete 0 server blobs!
	policy := RetentionPolicy{KeepLast: 1, KeepDeletedDays: 30}
	pruneRPC := &fakePruneRPCClient{serverHashes: serverHashes}
	now := time.Now().UTC()
	resDay0, err := ExecutePrune(ctx, database, pruneRPC, policy, PruneOptions{Now: now})
	if err != nil {
		t.Fatalf("ExecutePrune Day 0: %v", err)
	}
	if resDay0.KeptVersions != 1 || resDay0.ExpiredVersions != 0 || resDay0.ExpiredDeletedFiles != 0 || resDay0.DeletedServerBlobs != 0 {
		t.Fatalf("Day 0 prune prematurely deleted recently-deleted 90-day-old file: %+v", resDay0)
	}

	// Verify Backup #1 can still restore the deleted file cleanly after Day 0 prune!
	restoreB1 := filepath.Join(tmpDir, "restore_b1")
	if err := NewRestorer(database, rpcMock, key, restoreB1, false).Restore(ctx, srcDir, 1); err != nil {
		t.Fatalf("Restore -b 1 after Day 0 prune failed: %v", err)
	}
	gotData, err := os.ReadFile(filepath.Join(restoreB1, "tax_return_old.pdf"))
	if err != nil || string(gotData) != "important unmodified tax return" {
		t.Fatalf("restored content mismatch: %q (err=%v)", gotData, err)
	}

	// 2. Advance 31 days past deletion -> NOW KeepDeletedDays=30 expires the file, tombstone, and server blob!
	pruneRPC31 := &fakePruneRPCClient{serverHashes: serverHashes}
	resDay31, err := ExecutePrune(ctx, database, pruneRPC31, policy, PruneOptions{Now: now.AddDate(0, 0, 31)})
	if err != nil {
		t.Fatalf("ExecutePrune Day 31: %v", err)
	}
	if resDay31.ExpiredVersions != 1 || resDay31.ExpiredDeletedFiles != 1 || resDay31.DeletedServerBlobs != 1 {
		t.Fatalf("expected Day 31 prune to expire deleted file + blob, got %+v", resDay31)
	}
	var remainingFiles, remainingVersions int
	_ = database.QueryRow("SELECT COUNT(*) FROM files").Scan(&remainingFiles)
	_ = database.QueryRow("SELECT COUNT(*) FROM file_versions").Scan(&remainingVersions)
	if remainingFiles != 0 || remainingVersions != 0 {
		t.Fatalf("expected 0 remaining files/versions after Day 31 expiry, got files=%d versions=%d", remainingFiles, remainingVersions)
	}
}
