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
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"p2p-backup/internal/config"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type memPinRPCClient struct {
	RPCClient
	blobs       map[string][]byte
	deleted     []string
	deleteCalls int
}

func newMemPinRPCClient() *memPinRPCClient {
	return &memPinRPCClient{blobs: make(map[string][]byte)}
}

func (m *memPinRPCClient) ListAllItems(ctx context.Context) ([]string, error) {
	hashes := make([]string, 0, len(m.blobs))
	for h := range m.blobs {
		hashes = append(hashes, h)
	}
	return hashes, nil
}

func (m *memPinRPCClient) DeleteItems(ctx context.Context, hashes []string) error {
	m.deleteCalls++
	for _, h := range hashes {
		m.deleted = append(m.deleted, h)
		delete(m.blobs, h)
	}
	return nil
}

func (m *memPinRPCClient) DownloadItems(ctx context.Context, hashes []string) ([]rpc.ItemData, []string, error) {
	var found []rpc.ItemData
	var missing []string
	for _, h := range hashes {
		if data, ok := m.blobs[h]; ok {
			found = append(found, rpc.ItemData{
				Meta: rpc.Metadata{Hash: h, Size: int64(len(data))},
				Data: append([]byte(nil), data...),
			})
		} else {
			missing = append(missing, h)
		}
	}
	return found, missing, nil
}

func encryptAndStoreTestChunk(t *testing.T, key []byte, plaintext []byte, rpcCli *memPinRPCClient) (encHash string, plainHash string, encSize int, plainSize int) {
	t.Helper()
	plainHash = hex.EncodeToString(crypto.Hash(plaintext))
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	compressed := enc.EncodeAll(plaintext, nil)
	_ = enc.Close()

	ct, err := crypto.Encrypt(key, compressed)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	encHash = hex.EncodeToString(crypto.Hash(ct))
	rpcCli.blobs[encHash] = ct
	return encHash, plainHash, len(ct), len(plaintext)
}

func seedBackupDir(t *testing.T, database *sql.DB, dirPath string, backupID int64, deleted bool, ts time.Time, mode uint32) int64 {
	t.Helper()
	delInt := 0
	var delAt any
	if deleted {
		delInt = 1
		delAt = ts.Format(time.RFC3339)
	}
	res, err := database.Exec(`
		INSERT INTO directories (full_path, first_seen, last_seen, deleted, deleted_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(full_path) DO UPDATE SET
			last_seen = excluded.last_seen,
			deleted = excluded.deleted,
			deleted_at = excluded.deleted_at
	`, dirPath, ts.Format(time.RFC3339), ts.Format(time.RFC3339), delInt, delAt)
	if err != nil {
		t.Fatalf("insert dir %s: %v", dirPath, err)
	}
	var dirID int64
	if err := database.QueryRow(`SELECT id FROM directories WHERE full_path = ?`, dirPath).Scan(&dirID); err != nil {
		t.Fatalf("select dir %s: %v", dirPath, err)
	}
	_ = res
	_, err = database.Exec(`
		INSERT INTO directory_backups (backup_id, dir_id, mtime, mtime_ns, uid, gid, mode, deleted, completed_at)
		VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)
	`, backupID, dirID, ts.Unix(), os.Getuid(), os.Getgid(), mode, delInt, ts.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("insert directory_backups %s: %v", dirPath, err)
	}
	return dirID
}

func TestPinProtectsDeletedDirAndEmptySubdirFromPruneAndRestoresWithoutBackupID(t *testing.T) {
	ctx := context.Background()
	database, err := db.InitClientDB(filepath.Join(t.TempDir(), "pin_prune.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	key := bytes.Repeat([]byte{0x42}, crypto.KeySize)
	rpcCli := newMemPinRPCClient()

	t1 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	t2 := t1.AddDate(0, 0, 1) // local deletion day
	tPrune := t2.AddDate(0, 0, 90) // 90 days after deletion (> keep_deleted_days=30)

	b1Res, err := database.Exec(`INSERT INTO backups (start_time, end_time, status) VALUES (?, ?, 'completed')`, t1.Format(time.RFC3339), t1.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("insert b1: %v", err)
	}
	b1, _ := b1Res.LastInsertId()

	b2Res, err := database.Exec(`INSERT INTO backups (start_time, end_time, status) VALUES (?, ?, 'completed')`, t2.Format(time.RFC3339), t2.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("insert b2: %v", err)
	}
	b2, _ := b2Res.LastInsertId()

	// Active root /work with a live file, plus two deleted subtrees:
	//   /work/keep-dir (pinned) + /work/keep-dir/empty-sub (empty dir inside pinned)
	//   /work/drop-dir (unpinned)
	workDirID := seedBackupDir(t, database, "/work", b1, false, t1, 0755)
	keepDirID := seedBackupDir(t, database, "/work/keep-dir", b1, false, t1, 0750)
	_ = seedBackupDir(t, database, "/work/keep-dir/empty-sub", b1, false, t1, 0700)
	dropDirID := seedBackupDir(t, database, "/work/drop-dir", b1, false, t1, 0755)

	livePayload := []byte("active root file content")
	keepPayload := []byte("archived project file that must survive prune forever")
	dropPayload := []byte("unpinned deleted file that should expire after 30 days")

	liveHash, livePlain, liveEncSz, livePlainSz := encryptAndStoreTestChunk(t, key, livePayload, rpcCli)
	keepHash, keepPlain, keepEncSz, keepPlainSz := encryptAndStoreTestChunk(t, key, keepPayload, rpcCli)
	dropHash, dropPlain, dropEncSz, dropPlainSz := encryptAndStoreTestChunk(t, key, dropPayload, rpcCli)

	insertFileVer := func(dirID int64, name string, payloadSize int, plainHash, encHash string, encSz int, deletedAt *time.Time) int64 {
		delInt := 0
		var delAt any
		if deletedAt != nil {
			delInt = 1
			delAt = deletedAt.Format(time.RFC3339)
		}
		fRes, err := database.Exec(`INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted, deleted_at) VALUES (?, ?, ?, ?, ?, ?)`,
			dirID, name, t1.Format(time.RFC3339), t2.Format(time.RFC3339), delInt, delAt)
		if err != nil {
			t.Fatalf("insert file %s: %v", name, err)
		}
		fileID, _ := fRes.LastInsertId()
		vRes, err := database.Exec(`INSERT INTO file_versions (file_id, backup_id, mtime, mtime_ns, size, hash_plain, uid, gid, mode, deleted, created_at) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, 0, ?)`,
			fileID, b1, t1.Unix(), payloadSize, plainHash, os.Getuid(), os.Getgid(), 0o640, t1.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("insert version %s: %v", name, err)
		}
		verID, _ := vRes.LastInsertId()
		_, err = database.Exec(`INSERT INTO file_blobs (version_id, hash_encrypted, size, plain_size, sequence, compressed) VALUES (?, ?, ?, ?, 0, 1)`,
			verID, encHash, encSz, payloadSize)
		if err != nil {
			t.Fatalf("insert file_blobs %s: %v", name, err)
		}
		if deletedAt != nil {
			_, err = database.Exec(`INSERT INTO file_versions (file_id, backup_id, mtime, mtime_ns, size, hash_plain, deleted, created_at) VALUES (?, ?, 0, -1, 0, '', 1, ?)`,
				fileID, b2, deletedAt.Format(time.RFC3339))
			if err != nil {
				t.Fatalf("insert tombstone %s: %v", name, err)
			}
		}
		return fileID
	}

	insertFileVer(workDirID, "live.txt", livePlainSz, livePlain, liveHash, liveEncSz, nil)
	insertFileVer(keepDirID, "archive.txt", keepPlainSz, keepPlain, keepHash, keepEncSz, &t2)
	insertFileVer(dropDirID, "temp.txt", dropPlainSz, dropPlain, dropHash, dropEncSz, &t2)

	// Mark both keep-dir (+ empty-sub) and drop-dir deleted in backup #2.
	seedBackupDir(t, database, "/work/keep-dir", b2, true, t2, 0750)
	seedBackupDir(t, database, "/work/keep-dir/empty-sub", b2, true, t2, 0700)
	seedBackupDir(t, database, "/work/drop-dir", b2, true, t2, 0755)

	// Pin /work/keep-dir AFTER it was already deleted locally!
	summary, updated, err := PinPath(ctx, database, "/work/keep-dir", false)
	if err != nil {
		t.Fatalf("PinPath: %v", err)
	}
	if updated {
		t.Fatalf("expected initial pin updated=false")
	}
	if summary.State != "deleted" || summary.DeletedFiles != 1 || summary.PinnedVersions != 1 || summary.EncryptedBytes != int64(keepEncSz) {
		t.Fatalf("unexpected PinPath summary: %+v", summary)
	}

	// Run ExecutePrune 90 days after deletion (keep_deleted_days=30).
	policy := RetentionPolicyFromConfig(&config.ClientConfig{})
	pruneRes, err := ExecutePrune(ctx, database, rpcCli, policy, PruneOptions{Now: tPrune})
	if err != nil {
		t.Fatalf("ExecutePrune: %v", err)
	}
	if pruneRes.PinnedFiles != 1 || pruneRes.PinnedVersions != 1 {
		t.Fatalf("expected 1 pinned file / 1 pinned version, got %+v", pruneRes)
	}
	if pruneRes.ExpiredDeletedFiles != 1 || pruneRes.DeletedServerBlobs != 1 {
		t.Fatalf("expected only drop-dir (1 file, 1 blob) to expire, got %+v", pruneRes)
	}
	if _, ok := rpcCli.blobs[dropHash]; ok {
		t.Fatalf("unpinned deleted blob %s should have been deleted from server", dropHash)
	}
	if _, ok := rpcCli.blobs[keepHash]; !ok {
		t.Fatalf("pinned deleted blob %s must remain on server", keepHash)
	}
	if _, ok := rpcCli.blobs[liveHash]; !ok {
		t.Fatalf("live blob %s must remain on server", liveHash)
	}

	// Verify empty-sub directory row and metadata snapshot survived prune.
	var emptySubSnapCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM directory_backups db JOIN directories d ON d.id = db.dir_id WHERE d.full_path = '/work/keep-dir/empty-sub' AND db.deleted = 0`).Scan(&emptySubSnapCount); err != nil || emptySubSnapCount != 1 {
		t.Fatalf("expected pinned empty-sub snapshot to survive prune, got count=%d err=%v", emptySubSnapCount, err)
	}

	// Seamless restore of deleted pinned directory WITHOUT -b!
	restoreKeepOut := filepath.Join(t.TempDir(), "restored_keep")
	restorer := NewRestorer(database, rpcCli, key, restoreKeepOut, false)
	if err := restorer.Restore(ctx, "/work/keep-dir", 0); err != nil {
		t.Fatalf("Restore deleted pinned dir without -b: %v", err)
	}
	gotBytes, err := os.ReadFile(filepath.Join(restoreKeepOut, "archive.txt"))
	if err != nil {
		t.Fatalf("ReadFile restored pinned archive.txt: %v", err)
	}
	if !bytes.Equal(gotBytes, keepPayload) {
		t.Fatalf("restored archive.txt mismatch: got %q, want %q", gotBytes, keepPayload)
	}
	if fi, err := os.Stat(filepath.Join(restoreKeepOut, "empty-sub")); err != nil || !fi.IsDir() {
		t.Fatalf("expected empty-sub directory restored inside pinned dir, err=%v", err)
	}

	// Seamless RestoreToWriter (--stdout) of deleted pinned file WITHOUT -b!
	var stdoutBuf bytes.Buffer
	if err := restorer.RestoreToWriter(ctx, "/work/keep-dir/archive.txt", 0, &stdoutBuf); err != nil {
		t.Fatalf("RestoreToWriter deleted pinned file without -b: %v", err)
	}
	if !bytes.Equal(stdoutBuf.Bytes(), keepPayload) {
		t.Fatalf("RestoreToWriter mismatch: got %q, want %q", stdoutBuf.Bytes(), keepPayload)
	}

	// Restoring the live parent root /work with -b 0 must NOT resurrect deleted /work/keep-dir into /work.
	restoreWorkOut := filepath.Join(t.TempDir(), "restored_work")
	workRestorer := NewRestorer(database, rpcCli, key, restoreWorkOut, false)
	if err := workRestorer.Restore(ctx, "/work", 0); err != nil {
		t.Fatalf("Restore live /work: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreWorkOut, "live.txt")); err != nil {
		t.Fatalf("expected live.txt restored in /work: %v", err)
	}
	if _, err := os.Stat(filepath.Join(restoreWorkOut, "keep-dir")); !os.IsNotExist(err) {
		t.Fatalf("expected deleted keep-dir NOT to be resurrected into live /work restore, stat err=%v", err)
	}

	// Verify ListBackedUpFiles flags pinned entries.
	lsEntries, err := ListBackedUpFiles(database, ctx, "", 0, true)
	if err != nil {
		t.Fatalf("ListBackedUpFiles: %v", err)
	}
	foundPinned := false
	for _, e := range lsEntries {
		if e.FullPath == "/work/keep-dir/archive.txt" {
			foundPinned = true
			if !e.Pinned || !e.Deleted {
				t.Fatalf("expected archive.txt to have Pinned=true, Deleted=true, got %+v", e)
			}
		}
		if e.FullPath == "/work/live.txt" && e.Pinned {
			t.Fatalf("live.txt should not be marked pinned")
		}
	}
	if !foundPinned {
		t.Fatalf("expected /work/keep-dir/archive.txt in ListBackedUpFiles(includeDeleted=true)")
	}

	// Unpin /work/keep-dir -> next prune at +90 days expires it cleanly!
	removed, covering, hasDeleted, err := UnpinPath(ctx, database, "/work/keep-dir")
	if err != nil || !removed || covering != "" || !hasDeleted {
		t.Fatalf("UnpinPath: removed=%v covering=%q hasDeleted=%v err=%v", removed, covering, hasDeleted, err)
	}
	pruneRes2, err := ExecutePrune(ctx, database, rpcCli, policy, PruneOptions{Now: tPrune})
	if err != nil {
		t.Fatalf("ExecutePrune after unpin: %v", err)
	}
	if pruneRes2.ExpiredDeletedFiles != 1 || pruneRes2.DeletedServerBlobs != 1 {
		t.Fatalf("expected keep-dir to expire after unpin, got %+v", pruneRes2)
	}
	if _, ok := rpcCli.blobs[keepHash]; ok {
		t.Fatalf("keepHash should be deleted on server after unpin + prune")
	}
}

func TestPinLatestVsAllVersionsAndDeduplicatedStorageTotals(t *testing.T) {
	ctx := context.Background()
	database, err := db.InitClientDB(filepath.Join(t.TempDir(), "pin_all_versions.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	key := bytes.Repeat([]byte{0x77}, crypto.KeySize)
	rpcCli := newMemPinRPCClient()

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	backupIDs := make([]int64, 10)
	for i := 0; i < 10; i++ {
		ts := baseTime.AddDate(0, 0, i*6) // 10 versions over 54 days
		bRes, err := database.Exec(`INSERT INTO backups (start_time, end_time, status) VALUES (?, ?, 'completed')`, ts.Format(time.RFC3339), ts.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("insert backup %d: %v", i, err)
		}
		backupIDs[i], _ = bRes.LastInsertId()
	}

	dirID := seedBackupDir(t, database, "/work/thesis", backupIDs[0], false, baseTime, 0755)
	// Also seed sibling /work/thesis-scratch to verify prefix boundary safety.
	sibDirID := seedBackupDir(t, database, "/work/thesis-scratch", backupIDs[0], false, baseTime, 0755)

	delTime := baseTime.AddDate(0, 0, 61)
	fRes, err := database.Exec(`INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted, deleted_at) VALUES (?, 'paper.tex', ?, ?, 1, ?)`,
		dirID, baseTime.Format(time.RFC3339), delTime.Format(time.RFC3339), delTime.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("insert paper.tex: %v", err)
	}
	fileID, _ := fRes.LastInsertId()

	// Shared chunk across all 10 versions + unique chunk per version.
	sharedHash, _, sharedEncSz, _ := encryptAndStoreTestChunk(t, key, bytes.Repeat([]byte("S"), 4096), rpcCli)
	var totalUniqueEncBytes int64 = int64(sharedEncSz)
	var latestOnlyEncBytes int64

	for i := 0; i < 10; i++ {
		ts := baseTime.AddDate(0, 0, i*6)
		bid := backupIDs[i]

		uniqPayload := []byte(fmt.Sprintf("unique-draft-version-%02d-%s", i, strings.Repeat("X", 200)))
		uniqHash, plainHash, uniqEncSz, uniqPlainSz := encryptAndStoreTestChunk(t, key, uniqPayload, rpcCli)
		totalUniqueEncBytes += int64(uniqEncSz)
		if i == 9 {
			latestOnlyEncBytes = int64(sharedEncSz) + int64(uniqEncSz)
		}

		vRes, err := database.Exec(`INSERT INTO file_versions (file_id, backup_id, mtime, mtime_ns, size, hash_plain, deleted, created_at) VALUES (?, ?, ?, 0, ?, ?, 0, ?)`,
			fileID, bid, ts.Unix(), 4096+uniqPlainSz, plainHash, ts.Format(time.RFC3339))
		if err != nil {
			t.Fatalf("insert version %d: %v", i, err)
		}
		verID, _ := vRes.LastInsertId()
		_, _ = database.Exec(`INSERT INTO file_blobs (version_id, hash_encrypted, size, plain_size, sequence, compressed) VALUES (?, ?, ?, 4096, 0, 1)`, verID, sharedHash, sharedEncSz)
		_, _ = database.Exec(`INSERT INTO file_blobs (version_id, hash_encrypted, size, plain_size, sequence, compressed) VALUES (?, ?, ?, ?, 1, 1)`, verID, uniqHash, uniqEncSz, uniqPlainSz)
	}

	// Sibling file in /work/thesis-scratch (must NOT be protected by pin on /work/thesis).
	sibHash, sibPlain, sibEncSz, sibPlainSz := encryptAndStoreTestChunk(t, key, []byte("scratch file"), rpcCli)
	sfRes, _ := database.Exec(`INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted, deleted_at) VALUES (?, 'tmp.tex', ?, ?, 1, ?)`,
		sibDirID, baseTime.Format(time.RFC3339), delTime.Format(time.RFC3339), delTime.Format(time.RFC3339))
	sibFileID, _ := sfRes.LastInsertId()
	svRes, _ := database.Exec(`INSERT INTO file_versions (file_id, backup_id, mtime, mtime_ns, size, hash_plain, deleted, created_at) VALUES (?, 1, ?, 0, ?, ?, 0, ?)`,
		sibFileID, baseTime.Unix(), sibPlainSz, sibPlain, baseTime.Format(time.RFC3339))
	sibVerID, _ := svRes.LastInsertId()
	_, _ = database.Exec(`INSERT INTO file_blobs (version_id, hash_encrypted, size, plain_size, sequence, compressed) VALUES (?, ?, ?, ?, 0, 1)`, sibVerID, sibHash, sibEncSz, sibPlainSz)

	// 1. Pin /work/thesis with --all-versions.
	sumAll, _, err := PinPath(ctx, database, "/work/thesis", true)
	if err != nil {
		t.Fatalf("PinPath all-versions: %v", err)
	}
	if sumAll.PinnedVersions != 10 || sumAll.UniqueChunks != 11 || sumAll.EncryptedBytes != totalUniqueEncBytes {
		t.Fatalf("unexpected all-versions summary: got %+v (want versions=10, chunks=11, enc=%d)", sumAll, totalUniqueEncBytes)
	}

	// Verify ComputeClientManifestStatus reports exact deduplicated pinned storage.
	stAll, err := ComputeClientManifestStatus(ctx, database)
	if err != nil {
		t.Fatalf("ComputeClientManifestStatus: %v", err)
	}
	if stAll.PinnedPaths != 1 || stAll.PinnedFiles != 1 || stAll.PinnedVersions != 10 || stAll.PinnedEncryptedBytes != totalUniqueEncBytes {
		t.Fatalf("unexpected manifest status (all-versions): %+v", stAll)
	}

	// Verify covering-parent error on nested unpin.
	removed, covering, _, err := UnpinPath(ctx, database, "/work/thesis/paper.tex")
	if err != nil || removed || covering != "/work/thesis" {
		t.Fatalf("expected coveringParent=/work/thesis, got removed=%v covering=%q err=%v", removed, covering, err)
	}

	// 2. Prune with tight GFS (KeepLast=1, KeepDaily=2, others=0, KeepDeletedDays=30) at +120 days:
	//    - /work/thesis-scratch must expire (sibling prefix safety!).
	//    - /work/thesis/paper.tex must keep ALL 10 versions because of --all-versions!
	tightPolicy := RetentionPolicy{
		KeepLast:        1,
		KeepDaily:       2,
		KeepDeletedDays: 30,
	}
	pruneTime := delTime.AddDate(0, 0, 120)
	resAll, err := ExecutePrune(ctx, database, rpcCli, tightPolicy, PruneOptions{Now: pruneTime})
	if err != nil {
		t.Fatalf("ExecutePrune (all-versions): %v", err)
	}
	if resAll.KeptVersions != 10 || resAll.PinnedVersions != 10 || resAll.ExpiredDeletedFiles != 1 {
		t.Fatalf("expected 10 pinned kept versions and 1 expired sibling file, got %+v", resAll)
	}
	if _, ok := rpcCli.blobs[sibHash]; ok {
		t.Fatalf("sibling /work/thesis-scratch blob should have been pruned")
	}

	// 3. Downgrade pin to default (latest mode: all_versions=false).
	sumLatest, updated, err := PinPath(ctx, database, "/work/thesis", false)
	if err != nil || !updated {
		t.Fatalf("PinPath downgrade to latest: updated=%v err=%v", updated, err)
	}
	if sumLatest.PinnedVersions != 1 || sumLatest.UniqueChunks != 2 || sumLatest.EncryptedBytes != latestOnlyEncBytes {
		t.Fatalf("unexpected latest-mode summary: got %+v (want versions=1, chunks=2, enc=%d)", sumLatest, latestOnlyEncBytes)
	}

	// Prune again with KeepLast=0, KeepDaily=0, KeepDeletedDays=30:
	// Even with KeepLast=0, latest-mode pin MUST retain the newest version (1 version)!
	zeroGFS := RetentionPolicy{KeepDeletedDays: 30}
	resLatest, err := ExecutePrune(ctx, database, rpcCli, zeroGFS, PruneOptions{Now: pruneTime})
	if err != nil {
		t.Fatalf("ExecutePrune (latest mode): %v", err)
	}
	if resLatest.KeptVersions != 1 || resLatest.PinnedVersions != 1 || resLatest.ExpiredVersions != 9 {
		t.Fatalf("expected 1 latest pinned version kept and 9 older versions expired, got %+v", resLatest)
	}
}

func TestPinRejectsNonExistentPath(t *testing.T) {
	ctx := context.Background()
	database, err := db.InitClientDB(filepath.Join(t.TempDir(), "pin_empty.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	if _, _, err := PinPath(ctx, database, "/does/not/exist", false); err == nil {
		t.Fatalf("expected PinPath to reject path not present in backup.db")
	}
}
