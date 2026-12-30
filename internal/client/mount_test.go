package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
	"lukechampine.com/blake3"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type countingMountRPCClient struct {
	*MockRPCClient
	mu           sync.Mutex
	blobs        map[string][]byte
	downloadHits atomic.Int64
	delay        time.Duration
}

func newCountingMountRPCClient(delay time.Duration) *countingMountRPCClient {
	return &countingMountRPCClient{
		MockRPCClient: NewMockRPCClient(nil),
		blobs:         make(map[string][]byte),
		delay:         delay,
	}
}

func (c *countingMountRPCClient) putBlob(hash string, data []byte) {
	c.mu.Lock()
	c.blobs[hash] = append([]byte(nil), data...)
	c.mu.Unlock()
}

func (c *countingMountRPCClient) OfferItems(ctx context.Context, items []rpc.Metadata) (rpc.UploadPlan, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var needed []int32
	for i, it := range items {
		if _, ok := c.blobs[it.Hash]; !ok {
			needed = append(needed, int32(i))
		}
	}
	return rpc.UploadPlan{NeededIndices: needed}, nil
}

func (c *countingMountRPCClient) UploadItemsStreamed(ctx context.Context, items []rpc.StreamItem) error {
	for _, it := range items {
		data, err := io.ReadAll(it.Data)
		if err != nil {
			return err
		}
		h := hex.EncodeToString(it.Header.Hash[:])
		c.putBlob(h, data)
	}
	return nil
}

func (c *countingMountRPCClient) DownloadItems(ctx context.Context, hashes []string) ([]rpc.ItemData, []string, error) {
	if c.delay > 0 {
		select {
		case <-time.After(c.delay):
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		}
	}
	c.downloadHits.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	var items []rpc.ItemData
	var missing []string
	for _, h := range hashes {
		if b, ok := c.blobs[h]; ok {
			items = append(items, rpc.ItemData{
				Meta: rpc.Metadata{Hash: h, Size: int64(len(b))},
				Data: append([]byte(nil), b...),
			})
		} else {
			missing = append(missing, h)
		}
	}
	return items, missing, nil
}

func encryptTestChunk(t *testing.T, key, plain []byte, compress bool) (hashHex string, ciphertext []byte) {
	t.Helper()
	payload := plain
	if compress {
		enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
		if err != nil {
			t.Fatalf("zstd.NewWriter: %v", err)
		}
		payload = enc.EncodeAll(plain, nil)
		enc.Close()
	}
	ce, err := crypto.NewChunkEncryptor(key)
	if err != nil {
		t.Fatalf("NewChunkEncryptor: %v", err)
	}
	keyed := ce.KeyedChunkHash(payload)
	ct, err := ce.EncryptWithNonce(payload, keyed[:crypto.NonceSizeX], nil)
	if err != nil {
		t.Fatalf("EncryptWithNonce: %v", err)
	}
	sum := blake3.Sum256(ct)
	return hex.EncodeToString(sum[:]), ct
}

func TestMountChunkCacheSingleflightAndLRU(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, crypto.KeySize)
	plain4M := make([]byte, 4*1024*1024)
	for i := range plain4M {
		plain4M[i] = byte((i*31 + i/4096) & 0xff)
	}
	hashHex, ct := encryptTestChunk(t, key, plain4M, true)

	rpcCli := newCountingMountRPCClient(30 * time.Millisecond)
	rpcCli.putBlob(hashHex, ct)

	cache := newMountChunkCache(context.Background(), rpcCli, key, 16*1024*1024, DefaultMaxDecompressedChunkBytes)
	defer cache.Close()

	spans := []mountChunkSpan{{
		start:      0,
		end:        int64(len(plain4M)),
		hash:       hashHex,
		compressed: true,
	}}

	// Simulate 32 concurrent 128 KiB Linux kernel readahead FUSE reads against one 4 MiB chunk.
	const pageSize = 128 * 1024
	const pages = 32
	var wg sync.WaitGroup
	errCh := make(chan error, pages)
	for i := 0; i < pages; i++ {
		wg.Add(1)
		go func(pageIdx int) {
			defer wg.Done()
			off := int64(pageIdx * pageSize)
			got, err := readFromChunkSpans(context.Background(), spans, int64(len(plain4M)), cache, off, pageSize)
			if err != nil {
				errCh <- err
				return
			}
			want := plain4M[off : off+pageSize]
			if !bytes.Equal(got, want) {
				errCh <- os.ErrInvalid
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent read failed: %v", err)
	}

	if gotDownloads := rpcCli.downloadHits.Load(); gotDownloads != 1 {
		t.Fatalf("expected exactly 1 RPC DownloadItems call for 32 concurrent 128 KiB reads, got %d", gotDownloads)
	}
	st := cache.Stats()
	if st.Downloads != 1 || st.CachedChunks != 1 || st.CachedBytes != int64(len(plain4M)) {
		t.Fatalf("unexpected cache stats: %+v", st)
	}
	if st.Hits < pages-1 {
		t.Fatalf("expected at least %d coalesced/cache hits, got %d", pages-1, st.Hits)
	}
}

func TestMountChunkCacheEvictionZeroCapAndValidation(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, crypto.KeySize)
	wrongKey := bytes.Repeat([]byte{0xA5}, crypto.KeySize)

	chunkA := bytes.Repeat([]byte("A"), 64*1024)
	chunkB := bytes.Repeat([]byte("B"), 64*1024)
	chunkC := bytes.Repeat([]byte("C"), 64*1024)
	hA, ctA := encryptTestChunk(t, key, chunkA, true)
	hB, ctB := encryptTestChunk(t, key, chunkB, false)
	hC, ctC := encryptTestChunk(t, key, chunkC, true)

	rpcCli := newCountingMountRPCClient(0)
	rpcCli.putBlob(hA, ctA)
	rpcCli.putBlob(hB, ctB)
	rpcCli.putBlob(hC, ctC)

	// 1. Capacity = 128 KiB holds 2 chunks (A and B); inserting C evicts A (LRU).
	cache := newMountChunkCache(context.Background(), rpcCli, key, 128*1024, DefaultMaxDecompressedChunkBytes)
	defer cache.Close()

	if got, err := cache.GetChunk(context.Background(), hA, true); err != nil || !bytes.Equal(got, chunkA) {
		t.Fatalf("GetChunk(A) failed: err=%v", err)
	}
	if got, err := cache.GetChunk(context.Background(), hB, false); err != nil || !bytes.Equal(got, chunkB) {
		t.Fatalf("GetChunk(B) failed: err=%v", err)
	}
	// Touch A so B becomes least-recently-used.
	if _, err := cache.GetChunk(context.Background(), hA, true); err != nil {
		t.Fatalf("GetChunk(A hit) failed: %v", err)
	}
	if got, err := cache.GetChunk(context.Background(), hC, true); err != nil || !bytes.Equal(got, chunkC) {
		t.Fatalf("GetChunk(C) failed: err=%v", err)
	}
	st := cache.Stats()
	if st.CachedChunks != 2 || st.CachedBytes != 128*1024 {
		t.Fatalf("expected 2 cached chunks (128 KiB), got %+v", st)
	}
	// A should still be cached (no new download); B was evicted (causes 1 new download).
	before := rpcCli.downloadHits.Load()
	if _, err := cache.GetChunk(context.Background(), hA, true); err != nil {
		t.Fatalf("GetChunk(A) after C failed: %v", err)
	}
	if rpcCli.downloadHits.Load() != before {
		t.Fatalf("expected A to remain cached after touching before C")
	}
	if _, err := cache.GetChunk(context.Background(), hB, false); err != nil {
		t.Fatalf("GetChunk(B) re-fetch failed: %v", err)
	}
	if rpcCli.downloadHits.Load() != before+1 {
		t.Fatalf("expected B to have been evicted and re-fetched once")
	}

	// 2. maxBytes == 0 (--cache-mb 0) still serves reads cleanly without retaining entries.
	zeroCache := newMountChunkCache(context.Background(), rpcCli, key, 0, DefaultMaxDecompressedChunkBytes)
	defer zeroCache.Close()
	if got, err := zeroCache.GetChunk(context.Background(), hA, true); err != nil || !bytes.Equal(got, chunkA) {
		t.Fatalf("zeroCache GetChunk failed: err=%v", err)
	}
	if zeroCache.Stats().CachedChunks != 0 {
		t.Fatalf("expected 0 cached chunks for --cache-mb 0, got %d", zeroCache.Stats().CachedChunks)
	}

	// 3. Corrupt ciphertext BLAKE3 is rejected.
	corruptCT := append([]byte(nil), ctA...)
	corruptCT[len(corruptCT)-1] ^= 0xff
	rpcCli.putBlob(hA, corruptCT)
	if _, err := zeroCache.GetChunk(context.Background(), hA, true); err == nil {
		t.Fatal("expected error for corrupt ciphertext BLAKE3 mismatch, got nil")
	}
	rpcCli.putBlob(hA, ctA)

	// 4. Wrong decryption key is rejected.
	badKeyCache := newMountChunkCache(context.Background(), rpcCli, wrongKey, 128*1024, DefaultMaxDecompressedChunkBytes)
	defer badKeyCache.Close()
	if _, err := badKeyCache.GetChunk(context.Background(), hA, true); err == nil {
		t.Fatal("expected error for wrong decryption key, got nil")
	}

	// 5. Zstd decompression bomb exceeding maxChunkBytes is rejected.
	bombPlain := make([]byte, 512*1024) // 512 KiB of zeros compresses to ~100 bytes
	hBomb, ctBomb := encryptTestChunk(t, key, bombPlain, true)
	rpcCli.putBlob(hBomb, ctBomb)
	cappedCache := newMountChunkCache(context.Background(), rpcCli, key, 1024*1024, 64*1024)
	defer cappedCache.Close()
	if _, err := cappedCache.GetChunk(context.Background(), hBomb, true); err == nil {
		t.Fatal("expected decompression cap error for 512 KiB chunk with 64 KiB cap, got nil")
	}
}

func TestMountMixedBlockSizesPlainSizeOffsetMath(t *testing.T) {
	key := bytes.Repeat([]byte{0x77}, crypto.KeySize)
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	// Build two distinct multi-chunk payloads with non-power-of-two sizes.
	dataV1 := make([]byte, 150*1024) // 3 chunks at 64 KiB: 64K + 64K + 22K
	dataV2 := make([]byte, 600*1024) // 3 chunks at 256 KiB: 256K + 256K + 88K
	_, _ = rand.Read(dataV1)
	_, _ = rand.Read(dataV2)

	filePath := filepath.Join(srcDir, "mixed.bin")
	dbPath := filepath.Join(tmp, "backup.db")
	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	mockRPC := newCountingMountRPCClient(0)

	runBackup := func(backupID int64, payload []byte, blockSize int) {
		if err := os.WriteFile(filePath, payload, 0644); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		// Advance mtime slightly so incremental crawler picks up v2.
		ts := time.Now().Add(time.Duration(backupID) * 5 * time.Second)
		_ = os.Chtimes(filePath, ts, ts)

		dbJobChan := make(chan db.DBJob, 128)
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

		jobChan := make(chan FileJob, 32)
		uploadChan := make(chan UploadJob, 32)
		archiveChan := make(chan FileArchive, 32)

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

	runBackup(1, dataV1, 64*1024)
	runBackup(2, dataV2, 256*1024)

	ctx := context.Background()
	cache := newMountChunkCache(ctx, mockRPC, key, 16*1024*1024, DefaultMaxDecompressedChunkBytes)
	defer cache.Close()

	verifyVersion := func(backupID int64, want []byte, wantChunkSizes []int) {
		fileID, err := GetFileIDByPathAndName(database, ctx, srcDir, "mixed.bin")
		if err != nil {
			t.Fatalf("GetFileIDByPathAndName: %v", err)
		}
		meta, err := GetFileVersionMeta(database, ctx, fileID, backupID)
		if err != nil {
			t.Fatalf("GetFileVersionMeta(%d): %v", backupID, err)
		}
		chunks, err := GetFileChunks(database, ctx, meta.VersionID)
		if err != nil {
			t.Fatalf("GetFileChunks(%d): %v", backupID, err)
		}
		gotSizes := make([]int, len(chunks))
		for i, c := range chunks {
			gotSizes[i] = c.PlainSize
		}
		if !reflect.DeepEqual(gotSizes, wantChunkSizes) {
			t.Fatalf("backup #%d plain_sizes = %v, want %v", backupID, gotSizes, wantChunkSizes)
		}
		spans := buildMountChunkSpans(chunks, meta.OriginalSize, defaultBlockSize)

		// Test single-chunk, cross-chunk boundary, tail, and past-EOF random-access reads.
		testReads := [][2]int64{
			{0, 1024},
			{int64(wantChunkSizes[0]) - 500, 1200}, // straddles chunk 0 -> chunk 1
			{int64(wantChunkSizes[0]+wantChunkSizes[1]) - 33, 999},
			{int64(len(want)) - 100, 4096}, // clamped to EOF
			{int64(len(want)), 128},        // at EOF -> nil
		}
		for _, tc := range testReads {
			got, err := readFromChunkSpans(ctx, spans, meta.OriginalSize, cache, tc[0], int(tc[1]))
			if err != nil {
				t.Fatalf("backup #%d read(%d, %d) failed: %v", backupID, tc[0], tc[1], err)
			}
			var expected []byte
			if tc[0] < int64(len(want)) {
				end := min(int64(len(want)), tc[0]+tc[1])
				expected = want[tc[0]:end]
			}
			if !bytes.Equal(got, expected) {
				t.Fatalf("backup #%d read(%d, %d) byte mismatch (got %d bytes, want %d)", backupID, tc[0], tc[1], len(got), len(expected))
			}
		}
	}

	verifyVersion(1, dataV1, []int{64 * 1024, 64 * 1024, 22 * 1024})
	verifyVersion(2, dataV2, []int{256 * 1024, 256 * 1024, 88 * 1024})
}

func TestMountLazyTreeSkipSeekAndRunningFilter(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "backup.db")

	// OpenClientDBReadOnly must fail cleanly on missing DB without creating it.
	if _, err := db.OpenClientDBReadOnly(dbPath); err == nil {
		t.Fatal("expected OpenClientDBReadOnly to fail on non-existent DB")
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("OpenClientDBReadOnly should not create missing DB file")
	}

	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	// Seed snapshots: #1 completed, #2 completed, #3 running (must be hidden).
	_, err = database.Exec(`
		INSERT INTO backups (id, start_time, end_time, status) VALUES
			(1, '2026-12-27 22:00:00', '2026-12-27 22:01:00', 'completed'),
			(2, '2026-12-28 08:30:05', '2026-12-28 08:31:00', 'completed'),
			(3, '2026-12-29 09:00:00', NULL, 'running');
	`)
	if err != nil {
		t.Fatalf("insert backups: %v", err)
	}

	// Seed directories including deep root (/home/bill/docs) and tricky ASCII siblings around '/' (0x2F):
	// '-' (0x2D), '.' (0x2E), '/' (0x2F), '0' (0x30), '2' (0x32).
	dirs := []struct {
		id       int64
		path     string
		backupID int64
		delInB2  bool
	}{
		{1, "/home/bill/docs", 1, false},
		{2, "/home/bill/docs/sub", 1, false},
		{3, "/work/app", 1, false},
		{4, "/work/app/nested/deep", 1, false},
		{5, "/work/app-old", 1, false},
		{6, "/work/app.bak", 1, true}, // deleted in backup #2
		{7, "/work/app0", 1, false},
		{8, "/work/app2", 1, false},
	}
	for _, d := range dirs {
		if _, err := database.Exec(`INSERT INTO directories (id, full_path, first_seen, last_seen, deleted) VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0)`, d.id, d.path); err != nil {
			t.Fatalf("insert dir %s: %v", d.path, err)
		}
		if _, err := database.Exec(`INSERT INTO directory_backups (backup_id, dir_id, mtime, mtime_ns, uid, gid, mode, deleted) VALUES (?, ?, 1700000000, 0, 1000, 1000, ?, 0)`, d.backupID, d.id, 0750); err != nil {
			t.Fatalf("insert dir_backup %s: %v", d.path, err)
		}
		if d.delInB2 {
			if _, err := database.Exec(`INSERT INTO directory_backups (backup_id, dir_id, mtime, mtime_ns, uid, gid, mode, deleted) VALUES (2, ?, 0, -1, 0, 0, 0, 1)`, d.id); err != nil {
				t.Fatalf("insert dir tombstone %s: %v", d.path, err)
			}
		}
	}

	// Open read-only connection and verify writes are rejected while reads work concurrently.
	roDB, err := db.OpenClientDBReadOnly(dbPath)
	if err != nil {
		t.Fatalf("OpenClientDBReadOnly: %v", err)
	}
	defer roDB.Close()

	if _, err := roDB.Exec(`INSERT INTO backups (start_time, status) VALUES (CURRENT_TIMESTAMP, 'completed')`); err == nil {
		t.Fatal("expected OpenClientDBReadOnly to reject write query")
	}

	ctx := context.Background()
	snaps, err := listMountSnapshots(ctx, roDB)
	if err != nil {
		t.Fatalf("listMountSnapshots: %v", err)
	}
	if len(snaps) != 2 || snaps[0].ID != 1 || snaps[1].ID != 2 {
		t.Fatalf("expected snapshots [1, 2] (hiding running #3), got %+v", snaps)
	}
	if snaps[0].DateName != "2026-12-27T22-00-00_id1" {
		t.Fatalf("unexpected DateName: %q", snaps[0].DateName)
	}

	// Root "/" should synthesize direct children ["home", "work"].
	rootDirs, err := listMountChildDirs(ctx, roDB, 1, "/", snaps[0].Timestamp)
	if err != nil {
		t.Fatalf("listMountChildDirs(/): %v", err)
	}
	var rootNames []string
	for _, d := range rootDirs {
		rootNames = append(rootNames, d.Name)
		if !d.Synthetic {
			t.Fatalf("expected %q to be synthetic ancestor dir", d.FullPath)
		}
	}
	if !reflect.DeepEqual(rootNames, []string{"home", "work"}) {
		t.Fatalf("root child dirs = %v, want [home work]", rootNames)
	}

	// "/work" in backup #1 must include all 5 siblings in ASCII order without skipping app-old or app.bak.
	workB1, err := listMountChildDirs(ctx, roDB, 1, "/work", snaps[0].Timestamp)
	if err != nil {
		t.Fatalf("listMountChildDirs(/work, b1): %v", err)
	}
	var workB1Names []string
	for _, d := range workB1 {
		workB1Names = append(workB1Names, d.Name)
	}
	wantB1 := []string{"app", "app-old", "app.bak", "app0", "app2"}
	if !reflect.DeepEqual(workB1Names, wantB1) {
		t.Fatalf("/work in backup #1 = %v, want %v", workB1Names, wantB1)
	}

	// "/work" in backup #2 must omit "app.bak" (deleted in backup #2).
	workB2, err := listMountChildDirs(ctx, roDB, 2, "/work", snaps[1].Timestamp)
	if err != nil {
		t.Fatalf("listMountChildDirs(/work, b2): %v", err)
	}
	var workB2Names []string
	for _, d := range workB2 {
		workB2Names = append(workB2Names, d.Name)
	}
	wantB2 := []string{"app", "app-old", "app0", "app2"}
	if !reflect.DeepEqual(workB2Names, wantB2) {
		t.Fatalf("/work in backup #2 = %v, want %v", workB2Names, wantB2)
	}

	// Lookup synthetic ancestor "/home/bill" and recorded "/home/bill/docs".
	resBill, err := lookupMountEntry(ctx, roDB, 1, "/home", "bill", snaps[0].Timestamp)
	if err != nil || !resBill.IsDir || !resBill.Dir.Synthetic {
		t.Fatalf("expected synthetic dir /home/bill, got %+v err=%v", resBill, err)
	}
	resDocs, err := lookupMountEntry(ctx, roDB, 1, "/home/bill", "docs", snaps[0].Timestamp)
	if err != nil || !resDocs.IsDir || resDocs.Dir.Synthetic || resDocs.Dir.Mode != 0750 {
		t.Fatalf("expected recorded dir /home/bill/docs mode 0750, got %+v err=%v", resDocs, err)
	}
}
