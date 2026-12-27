package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"p2p-backup/internal/crypto"
	"p2p-backup/internal/rpc"
)

func newAccountingTestEngine(t *testing.T) (*Engine, string) {
	t.Helper()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	eng := NewEngine(EngineConfig{
		DB:                   db,
		BlobStoreDir:         filepath.Join(dir, "blobs"),
		SpoolDir:             filepath.Join(dir, "spool"),
		QueueDir:             filepath.Join(dir, "queue"),
		DataShards:           2,
		ParityShards:         1,
		ShardSize:            1024 * 1024,
		StandaloneMode:       true,
		MaxConcurrentStreams: 8,
	})
	t.Cleanup(eng.Wait)
	return eng, dir
}

func TestBugCClientStorageAccountingTracksDedupPruneAndUndelete(t *testing.T) {
	ctx := context.Background()
	eng, _ := newAccountingTestEngine(t)
	db := eng.DB

	clientA := strings.Repeat("a", 64)
	clientB := strings.Repeat("b", 64)
	for _, pk := range []string{clientA, clientB} {
		if _, err := db.Exec(`INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)`, pk); err != nil {
			t.Fatalf("seed client: %v", err)
		}
	}
	usage := func(pk string) int64 {
		var n int64
		_ = db.QueryRow(`SELECT current_storage_size FROM clients WHERE public_key = ?`, pk).Scan(&n)
		return n
	}
	mk := func(payload string) rpc.ItemData {
		d := []byte(payload)
		return rpc.ItemData{Meta: rpc.Metadata{Hash: hex.EncodeToString(crypto.Hash(d)), Size: int64(len(d))}, Data: d}
	}
	shared := mk(strings.Repeat("S", 1000))
	privA := mk(strings.Repeat("A", 300))

	for _, it := range []rpc.ItemData{shared, privA} {
		if _, err := eng.OfferClientItems(ctx, clientA, []rpc.Metadata{it.Meta}); err != nil {
			t.Fatalf("offer A: %v", err)
		}
		if err := eng.IngestItems(ctx, clientA, []rpc.ItemData{it}, false); err != nil {
			t.Fatalf("ingest A: %v", err)
		}
	}
	if got := usage(clientA); got != 1300 {
		t.Fatalf("client A usage after upload = %d, want 1300", got)
	}

	// Re-offer / re-ingest by the same client must not double-charge.
	if _, err := eng.OfferClientItems(ctx, clientA, []rpc.Metadata{shared.Meta, privA.Meta}); err != nil {
		t.Fatalf("re-offer A: %v", err)
	}
	if err := eng.IngestItems(ctx, clientA, []rpc.ItemData{shared}, false); err != nil {
		t.Fatalf("re-ingest A: %v", err)
	}
	if got := usage(clientA); got != 1300 {
		t.Fatalf("client A usage after re-offer = %d, want 1300 (no double charge)", got)
	}

	// Client B deduplicates the shared blob and must be charged for it.
	plan, err := eng.OfferClientItems(ctx, clientB, []rpc.Metadata{shared.Meta})
	if err != nil {
		t.Fatalf("offer B: %v", err)
	}
	if len(plan.NeededIndices) != 0 {
		t.Fatalf("expected shared blob to dedup for B")
	}
	if got := usage(clientB); got != 1000 {
		t.Fatalf("client B usage after dedup = %d, want 1000", got)
	}

	// Quota must be enforced on dedup hits: B (currently at 1000 bytes) with a 1400-byte quota
	// can re-offer shared (0 net-new) and claim privA (+300 = 1300 <= 1400), then fails on extra (+500 = 1800 > 1400).
	_, _ = db.Exec(`UPDATE clients SET max_storage_size = 1400 WHERE public_key = ?`, clientB)
	if _, err := eng.OfferClientItems(ctx, clientB, []rpc.Metadata{shared.Meta}); err != nil {
		t.Fatalf("re-offer of already-owned blob must not count against quota: %v", err)
	}
	if _, err := eng.OfferClientItems(ctx, clientB, []rpc.Metadata{privA.Meta}); err != nil {
		t.Fatalf("B claiming 300 more bytes within 1400 quota failed: %v", err)
	}
	extra := mk(strings.Repeat("X", 500))
	if _, err := eng.OfferClientItems(ctx, clientB, []rpc.Metadata{extra.Meta}); err == nil {
		t.Fatalf("expected B offer exceeding 1400-byte quota to fail")
	}
	_, _ = db.Exec(`UPDATE clients SET max_storage_size = 0 WHERE public_key = ?`, clientB)

	// Prune decreases usage.
	if err := eng.DeleteItems(ctx, clientA, []string{shared.Meta.Hash, privA.Meta.Hash}); err != nil {
		t.Fatalf("DeleteItems A: %v", err)
	}
	if got := usage(clientA); got != 0 {
		t.Fatalf("client A usage after prune = %d, want 0", got)
	}
	if got := usage(clientB); got != 1300 {
		t.Fatalf("client B usage must be unaffected by A's prune, got %d want 1300", got)
	}

	// Re-acquiring a soft-deleted blob via dedup re-credits usage.
	if _, err := eng.OfferClientItems(ctx, clientA, []rpc.Metadata{privA.Meta}); err != nil {
		t.Fatalf("re-offer privA: %v", err)
	}
	if got := usage(clientA); got != 300 {
		t.Fatalf("client A usage after resurrecting privA = %d, want 300", got)
	}
}

func TestBugCPeerHostedShardRefCountAccounting(t *testing.T) {
	ctx := context.Background()
	eng, _ := newAccountingTestEngine(t)
	db := eng.DB

	peerPK := strings.Repeat("d4", 48)
	if _, err := db.Exec(`INSERT INTO peers (public_key, ip_address, status, source, is_manual) VALUES (?, '/ip4/198.51.100.40/tcp/8080', 'trusted', 'manual', 1)`, peerPK); err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	state := func() (size int64, shards int) {
		_ = db.QueryRow(`SELECT current_storage_size, current_shards FROM peers WHERE public_key = ?`, peerPK).Scan(&size, &shards)
		return
	}

	data := bytes.Repeat([]byte{0x5a}, 777)
	hashBytes := crypto.Hash(data)
	h := hex.EncodeToString(hashBytes)
	meta := rpc.Metadata{Hash: h, Size: int64(len(data)), Type: 1}

	if err := eng.UploadPeerItems(ctx, peerPK, []rpc.ItemData{{Meta: meta, Data: data}}); err != nil {
		t.Fatalf("UploadPeerItems: %v", err)
	}
	// Second reference via dedup offer (ref_count -> 2) must NOT double-charge.
	plan, err := eng.OfferPeerItems(ctx, peerPK, []rpc.Metadata{meta})
	if err != nil || len(plan.NeededIndices) != 0 {
		t.Fatalf("dedup OfferPeerItems: plan=%v err=%v", plan.NeededIndices, err)
	}
	if sz, n := state(); sz != 777 || n != 1 {
		t.Fatalf("after 2 references: size=%d shards=%d, want 777/1", sz, n)
	}

	// First release: ref_count 2 -> 1, accounting unchanged.
	if err := eng.ReleasePiece(ctx, hashBytes, peerPK); err != nil {
		t.Fatalf("ReleasePiece 1: %v", err)
	}
	if sz, n := state(); sz != 777 || n != 1 {
		t.Fatalf("after first release: size=%d shards=%d, want 777/1", sz, n)
	}
	// Final release: row deleted, accounting drops to 0.
	if err := eng.ReleasePiece(ctx, hashBytes, peerPK); err != nil {
		t.Fatalf("ReleasePiece 2: %v", err)
	}
	if sz, n := state(); sz != 0 || n != 0 {
		t.Fatalf("after final release: size=%d shards=%d, want 0/0", sz, n)
	}
}

func TestBugCConcurrentSameHashSpoolPushesDoNotCollide(t *testing.T) {
	eng, _ := newAccountingTestEngine(t)
	db := eng.DB

	peerPK := strings.Repeat("e5", 48)
	if _, err := db.Exec(`INSERT INTO peers (public_key, ip_address, status, source, is_manual) VALUES (?, '/ip4/198.51.100.50/tcp/8080', 'trusted', 'manual', 1)`, peerPK); err != nil {
		t.Fatalf("insert peer: %v", err)
	}
	var peerID int64
	_ = db.QueryRow(`SELECT id FROM peers WHERE public_key = ?`, peerPK).Scan(&peerID)

	data := bytes.Repeat([]byte{0x77}, 256*1024)
	h := hex.EncodeToString(crypto.Hash(data))

	const workers = 8
	var wg sync.WaitGroup
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Each concurrent push needs its own pending metadata entry.
			eng.pendingInboundStreams.Store(h, PendingStreamMeta{PeerID: peerID, Size: uint64(len(data))})
			errs[i] = eng.handleIncomingPush(bytes.NewReader(data), peerPK, h, uint64(len(data)), rpc.FlagTypePeerShard)
		}(i)
	}
	wg.Wait()

	succeeded := 0
	for _, err := range errs {
		if err == nil {
			succeeded++
		} else if strings.Contains(err.Error(), "checksum mismatch") || strings.Contains(err.Error(), "incomplete transfer") {
			t.Fatalf("concurrent same-hash push corrupted spool file: %v", err)
		}
	}
	if succeeded == 0 {
		t.Fatalf("expected at least one concurrent push to succeed, errs=%v", errs)
	}

	rc, err := eng.BlobStore.Get(context.Background(), "peer_"+h)
	if err != nil {
		t.Fatalf("stored piece missing: %v", err)
	}
	defer rc.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(rc)
	if !bytes.Equal(buf.Bytes(), data) {
		t.Fatalf("stored piece content corrupted by concurrent pushes")
	}

	var sz int64
	var n int
	_ = db.QueryRow(`SELECT current_storage_size, current_shards FROM peers WHERE id = ?`, peerID).Scan(&sz, &n)
	if sz != int64(len(data)) || n != 1 {
		t.Fatalf("peer accounting after %d concurrent pushes: size=%d shards=%d, want %d/1", succeeded, sz, n, len(data))
	}

	entries, _ := os.ReadDir(eng.SpoolDir)
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "tmp_") {
			t.Fatalf("leftover spool temp file %s", ent.Name())
		}
	}
}
