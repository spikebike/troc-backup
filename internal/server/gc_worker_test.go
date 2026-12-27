package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"p2p-backup/internal/rpc"
)

func TestGCWorkerRepacksLiveBlobsAt75PercentThresholdAndCleansUp(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	blobDir := filepath.Join(dir, "blobs")
	spoolDir := filepath.Join(dir, "spool")
	queueDir := filepath.Join(dir, "queue")

	// 2+1 RS, 4 KiB shard (2 KiB/piece). Defaults: WasteThreshold=0.25, GCIntervalMinutes=60.
	eng := NewEngine(EngineConfig{
		DB:                 db,
		BlobStoreDir:       blobDir,
		SpoolDir:           spoolDir,
		QueueDir:           queueDir,
		DataShards:         2,
		ParityShards:       1,
		ShardSize:          4096,
		KeepLocalCopy:      true,
		KeepDeletedMinutes: 1,
		MasterKey:          bytes.Repeat([]byte{0x33}, 32),
	})
	defer eng.Wait()

	if eng.WasteThreshold != 0.25 || eng.GCIntervalMinutes != 60 {
		t.Fatalf("expected default WasteThreshold=0.25 and GCIntervalMinutes=60, got %v / %d", eng.WasteThreshold, eng.GCIntervalMinutes)
	}

	clientPub := "client-gc-owner-pubkey"
	_, _ = db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", clientPub)
	_, _ = db.ExecContext(ctx, "INSERT INTO peers (id, public_key, ip_address, status, outbound_storage_size) VALUES (1, 'peer-1-pk', '/ip4/203.0.113.1/tcp/8080', 'trusted', 2048)")

	// Ingest 4 x 1024-byte blobs to fill Shard 1 (4096 bytes), plus 1 extra blob to trigger seal of Shard 1.
	blobs := make([][]byte, 5)
	hashes := make([]string, 5)
	for i := 0; i < 5; i++ {
		b := bytes.Repeat([]byte{byte(0x40 + i)}, 1024)
		h := hex.EncodeToString(eng.Hash(b))
		blobs[i] = b
		hashes[i] = h
		if err := eng.IngestItemsStreamed(ctx, clientPub, h, uint64(len(b)), bytes.NewReader(b)); err != nil {
			t.Fatalf("ingest blob %d: %v", i, err)
		}
	}
	eng.Wait()

	// Verify Shard 1 is sealed and simulate piece 0 uploaded to peer 1.
	var s1Status string
	if err := db.QueryRowContext(ctx, "SELECT status FROM shards WHERE id = 1").Scan(&s1Status); err != nil || s1Status != "sealed" {
		t.Fatalf("expected shard 1 to be sealed, got %q (err=%v)", s1Status, err)
	}
	_, _ = db.ExecContext(ctx, "INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (1, 0, 1, 'uploaded', 'deadbeef')")

	// Soft-delete blob 0 (1024 / 4096 = 25% wasted => 75% live) and backdate deleted_at past KeepDeletedMinutes.
	if err := eng.DeleteItems(ctx, clientPub, []string{hashes[0]}); err != nil {
		t.Fatalf("DeleteItems: %v", err)
	}
	_, _ = db.ExecContext(ctx, "UPDATE blobs SET deleted_at = datetime('now', '-10 minutes') WHERE hash = ?", hashes[0])
	_, _ = db.ExecContext(ctx, "UPDATE blob_owners SET deleted_at = datetime('now', '-10 minutes') WHERE blob_hash = ?", hashes[0])

	// Trigger GC sweep!
	eng.TriggerGC(ctx)
	eng.Wait()

	// 1. Old Shard 1 must be completely deleted from DB and local BlobStore/QueueDir.
	var s1Count int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM shards WHERE id = 1").Scan(&s1Count)
	if s1Count != 0 {
		t.Fatalf("expected old wasted shard 1 to be deleted after repack, still exists")
	}
	if _, err := os.Stat(filepath.Join(blobDir, "shard_1_piece_0")); !os.IsNotExist(err) {
		t.Fatalf("expected old BlobStore piece shard_1_piece_0 to be removed")
	}

	// 2. Peer 1's outbound_storage_size must be decremented back to 0.
	var peerOutBytes int64
	_ = db.QueryRowContext(ctx, "SELECT outbound_storage_size FROM peers WHERE id = 1").Scan(&peerOutBytes)
	if peerOutBytes != 0 {
		t.Fatalf("expected peer 1 outbound_storage_size=0 after shard deletion, got %d", peerOutBytes)
	}

	// 3. Expired blob 0 must be purged from blobs & blob_owners; live blobs 1..4 must be
	//    100% readable byte-for-byte from their new repacked shard(s) and still owned by clientPub!
	var b0Count int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM blobs WHERE hash = ?", hashes[0]).Scan(&b0Count)
	if b0Count != 0 {
		t.Fatalf("expected expired blob 0 to be deleted from blobs table")
	}

	var bogusOwner int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM clients WHERE public_key = 'system-gc'").Scan(&bogusOwner)
	if bogusOwner != 0 {
		t.Fatalf("GC must not insert bogus system-gc client/owner rows")
	}

	found, missing, err := eng.GetItemsForClient(ctx, clientPub, hashes[1:5])
	if err != nil || len(missing) != 0 || len(found) != 4 {
		t.Fatalf("GetItemsForClient after GC repack failed: found=%d missing=%v err=%v", len(found), missing, err)
	}
	byHash := make(map[string][]byte, len(found))
	for _, it := range found {
		byHash[it.Meta.Hash] = it.Data
	}
	for i := 1; i <= 4; i++ {
		if !bytes.Equal(byHash[hashes[i]], blobs[i]) {
			t.Fatalf("live blob %d content corrupted after GC repack!", i)
		}
	}
}

func TestEnsureShardLocalParallelNofNKFailoverAndPenalties(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	blobDir := filepath.Join(dir, "blobs")
	spoolDir := filepath.Join(dir, "spool")
	queueDir := filepath.Join(dir, "queue")

	// 3+2 RS across 5 peers (3 data pieces + 2 standby parity pieces), KeepLocalCopy=false.
	const (
		dataShards   = 3
		parityShards = 2
		pieceSize    = 2048
		shardSize    = dataShards * pieceSize
	)
	eng := NewEngine(EngineConfig{
		DB:                 db,
		BlobStoreDir:       blobDir,
		SpoolDir:           spoolDir,
		QueueDir:           queueDir,
		DataShards:         dataShards,
		ParityShards:       parityShards,
		ShardSize:          shardSize,
		KeepLocalCopy:      false,
		KeepDeletedMinutes: 1,
		MasterKey:          bytes.Repeat([]byte{0x77}, 32),
	})
	defer eng.Wait()

	// Seed 5 peers (peers 1..3 hold data pieces 0..2; peers 4..5 hold standby parity pieces 3..4).
	peerPubs := make([]string, 6)
	for i := 1; i <= 5; i++ {
		pk := fmt.Sprintf("peer-pub-%d", i)
		peerPubs[i] = pk
		_, _ = db.ExecContext(ctx,
			"INSERT INTO peers (id, public_key, ip_address, status, is_manual, source, trust_tier, rtt_ms) VALUES (?, ?, ?, 'trusted', 0, 'dht', 2, ?)",
			i, pk, fmt.Sprintf("/ip4/203.0.113.%d/tcp/8080", i), float64(10+i))
	}

	// Build 2 sealed shards (1 & 2), each with 6 x 1024-byte blobs (3 live + 3 expired = 50% waste).
	// Combining live blobs from shard 1 (3 KiB) + shard 2 (3 KiB) fills 1 brand-new 6 KiB shard!
	var liveHashes []string
	liveData := make(map[string][]byte)
	var expiredHashes []string

	for s := 0; s < 2; s++ {
		for bIdx := 0; bIdx < 6; bIdx++ {
			payload := make([]byte, 1024)
			for k := range payload {
				payload[k] = byte((s*97 + bIdx*31 + k) & 0xff)
			}
			h := hex.EncodeToString(eng.Hash(payload))
			if err := eng.IngestItemsStreamed(ctx, "insecure-local-client", h, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
				t.Fatalf("ingest s=%d b=%d: %v", s, bIdx, err)
			}
			if bIdx < 3 {
				liveHashes = append(liveHashes, h)
				liveData[h] = payload
			} else {
				expiredHashes = append(expiredHashes, h)
			}
		}
		if _, err := eng.SealActiveShard(ctx); err != nil {
			t.Fatalf("SealActiveShard %d: %v", s, err)
		}
		eng.Wait()
	}

	// Snapshot peer-encrypted wire pieces from QueueDir into an in-memory mock peer store,
	// register outbound_pieces on peers 1..5, then delete ALL local BlobStore & QueueDir files!
	// map[peerID]map[pieceHash][]byte
	peerPieces := make(map[int64]map[string][]byte)
	for i := int64(1); i <= 5; i++ {
		peerPieces[i] = make(map[string][]byte)
	}
	for shardID := int64(1); shardID <= 2; shardID++ {
		var parentHash string
		var seq uint64
		_ = db.QueryRowContext(ctx, "SELECT hash, sequence FROM shards WHERE id = ?", shardID).Scan(&parentHash, &seq)

		for p := 0; p < dataShards+parityShards; p++ {
			peerID := int64(p + 1)
			raw, err := os.ReadFile(filepath.Join(queueDir, fmt.Sprintf("shard_%d_piece_%d", shardID, p)))
			if err != nil {
				t.Fatalf("read queue shard %d piece %d: %v", shardID, p, err)
			}
			enc := append([]byte(nil), raw...)
			if err := XORPeerPieceBytes(enc, eng.MasterKey, peerPubs[peerID], parentHash, seq, p); err != nil {
				t.Fatalf("XORPeerPieceBytes: %v", err)
			}
			pieceHash := hex.EncodeToString(eng.Hash(enc))
			peerPieces[peerID][pieceHash] = enc
			_, _ = db.ExecContext(ctx,
				"INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (?, ?, ?, 'uploaded', ?)",
				shardID, p, peerID, pieceHash)
			// Seed 2 pending 32-byte Proof-of-Storage challenges per peer/piece for pre-GC verification.
			for c := 0; c < 2; c++ {
				off := 64 + c*64
				eng.InsertPieceChallenge(ctx, shardID, p, peerID, pieceHash, off, enc[off:off+32])
			}
		}
		// Wipe ALL local pieces (BlobStore + QueueDir) to simulate KeepLocalCopy=false!
		for p := 0; p < dataShards; p++ {
			_ = eng.BlobStore.Delete(ctx, fmt.Sprintf("shard_%d_piece_%d", shardID, p))
		}
		for p := 0; p < dataShards+parityShards; p++ {
			_ = os.Remove(filepath.Join(queueDir, fmt.Sprintf("shard_%d_piece_%d", shardID, p)))
		}
	}

	// --- SUBTEST A: Healthy 5 peers -> GC challenges ALL 5 peers, then pulls strictly 3 random pieces! ---
	var chalMu sync.Mutex
	challengedPeers := make(map[int64]int)
	eng.ChallengePieceFunc = func(ctx context.Context, peerID int64, pieceHash []byte, offset uint64) ([]byte, error) {
		chalMu.Lock()
		challengedPeers[peerID]++
		chalMu.Unlock()
		data, ok := peerPieces[peerID][hex.EncodeToString(pieceHash)]
		if !ok {
			return nil, errors.New("missing")
		}
		return append([]byte(nil), data[offset:offset+32]...), nil
	}

	var totalPulls atomic.Int64
	var pullMu sync.Mutex
	pulledPeers := make(map[int64]int)
	eng.PullPieceFunc = func(ctx context.Context, peerID int64, checksumHex string, out io.Writer) error {
		totalPulls.Add(1)
		pullMu.Lock()
		pulledPeers[peerID]++
		pullMu.Unlock()
		data, ok := peerPieces[peerID][checksumHex]
		if !ok {
			return errors.New("piece not found")
		}
		_, err := out.Write(data)
		return err
	}

	// Run 8 randomized trials on shard 1 to verify:
	// 1. Pre-GC challenges ALL 5 peers on the first trial (all 5 shard members proved possession).
	// 2. Each healthy trial pulls strictly N=3 pieces (0 wasted bandwidth).
	// 3. Random selection chooses across ALL 5 peers (including parity peers 4 & 5, not just 1..3!).
	for trial := 0; trial < 8; trial++ {
		before := totalPulls.Load()
		if trial == 0 {
			if err := eng.EnsureShardLocalForGC(ctx, 1); err != nil {
				t.Fatalf("healthy EnsureShardLocalForGC(1): %v", err)
			}
			for pid := int64(1); pid <= 5; pid++ {
				if challengedPeers[pid] != 1 {
					t.Fatalf("expected pre-GC challenge on ALL 5 shard members; peer %d got %d challenges", pid, challengedPeers[pid])
				}
			}
		} else {
			if err := eng.EnsureShardLocal(ctx, 1); err != nil {
				t.Fatalf("healthy EnsureShardLocal(1) trial %d: %v", trial, err)
			}
		}
		if got := totalPulls.Load() - before; got != dataShards {
			t.Fatalf("trial %d: expected strictly %d pulls on healthy swarm, got %d", trial, dataShards, got)
		}
		for p := 0; p < dataShards; p++ {
			_ = eng.BlobStore.Delete(ctx, fmt.Sprintf("shard_1_piece_%d", p))
		}
	}
	if pulledPeers[4]+pulledPeers[5] == 0 {
		t.Fatalf("expected randomized N-of-N+K selection to sample parity peers 4 & 5 over 8 trials, got counts=%v", pulledPeers)
	}

	// --- SUBTEST B: Peer 1 offline (unavailable) + Peer 2 returns corrupt bytes (fail/demote) ---
	// Pre-GC challenge catches & penalizes Peers 1 & 2 across BOTH shards, demotes them to standby,
	// and pulls the 3 healthy peers (3, 4, 5) cleanly!
	eng.ChallengePieceFunc = func(ctx context.Context, peerID int64, pieceHash []byte, offset uint64) ([]byte, error) {
		if peerID == 1 {
			return nil, errors.New("connection refused (peer offline)")
		}
		data, ok := peerPieces[peerID][hex.EncodeToString(pieceHash)]
		if !ok {
			return nil, errors.New("missing")
		}
		resp := append([]byte(nil), data[offset:offset+32]...)
		if peerID == 2 {
			resp[0] ^= 0xff // Corrupt challenge response!
		}
		return resp, nil
	}
	eng.PullPieceFunc = func(ctx context.Context, peerID int64, checksumHex string, out io.Writer) error {
		if peerID == 1 {
			return errors.New("connection refused (peer offline)")
		}
		data, ok := peerPieces[peerID][checksumHex]
		if !ok {
			return errors.New("piece not found")
		}
		cp := append([]byte(nil), data...)
		if peerID == 2 {
			cp[42] ^= 0x01
		}
		_, err := out.Write(cp)
		return err
	}

	// Mark expired blobs deleted & aged past KeepDeletedMinutes.
	if err := eng.DeleteItems(ctx, "insecure-local-client", expiredHashes); err != nil {
		t.Fatalf("DeleteItems expired: %v", err)
	}
	for _, h := range expiredHashes {
		_, _ = db.ExecContext(ctx, "UPDATE blobs SET deleted_at = datetime('now', '-10 minutes') WHERE hash = ?", h)
	}

	// Run full 2-stage GC pipeline!
	eng.TriggerGC(ctx)
	eng.Wait()

	// 1. Peer 1 must have 'unavailable' penalties recorded; Peer 2 must have 'fail' penalties AND trust_tier demoted to 0!
	var p1Unavail, p2Fail, p2Tier int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM challenge_results WHERE peer_id = 1 AND status = 'unavailable'").Scan(&p1Unavail)
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM challenge_results WHERE peer_id = 2 AND status = 'fail'").Scan(&p2Fail)
	_ = db.QueryRowContext(ctx, "SELECT trust_tier FROM peers WHERE id = 2").Scan(&p2Tier)
	if p1Unavail < 2 {
		t.Fatalf("expected peer 1 to be penalized with >=2 'unavailable' results, got %d", p1Unavail)
	}
	if p2Fail < 2 {
		t.Fatalf("expected corrupt peer 2 to be penalized with >=2 'fail' results, got %d", p2Fail)
	}
	if p2Tier != 0 {
		t.Fatalf("expected corrupt DHT peer 2 to be demoted from tier 2 to tier 0, got %d", p2Tier)
	}

	// 2. Both old stale shards (1 & 2) must be deleted, and a brand-new shard holds all 6 live blobs!
	var oldShards int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM shards WHERE id IN (1, 2)").Scan(&oldShards)
	if oldShards != 0 {
		t.Fatalf("expected old stale shards 1 & 2 to be deleted, found %d", oldShards)
	}

	found, missing, err := eng.GetItems(ctx, liveHashes)
	if err != nil || len(missing) != 0 || len(found) != len(liveHashes) {
		t.Fatalf("GetItems after KeepLocalCopy=false GC repack failed: found=%d missing=%v err=%v", len(found), missing, err)
	}
	gotMap := make(map[string][]byte, len(found))
	for _, it := range found {
		gotMap[it.Meta.Hash] = it.Data
	}
	for _, h := range liveHashes {
		if !bytes.Equal(gotMap[h], liveData[h]) {
			t.Fatalf("live blob %s corrupted after peer-reconstructed GC repack!", h)
		}
	}
}

func TestPurgeClientBlobsPreservesSharedDedupAndAllowsUndelete(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	const (
		adminPub   = "admin-pubkey-hex"
		clientAPub = "client-a-pubkey-hex"
		clientBPub = "client-b-pubkey-hex"
	)

	eng := NewEngine(EngineConfig{
		DB:                  db,
		BlobStoreDir:        filepath.Join(dir, "blobs"),
		SpoolDir:            filepath.Join(dir, "spool"),
		QueueDir:            filepath.Join(dir, "queue"),
		DataShards:          2,
		ParityShards:        1,
		ShardSize:           4096,
		KeepLocalCopy:       true,
		KeepDeletedMinutes:  60,
		KeepMetadataMinutes: 60,
		AdminPublicKey:      adminPub,
		MasterKey:           bytes.Repeat([]byte{0x44}, 32),
	})
	defer eng.Wait()

	_, _ = db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", adminPub)
	resA, _ := db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", clientAPub)
	clientAID, _ := resA.LastInsertId()
	_, _ = db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", clientBPub)

	// Client A uploads:
	// - sharedBlob (deduplicated with Client B)
	// - uniqueBlob (owned only by Client A)
	// - specialBlob (special=1 recovery bundle owned only by Client A)
	sharedData := bytes.Repeat([]byte{0xA1}, 1024)
	uniqueData := bytes.Repeat([]byte{0xB2}, 1024)
	specialData := bytes.Repeat([]byte{0xC3}, 512)
	sharedHash := hex.EncodeToString(eng.Hash(sharedData))
	uniqueHash := hex.EncodeToString(eng.Hash(uniqueData))
	specialHash := hex.EncodeToString(eng.Hash(specialData))

	// Offer special item for Client A so blobs.special=1 is recorded.
	if _, err := eng.OfferItems(ctx, clientAPub, []rpc.Metadata{
		{Hash: sharedHash, Size: int64(len(sharedData)), IsSpecial: false},
		{Hash: uniqueHash, Size: int64(len(uniqueData)), IsSpecial: false},
		{Hash: specialHash, Size: int64(len(specialData)), IsSpecial: true},
	}); err != nil {
		t.Fatalf("OfferItems A: %v", err)
	}
	for _, pair := range []struct {
		h string
		d []byte
	}{
		{sharedHash, sharedData},
		{uniqueHash, uniqueData},
		{specialHash, specialData},
	} {
		if err := eng.IngestItemsStreamed(ctx, clientAPub, pair.h, uint64(len(pair.d)), bytes.NewReader(pair.d)); err != nil {
			t.Fatalf("IngestItemsStreamed A (%s): %v", pair.h, err)
		}
	}
	_, _ = db.ExecContext(ctx, "UPDATE blobs SET special = 1 WHERE hash = ?", specialHash)

	// Client B also offers sharedHash (dedup hit -> ref_count becomes 2).
	if _, err := eng.OfferItems(ctx, clientBPub, []rpc.Metadata{
		{Hash: sharedHash, Size: int64(len(sharedData)), IsSpecial: false},
	}); err != nil {
		t.Fatalf("OfferItems B: %v", err)
	}

	// Non-admin must be rejected (fail-closed).
	if _, err := eng.PurgeClientBlobs(ctx, clientBPub, uint64(clientAID)); err == nil {
		t.Fatalf("expected non-admin PurgeClientBlobs to fail")
	}

	// Admin purges Client A.
	purged, err := eng.PurgeClientBlobs(ctx, adminPub, uint64(clientAID))
	if err != nil {
		t.Fatalf("PurgeClientBlobs: %v", err)
	}
	if purged != 3 {
		t.Fatalf("expected 3 purged blobs for Client A, got %d", purged)
	}

	// Verify Client A is blocked and current_storage_size is 0.
	var statusA string
	var curSizeA uint64
	if err := db.QueryRowContext(ctx, "SELECT status, current_storage_size FROM clients WHERE id = ?", clientAID).Scan(&statusA, &curSizeA); err != nil {
		t.Fatalf("query client A: %v", err)
	}
	if statusA != "blocked" || curSizeA != 0 {
		t.Fatalf("expected client A status='blocked' and current_storage_size=0, got status=%q size=%d", statusA, curSizeA)
	}

	// Shared blob must remain live (ref_count=1, deleted_at IS NULL) for Client B.
	var sharedRef int
	var sharedDel *string
	if err := db.QueryRowContext(ctx, "SELECT ref_count, deleted_at FROM blobs WHERE hash = ?", sharedHash).Scan(&sharedRef, &sharedDel); err != nil {
		t.Fatalf("query shared blob: %v", err)
	}
	if sharedRef != 1 || sharedDel != nil {
		t.Fatalf("expected shared blob ref_count=1 and deleted_at=NULL, got ref=%d del=%v", sharedRef, sharedDel)
	}

	// Unique and special blobs must be soft-deleted (ref_count=0, deleted_at != NULL).
	for _, h := range []string{uniqueHash, specialHash} {
		var rc int
		var del *string
		if err := db.QueryRowContext(ctx, "SELECT ref_count, deleted_at FROM blobs WHERE hash = ?", h).Scan(&rc, &del); err != nil {
			t.Fatalf("query blob %s: %v", h, err)
		}
		if rc != 0 || del == nil {
			t.Fatalf("expected blob %s soft-deleted (ref_count=0, deleted_at!=NULL), got ref=%d del=%v", h, rc, del)
		}
	}

	// Admin can recover Client A's blobs via UndeleteClientBlobs before GC expiration.
	restored, err := eng.UndeleteClientBlobs(ctx, adminPub, uint64(clientAID), 0)
	if err != nil {
		t.Fatalf("UndeleteClientBlobs: %v", err)
	}
	if restored != 3 {
		t.Fatalf("expected 3 restored blobs for Client A, got %d", restored)
	}

	// Shared blob ref_count returns to 2, unique/special return to 1, and current_storage_size is recalculated.
	_ = db.QueryRowContext(ctx, "SELECT ref_count FROM blobs WHERE hash = ?", sharedHash).Scan(&sharedRef)
	if sharedRef != 2 {
		t.Fatalf("expected shared blob ref_count=2 after undelete, got %d", sharedRef)
	}
	var uniqueRef, specialRef int
	_ = db.QueryRowContext(ctx, "SELECT ref_count FROM blobs WHERE hash = ?", uniqueHash).Scan(&uniqueRef)
	_ = db.QueryRowContext(ctx, "SELECT ref_count FROM blobs WHERE hash = ?", specialHash).Scan(&specialRef)
	if uniqueRef != 1 || specialRef != 1 {
		t.Fatalf("expected unique & special ref_count=1 after undelete, got unique=%d special=%d", uniqueRef, specialRef)
	}
	_ = db.QueryRowContext(ctx, "SELECT current_storage_size FROM clients WHERE id = ?", clientAID).Scan(&curSizeA)
	wantSize := uint64(len(sharedData) + len(uniqueData) + len(specialData))
	if curSizeA != wantSize {
		t.Fatalf("expected recalculated current_storage_size=%d after undelete, got %d", wantSize, curSizeA)
	}
}

func TestAutoPurgeInactiveClientsOnGCSweep(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	const (
		adminPub  = "admin-auto-purge-pk"
		stalePub  = "stale-client-pk"
		activePub = "active-client-pk"
	)

	// Start with PurgeClientDays = 0 (disabled by default).
	eng := NewEngine(EngineConfig{
		DB:                  db,
		BlobStoreDir:        filepath.Join(dir, "blobs"),
		SpoolDir:            filepath.Join(dir, "spool"),
		QueueDir:            filepath.Join(dir, "queue"),
		DataShards:          2,
		ParityShards:        1,
		ShardSize:           4096,
		KeepLocalCopy:       true,
		KeepDeletedMinutes:  1,
		KeepMetadataMinutes: 1,
		PurgeClientDays:     0,
		AdminPublicKey:      adminPub,
		MasterKey:           bytes.Repeat([]byte{0x55}, 32),
	})
	defer eng.Wait()

	_, _ = db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", adminPub)
	_, _ = db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", stalePub)
	_, _ = db.ExecContext(ctx, "INSERT INTO clients (public_key, status, max_storage_size) VALUES (?, 'trusted', 0)", activePub)

	// Ingest a sealed shard owned entirely by stalePub, plus blobs owned by activePub and adminPub.
	staleBlob := bytes.Repeat([]byte{0x11}, 2048)
	staleHash := hex.EncodeToString(eng.Hash(staleBlob))
	if err := eng.IngestItemsStreamed(ctx, stalePub, staleHash, uint64(len(staleBlob)), bytes.NewReader(staleBlob)); err != nil {
		t.Fatalf("ingest stale: %v", err)
	}
	staleShardID, err := eng.SealActiveShard(ctx)
	if err != nil || staleShardID == 0 {
		t.Fatalf("SealActiveShard stale: id=%d err=%v", staleShardID, err)
	}
	eng.Wait()

	activeBlob := bytes.Repeat([]byte{0x22}, 1024)
	activeHash := hex.EncodeToString(eng.Hash(activeBlob))
	if err := eng.IngestItemsStreamed(ctx, activePub, activeHash, uint64(len(activeBlob)), bytes.NewReader(activeBlob)); err != nil {
		t.Fatalf("ingest active: %v", err)
	}

	adminBlob := bytes.Repeat([]byte{0x33}, 1024)
	adminHash := hex.EncodeToString(eng.Hash(adminBlob))
	if err := eng.IngestItemsStreamed(ctx, adminPub, adminHash, uint64(len(adminBlob)), bytes.NewReader(adminBlob)); err != nil {
		t.Fatalf("ingest admin: %v", err)
	}

	// Age both stalePub and adminPub to 45 days ago, and activePub to 5 days ago.
	_, _ = db.ExecContext(ctx, "UPDATE clients SET last_seen = datetime('now', '-45 days') WHERE public_key IN (?, ?)", stalePub, adminPub)
	_, _ = db.ExecContext(ctx, "UPDATE clients SET last_seen = datetime('now', '-5 days') WHERE public_key = ?", activePub)

	// 1. With PurgeClientDays == 0 (disabled), TriggerGC must NOT touch stalePub.
	eng.TriggerGC(ctx)
	eng.Wait()

	var staleStatus string
	_ = db.QueryRowContext(ctx, "SELECT status FROM clients WHERE public_key = ?", stalePub).Scan(&staleStatus)
	if staleStatus != "trusted" {
		t.Fatalf("expected stale client to remain 'trusted' when PurgeClientDays=0, got %q", staleStatus)
	}

	// 2. Verify AuthorizeClient refreshes last_seen (so an active client stays fresh).
	_, _ = db.ExecContext(ctx, "UPDATE clients SET last_seen = datetime('now', '-45 days') WHERE public_key = ?", activePub)
	if _, _, _, err := eng.AuthorizeClient(ctx, activePub); err != nil {
		t.Fatalf("AuthorizeClient activePub: %v", err)
	}
	var activeIsFresh int
	_ = db.QueryRowContext(ctx, "SELECT CASE WHEN last_seen >= datetime('now', '-1 minute') THEN 1 ELSE 0 END FROM clients WHERE public_key = ?", activePub).Scan(&activeIsFresh)
	if activeIsFresh != 1 {
		t.Fatalf("expected AuthorizeClient to refresh last_seen for activePub")
	}

	// 3. Enable PurgeClientDays = 30 and trigger GC:
	//    - stalePub (45d inactive) must be blocked & its blob soft-deleted.
	//    - activePub (fresh) and adminPub (exempt admin key) must remain untouched.
	eng.PurgeClientDays = 30
	eng.TriggerGC(ctx)
	eng.Wait()

	var activeStatus, adminStatus string
	_ = db.QueryRowContext(ctx, "SELECT status FROM clients WHERE public_key = ?", stalePub).Scan(&staleStatus)
	_ = db.QueryRowContext(ctx, "SELECT status FROM clients WHERE public_key = ?", activePub).Scan(&activeStatus)
	_ = db.QueryRowContext(ctx, "SELECT status FROM clients WHERE public_key = ?", adminPub).Scan(&adminStatus)
	if staleStatus != "blocked" {
		t.Fatalf("expected stale client to be auto-purged ('blocked'), got %q", staleStatus)
	}
	if activeStatus != "trusted" || adminStatus != "trusted" {
		t.Fatalf("expected active & admin clients to stay 'trusted', got active=%q admin=%q", activeStatus, adminStatus)
	}

	var staleRef, activeRef, adminRef int
	_ = db.QueryRowContext(ctx, "SELECT ref_count FROM blobs WHERE hash = ?", staleHash).Scan(&staleRef)
	_ = db.QueryRowContext(ctx, "SELECT ref_count FROM blobs WHERE hash = ?", activeHash).Scan(&activeRef)
	_ = db.QueryRowContext(ctx, "SELECT ref_count FROM blobs WHERE hash = ?", adminHash).Scan(&adminRef)
	if staleRef != 0 || activeRef != 1 || adminRef != 1 {
		t.Fatalf("unexpected ref_counts after auto-purge: stale=%d active=%d admin=%d", staleRef, activeRef, adminRef)
	}

	// 4. Once KeepDeletedMinutes elapses, the next GC sweep deletes stalePub's sealed shard completely.
	_, _ = db.ExecContext(ctx, "UPDATE blobs SET deleted_at = datetime('now', '-10 minutes') WHERE hash = ?", staleHash)
	_, _ = db.ExecContext(ctx, "UPDATE blob_owners SET deleted_at = datetime('now', '-10 minutes') WHERE blob_hash = ?", staleHash)

	eng.TriggerGC(ctx)
	eng.Wait()

	var staleShardCount int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM shards WHERE id = ?", staleShardID).Scan(&staleShardCount)
	if staleShardCount != 0 {
		t.Fatalf("expected purged client's sealed shard %d to be deleted after grace window, still exists", staleShardID)
	}
}

// Keep unused rpc import satisfied if needed in future test extensions.
var _ rpc.Metadata
