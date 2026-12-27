package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	capnp "capnproto.org/go/capnp/v3"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/rpc"
)

func TestBugDCheckShardCompletionRequiresDistinctHealthyPieces(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	const pieceSize = 1024
	eng := NewEngine(EngineConfig{
		DB:            db,
		BlobStoreDir:  filepath.Join(dir, "blobs"),
		SpoolDir:      filepath.Join(dir, "spool"),
		QueueDir:      filepath.Join(dir, "queue"),
		DataShards:    2,
		ParityShards:  1, // N+K = 3 distinct pieces (0, 1, 2) required
		ShardSize:     2 * pieceSize,
		KeepLocalCopy: false,
	})
	defer eng.Wait()

	for i := 0; i < 2; i++ {
		key := fmt.Sprintf("shard_1_piece_%d", i)
		if err := eng.BlobStore.Put(ctx, key, bytes.NewReader(bytes.Repeat([]byte{byte(0x10 + i)}, pieceSize)), pieceSize); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
	}

	now := time.Now().UTC()
	_, err = db.ExecContext(ctx, `
		INSERT INTO shards (id, status, size, mirrored, total_pieces) VALUES (1, 'sealed', ?, 0, 3);
		INSERT INTO peers (id, public_key, ip_address, status) VALUES
			(1, 'pk-departing', '/ip4/203.0.113.1/tcp/8080', 'trusted'),
			(2, 'pk-healthy-2', '/ip4/203.0.113.2/tcp/8080', 'trusted'),
			(3, 'pk-healthy-3', '/ip4/203.0.113.3/tcp/8080', 'trusted'),
			(4, 'pk-healthy-4', '/ip4/203.0.113.4/tcp/8080', 'trusted');
		INSERT INTO peer_contracts (peer_id, quota_bytes, duration_seconds, started_at, expires_at, status) VALUES
			(1, 65536, 86400, ?, ?, 'non_renewing'),
			(2, 65536, 86400, ?, ?, 'active'),
			(3, 65536, 86400, ?, ?, 'active'),
			(4, 65536, 86400, ?, ?, 'active');
		-- Duplicate piece 0 during migration (Peer 1 + Peer 2) + piece 1 on Peer 3:
		-- COUNT(*) is 3, while distinct healthy pieces are only {0, 1} (piece 2 missing!).
		INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES
			(1, 0, 1, 'uploaded', 'h0a'),
			(1, 0, 2, 'uploaded', 'h0b'),
			(1, 1, 3, 'uploaded', 'h1');
	`, 2*pieceSize,
		formatSQLiteTime(now), formatSQLiteTime(now.Add(time.Hour)),
		formatSQLiteTime(now), formatSQLiteTime(now.Add(time.Hour)),
		formatSQLiteTime(now), formatSQLiteTime(now.Add(time.Hour)),
		formatSQLiteTime(now), formatSQLiteTime(now.Add(time.Hour)),
	)
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	eng.checkShardCompletion(ctx, 1)
	for i := 0; i < 2; i++ {
		if _, statErr := eng.BlobStore.Stat(ctx, fmt.Sprintf("shard_1_piece_%d", i)); statErr != nil {
			t.Fatalf("local piece %d prematurely deleted while piece 2 was still missing: %v", i, statErr)
		}
	}

	// Piece 2 present ONLY on non_renewing Peer 1 must still not allow local deletion.
	_, _ = db.ExecContext(ctx, `INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (1, 2, 1, 'uploaded', 'h2-departing')`)
	eng.checkShardCompletion(ctx, 1)
	if _, statErr := eng.BlobStore.Stat(ctx, "shard_1_piece_0"); statErr != nil {
		t.Fatalf("local piece 0 prematurely deleted when piece 2 only existed on non_renewing peer")
	}

	// Once piece 2 is uploaded to healthy Peer 4, all 3 distinct pieces {0,1,2} are on healthy peers -> local pieces deleted!
	_, _ = db.ExecContext(ctx, `INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (1, 2, 4, 'uploaded', 'h2-healthy')`)
	eng.checkShardCompletion(ctx, 1)
	for i := 0; i < 2; i++ {
		if _, statErr := eng.BlobStore.Stat(ctx, fmt.Sprintf("shard_1_piece_%d", i)); statErr == nil {
			t.Fatalf("expected local piece %d to be deleted once all 3 distinct pieces are on healthy peers", i)
		}
	}
}

func TestBugDChallengePoolReplenishesDataAndParityFromBlobStoreAndRetainsWhenPurged(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	const pieceSize = 1024
	masterKey := bytes.Repeat([]byte{0x42}, 32)
	queueDir := filepath.Join(dir, "queue")
	_ = os.MkdirAll(queueDir, 0755)

	eng := NewEngine(EngineConfig{
		DB:                 db,
		BlobStoreDir:       filepath.Join(dir, "blobs"),
		SpoolDir:           filepath.Join(dir, "spool"),
		QueueDir:           queueDir,
		DataShards:         2,
		ParityShards:       1, // Pieces 0, 1 = data; piece 2 = RS parity!
		ShardSize:          2 * pieceSize,
		KeepLocalCopy:      true,
		ChallengesPerPiece: 2,
		ChallengeCooldown:  0,
		MasterKey:          masterKey,
	})
	defer eng.Wait()

	// Create 3 peer engines and wire both RPC AND unified data stream via UploadPeerItems-equivalent
	// by encoding a real shard, encrypting each piece per peer, and hosting them on real peer engines!
	peerEngines := make([]*Engine, 3)
	peerPKs := []string{
		strings.Repeat("11", 48),
		strings.Repeat("22", 48),
		strings.Repeat("33", 48),
	}
	myPK := strings.Repeat("99", 48)
	for i := 0; i < 3; i++ {
		pDB, pErr := InitDB(filepath.Join(dir, fmt.Sprintf("peer_%d.db", i)))
		if pErr != nil {
			t.Fatalf("InitDB peer %d: %v", i, pErr)
		}
		defer pDB.Close()
		pEng := NewEngine(EngineConfig{
			DB:           pDB,
			BlobStoreDir: filepath.Join(dir, fmt.Sprintf("pblobs_%d", i)),
			SpoolDir:     filepath.Join(dir, fmt.Sprintf("pspool_%d", i)),
			QueueDir:     filepath.Join(dir, fmt.Sprintf("pqueue_%d", i)),
			DataShards:   2,
			ParityShards: 1,
			ShardSize:    2 * pieceSize,
		})
		defer pEng.Wait()
		_, _ = pDB.ExecContext(ctx, `INSERT INTO peers (public_key, ip_address, status, source, is_manual) VALUES (?, '/ip4/198.51.100.99/tcp/8080', 'trusted', 'manual', 1)`, myPK)
		peerEngines[i] = pEng

		peerID := int64(i + 1)
		_, _ = db.ExecContext(ctx, `INSERT INTO peers (id, public_key, ip_address, status, source, is_manual) VALUES (?, ?, ?, 'trusted', 'manual', 1)`,
			peerID, peerPKs[i], fmt.Sprintf("/ip4/203.0.113.%d/tcp/8080", peerID))
		eng.RegisterActivePeer(peerID, rpc.PeerNode(capnp.NewClient(NewRPCHandler(pEng, myPK).NewServer())))
	}

	// Write 2 distinct data pieces to BlobStore, run encodeStandardShard to produce real RS parity piece 2!
	p0Plain := make([]byte, pieceSize)
	p1Plain := make([]byte, pieceSize)
	for i := 0; i < pieceSize; i++ {
		p0Plain[i] = byte((i*31 + 7) & 0xff)
		p1Plain[i] = byte((i*17 + 99) & 0xff)
	}
	if err := eng.BlobStore.Put(ctx, "shard_1_piece_0", bytes.NewReader(p0Plain), pieceSize); err != nil {
		t.Fatalf("put piece 0: %v", err)
	}
	if err := eng.BlobStore.Put(ctx, "shard_1_piece_1", bytes.NewReader(p1Plain), pieceSize); err != nil {
		t.Fatalf("put piece 1: %v", err)
	}
	_, _ = db.ExecContext(ctx, `INSERT INTO shards (id, status, size, sequence, mirrored, total_pieces) VALUES (1, 'sealed', ?, 42, 0, 3)`, 2*pieceSize)
	eng.encodeStandardShard(ctx, 1)

	var parentHash string
	_ = db.QueryRowContext(ctx, `SELECT hash FROM shards WHERE id = 1`).Scan(&parentHash)
	if parentHash == "" {
		t.Fatalf("expected encodeStandardShard to record parent shard hash")
	}

	// Encrypt each encoded QueueDir piece (0, 1, and RS parity 2) for its peer, upload to that peer,
	// DELETE the QueueDir files (matching post-upload state!), and seed only 1 initial challenge per piece.
	for idx := 0; idx < 3; idx++ {
		qPath := filepath.Join(queueDir, fmt.Sprintf("shard_1_piece_%d", idx))
		rawPiece, rErr := os.ReadFile(qPath)
		if rErr != nil {
			t.Fatalf("read encoded piece %d: %v", idx, rErr)
		}
		_ = os.Remove(qPath) // QueueDir is now empty!

		wirePiece := append([]byte(nil), rawPiece...)
		if err := XORPeerPieceBytes(wirePiece, masterKey, peerPKs[idx], parentHash, 42, idx); err != nil {
			t.Fatalf("XORPeerPieceBytes %d: %v", idx, err)
		}
		wireHash := hex.EncodeToString(crypto.Hash(wirePiece))
		if err := peerEngines[idx].UploadPeerItems(ctx, myPK, []rpc.ItemData{{
			Meta: rpc.Metadata{Hash: wireHash, Size: pieceSize, Type: 1, PieceIndex: idx, ParentShardHash: parentHash, SequenceNumber: 42, TotalPieces: 3},
			Data: wirePiece,
		}}); err != nil {
			t.Fatalf("UploadPeerItems peer %d: %v", idx, err)
		}
		peerID := int64(idx + 1)
		_, _ = db.ExecContext(ctx, `INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (1, ?, ?, 'uploaded', ?)`,
			idx, peerID, wireHash)
		eng.InsertPieceChallenge(ctx, 1, idx, peerID, wireHash, 0, wirePiece[:32])
	}

	// Run 24 consecutive challenge cycles (consuming all 3 initial challenges and forcing
	// repeated replenishment from BlobStore for BOTH data pieces 0,1 AND RS parity piece 2!).
	for cycle := 0; cycle < 24; cycle++ {
		eng.TriggerChallenge(ctx)
	}

	var passCount, badCount int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM challenge_results WHERE status = 'pass'`).Scan(&passCount)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM challenge_results WHERE status != 'pass'`).Scan(&badCount)
	if passCount != 24 || badCount != 0 {
		t.Fatalf("expected 24/24 challenge passes across replenished data+parity pieces, got pass=%d non-pass=%d", passCount, badCount)
	}
	var parityPasses int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM challenge_results WHERE piece_index = 2 AND status = 'pass'`).Scan(&parityPasses)
	if parityPasses < 2 {
		t.Fatalf("expected parity piece 2 to pass multiple replenished challenges (>1 initial), got %d", parityPasses)
	}

	// Now delete local BlobStore data pieces (simulating KeepLocalCopy=false after distribution)
	// and run 12 more challenge cycles: challenges MUST be retained rather than draining to 0!
	_ = eng.BlobStore.Delete(ctx, "shard_1_piece_0")
	_ = eng.BlobStore.Delete(ctx, "shard_1_piece_1")
	for cycle := 0; cycle < 12; cycle++ {
		eng.TriggerChallenge(ctx)
	}
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM challenge_results WHERE status = 'pass'`).Scan(&passCount)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM challenge_results WHERE status != 'pass'`).Scan(&badCount)
	if passCount != 36 || badCount != 0 {
		t.Fatalf("expected 36/36 challenge passes after local BlobStore purge, got pass=%d non-pass=%d", passCount, badCount)
	}
	var remainingPool int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM piece_challenges`).Scan(&remainingPool)
	if remainingPool == 0 {
		t.Fatalf("expected piece_challenges pool to remain non-empty when local pieces are absent")
	}
}

func TestBugDSelfBackupRetentionPrunesSupersededShardsAndMirroredRepairDoesNotLoop(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	peerDB, err := InitDB(filepath.Join(dir, "peer.db"))
	if err != nil {
		t.Fatalf("InitDB peer: %v", err)
	}
	defer peerDB.Close()

	const pieceSize = 64 * 1024 // 64 KiB piece size for fast test self-backups
	eng := NewEngine(EngineConfig{
		DB:           db,
		BlobStoreDir: filepath.Join(dir, "blobs"),
		SpoolDir:     filepath.Join(dir, "spool"),
		QueueDir:     filepath.Join(dir, "queue"),
		DataShards:   4,
		ParityShards: 2, // N+K = 6 > 1 peer!
		ShardSize:    4 * pieceSize,
		MasterKey:    bytes.Repeat([]byte{0x33}, 32),
	})
	defer eng.Wait()

	myPK := strings.Repeat("aa", 48)
	peerPK := strings.Repeat("bb", 48)
	peerEng := NewEngine(EngineConfig{
		DB:           peerDB,
		BlobStoreDir: filepath.Join(dir, "pblobs"),
		SpoolDir:     filepath.Join(dir, "pspool"),
		QueueDir:     filepath.Join(dir, "pqueue"),
		DataShards:   4,
		ParityShards: 2,
		ShardSize:    4 * pieceSize,
	})
	defer peerEng.Wait()

	_, _ = peerDB.ExecContext(ctx, `INSERT INTO peers (public_key, ip_address, status, source, is_manual) VALUES (?, '/ip4/198.51.100.1/tcp/8080', 'trusted', 'manual', 1)`, myPK)
	_, _ = db.ExecContext(ctx, `INSERT INTO peers (id, public_key, ip_address, status, source, is_manual) VALUES (1, ?, '/ip4/203.0.113.10/tcp/8080', 'trusted', 'manual', 1)`, peerPK)
	eng.RegisterActivePeer(1, rpc.PeerNode(capnp.NewClient(NewRPCHandler(peerEng, myPK).NewServer())))

	// Simulate 4 hourly self-backups (with in-process ReleasePiece propagation via registered peer stub).
	// Note: syncMirroredShards pushes over libp2p stream when e.Host != nil; here we mirror each new
	// self-backup to peerEng via UploadPeerItems + outbound_pieces so pruneSupersededSelfBackups exercises
	// remote ReleasePiece + outbound_storage_size cleanup as well!
	for round := 0; round < 4; round++ {
		eng.RunSelfBackup(ctx)

		var latestID int64
		var latestHash string
		var latestSize int64
		if err := db.QueryRowContext(ctx, `SELECT id, hash, size FROM shards WHERE mirrored = 1 ORDER BY id DESC LIMIT 1`).Scan(&latestID, &latestHash, &latestSize); err != nil {
			t.Fatalf("round %d query latest self-backup shard: %v", round, err)
		}
		rc, gErr := eng.BlobStore.Get(ctx, fmt.Sprintf("shard_%d_piece_0", latestID))
		if gErr != nil {
			t.Fatalf("round %d get shard_%d_piece_0: %v", round, latestID, gErr)
		}
		var raw bytes.Buffer
		_, _ = raw.ReadFrom(rc)
		rc.Close()
		wireHash := hex.EncodeToString(crypto.Hash(raw.Bytes()))
		if err := peerEng.UploadPeerItems(ctx, myPK, []rpc.ItemData{{
			Meta: rpc.Metadata{Hash: wireHash, Size: int64(raw.Len()), Type: 1, IsSpecial: true, ParentShardHash: latestHash},
			Data: raw.Bytes(),
		}}); err != nil {
			t.Fatalf("round %d UploadPeerItems: %v", round, err)
		}
		_, _ = db.ExecContext(ctx, `INSERT OR REPLACE INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (?, 0, 1, 'uploaded', ?)`, latestID, wireHash)
		_, _ = db.ExecContext(ctx, `UPDATE peers SET outbound_storage_size = outbound_storage_size + ? WHERE id = 1`, eng.PieceSize())
		// Re-run prune after recording outbound_pieces on final round check is exercised on subsequent RunSelfBackup calls.
	}
	// Trigger one final prune sweep now that round 4's outbound_pieces is recorded (rounds 1 & 2 were already pruned during rounds 3 & 4!).
	eng.pruneSupersededSelfBackups(ctx, DefaultRetainedSelfBackups)

	var localMirroredCount, localSelfBlobCount, remoteHostedCount int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM shards WHERE mirrored = 1`).Scan(&localMirroredCount)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blobs WHERE special = 1`).Scan(&localSelfBlobCount)
	_ = peerDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_shards`).Scan(&remoteHostedCount)

	if localMirroredCount != DefaultRetainedSelfBackups {
		t.Fatalf("expected %d retained mirrored self-backup shards, got %d", DefaultRetainedSelfBackups, localMirroredCount)
	}
	if localSelfBlobCount != DefaultRetainedSelfBackups {
		t.Fatalf("expected %d retained self-backup blobs, got %d", DefaultRetainedSelfBackups, localSelfBlobCount)
	}
	if remoteHostedCount != DefaultRetainedSelfBackups {
		t.Fatalf("expected remote peer hosted_shards to prune superseded self-backups down to %d, got %d", DefaultRetainedSelfBackups, remoteHostedCount)
	}
	if _, statErr := eng.BlobStore.Stat(ctx, "shard_1_piece_0"); statErr == nil {
		t.Fatalf("expected superseded shard_1_piece_0 to be deleted from local BlobStore")
	}

	// Verify TriggerRepair does NOT treat already-synced mirrored shards (on 1 peer < N+K=6) as broken RS shards!
	eng.TriggerRepair(ctx)
	qEntries, _ := os.ReadDir(filepath.Join(dir, "queue"))
	if len(qEntries) != 0 {
		t.Fatalf("expected TriggerRepair not to enqueue RS repair files for synced mirrored shards, got %d queue files", len(qEntries))
	}
}
