package server

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	capnp "capnproto.org/go/capnp/v3"
	"p2p-backup/internal/rpc"
)

func TestBilateralContractDoublingCapAndMinAgreement(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbA, err := InitDB(filepath.Join(dir, "a.db"))
	if err != nil {
		t.Fatalf("InitDB A: %v", err)
	}
	defer dbA.Close()
	dbB, err := InitDB(filepath.Join(dir, "b.db"))
	if err != nil {
		t.Fatalf("InitDB B: %v", err)
	}
	defer dbB.Close()

	const pieceSize = 1024 * 1024 // 1 MiB piece

	// Node A is hungry (has unreplicated shard) and wants to double up to 30d max;
	// Node B has a 10 MiB max_storage_gb cap (simulated via MaxStorageBytes = 6 MiB)
	// so bilateral renewal must converge on min(A, B)!
	engA := NewEngine(EngineConfig{
		DB:                      dbA,
		BlobStoreDir:            filepath.Join(dir, "blobsA"),
		SpoolDir:                filepath.Join(dir, "spoolA"),
		QueueDir:                filepath.Join(dir, "queueA"),
		DataShards:              2,
		ParityShards:            1,
		ShardSize:               2 * pieceSize,
		ContractInitialPieces:   4,
		ContractInitialDuration: 24 * time.Hour,
		ContractMaxDuration:     30 * 24 * time.Hour,
	})
	defer engA.Wait()

	engB := NewEngine(EngineConfig{
		DB:                      dbB,
		BlobStoreDir:            filepath.Join(dir, "blobsB"),
		SpoolDir:                filepath.Join(dir, "spoolB"),
		QueueDir:                filepath.Join(dir, "queueB"),
		DataShards:              2,
		ParityShards:            1,
		ShardSize:               2 * pieceSize,
		ContractInitialPieces:   4,
		ContractInitialDuration: 24 * time.Hour,
		ContractMaxDuration:     30 * 24 * time.Hour,
	})
	defer engB.Wait()
	engB.MaxStorageBytes = 8 * pieceSize // 8 MiB total - 2 MiB local shard = 6 MiB headroom!

	_, _ = dbA.ExecContext(ctx, "INSERT INTO peers (id, public_key, ip_address, status, source, is_manual) VALUES (1, 'pkB', '/ip4/203.0.113.2/tcp/8080', 'trusted', 'dht', 0)")
	_, _ = dbB.ExecContext(ctx, "INSERT INTO peers (id, public_key, ip_address, status, source, is_manual) VALUES (1, 'pkA', '/ip4/203.0.113.1/tcp/8080', 'trusted', 'dht', 0)")

	// Seed an unreplicated sealed shard on both so both are hungry for more space.
	_, _ = dbA.ExecContext(ctx, "INSERT INTO shards (id, status, size, mirrored) VALUES (1, 'sealed', ?, 0)", 2*pieceSize)
	_, _ = dbB.ExecContext(ctx, "INSERT INTO shards (id, status, size, mirrored) VALUES (1, 'sealed', ?, 0)", 2*pieceSize)

	// Wire A -> B RPC stub in-process.
	handlerB := NewRPCHandler(engB, "pkA")
	engA.RegisterActivePeer(1, rpc.PeerNode(capnp.NewClient(handlerB.NewServer())))

	// Create initial 4 MiB / 24h contracts on both A and B, and put A inside its final 25% renewal window!
	cA, err := engA.EnsureInitialContract(ctx, 1)
	if err != nil || cA == nil {
		t.Fatalf("EnsureInitialContract A: %v", err)
	}
	cB, err := engB.EnsureInitialContract(ctx, 1)
	if err != nil || cB == nil {
		t.Fatalf("EnsureInitialContract B: %v", err)
	}
	if cA.QuotaBytes != 4*pieceSize || cA.DurationSeconds != 24*3600 {
		t.Fatalf("unexpected initial contract: %+v", cA)
	}

	// Backdate A's expires_at into the renewal window (2h left of 24h < 25% = 6h).
	_, _ = dbA.ExecContext(ctx, "UPDATE peer_contracts SET expires_at = ? WHERE peer_id = 1", formatSQLiteTime(time.Now().UTC().Add(2*time.Hour)))

	// Run ContractWorker sweep on A: A proposes (8 MiB, 48h), B caps at (6 MiB, 48h) -> agreed (6 MiB, 48h)!
	engA.TriggerContractCheck(ctx)

	cAAfter, _ := engA.GetPeerContract(ctx, 1)
	cBAfter, _ := engB.GetPeerContract(ctx, 1)
	if cAAfter.QuotaBytes != 6*pieceSize || cAAfter.DurationSeconds != 48*3600 || cAAfter.Renewals != 1 {
		t.Fatalf("A contract after 1st renewal = %+v, want quota=6MiB dur=48h renewals=1", cAAfter)
	}
	if cBAfter.QuotaBytes != 6*pieceSize || cBAfter.DurationSeconds != 48*3600 || cBAfter.Renewals != 1 {
		t.Fatalf("B contract after 1st renewal = %+v, want quota=6MiB dur=48h renewals=1", cBAfter)
	}

	// Verify duration caps cleanly at max_contract_days = 30d when previous duration was 20d!
	_, _ = dbA.ExecContext(ctx, "UPDATE peer_contracts SET duration_seconds = ?, expires_at = ? WHERE peer_id = 1",
		20*24*3600, formatSQLiteTime(time.Now().UTC().Add(1*time.Hour)))
	_, _ = dbB.ExecContext(ctx, "UPDATE peer_contracts SET duration_seconds = ? WHERE peer_id = 1", 20*24*3600)

	engA.TriggerContractCheck(ctx)

	cACapped, _ := engA.GetPeerContract(ctx, 1)
	if cACapped.DurationSeconds != 30*24*3600 {
		t.Fatalf("expected renewed duration to cap at 30d (%ds), got %ds", 30*24*3600, cACapped.DurationSeconds)
	}
}

func TestPenaltyFreeNonRenewalAndGracefulPreExpiryMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	queueDir := filepath.Join(dir, "queue")
	if err := os.MkdirAll(queueDir, 0755); err != nil {
		t.Fatalf("mkdir queue: %v", err)
	}

	const pieceSize = 1024
	eng := NewEngine(EngineConfig{
		DB:                      db,
		BlobStoreDir:            filepath.Join(dir, "blobs"),
		SpoolDir:                filepath.Join(dir, "spool"),
		QueueDir:                queueDir,
		DataShards:              2,
		ParityShards:            1,
		ShardSize:               2 * pieceSize,
		KeepLocalCopy:           true,
		ContractInitialPieces:   4,
		ContractInitialDuration: 24 * time.Hour,
		PeerMinRTTMs:            0,
		PeerPreferLowestRTT:     false,
	})
	defer eng.Wait()

	// Seed 2 trusted peers: Peer 1 (currently holds shard 1 piece 0, will decline renewal) and Peer 2 (healthy replacement).
	_, err = db.ExecContext(ctx, `
		INSERT INTO peers (id, public_key, ip_address, status, source, is_manual, trust_tier, outbound_storage_size, last_seen) VALUES
			(1, 'pk-departing', '/ip4/203.0.113.1/tcp/8080', 'trusted', 'dht', 0, 2, ?, '2026-12-15 10:05:00'),
			(2, 'pk-healthy',   '/ip4/203.0.113.2/tcp/8080', 'trusted', 'dht', 0, 2, 0, '2026-12-15 10:04:00');
		INSERT INTO shards (id, status, size, hash, sequence, mirrored, total_pieces) VALUES (1, 'sealed', ?, 'parenthash1', 1, 0, 3);
		INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES (1, 0, 1, 'uploaded', 'deadbeef01');
	`, pieceSize, 2*pieceSize)
	if err != nil {
		t.Fatalf("seed db: %v", err)
	}

	// Register active RPC stubs for both peers and write local data pieces so EnsureShardLocal succeeds.
	for _, p := range []struct {
		id int64
		pk string
	}{{1, "pk-departing"}, {2, "pk-healthy"}} {
		h := NewRPCHandler(eng, p.pk)
		eng.RegisterActivePeer(p.id, rpc.PeerNode(capnp.NewClient(h.NewServer())))
	}
	if err := eng.BlobStore.Put(ctx, "shard_1_piece_0", bytes.NewReader(bytes.Repeat([]byte{0x11}, pieceSize)), pieceSize); err != nil {
		t.Fatalf("put piece 0: %v", err)
	}
	if err := eng.BlobStore.Put(ctx, "shard_1_piece_1", bytes.NewReader(bytes.Repeat([]byte{0x22}, pieceSize)), pieceSize); err != nil {
		t.Fatalf("put piece 1: %v", err)
	}

	// Give Peer 1 an active contract, then Peer 1 politely declines renewal (renew=false)!
	_, _ = eng.EnsureInitialContract(ctx, 1)
	accepted, _, _ := eng.HandleNegotiateContract(ctx, "pk-departing", 0, 0, false)
	if accepted {
		t.Fatalf("expected renew=false to return accepted=false")
	}

	// Verify ZERO reputation penalty: Peer 1 keeps trust_tier=2 and 0 challenge fails!
	var tier1, fails1 int
	_ = db.QueryRowContext(ctx, "SELECT trust_tier, challenge_fail_count FROM peers WHERE id = 1").Scan(&tier1, &fails1)
	if tier1 != 2 || fails1 != 0 {
		t.Fatalf("non-renewal must not penalize peer: got tier=%d fails=%d, want tier=2 fails=0", tier1, fails1)
	}
	c1, _ := eng.GetPeerContract(ctx, 1)
	if c1 == nil || c1.Status != ContractStatusNonRenewing {
		t.Fatalf("expected Peer 1 contract status='non_renewing', got %+v", c1)
	}

	// Sweep 1: ContractWorker enqueues replacement piece for shard 1 (without deleting Peer 1's copy yet!).
	eng.TriggerContractCheck(ctx)
	eng.Wait()

	var peer1StillHas int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbound_pieces WHERE shard_id = 1 AND piece_index = 0 AND peer_id = 1 AND status = 'uploaded'").Scan(&peer1StillHas)
	if peer1StillHas != 1 {
		t.Fatalf("expected Peer 1 copy to remain intact UNTIL replacement is uploaded!")
	}

	// OutboundWorker runs: must skip Peer 1 (non_renewing) and upload piece 0 to healthy Peer 2!
	eng.TriggerOutbound(ctx)

	var peer2Has int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbound_pieces WHERE shard_id = 1 AND piece_index = 0 AND peer_id = 2 AND status = 'uploaded'").Scan(&peer2Has)
	if peer2Has != 1 {
		t.Fatalf("expected replacement piece 0 to be uploaded to healthy Peer 2, got count=%d", peer2Has)
	}

	// Sweep 2: Now that Peer 2 holds the replacement, ContractWorker releases Peer 1 cleanly!
	eng.TriggerContractCheck(ctx)

	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbound_pieces WHERE shard_id = 1 AND piece_index = 0 AND peer_id = 1").Scan(&peer1StillHas)
	if peer1StillHas != 0 {
		t.Fatalf("expected Peer 1 piece to be released after replacement uploaded to Peer 2")
	}
	var outBytes1 int64
	_ = db.QueryRowContext(ctx, "SELECT outbound_storage_size FROM peers WHERE id = 1").Scan(&outBytes1)
	if outBytes1 != 0 {
		t.Fatalf("expected Peer 1 outbound_storage_size=0 after release, got %d", outBytes1)
	}
}

func TestZeroDiskSeededDecoyPiecesAndThresholdGate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	queueDir := filepath.Join(dir, "queue")
	_ = os.MkdirAll(queueDir, 0755)

	const pieceSize = 4096
	eng := NewEngine(EngineConfig{
		DB:                    db,
		BlobStoreDir:          filepath.Join(dir, "blobs"),
		SpoolDir:              filepath.Join(dir, "spool"),
		QueueDir:              queueDir,
		DataShards:            2,
		ParityShards:          1,
		ShardSize:             2 * pieceSize,
		ContractDecoyRenewals: 1, // Require 1 completed renewal before trusting DHT peer with real shards
	})
	defer eng.Wait()

	// 1. Verify O(1) DecoyChallengeSlice matches full GenerateDecoyBytes at both aligned and unaligned offsets!
	_, _ = db.ExecContext(ctx, "INSERT INTO peers (id, public_key, ip_address, status, source, is_manual) VALUES (1, 'pk-decoy', '/ip4/203.0.113.9/tcp/8080', 'trusted', 'dht', 0)")
	hashHex, seed, fullBytes, err := eng.RegisterDecoyPiece(ctx, 1, pieceSize)
	if err != nil || hashHex == "" || len(fullBytes) != pieceSize {
		t.Fatalf("RegisterDecoyPiece: hash=%q len=%d err=%v", hashHex, len(fullBytes), err)
	}
	for _, off := range []uint64{0, 17, 63, 64, 65, 1000, pieceSize - 32} {
		slice, err := DecoyChallengeSlice(seed, off)
		if err != nil {
			t.Fatalf("DecoyChallengeSlice(%d): %v", off, err)
		}
		if !bytes.Equal(slice, fullBytes[off:off+32]) {
			t.Fatalf("decoy challenge slice mismatch at offset %d", off)
		}
	}

	// 2. Verify OutboundWorker withholds real RS pieces while renewals < decoy_threshold,
	//    and unlocks real RS pieces once the peer completes its renewal!
	c, err := eng.EnsureInitialContract(ctx, 1)
	if err != nil || c.DecoyThreshold != 1 || c.Renewals != 0 {
		t.Fatalf("expected decoy_threshold=1 renewals=0, got %+v (err=%v)", c, err)
	}

	h := NewRPCHandler(eng, "pk-decoy")
	eng.RegisterActivePeer(1, rpc.PeerNode(capnp.NewClient(h.NewServer())))
	_, _ = db.ExecContext(ctx, "INSERT INTO shards (id, status, size, hash, sequence, mirrored, total_pieces) VALUES (1, 'sealed', ?, 'ph1', 1, 0, 3)", 2*pieceSize)
	_ = os.WriteFile(filepath.Join(queueDir, "shard_1_piece_0"), make([]byte, pieceSize), 0600)

	eng.TriggerOutbound(ctx)
	var assigned int
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbound_pieces WHERE shard_id = 1 AND peer_id = 1").Scan(&assigned)
	if assigned != 0 {
		t.Fatalf("expected OutboundWorker to withhold real shard piece while renewals (0) < decoy_threshold (1)")
	}

	// Complete 1 renewal -> peer crosses secret decoy threshold -> real shard piece is now assigned!
	eng.applyAgreedContract(ctx, 1, 4*pieceSize, 48*3600)
	eng.TriggerOutbound(ctx)
	_ = db.QueryRowContext(ctx, "SELECT COUNT(*) FROM outbound_pieces WHERE shard_id = 1 AND peer_id = 1 AND status = 'uploaded'").Scan(&assigned)
	if assigned != 1 {
		t.Fatalf("expected OutboundWorker to assign real shard piece after crossing decoy_threshold, got %d", assigned)
	}
}

func TestSwarmRelativeLivenessGuardSparesPeerDuringLocalOutage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	eng := NewEngine(EngineConfig{
		DB:              db,
		BlobStoreDir:    filepath.Join(dir, "blobs"),
		SpoolDir:        filepath.Join(dir, "spool"),
		QueueDir:        filepath.Join(dir, "queue"),
		PeerGracePeriod: 10 * time.Minute,
	})
	defer eng.Wait()

	now := time.Now().UTC()
	staleSeen := formatSQLiteTime(now.Add(-2 * time.Hour))
	freshSeen := formatSQLiteTime(now.Add(-1 * time.Minute))

	// Seed 2 DHT peers, BOTH stale (simulating our own local internet outage for 2h).
	_, _ = db.ExecContext(ctx, `
		INSERT INTO peers (id, public_key, ip_address, status, source, is_manual, trust_tier, challenge_pass_streak, last_seen, offline_since) VALUES
			(1, 'pk1', '/ip4/203.0.113.1/tcp/8080', 'trusted', 'dht', 0, 2, 30, ?, ?),
			(2, 'pk2', '/ip4/203.0.113.2/tcp/8080', 'trusted', 'dht', 0, 2, 30, ?, ?)
	`, staleSeen, staleSeen, staleSeen, staleSeen)

	// Because Peer 2 is ALSO unreachable, Peer 1 must NOT be demoted (likely local outage).
	eng.updatePeerTrustOnChallenge(ctx, 1, "unavailable", now)
	var tier1 int
	_ = db.QueryRowContext(ctx, "SELECT trust_tier FROM peers WHERE id = 1").Scan(&tier1)
	if tier1 != 2 {
		t.Fatalf("expected Peer 1 to keep trust_tier=2 during local outage, got %d", tier1)
	}

	// Now Peer 2 IS freshly reachable -> Peer 1's outage is isolated -> Peer 1 steps down from 2 to 1!
	_, _ = db.ExecContext(ctx, "UPDATE peers SET last_seen = ?, offline_since = NULL WHERE id = 2", freshSeen)
	eng.updatePeerTrustOnChallenge(ctx, 1, "unavailable", now)
	_ = db.QueryRowContext(ctx, "SELECT trust_tier FROM peers WHERE id = 1").Scan(&tier1)
	if tier1 != 1 {
		t.Fatalf("expected Peer 1 to step down to trust_tier=1 when other peer is reachable, got %d", tier1)
	}
}

func TestCapnpNegotiateContractRoundTrip(t *testing.T) {
	_, seg, err := capnp.NewMessage(capnp.SingleSegment(nil))
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	p, err := rpc.NewRootPeerNode_negotiateContract_Params(seg)
	if err != nil {
		t.Fatalf("NewRootPeerNode_negotiateContract_Params: %v", err)
	}
	p.SetProposedQuotaBytes(8 * 1024 * 1024 * 1024)
	p.SetProposedDurationSeconds(48 * 3600)
	p.SetRenew(true)
	if p.ProposedQuotaBytes() != 8*1024*1024*1024 || p.ProposedDurationSeconds() != 48*3600 || !p.Renew() {
		t.Fatalf("params round-trip mismatch")
	}

	_, seg2, _ := capnp.NewMessage(capnp.SingleSegment(nil))
	r, err := rpc.NewRootPeerNode_negotiateContract_Results(seg2)
	if err != nil {
		t.Fatalf("NewRootPeerNode_negotiateContract_Results: %v", err)
	}
	r.SetAccepted(true)
	r.SetAgreedQuotaBytes(6 * 1024 * 1024 * 1024)
	r.SetAgreedDurationSeconds(30 * 24 * 3600)
	if !r.Accepted() || r.AgreedQuotaBytes() != 6*1024*1024*1024 || r.AgreedDurationSeconds() != 30*24*3600 {
		t.Fatalf("results round-trip mismatch")
	}
}
