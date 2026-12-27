package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	capnp "capnproto.org/go/capnp/v3"
	"p2p-backup/internal/rpc"
)

func TestCoarseStorageBucketAndAdvertisedAvailableStorage(t *testing.T) {
	const (
		mib = int64(1024 * 1024)
		gib = int64(1024 * 1024 * 1024)
	)
	cases := []struct {
		in   int64
		want int64
	}{
		{-50, -1},
		{0, -1},
		{500 * mib, 256 * mib},
		{1*gib + 800*mib, 1 * gib},
		{15 * gib, 8 * gib},
		{750 * gib, 512 * gib},
		{12 * 1024 * gib, 8 * 1024 * gib},
	}
	for _, tc := range cases {
		if got := CoarseStorageBucket(tc.in); got != tc.want {
			t.Fatalf("CoarseStorageBucket(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}

	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	eng := NewEngine(EngineConfig{
		DB:           db,
		BlobStoreDir: filepath.Join(dir, "blobs"),
		SpoolDir:     filepath.Join(dir, "spool"),
		QueueDir:     filepath.Join(dir, "queue"),
		MaxStorageGB: 0, // Uncapped
	})
	defer eng.Wait()

	// Uncapped server advertises 0.
	if got := eng.AdvertisedAvailableStorage(ctx, "stranger-pk"); got != 0 {
		t.Fatalf("expected 0 when MaxStorageGB=0, got %d", got)
	}

	// Set 10 GiB cap and consume 3 GiB locally -> 7 GiB remaining.
	eng.MaxStorageBytes = 10 * gib
	_, _ = db.ExecContext(ctx, "INSERT INTO shards (status, size) VALUES ('sealed', ?)", 3*gib)
	_, _ = db.ExecContext(ctx, "INSERT INTO peers (public_key, ip_address, status) VALUES ('trusted-pk', '/ip4/1.1.1.1/tcp/8080', 'trusted')")

	// Stranger gets coarse power-of-2 bucket (4 GiB <= 7 GiB).
	if got := eng.AdvertisedAvailableStorage(ctx, "stranger-pk"); got != 4*gib {
		t.Fatalf("expected coarse bucket 4 GiB for untrusted peer, got %d", got)
	}
	// Trusted peer gets exact 7 GiB headroom.
	if got := eng.AdvertisedAvailableStorage(ctx, "trusted-pk"); got != 7*gib {
		t.Fatalf("expected exact 7 GiB for trusted peer, got %d", got)
	}

	// Fill remaining 7 GiB via hosted_shards -> advertises -1 (FULL) to everyone.
	_, _ = db.ExecContext(ctx, "INSERT INTO hosted_shards (hash, size, peer_id) VALUES ('fullhash', ?, 1)", 7*gib)
	if got := eng.AdvertisedAvailableStorage(ctx, "trusted-pk"); got != -1 {
		t.Fatalf("expected -1 (FULL) when storage cap reached, got %d", got)
	}
	if got := eng.AdvertisedAvailableStorage(ctx, "stranger-pk"); got != -1 {
		t.Fatalf("expected -1 (FULL) for stranger when storage cap reached, got %d", got)
	}
}

func TestAdoptionSkipsFullDHTPeerAndOutboundWorkerPrefersHeadroom(t *testing.T) {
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

	eng := NewEngine(EngineConfig{
		DB:                      db,
		BlobStoreDir:            filepath.Join(dir, "blobs"),
		SpoolDir:                filepath.Join(dir, "spool"),
		QueueDir:                queueDir,
		DataShards:              2,
		ParityShards:            1,
		ShardSize:               2 * 1024 * 1024, // 1 MiB piece size
		AdoptionEnabled:         true,
		AdoptionChallengePieces: 1,
		PeerMinRTTMs:            0,
		PeerPreferLowestRTT:     false,
	})
	defer eng.Wait()

	// 1. DHT peer advertising FULL (-1) is rejected by MaybeStartAdoption.
	res, err := db.ExecContext(ctx, `
		INSERT INTO peers (ip_address, public_key, status, source, is_manual, adoption_status, available_storage_bytes)
		VALUES ('/ip4/198.51.100.10/tcp/8080', 'dht-full-pk', 'discovered', 'dht', 0, 'none', -1)
	`)
	if err != nil {
		t.Fatalf("insert full dht peer: %v", err)
	}
	fullPeerID, _ := res.LastInsertId()

	eng.MaybeStartAdoption(ctx, fullPeerID)

	var st, reason string
	_ = db.QueryRowContext(ctx, "SELECT status, rejection_reason FROM peers WHERE id = ?", fullPeerID).Scan(&st, &reason)
	if st != "rejected" || !strings.Contains(reason, "full") {
		t.Fatalf("expected full DHT peer to be rejected with 'full' reason, got status=%q reason=%q", st, reason)
	}

	// 2. OutboundWorker skips full (-1) and too-small (< job.Size) peers, and picks larger headroom first.
	const pieceSize = 1024 * 1024
	_, err = db.ExecContext(ctx, `
		INSERT INTO peers (id, ip_address, public_key, status, source, is_manual, last_seen, available_storage_bytes) VALUES
			(10, '/ip4/198.51.100.1/tcp/8080', 'p-full',  'trusted', 'manual', 1, '2026-12-15 10:05:00', -1),
			(11, '/ip4/198.51.100.2/tcp/8080', 'p-tiny',  'trusted', 'manual', 1, '2026-12-15 10:04:00', 524288),
			(12, '/ip4/198.51.100.3/tcp/8080', 'p-small', 'trusted', 'manual', 1, '2026-12-15 10:03:00', 2097152),
			(13, '/ip4/198.51.100.4/tcp/8080', 'p-big',   'trusted', 'manual', 1, '2026-12-15 10:02:00', 1073741824);
		INSERT INTO shards (id, status, size, hash, sequence, mirrored, total_pieces) VALUES (1, 'sealed', 2097152, 'parenthash1', 1, 0, 3);
	`)
	if err != nil {
		t.Fatalf("seed outbound peers: %v", err)
	}
	for _, p := range []struct {
		id int64
		pk string
	}{
		{10, "p-full"},
		{11, "p-tiny"},
		{12, "p-small"},
		{13, "p-big"},
	} {
		h := NewRPCHandler(eng, p.pk)
		eng.RegisterActivePeer(p.id, rpc.PeerNode(capnp.NewClient(h.NewServer())))
	}

	piecePath := filepath.Join(queueDir, "shard_1_piece_0")
	if err := os.WriteFile(piecePath, make([]byte, pieceSize), 0600); err != nil {
		t.Fatalf("write piece: %v", err)
	}

	eng.TriggerOutbound(ctx)

	var assignedPeerID int64
	if err := db.QueryRowContext(ctx, "SELECT peer_id FROM outbound_pieces WHERE shard_id = 1 AND piece_index = 0").Scan(&assignedPeerID); err != nil {
		t.Fatalf("expected piece 0 to be assigned: %v", err)
	}
	if assignedPeerID != 13 {
		t.Fatalf("expected OutboundWorker to skip full/tiny peers and pick largest headroom peer 13, got peer %d", assignedPeerID)
	}
}

func TestCapnpAvailableStorageRoundTrip(t *testing.T) {
	// PeerNode_announce_Params round-trip (positive and negative -1 sentinel).
	for _, want := range []int64{-1, 0, 512 * 1024 * 1024 * 1024} {
		_, seg, err := capnp.NewMessage(capnp.SingleSegment(nil))
		if err != nil {
			t.Fatalf("NewMessage: %v", err)
		}
		p, err := rpc.NewRootPeerNode_announce_Params(seg)
		if err != nil {
			t.Fatalf("NewRootPeerNode_announce_Params: %v", err)
		}
		_ = p.SetListenAddress("/ip4/203.0.113.1/tcp/8080")
		p.SetAvailableStorageBytes(want)
		if got := p.AvailableStorageBytes(); got != want {
			t.Fatalf("Announce_Params AvailableStorageBytes = %d, want %d", got, want)
		}
	}

	// PeerInfo round-trip.
	_, seg, err := capnp.NewMessage(capnp.SingleSegment(nil))
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	pi, err := rpc.NewRootPeerInfo(seg)
	if err != nil {
		t.Fatalf("NewRootPeerInfo: %v", err)
	}
	pi.SetRttMs(12.5)
	pi.SetAvailableStorageBytes(-1)
	if pi.RttMs() != 12.5 || pi.AvailableStorageBytes() != -1 {
		t.Fatalf("PeerInfo round-trip mismatch: rtt=%v avail=%d", pi.RttMs(), pi.AvailableStorageBytes())
	}
}
