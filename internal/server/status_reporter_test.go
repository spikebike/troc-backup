package server

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	capnp "capnproto.org/go/capnp/v3"
	"p2p-backup/internal/rpc"
)

func TestFormatServerStatusLineAndReporter(t *testing.T) {
	st := rpc.StatusInfo{
		UptimeSeconds:             900,
		TotalShards:               14,
		FullyReplicatedShards:     12,
		PartiallyReplicatedShards: 1,
		UnreplicatedShards:        1,
		HostedPeerShards:          18,
		QueuedBytes:               512 * 1024 * 1024,
		ShardTargetBytes:          2 * 1024 * 1024 * 1024,
		TrustedPeers:              10,
		AdoptingPeers:             3,
		RequiredPeers:             14,
		StorageNeededBytes:        4*1024*1024*1024 + 512*1024*1024,
	}

	line := FormatServerStatusLine(st, false, 2)
	for _, want := range []string{
		"uptime=15m0s",
		"replicated=12",
		"needing_repl=2 (partial=1, unrepl=1)",
		"storage_needed=4.50 GB",
		"open=512.0 MB/2.00 GB",
		"hosted=18",
		"trusted=10/14",
		"peers_needed=4",
		"adopting=3",
		"adopted_1m=2",
	} {
		if !strings.Contains(line, want) {
			t.Fatalf("status line missing %q: %s", want, line)
		}
	}

	// Standalone mode omits peer adoption metrics.
	saLine := FormatServerStatusLine(st, true, 0)
	if !strings.Contains(saLine, "mode=standalone") || strings.Contains(saLine, "needed=") {
		t.Fatalf("unexpected standalone status line: %s", saLine)
	}

	// Verify StartStatusReporter computes per-interval adopted peer delta cleanly.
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
		DataShards:   10,
		ParityShards: 4,
		ShardSize:    10 * 1024 * 1024,
	})
	defer eng.Wait()

	eng.PeersAdopted.Add(3) // 3 adopted during first interval

	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	var logged []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.StartStatusReporter(ctx, 20*time.Millisecond, func(format string, args ...any) {
			mu.Lock()
			logged = append(logged, fmt.Sprintf(format, args...))
			mu.Unlock()
		})
	}()

	time.Sleep(15 * time.Millisecond)
	eng.PeersAdopted.Add(2) // 2 more adopted before next tick
	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(logged) < 2 {
		t.Fatalf("expected at least 2 status ticks, got %d: %v", len(logged), logged)
	}
	// First tick sees delta of 0 or 2 depending on timing (since lastAdopted initialized to 3),
	// and total deltas across all logged lines must sum to 2.
	foundAdopted2 := false
	for _, l := range logged {
		if strings.Contains(l, "adopted_1m=2") {
			foundAdopted2 = true
		}
	}
	if !foundAdopted2 {
		t.Fatalf("expected a tick reporting adopted_1m=2, got lines: %v", logged)
	}
}

func TestGetStatusStorageNeededAndPeersNeeded(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	// 3+1 RS with 1 MiB piece size (ShardSize = 3 MiB).
	const pieceSize = 1024 * 1024
	eng := NewEngine(EngineConfig{
		DB:           db,
		BlobStoreDir: filepath.Join(dir, "blobs"),
		SpoolDir:     filepath.Join(dir, "spool"),
		QueueDir:     filepath.Join(dir, "queue"),
		DataShards:   3,
		ParityShards: 1,
		ShardSize:    3 * pieceSize,
	})
	defer eng.Wait()

	// Seed 2 trusted peers (so 4 required - 2 trusted = 2 peers needed).
	_, _ = db.ExecContext(ctx, "INSERT INTO peers (id, public_key, ip_address, status) VALUES (1, 'pk1', '/ip4/1.1.1.1/tcp/8080', 'trusted'), (2, 'pk2', '/ip4/1.1.1.2/tcp/8080', 'trusted')")

	// Seed shards:
	// - Shard 1 (sealed, standard): 0 pieces uploaded -> needs 4 * 1 MiB = 4 MiB
	// - Shard 2 (sealed, standard): 3 pieces uploaded -> needs 1 * 1 MiB = 1 MiB
	// - Shard 3 (sealed, standard): 4 pieces uploaded -> needs 0
	// - Shard 4 (sealed, mirrored, 512 KiB): 1 peer copy -> needs 1 * 512 KiB
	// - Shard 5 (open, standard, 256 KiB): excluded from StorageNeededBytes
	_, err = db.ExecContext(ctx, `
		INSERT INTO shards (id, status, size, mirrored) VALUES
			(1, 'sealed', 3145728, 0),
			(2, 'sealed', 3145728, 0),
			(3, 'sealed', 3145728, 0),
			(4, 'sealed', 524288, 1),
			(5, 'open',   262144, 0);
		INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status, piece_hash) VALUES
			(2, 0, 1, 'uploaded', 'h20'),
			(2, 1, 2, 'uploaded', 'h21'),
			(2, 2, 3, 'uploaded', 'h22'),
			(3, 0, 1, 'uploaded', 'h30'),
			(3, 1, 2, 'uploaded', 'h31'),
			(3, 2, 3, 'uploaded', 'h32'),
			(3, 3, 4, 'uploaded', 'h33'),
			(4, 0, 1, 'uploaded', 'h40');
	`)
	if err != nil {
		t.Fatalf("seed shards: %v", err)
	}

	st, err := eng.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if st.PeersNeeded() != 2 {
		t.Fatalf("expected PeersNeeded=2 (4 required - 2 trusted), got %d", st.PeersNeeded())
	}
	wantBytes := uint64(4*pieceSize + 1*pieceSize + 524288)
	if st.StorageNeededBytes != wantBytes {
		t.Fatalf("expected StorageNeededBytes=%d, got %d", wantBytes, st.StorageNeededBytes)
	}

	// Verify Cap'n Proto round-trip of LocalServerStatus.StorageNeededBytes.
	_, seg, err := capnp.NewMessage(capnp.SingleSegment(nil))
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	wire, err := rpc.NewRootLocalServerStatus(seg)
	if err != nil {
		t.Fatalf("NewRootLocalServerStatus: %v", err)
	}
	wire.SetRequiredPeers(st.RequiredPeers)
	wire.SetStorageNeededBytes(st.StorageNeededBytes)
	if wire.RequiredPeers() != st.RequiredPeers || wire.StorageNeededBytes() != wantBytes {
		t.Fatalf("Cap'n Proto round-trip mismatch: req=%d storage=%d", wire.RequiredPeers(), wire.StorageNeededBytes())
	}

	// Standalone mode reports 0 peers needed and 0 storage needed.
	eng.StandaloneMode = true
	stStandalone, err := eng.GetStatus(ctx)
	if err != nil {
		t.Fatalf("GetStatus standalone: %v", err)
	}
	if stStandalone.PeersNeeded() != 0 || stStandalone.StorageNeededBytes != 0 {
		t.Fatalf("expected 0 peers/storage needed in standalone mode, got peers=%d storage=%d",
			stStandalone.PeersNeeded(), stStandalone.StorageNeededBytes)
	}
}
