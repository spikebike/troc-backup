package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatusWebServerEndpointsAndReadOnlyGuards(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	eng := NewEngine(EngineConfig{
		DB:               db,
		BlobStoreDir:     filepath.Join(dir, "blobs"),
		SpoolDir:         filepath.Join(dir, "spool"),
		QueueDir:         filepath.Join(dir, "queue"),
		DataShards:       3,
		ParityShards:     1,
		ShardSize:        12 * 1024 * 1024,
		KeepLocalCopy:    false,
		SealIdleDuration: 15 * time.Minute,
	})
	defer eng.Wait()

	// Seed 1 sealed shard (fully replicated), 1 open shard (3 MiB), and 2 peers (1 trusted, 1 rejected).
	_, _ = db.Exec("INSERT INTO shards (id, status, size, mirrored, total_pieces) VALUES (1, 'sealed', 12582912, 0, 4)")
	_, _ = db.Exec("INSERT INTO shards (id, status, size, mirrored, total_pieces) VALUES (2, 'open', 3145728, 0, 0)")
	_, _ = db.Exec("INSERT INTO blobs (hash, size, special) VALUES ('aabb', 1024, 0)")
	_, _ = db.Exec("INSERT INTO peers (id, public_key, ip_address, status, is_manual, source, rtt_ms, outbound_storage_size, current_storage_size, inbound_bytes, outbound_bytes) VALUES (1, '11112222333344445555666677778888', '/ip4/203.0.113.10/tcp/8080', 'trusted', 1, 'manual', 12.5, 4194304, 4194304, 1000, 2000)")
	_, _ = db.Exec("INSERT INTO peers (id, public_key, ip_address, status, is_manual, source, rtt_ms, rejection_reason) VALUES (2, '9999aaaabbbbccccddddeeeeffff0000', '/ip4/198.51.100.2/tcp/8080', 'rejected', 0, 'dht', 1.2, 'rtt 1.2ms < min 4.0ms')")
	for p := 0; p < 4; p++ {
		_, _ = db.Exec("INSERT INTO outbound_pieces (shard_id, piece_index, peer_id, status) VALUES (1, ?, 1, 'uploaded')", p)
	}

	sws, err := StartStatusWebServer(ctx, eng, StatusWebConfig{
		ListenAddress:  "127.0.0.1:0",
		RefreshSeconds: 5,
		NodeName:       "test-node",
	})
	if err != nil {
		t.Fatalf("StartStatusWebServer: %v", err)
	}
	defer sws.Close()

	// 1. GET / serves embedded HTML dashboard.
	resp, err := http.Get(sws.URL() + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status=%d, want 200", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("GET / content-type=%q, want text/html", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(body), "/api/status") {
		t.Fatalf("expected dashboard HTML to poll /api/status")
	}

	// 2. GET /api/status returns accurate metrics and sanitized peers.
	resp, err = http.Get(sws.URL() + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var payload statusWebPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		resp.Body.Close()
		t.Fatalf("decode /api/status: %v", err)
	}
	resp.Body.Close()

	if payload.Server.NodeName != "test-node" || payload.Server.DataShards != 3 || payload.Server.ParityShards != 1 || payload.Server.RefreshSeconds != 5 {
		t.Fatalf("unexpected server info: %+v", payload.Server)
	}
	if payload.Status.TotalShards != 1 || payload.Status.FullyReplicatedShards != 1 || payload.Status.QueuedBytes != 3145728 {
		t.Fatalf("unexpected status metrics: %+v", payload.Status)
	}
	if payload.Status.TrustedPeers != 1 || payload.Status.RejectedPeers != 1 || payload.Status.RequiredPeers != 4 {
		t.Fatalf("unexpected peer counts: %+v", payload.Status)
	}
	if payload.TotalBlobs != 1 {
		t.Fatalf("expected total_blobs=1, got %d", payload.TotalBlobs)
	}
	if len(payload.Peers) != 2 {
		t.Fatalf("expected 2 peers, got %d", len(payload.Peers))
	}
	for _, p := range payload.Peers {
		if len(p.ShortKey) > 16 {
			t.Fatalf("expected ShortKey truncated to <= 16 chars, got %q", p.ShortKey)
		}
	}

	// 3. Strictly read-only: POST must be rejected with 405 Method Not Allowed.
	postResp, err := http.Post(sws.URL()+"/api/status", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST /api/status: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/status status=%d, want 405", postResp.StatusCode)
	}
}

func TestStatusWebServerAuthToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	db, err := InitDB(filepath.Join(dir, "server.db"))
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	eng := NewEngine(EngineConfig{DB: db, BlobStoreDir: filepath.Join(dir, "blobs")})
	defer eng.Wait()

	sws, err := StartStatusWebServer(ctx, eng, StatusWebConfig{
		ListenAddress: "127.0.0.1:0",
		AuthToken:     "s3cr3t-token",
	})
	if err != nil {
		t.Fatalf("StartStatusWebServer: %v", err)
	}
	defer sws.Close()

	// Unauthenticated request -> 401.
	resp, err := http.Get(sws.URL() + "/api/status")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", resp.StatusCode)
	}

	// Bearer token -> 200.
	req, _ := http.NewRequest(http.MethodGet, sws.URL()+"/api/status", nil)
	req.Header.Set("Authorization", "Bearer s3cr3t-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("bearer GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d", resp.StatusCode)
	}

	// HTTP Basic Auth (password = token) -> 200.
	req2, _ := http.NewRequest(http.MethodGet, sws.URL()+"/", nil)
	req2.SetBasicAuth("admin", "s3cr3t-token")
	resp, err = http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("basic auth GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with basic auth token, got %d", resp.StatusCode)
	}

	// Verify CSP on / uses SHA-256 script hash (not 'unsafe-inline' in script-src) and Referrer-Policy.
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'sha256-") || strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("expected SHA-256 script-src CSP without unsafe-inline scripts, got %q", csp)
	}
	if resp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("expected Referrer-Policy=no-referrer, got %q", resp.Header.Get("Referrer-Policy"))
	}

	// Wrong-length and same-length wrong tokens must both return 401 cleanly.
	for _, bad := range []string{"", "short", "s3cr3t-tokeN", strings.Repeat("x", 512)} {
		rBad, _ := http.NewRequest(http.MethodGet, sws.URL()+"/api/status", nil)
		rBad.Header.Set("Authorization", "Bearer "+bad)
		badResp, badErr := http.DefaultClient.Do(rBad)
		if badErr != nil {
			t.Fatalf("bad bearer GET (%d chars): %v", len(bad), badErr)
		}
		badResp.Body.Close()
		if badResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for bad token len=%d, got %d", len(bad), badResp.StatusCode)
		}
	}
}

func TestServerDefenseInDepthDBPermissionsAndStatusWebLoopbackCheck(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "server_state.db")

	// Pre-create loose 0644 file to verify InitDB tightens existing DB files + WAL/SHM to 0600.
	if err := os.WriteFile(dbPath, nil, 0644); err != nil {
		t.Fatalf("pre-create loose db: %v", err)
	}
	if err := os.Chmod(dbPath, 0644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}

	db, err := InitDB(dbPath)
	if err != nil {
		t.Fatalf("InitDB: %v", err)
	}
	defer db.Close()

	for _, candidate := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		info, statErr := os.Stat(candidate)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			t.Fatalf("stat %s: %v", candidate, statErr)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Fatalf("expected %s permissions 0600, got %04o", candidate, got)
		}
	}

	// Verify loopback vs non-loopback detection and non-loopback unauthenticated bind warning.
	if !isLoopbackListenAddr("127.0.0.1:8081") || !isLoopbackListenAddr("[::1]:8081") || !isLoopbackListenAddr("localhost:8081") {
		t.Fatalf("expected loopback addresses to be recognized as loopback")
	}
	if isLoopbackListenAddr("0.0.0.0:8081") || isLoopbackListenAddr("[::]:8081") || isLoopbackListenAddr(":8081") || isLoopbackListenAddr("192.168.1.10:8081") {
		t.Fatalf("expected wildcard / LAN addresses to be recognized as non-loopback")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	eng := NewEngine(EngineConfig{DB: db, BlobStoreDir: filepath.Join(dir, "blobs")})
	defer eng.Wait()

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	sws, err := StartStatusWebServer(ctx, eng, StatusWebConfig{
		ListenAddress: "0.0.0.0:0",
		AuthToken:     "",
	})
	if err != nil {
		t.Fatalf("StartStatusWebServer 0.0.0.0:0: %v", err)
	}
	_ = sws.Close()

	if !strings.Contains(logBuf.String(), "WARNING: status_web is listening on non-loopback address") {
		t.Fatalf("expected security warning when binding status_web to 0.0.0.0 without AuthToken, got logs: %q", logBuf.String())
	}
}
