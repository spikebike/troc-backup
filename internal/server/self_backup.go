package server

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"p2p-backup/internal/crypto"
)

// DefaultRetainedSelfBackups is the number of most recent server self-backup
// mirrored rescue shards retained locally and on swarm peers; older superseded
// snapshots are automatically released and garbage-collected after each backup.
const DefaultRetainedSelfBackups = 2

// PeerDiscoveryInfo stores endpoint information for a peer during recovery.
type PeerDiscoveryInfo struct {
	PublicKey string   `json:"pubkey"`
	Endpoints []string `json:"endpoints"`
	Status    string   `json:"status"`
}

// StartSelfBackupWorker periodically snapshots and backups the server's own database.
func (e *Engine) StartSelfBackupWorker(ctx context.Context) {
	if e.SelfBackupIntervalMinutes <= 0 || len(e.MasterKey) == 0 {
		if e.Verbose {
			log.Println("SelfBackupWorker: disabled (no interval or no master key)")
		}
		return
	}

	ticker := time.NewTicker(time.Duration(e.SelfBackupIntervalMinutes) * time.Minute)
	defer ticker.Stop()

	// Run once at startup
	go e.RunSelfBackup(ctx)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.RunSelfBackup(ctx)
		}
	}
}

// RunSelfBackup creates a consistent snapshot of the server database, encrypts it, and stores it in a special shard.
func (e *Engine) RunSelfBackup(ctx context.Context) {
	if e.Verbose {
		log.Println("SelfBackupWorker: Starting backup of server database...")
	}

	// 1. Create a consistent snapshot using VACUUM INTO inside an isolated 0700
	// temporary directory so unprivileged local users cannot read the snapshot in /tmp.
	tmpDir, err := os.MkdirTemp("", "tbr_self_backup_*")
	if err != nil {
		log.Printf("SelfBackupWorker: failed to create private snapshot dir: %v", err)
		return
	}
	_ = os.Chmod(tmpDir, 0700)
	defer os.RemoveAll(tmpDir)

	tempSnapshot := filepath.Join(tmpDir, "snapshot.db")
	escapedSnapshot := strings.ReplaceAll(tempSnapshot, "'", "''")

	_, err = e.DB.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escapedSnapshot))
	if err != nil {
		log.Printf("SelfBackupWorker: failed to create snapshot: %v", err)
		return
	}
	_ = os.Chmod(tempSnapshot, 0600)

	// 2. Read snapshot
	dbData, err := os.ReadFile(tempSnapshot)
	if err != nil {
		log.Printf("SelfBackupWorker: failed to read snapshot: %v", err)
		return
	}

	// 3. Collect Peer discovery info
	rows, err := e.DB.QueryContext(ctx, "SELECT public_key, ip_address, status FROM peers WHERE status NOT IN ('blocked', 'rejected')")
	if err != nil {
		log.Printf("SelfBackupWorker: failed to query peers: %v", err)
		return
	}
	defer rows.Close()

	var discoveryList []PeerDiscoveryInfo
	for rows.Next() {
		var pubKey, ip, status string
		if err := rows.Scan(&pubKey, &ip, &status); err == nil {
			discoveryList = append(discoveryList, PeerDiscoveryInfo{
				PublicKey: pubKey,
				Endpoints: []string{ip},
				Status:    status,
			})
		}
	}
	rows.Close()

	peerMapJSON, err := json.Marshal(discoveryList)
	if err != nil {
		log.Printf("SelfBackupWorker: failed to marshal peer map: %v", err)
		return
	}

	// 4. Construct Recovery Bundle
	var buf bytes.Buffer
	enc, _ := zstd.NewWriter(&buf)
	tw := tar.NewWriter(enc)

	if dbData != nil {
		hdr := &tar.Header{Name: "server.db", Size: int64(len(dbData)), Mode: 0644}
		tw.WriteHeader(hdr)
		tw.Write(dbData)
	}

	if peerMapJSON != nil {
		hdr := &tar.Header{Name: "peers.json", Size: int64(len(peerMapJSON)), Mode: 0644}
		tw.WriteHeader(hdr)
		tw.Write(peerMapJSON)
	}

	if e.ConfigPath != "" {
		configData, err := os.ReadFile(e.ConfigPath)
		if err == nil {
			hdr := &tar.Header{Name: "server.yaml", Size: int64(len(configData)), Mode: 0644}
			tw.WriteHeader(hdr)
			tw.Write(configData)
		}
	}

	tw.Close()
	enc.Close()

	bundleLen := buf.Len()

	// Padding Logic: Ensure the final authenticated + encrypted piece matches the
	// configured piece size (default 256MB), leaving room for AEAD (24 nonce + 16 tag)
	// and the 64-byte recovery MAC so encodeMirroredShard never truncates it.
	blockSize := 256 * 1024 * 1024
	if e.ShardSize > 0 && e.DataShards > 0 {
		if pieceSize := int(e.ShardSize / int64(e.DataShards)); pieceSize > 0 {
			blockSize = pieceSize
		}
	}
	const overhead = 40 + crypto.RecoveryMACSize

	targetSize := ((bundleLen + overhead + blockSize - 1) / blockSize) * blockSize
	paddingLen := targetSize - overhead - bundleLen

	bundle := make([]byte, bundleLen+paddingLen)
	copy(bundle[:bundleLen], buf.Bytes())

	if paddingLen > 0 {
		if _, err := crypto.ReadRand(bundle[bundleLen:]); err != nil {
			log.Printf("SelfBackupWorker: failed to generate padding: %v", err)
			// Non-fatal, we'll just have zero padding
		}
	}

	// 5. Encrypt Bundle
	ciphertext, err := crypto.Encrypt(e.MasterKey, bundle)
	if err != nil {
	        log.Printf("SelfBackupWorker: failed to encrypt bundle: %v", err)
	        return
	}

	// 5.5 Authenticate the ciphertext with a keyed BLAKE3 MAC
	mac := crypto.SignRecoveryShard(e.MasterKey, ciphertext)
	// Prepend MAC (64 bytes)
	authenticatedCiphertext := make([]byte, crypto.RecoveryMACSize+len(ciphertext))
	copy(authenticatedCiphertext[:crypto.RecoveryMACSize], mac)
	copy(authenticatedCiphertext[crypto.RecoveryMACSize:], ciphertext)
	ciphertext = authenticatedCiphertext

	// 6. Ingest into a Special Dedicated Shard with a strictly monotonic sequence number
	blobHash := crypto.Hash(ciphertext)
	blobHashHex := fmt.Sprintf("%x", blobHash)
	nowSeq := uint64(time.Now().Unix())

	e.mu.Lock()
	var prevMaxSeq uint64
	_ = e.DB.QueryRowContext(ctx, "SELECT COALESCE(MAX(sequence), 0) FROM shards WHERE mirrored = 1").Scan(&prevMaxSeq)
	if nowSeq <= prevMaxSeq {
		nowSeq = prevMaxSeq + 1
	}
	res, err := e.DB.ExecContext(ctx, "INSERT INTO shards (status, size, sequence, mirrored, total_pieces) VALUES ('sealed', ?, ?, 1, 1)", len(ciphertext), nowSeq)
	if err != nil {
		e.mu.Unlock()
		log.Printf("SelfBackupWorker: failed to create dedicated mirrored shard: %v", err)
		return
	}
	shardID, _ := res.LastInsertId()
	
	_, err = e.DB.ExecContext(ctx, "INSERT OR IGNORE INTO blobs (hash, size, special) VALUES (?, ?, 1)", blobHashHex, len(ciphertext))
	if err != nil {
		e.mu.Unlock()
		log.Printf("SelfBackupWorker: failed to insert blob: %v", err)
		return
	}
	_, _ = e.DB.ExecContext(ctx, "INSERT OR IGNORE INTO blob_owners (blob_hash, client_id) VALUES (?, ?)", blobHashHex, OwnerIDSystemSelfBackup)

	_, err = e.DB.ExecContext(ctx, "INSERT INTO blob_locations (blob_hash, shard_id, piece_index, offset, length, sequence) VALUES (?, ?, 0, 0, ?, 0)", blobHashHex, shardID, len(ciphertext))
	if err != nil {
		e.mu.Unlock()
		log.Printf("SelfBackupWorker: failed to insert blob location: %v", err)
		return
	}
	e.mu.Unlock()

	shardKey := fmt.Sprintf("shard_%d_piece_0", shardID)
	if err := e.BlobStore.Put(ctx, shardKey, bytes.NewReader(ciphertext), int64(len(ciphertext))); err != nil {
		log.Printf("SelfBackupWorker: failed to write shard file: %v", err)
		return
	}

	e.wg.Add(1)
	e.encodeShard(shardID)

	if e.Verbose {
		log.Printf("SelfBackupWorker: Server database backup completed in dedicated shard %d. Hash: %s", shardID, blobHashHex)
	}

	e.pruneSupersededSelfBackups(ctx, DefaultRetainedSelfBackups)
}

// pruneSupersededSelfBackups retains the newest keepCount self-backup mirrored
// shards (owned exclusively by OwnerIDSystemSelfBackup) and releases any older
// snapshots locally and across all swarm peers via deleteWastedShard.
func (e *Engine) pruneSupersededSelfBackups(ctx context.Context, keepCount int) {
	if e.DB == nil || keepCount <= 0 {
		return
	}

	rows, err := e.DB.QueryContext(ctx, `
		SELECT s.id
		FROM shards s
		WHERE s.mirrored = 1
		  AND s.status = 'sealed'
		  AND EXISTS (
			SELECT 1 FROM blob_locations bl
			JOIN blob_owners bo ON bo.blob_hash = bl.blob_hash
			WHERE bl.shard_id = s.id AND bo.client_id = ?
		  )
		  AND NOT EXISTS (
			SELECT 1 FROM blob_locations bl
			JOIN blob_owners bo ON bo.blob_hash = bl.blob_hash
			WHERE bl.shard_id = s.id AND bo.client_id != ?
		  )
		ORDER BY s.id DESC
	`, OwnerIDSystemSelfBackup, OwnerIDSystemSelfBackup)
	if err != nil {
		return
	}
	var shardIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			shardIDs = append(shardIDs, id)
		}
	}
	rows.Close()

	if len(shardIDs) <= keepCount {
		return
	}

	for _, oldShardID := range shardIDs[keepCount:] {
		if ctx.Err() != nil {
			return
		}
		// Mark the superseded self-backup blob & ownership row deleted so deleteWastedShard
		// purges the unreferenced blobs/blob_owners metadata in the same transaction.
		_, _ = e.DB.ExecContext(ctx, `
			UPDATE blob_owners
			SET deleted_at = CURRENT_TIMESTAMP
			WHERE client_id = ?
			  AND blob_hash IN (SELECT blob_hash FROM blob_locations WHERE shard_id = ?)
		`, OwnerIDSystemSelfBackup, oldShardID)
		_, _ = e.DB.ExecContext(ctx, `
			UPDATE blobs
			SET ref_count = 0, deleted_at = CURRENT_TIMESTAMP
			WHERE special = 1
			  AND hash IN (SELECT blob_hash FROM blob_locations WHERE shard_id = ?)
			  AND NOT EXISTS (
				SELECT 1 FROM blob_owners bo WHERE bo.blob_hash = blobs.hash AND bo.deleted_at IS NULL
			  )
		`, oldShardID)

		if err := e.deleteWastedShard(ctx, oldShardID); err != nil {
			log.Printf("SelfBackupWorker: failed to prune superseded self-backup shard %d: %v", oldShardID, err)
		} else if e.Verbose {
			log.Printf("SelfBackupWorker: Pruned superseded self-backup shard %d (retaining newest %d)", oldShardID, keepCount)
		}
	}
}
