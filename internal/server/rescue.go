package server

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/libp2p/go-libp2p/core/peer"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/rpc"
)

var sqliteMagicHeader = []byte("SQLite format 3\x00")

// ProbeSpecialRescueItems queries a peer for mirrored special rescue shards and
// returns them sorted by SequenceNumber descending (newest snapshot first).
func ProbeSpecialRescueItems(ctx context.Context, peerNode rpc.PeerNode) ([]rpc.Metadata, error) {
	req, release := peerNode.ListSpecialItems(ctx, nil)
	defer release()
	res, err := req.Struct()
	if err != nil {
		return nil, fmt.Errorf("list special items: %w", err)
	}
	items, _ := res.Items()
	if items.Len() == 0 {
		return nil, fmt.Errorf("no special pieces found on peer")
	}

	var special []rpc.Metadata
	for i := 0; i < items.Len(); i++ {
		s := rpc.MetadataFromCapnp(items.At(i))
		if s.IsSpecial && s.Hash != "" {
			special = append(special, s)
		}
	}
	if len(special) == 0 {
		return nil, fmt.Errorf("no special mirrored shards found")
	}

	sort.SliceStable(special, func(i, j int) bool {
		return special[i].SequenceNumber > special[j].SequenceNumber
	})
	return special, nil
}

// AttemptRescue attempts to recover the server database from a peer that has a mirrored copy of the special metadata shard.
func (e *Engine) AttemptRescue(ctx context.Context, peerNode rpc.PeerNode, pid peer.ID, destDir string) error {
	if e.Verbose {
		log.Println("RESCUE: Attempting to recover database from peer...")
	}

	candidates, err := ProbeSpecialRescueItems(ctx, peerNode)
	if err != nil {
		return err
	}
	return e.AttemptRescueWithItems(ctx, candidates, pid, destDir)
}

// AttemptRescueWithItems tries the provided special rescue shard candidates (ordered
// newest-first) from pid until one passes BLAKE3 MAC, AEAD decryption, tar/zstd
// extraction, and mandatory SQLite server.db validation.
func (e *Engine) AttemptRescueWithItems(ctx context.Context, candidates []rpc.Metadata, pid peer.ID, destDir string) error {
	if len(candidates) == 0 {
		return fmt.Errorf("no special mirrored shards provided")
	}

	var firstErr error
	for _, targetPiece := range candidates {
		if err := e.rescueSinglePiece(ctx, targetPiece, pid, destDir); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if e.Verbose {
				log.Printf("RESCUE: Candidate shard %s (seq=%d) from peer %s failed: %v",
					targetPiece.Hash[:min(12, len(targetPiece.Hash))], targetPiece.SequenceNumber, pid, err)
			}
			continue
		}
		return nil
	}
	return firstErr
}

func (e *Engine) rescueSinglePiece(ctx context.Context, targetPiece rpc.Metadata, pid peer.ID, destDir string) error {
	// 1. Download the piece
	hashHex := targetPiece.Hash

	buf := new(bytes.Buffer)
	if err := e.PullPieceRaw(ctx, pid, hashHex, buf); err != nil {
		return fmt.Errorf("pull piece direct: %w", err)
	}
	data := buf.Bytes()

	if e.Verbose {
		log.Printf("RESCUE: Downloaded %d bytes (seq=%d) from peer", len(data), targetPiece.SequenceNumber)
	}

	// Unwrap per-peer XChaCha20 stream encryption using our MasterKey + the peer's public key
	// and the piece metadata returned by ListSpecialItems (works with zero local DB).
	if e.peerEncryptionEnabled() {
		peerPubKeyHex, err := crypto.PubKeyHexForPeer(e.Host, pid)
		if err != nil {
			return fmt.Errorf("extract peer public key for rescue decryption: %w", err)
		}
		if err := XORPeerPieceBytes(data, e.MasterKey, peerPubKeyHex, targetPiece.ParentShardHash, targetPiece.SequenceNumber, targetPiece.PieceIndex); err != nil {
			return fmt.Errorf("per-peer rescue decryption failed: %w", err)
		}
	}

	// 2. Verify keyed BLAKE3 MAC (first 64 bytes).
	// Check untrimmed data first (self_backup pads before encryption so no trailing
	// zeros exist); only fall back to trimming trailing zeros for legacy zero-padded shards.
	verifyMAC := func(candidate []byte) ([]byte, bool) {
		if len(candidate) < crypto.RecoveryMACSize {
			return nil, false
		}
		mac := candidate[:crypto.RecoveryMACSize]
		ct := candidate[crypto.RecoveryMACSize:]
		if crypto.VerifyRecoveryShard(e.MasterKey, mac, ct) {
			return ct, true
		}
		return nil, false
	}

	ciphertext, ok := verifyMAC(data)
	if !ok {
		trimmed := data
		for len(trimmed) > 0 && trimmed[len(trimmed)-1] == 0 {
			trimmed = trimmed[:len(trimmed)-1]
		}
		ciphertext, ok = verifyMAC(trimmed)
	}
	if !ok {
		return fmt.Errorf("recovery shard MAC verification failed (corruption or malicious peer)")
	}

	// 3. Decrypt Bundle
	decryptedBundle, err := crypto.Decrypt(e.MasterKey, ciphertext)
	if err != nil {
		return fmt.Errorf("bundle decryption failed (wrong mnemonic or corruption): %w", err)
	}

	// 4. Unpack Bundle into an isolated staging directory first so a malformed or
	// incomplete archive never clobbers destDir or succeeds without a valid server.db.
	const (
		maxRescueZstdWindow uint64 = 64 << 20
		maxRescueEntryBytes int64  = 4 << 30
	)
	decoder, err := zstd.NewReader(bytes.NewReader(decryptedBundle),
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(maxRescueZstdWindow),
		zstd.WithDecoderMaxWindow(maxRescueZstdWindow),
	)
	if err != nil {
		return fmt.Errorf("zstd init failed: %w", err)
	}
	defer decoder.Close()

	if err := os.MkdirAll(destDir, 0755); err != nil {
		return fmt.Errorf("failed to create destination dir: %w", err)
	}
	stageDir, err := os.MkdirTemp(destDir, ".rescue_stage_*")
	if err != nil {
		return fmt.Errorf("failed to create rescue staging dir: %w", err)
	}
	defer os.RemoveAll(stageDir)

	tr := tar.NewReader(decoder)
	var extractedNames []string
	var serverDBBytes int64

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("tar read error: %w", err)
		}

		cleanName := filepath.Base(hdr.Name)
		if cleanName == "" || cleanName == "." || cleanName == ".." {
			continue
		}
		if hdr.Size > maxRescueEntryBytes {
			return fmt.Errorf("recovered entry %s size %d exceeds maximum %d", cleanName, hdr.Size, maxRescueEntryBytes)
		}
		stagePath := filepath.Join(stageDir, cleanName)
		perm := os.FileMode(0644)
		if cleanName == "server.yaml" || cleanName == "server.db" || cleanName == "peers.json" {
			perm = 0600
		}
		outFile, err := os.OpenFile(stagePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			return fmt.Errorf("failed to create recovered file %s: %w", stagePath, err)
		}
		if err := outFile.Chmod(perm); err != nil {
			outFile.Close()
			return fmt.Errorf("failed to chmod %s: %w", stagePath, err)
		}

		written, copyErr := io.Copy(outFile, io.LimitReader(tr, maxRescueEntryBytes+1))
		closeErr := outFile.Close()
		if copyErr != nil {
			return fmt.Errorf("failed to write data to %s: %w", stagePath, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("failed to flush %s: %w", stagePath, closeErr)
		}
		if written > maxRescueEntryBytes {
			return fmt.Errorf("recovered entry %s exceeded maximum size %d", cleanName, maxRescueEntryBytes)
		}
		if cleanName == "server.db" {
			serverDBBytes = written
		}
		extractedNames = append(extractedNames, cleanName)
	}

	// 5. Require a non-empty, structurally valid SQLite 3 server.db before committing!
	stagedDB := filepath.Join(stageDir, "server.db")
	if serverDBBytes < int64(len(sqliteMagicHeader)) {
		return fmt.Errorf("rescue bundle is missing a valid non-empty server.db (got %d bytes)", serverDBBytes)
	}
	dbFile, err := os.Open(stagedDB)
	if err != nil {
		return fmt.Errorf("open staged server.db: %w", err)
	}
	var magic [16]byte
	_, magicErr := io.ReadFull(dbFile, magic[:])
	dbFile.Close()
	if magicErr != nil || !bytes.Equal(magic[:], sqliteMagicHeader) {
		return fmt.Errorf("recovered server.db is not a valid SQLite 3 database")
	}

	// Promote staged files into destDir.
	seen := make(map[string]bool, len(extractedNames))
	for _, name := range extractedNames {
		if seen[name] {
			continue
		}
		seen[name] = true
		src := filepath.Join(stageDir, name)
		dst := filepath.Join(destDir, name)
		if err := os.Rename(src, dst); err != nil {
			return fmt.Errorf("install recovered file %s: %w", dst, err)
		}
		if e.Verbose {
			log.Printf("RESCUE: Recovered file: %s", dst)
		}
	}

	// Generate add_recovered_peers.sh script with shell-escaped endpoints and owner-only permissions.
	peersJSONPath := filepath.Join(destDir, "peers.json")
	if peersData, err := os.ReadFile(peersJSONPath); err == nil {
		scriptPath := filepath.Join(destDir, "add_recovered_peers.sh")
		var sb strings.Builder
		sb.WriteString("#!/bin/bash\necho 'Adding recovered peers...'\n")

		var discoveryList []PeerDiscoveryInfo
		if err := json.Unmarshal(peersData, &discoveryList); err == nil {
			for _, p := range discoveryList {
				if len(p.Endpoints) > 0 && strings.TrimSpace(p.Endpoints[0]) != "" {
					escaped := strings.ReplaceAll(p.Endpoints[0], "'", `'\''`)
					fmt.Fprintf(&sb, "./client addpeer '%s'\n", escaped)
				}
			}
			_ = os.WriteFile(scriptPath, []byte(sb.String()), 0700)
			if e.Verbose {
				log.Printf("RESCUE: Generated peer recovery script at %s", scriptPath)
			}
		}
	}

	if e.Verbose {
		log.Printf("RESCUE: SUCCESS! Recovered bundle (seq=%d) to %s", targetPiece.SequenceNumber, destDir)
	}
	return nil
}
