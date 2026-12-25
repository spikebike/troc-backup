package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/klauspost/reedsolomon"
)

// StartChallengeWorker periodically validates that peers are genuinely storing
// the data they accepted, using a cryptographically jittered interval (30s–90s)
// so remote nodes cannot predict challenge timing.
func (e *Engine) StartChallengeWorker(ctx context.Context) {
	baseInterval := e.ChallengeInterval
	if baseInterval <= 0 {
		baseInterval = time.Minute
	}
	timer := time.NewTimer(JitteredDuration(baseInterval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			e.runChallengeCycle(ctx)
			timer.Reset(JitteredDuration(baseInterval))
		}
	}
}

// TriggerChallenge manually triggers a Proof-of-Storage challenge cycle.
func (e *Engine) TriggerChallenge(ctx context.Context) {
	e.runChallengeCycle(ctx)
}

// pendingChallenge holds one challenge to issue, collected before the cursor closes.
type pendingChallenge struct {
	challengeID   int64
	shardID       int64
	pieceIndex    int
	peerID        int64
	offset        int64
	expectedData  []byte
	hashHex       string
	peerAddr      string
	peerPubKeyHex string
}

func (e *Engine) runChallengeCycle(ctx context.Context) {
	if e.Verbose {
		log.Println("ChallengeWorker: Starting Proof of Storage challenge cycle...")
	}

	// 1. Pick ONE random challenge from the pool of uploaded pieces, skipping any
	// peer still within its post-pass ChallengeCooldown window (default 10m; 0 = disabled).
	// On half of cycles, prioritize DHT-adopted peers still climbing the
	// graduated trust ramp so newcomers are verified aggressively while
	// probationary (falling back to all peers if none are ramping).
	pickChallenge := func() (pendingChallenge, error) {
		baseQuery := `
			SELECT pc.id, pc.shard_id, pc.piece_index, pc.peer_id, pc.offset, pc.expected_data, pc.piece_hash,
			       p.ip_address, p.public_key
			FROM piece_challenges pc
			JOIN outbound_pieces op ON pc.shard_id = op.shard_id AND pc.piece_index = op.piece_index AND pc.peer_id = op.peer_id
			JOIN peers p ON pc.peer_id = p.id
			WHERE op.status = 'uploaded'
			  AND p.status != 'blocked'
		`
		var baseArgs []any
		if e.ChallengeCooldown > 0 {
			cutoff := formatSQLiteTime(time.Now().UTC().Add(-e.ChallengeCooldown))
			baseQuery += " AND (p.last_challenge_pass_at IS NULL OR p.last_challenge_pass_at <= ?)"
			baseArgs = append(baseArgs, cutoff)
		}

		var picked pendingChallenge
		var qErr error = sql.ErrNoRows
		if cryptoRandIntn(2) == 0 {
			probQuery := baseQuery + `
			  AND p.source = 'dht' AND p.is_manual = 0 AND p.trust_tier >= 0 AND p.trust_tier < ?
			ORDER BY RANDOM()
			LIMIT 1
			`
			probArgs := append(append([]any{}, baseArgs...), TrustTierMax)
			qErr = e.DB.QueryRowContext(ctx, probQuery, probArgs...).Scan(
				&picked.challengeID, &picked.shardID, &picked.pieceIndex, &picked.peerID,
				&picked.offset, &picked.expectedData, &picked.hashHex, &picked.peerAddr, &picked.peerPubKeyHex)
		}
		if qErr == sql.ErrNoRows {
			qErr = e.DB.QueryRowContext(ctx, baseQuery+" ORDER BY RANDOM() LIMIT 1", baseArgs...).Scan(
				&picked.challengeID, &picked.shardID, &picked.pieceIndex, &picked.peerID,
				&picked.offset, &picked.expectedData, &picked.hashHex, &picked.peerAddr, &picked.peerPubKeyHex)
		}
		return picked, qErr
	}

	ch, err := pickChallenge()
	if err == sql.ErrNoRows {
		// Safety net: replenish any uploaded pieces with 0 challenges (e.g. legacy rows) and retry once.
		e.replenishPool(ctx)
		ch, err = pickChallenge()
	}

	if err == sql.ErrNoRows {
		if e.Verbose {
			log.Println("ChallengeWorker: No pending challenges in the pool.")
		}
		return
	} else if err != nil {
		log.Printf("ChallengeWorker: failed to query challenge: %v", err)
		return
	}

	hashBytes, _ := hex.DecodeString(ch.hashHex)

	var (
		receivedData []byte
		challengeRTT time.Duration
	)
	if e.ChallengePieceFunc != nil {
		challengeStart := time.Now()
		receivedData, err = e.ChallengePieceFunc(ctx, ch.peerID, hashBytes, uint64(ch.offset))
		challengeRTT = time.Since(challengeStart)
	} else if activeStub := e.GetActivePeer(ch.peerID); activeStub.IsValid() {
		wrapper := &CapnpPeerClient{clientStub: activeStub}
		challengeStart := time.Now()
		receivedData, err = wrapper.ChallengePiece(ctx, hashBytes, uint64(ch.offset))
		challengeRTT = time.Since(challengeStart)
	} else {
		client, dialErr := e.GetOrDialPeer(ctx, ch.peerID)
		if dialErr != nil {
			log.Printf("ChallengeWorker: failed to connect to peer %d at %s: %v", ch.peerID, ch.peerAddr, dialErr)
			e.RecordChallengeResult(ctx, ch.peerID, ch.shardID, ch.pieceIndex, "unavailable")
			return
		}
		defer client.Close()

		challengeStart := time.Now()
		receivedData, err = client.ChallengePiece(ctx, hashBytes, uint64(ch.offset))
		challengeRTT = time.Since(challengeStart)
	}

	status := "fail"
	consumeChallenge := false
	if err != nil {
		log.Printf("ChallengeWorker: ChallengePiece RPC to peer %d failed: %v", ch.peerID, err)
		if isRemotePieceMissingErr(err) {
			// The remote peer is online but no longer has this piece (e.g. after a
			// hardware failure + bare-metal DB recovery onto an empty disk). Mark
			// the piece 'lost' so RepairWorker + OutboundWorker automatically
			// re-replicate it back onto the peer (or another healthy peer).
			_, _ = e.DB.ExecContext(ctx,
				"UPDATE outbound_pieces SET status = 'lost' WHERE shard_id = ? AND piece_index = ? AND peer_id = ? AND status = 'uploaded'",
				ch.shardID, ch.pieceIndex, ch.peerID)
			_, _ = e.DB.ExecContext(ctx,
				"DELETE FROM piece_challenges WHERE shard_id = ? AND piece_index = ? AND peer_id = ?",
				ch.shardID, ch.pieceIndex, ch.peerID)
			_, _ = e.DB.ExecContext(ctx,
				"UPDATE peers SET outbound_storage_size = MAX(0, outbound_storage_size - ?) WHERE id = ?",
				e.PieceSize(), ch.peerID)
			// Audit all remaining pieces we think this peer holds in a single RTT
			// so a hardware-wiped peer gets every lost piece repaired promptly.
			go e.AuditPeerPieces(context.Background(), ch.peerID)
		}
		status = "unavailable"
	} else if bytes.Equal(receivedData, ch.expectedData) {
		status = "pass"
		e.RecordPeerRTT(ctx, ch.peerID, challengeRTT)
		// Consume single-use challenge whenever local piece data exists to replenish fresh
		// random offsets. When KeepLocalCopy=false and local data has already been purged,
		// retain the pre-sampled random challenge pool so Proof-of-Storage checks never drain to 0.
		isMirrored := e.IsShardMirrored(ctx, ch.shardID)
		if e.canReplenishPieceLocally(ctx, ch.shardID, ch.pieceIndex, isMirrored) {
			consumeChallenge = true
		}
	} else {
		// Cryptographic mismatch: remote peer returned corrupted bytes for this piece.
		// Mark the piece 'lost' so RepairWorker automatically re-replicates it to a healthy peer.
		log.Printf("ChallengeWorker: CORRUPTION DETECTED on peer %d shard %d piece %d (offset %d); marking piece lost for repair",
			ch.peerID, ch.shardID, ch.pieceIndex, ch.offset)
		_, _ = e.DB.ExecContext(ctx,
			"UPDATE outbound_pieces SET status = 'lost' WHERE shard_id = ? AND piece_index = ? AND peer_id = ? AND status = 'uploaded'",
			ch.shardID, ch.pieceIndex, ch.peerID)
		_, _ = e.DB.ExecContext(ctx,
			"DELETE FROM piece_challenges WHERE shard_id = ? AND piece_index = ? AND peer_id = ?",
			ch.shardID, ch.pieceIndex, ch.peerID)
		_, _ = e.DB.ExecContext(ctx,
			"UPDATE peers SET outbound_storage_size = MAX(0, outbound_storage_size - ?) WHERE id = ?",
			e.PieceSize(), ch.peerID)
	}

	e.RecordChallengeResult(ctx, ch.peerID, ch.shardID, ch.pieceIndex, status)
	if consumeChallenge {
		_, _ = e.DB.ExecContext(ctx, "DELETE FROM piece_challenges WHERE id = ?", ch.challengeID)
		e.replenishSinglePieceIfEmpty(ctx, ch.shardID, ch.pieceIndex, ch.peerID)
	}

	if e.Verbose {
		log.Printf("ChallengeWorker: Peer %d Piece %d result: %s", ch.peerID, ch.pieceIndex, status)
	}
}

func (e *Engine) canReplenishPieceLocally(ctx context.Context, shardID int64, pieceIndex int, isMirrored bool) bool {
	if e.QueueDir != "" {
		qIdx := pieceIndex
		if isMirrored {
			qIdx = 0
		}
		if _, err := os.Stat(filepath.Join(e.QueueDir, fmt.Sprintf("shard_%d_piece_%d", shardID, qIdx))); err == nil {
			return true
		}
	}
	if e.BlobStore == nil {
		return false
	}
	// If shard_<id>_piece_0 exists in BlobStore, local shard data is retained
	// (allowing direct 32-byte reads for data/mirrored pieces and 32-byte GF(2^8) RS
	// slice encoding across piece_0..piece_{N-1} for parity pieces).
	_, err := e.BlobStore.Stat(ctx, fmt.Sprintf("shard_%d_piece_0", shardID))
	return err == nil
}

// computePlaintextPieceSlice computes the exact length-byte plaintext (pre-peer-cipher)
// slice at offset for any mirrored, standard data, or Reed-Solomon parity piece in O(1)
// I/O and memory without loading or re-encoding the full 256 MiB piece.
func (e *Engine) computePlaintextPieceSlice(ctx context.Context, shardID int64, pieceIndex int, isMirrored bool, offset int64, length int) ([]byte, bool) {
	targetPieceSize := e.PieceSize()
	if length <= 0 || offset < 0 || offset+int64(length) > targetPieceSize {
		return nil, false
	}

	// 1. Direct QueueDir fast path if the encoded piece file is still present.
	if e.QueueDir != "" {
		qIdx := pieceIndex
		if isMirrored {
			qIdx = 0
		}
		qPath := filepath.Join(e.QueueDir, fmt.Sprintf("shard_%d_piece_%d", shardID, qIdx))
		if f, err := os.Open(qPath); err == nil {
			out := make([]byte, length)
			_, rErr := f.ReadAt(out, offset)
			f.Close()
			if rErr == nil || rErr == io.EOF {
				return out, true
			}
		}
	}

	if e.BlobStore == nil {
		return nil, false
	}
	// Verify local shard retention via piece_0 before treating missing tail pieces as zero-padded.
	if _, err := e.BlobStore.Stat(ctx, fmt.Sprintf("shard_%d_piece_0", shardID)); err != nil {
		return nil, false
	}

	readPaddedDataSlice := func(dataIdx int) ([]byte, bool) {
		out := make([]byte, length)
		key := fmt.Sprintf("shard_%d_piece_%d", shardID, dataIdx)
		rawSize, err := e.BlobStore.Stat(ctx, key)
		if err != nil {
			if dataIdx == 0 {
				return nil, false
			}
			// Auto-sealed shard smaller than dataIdx * targetPieceSize: piece is all zero-padding.
			return out, true
		}
		if offset >= rawSize {
			return out, true
		}
		toRead := min(int64(length), rawSize-offset)
		rc, err := e.BlobStore.GetRange(ctx, key, offset, toRead)
		if err != nil {
			return nil, false
		}
		_, rErr := io.ReadFull(rc, out[:toRead])
		rc.Close()
		if rErr != nil && rErr != io.EOF && rErr != io.ErrUnexpectedEOF {
			return nil, false
		}
		return out, true
	}

	if isMirrored {
		return readPaddedDataSlice(0)
	}
	if pieceIndex >= 0 && pieceIndex < e.DataShards {
		return readPaddedDataSlice(pieceIndex)
	}
	if pieceIndex >= e.DataShards && pieceIndex < e.DataShards+e.ParityShards && e.ParityShards > 0 {
		rs, err := reedsolomon.New(e.DataShards, e.ParityShards)
		if err != nil {
			return nil, false
		}
		slices := make([][]byte, e.DataShards+e.ParityShards)
		for i := 0; i < e.DataShards; i++ {
			s, ok := readPaddedDataSlice(i)
			if !ok {
				return nil, false
			}
			slices[i] = s
		}
		for i := 0; i < e.ParityShards; i++ {
			slices[e.DataShards+i] = make([]byte, length)
		}
		if err := rs.Encode(slices); err != nil {
			return nil, false
		}
		return slices[pieceIndex], true
	}
	return nil, false
}

type pieceToRefill struct {
	shardID    int64
	pieceIndex int
	peerID     int64
	parentHash string
	sequence   uint64
	isMirrored bool
	peerPubKey string
}

func (e *Engine) replenishSinglePieceIfEmpty(ctx context.Context, shardID int64, pieceIndex int, peerID int64) {
	var rem int
	if err := e.DB.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM piece_challenges WHERE shard_id = ? AND piece_index = ? AND peer_id = ?",
		shardID, pieceIndex, peerID,
	).Scan(&rem); err != nil || rem > 0 {
		return
	}
	var t pieceToRefill
	err := e.DB.QueryRowContext(ctx, `
		SELECT op.shard_id, op.piece_index, op.peer_id, COALESCE(s.hash, ''), COALESCE(s.sequence, 0), s.mirrored, p.public_key
		FROM outbound_pieces op
		JOIN shards s ON op.shard_id = s.id
		JOIN peers p ON op.peer_id = p.id
		WHERE op.shard_id = ? AND op.piece_index = ? AND op.peer_id = ? AND op.status = 'uploaded'
	`, shardID, pieceIndex, peerID).Scan(&t.shardID, &t.pieceIndex, &t.peerID, &t.parentHash, &t.sequence, &t.isMirrored, &t.peerPubKey)
	if err != nil {
		return
	}
	e.refillChallengeTargets(ctx, []pieceToRefill{t})
}

func (e *Engine) replenishPool(ctx context.Context) {
	// Refill uploaded pieces whose challenge pool has been exhausted (COUNT = 0).
	query := `
		SELECT op.shard_id, op.piece_index, op.peer_id, COALESCE(s.hash, '') as parent_hash, COALESCE(s.sequence, 0) as sequence, s.mirrored, p.public_key
		FROM outbound_pieces op
		JOIN shards s ON op.shard_id = s.id
		JOIN peers p ON op.peer_id = p.id
		LEFT JOIN piece_challenges pc ON op.shard_id = pc.shard_id AND op.piece_index = pc.piece_index AND op.peer_id = pc.peer_id
		WHERE op.status = 'uploaded'
		GROUP BY op.shard_id, op.piece_index, op.peer_id
		HAVING COUNT(pc.id) = 0
	`
	rows, err := e.DB.QueryContext(ctx, query)
	if err != nil {
		return
	}
	defer rows.Close()

	var targets []pieceToRefill
	for rows.Next() {
		var t pieceToRefill
		if err := rows.Scan(&t.shardID, &t.pieceIndex, &t.peerID, &t.parentHash, &t.sequence, &t.isMirrored, &t.peerPubKey); err == nil {
			targets = append(targets, t)
		}
	}
	rows.Close()

	e.refillChallengeTargets(ctx, targets)
}

func (e *Engine) refillChallengeTargets(ctx context.Context, targets []pieceToRefill) {
	targetPieceSize := e.PieceSize()
	if targetPieceSize < 32 {
		return
	}
	maxOffset := int(targetPieceSize - 32)
	numChallenges := e.ChallengesPerPiece
	if numChallenges <= 0 {
		numChallenges = 8
	}

	for _, t := range targets {
		if !e.canReplenishPieceLocally(ctx, t.shardID, t.pieceIndex, t.isMirrored) {
			continue
		}
		hashHex := e.GetPieceHash(ctx, t.shardID, t.pieceIndex, t.peerID)
		if hashHex == "" {
			continue
		}

		inserted := 0
		for i := 0; i < numChallenges; i++ {
			offset := 0
			if maxOffset > 0 {
				offset = cryptoRandIntn(maxOffset)
			}
			expectedData, ok := e.computePlaintextPieceSlice(ctx, t.shardID, t.pieceIndex, t.isMirrored, int64(offset), 32)
			if !ok {
				break
			}
			if e.peerEncryptionEnabled() {
				if err := XORPeerPieceRangeAt(expectedData, uint64(offset), e.MasterKey, t.peerPubKey, t.parentHash, t.sequence, t.pieceIndex); err != nil {
					break
				}
			}
			e.InsertPieceChallenge(ctx, t.shardID, t.pieceIndex, t.peerID, hashHex, offset, expectedData)
			inserted++
		}

		if inserted > 0 && e.Verbose {
			log.Printf("ChallengeWorker: Replenished %d challenges for Peer %d Shard %d Piece %d", inserted, t.peerID, t.shardID, t.pieceIndex)
		}
	}
}

// isRemotePieceMissingErr reports whether a ChallengePiece RPC error indicates
// that the remote peer is reachable and explicitly does not have the piece on disk.
func isRemotePieceMissingErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not actively tracked") ||
		strings.Contains(msg, "no such file") ||
		strings.Contains(msg, "failed to stat shard file") ||
		strings.Contains(msg, "not found") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "nosuchkey")
}
