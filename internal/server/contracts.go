package server

import (
	"context"
	crypto_rand "crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/chacha20"
	"lukechampine.com/blake3"
)

const (
	ContractStatusActive      = "active"
	ContractStatusNonRenewing = "non_renewing"
	ContractStatusExpired     = "expired"
)

// PeerContract represents a minimal bilateral storage contract with a remote peer.
// Both sides agree on a symmetric quota_bytes and duration; near expiry each side
// may optionally double (up to max_contract_days), stay flat, reduce, or decline
// renewal without any reputation penalty.
type PeerContract struct {
	PeerID          int64
	QuotaBytes      int64
	DurationSeconds int64
	StartedAt       time.Time
	ExpiresAt       time.Time
	Status          string
	Renewals        int
	DecoyThreshold  int
}

// GetPeerContract returns the contract row for peerID, or (nil, nil) if none exists.
func (e *Engine) GetPeerContract(ctx context.Context, peerID int64) (*PeerContract, error) {
	if e.DB == nil || peerID <= 0 {
		return nil, nil
	}
	var c PeerContract
	var startedRaw, expiresRaw string
	err := e.DB.QueryRowContext(ctx, `
		SELECT peer_id, quota_bytes, duration_seconds, started_at, expires_at, status, renewals, decoy_threshold
		FROM peer_contracts
		WHERE peer_id = ?
	`, peerID).Scan(&c.PeerID, &c.QuotaBytes, &c.DurationSeconds, &startedRaw, &expiresRaw, &c.Status, &c.Renewals, &c.DecoyThreshold)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.StartedAt = parseSQLiteTime(startedRaw)
	c.ExpiresAt = parseSQLiteTime(expiresRaw)
	return &c, nil
}

// EnsureInitialContract creates an initial active bilateral contract for peerID
// if one does not already exist (e.g., when a DHT peer finishes adoption).
// When ContractDecoyRenewals > 0 for a DHT peer, picks a randomized secret
// decoy_threshold in [1, ContractDecoyRenewals] so the peer cannot predict when
// decoy pieces transition to real RS shard pieces.
func (e *Engine) EnsureInitialContract(ctx context.Context, peerID int64) (*PeerContract, error) {
	if existing, err := e.GetPeerContract(ctx, peerID); err != nil || existing != nil {
		return existing, err
	}

	var isManual int
	var source string
	_ = e.DB.QueryRowContext(ctx, "SELECT is_manual, source FROM peers WHERE id = ?", peerID).Scan(&isManual, &source)

	initialPieces := e.ContractInitialPieces
	if initialPieces <= 0 {
		initialPieces = 4
	}
	quotaBytes := int64(initialPieces) * e.PieceSize()
	durSec := int64(e.ContractInitialDuration.Seconds())
	if durSec <= 0 {
		durSec = 24 * 3600
	}

	decoyThreshold := 0
	if isManual == 0 && source == "dht" && e.ContractDecoyRenewals > 0 {
		decoyThreshold = int(cryptoRandInt64Range(1, int64(e.ContractDecoyRenewals)))
	}

	now := time.Now().UTC()
	expiresAt := now.Add(time.Duration(durSec) * time.Second)
	_, err := e.DB.ExecContext(ctx, `
		INSERT OR IGNORE INTO peer_contracts (peer_id, quota_bytes, duration_seconds, started_at, expires_at, status, renewals, decoy_threshold)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?)
	`, peerID, quotaBytes, durSec, formatSQLiteTime(now), formatSQLiteTime(expiresAt), ContractStatusActive, decoyThreshold)
	if err != nil {
		return nil, err
	}
	return e.GetPeerContract(ctx, peerID)
}

// ComputeContractProposal computes this server's proposed (quotaBytes, durationSeconds, renew)
// for establishing or renewing a bilateral contract with peerID.
//   - Duration may double up to ContractMaxDuration (default 30 days).
//   - Quota may double up to 2x previous quota when this server needs more storage
//     (unreplicated shards > 0 or peer >= 75% utilized), otherwise stays flat (or
//     shrinks if bounded by local max_storage_gb / peer max_storage_size).
//   - Returns renew=false when the local contract is marked 'non_renewing' or peer is blocked/quarantined.
func (e *Engine) ComputeContractProposal(ctx context.Context, peerID int64) (quotaBytes uint64, durationSeconds uint64, renew bool) {
	pieceSize := e.PieceSize()
	if pieceSize <= 0 {
		pieceSize = 256 * 1024 * 1024
	}
	initialPieces := int64(e.ContractInitialPieces)
	if initialPieces <= 0 {
		initialPieces = 4
	}
	initialQuota := initialPieces * pieceSize
	initialDurSec := int64(e.ContractInitialDuration.Seconds())
	if initialDurSec <= 0 {
		initialDurSec = 24 * 3600
	}
	maxDurSec := int64(e.ContractMaxDuration.Seconds())
	if maxDurSec < initialDurSec {
		maxDurSec = initialDurSec
	}

	var peerStatus string
	var peerMaxGB, outboundBytes int64
	var trustTier int
	err := e.DB.QueryRowContext(ctx,
		"SELECT status, max_storage_size, outbound_storage_size, trust_tier FROM peers WHERE id = ?",
		peerID,
	).Scan(&peerStatus, &peerMaxGB, &outboundBytes, &trustTier)
	if err != nil {
		return 0, 0, false
	}
	if peerStatus == "blocked" || trustTier < 0 {
		return 0, 0, false
	}

	existing, _ := e.GetPeerContract(ctx, peerID)
	if existing != nil && existing.Status == ContractStatusNonRenewing {
		return 0, 0, false
	}

	var proposedQuota, proposedDur int64
	if existing == nil || existing.QuotaBytes <= 0 {
		proposedQuota = initialQuota
		proposedDur = initialDurSec
	} else {
		// Duration: double up to max_contract_days (default 30d).
		proposedDur = existing.DurationSeconds * 2
		if proposedDur <= 0 || proposedDur > maxDurSec {
			proposedDur = maxDurSec
		}

		// Quota: double if hungry for space or peer is >= 75% full; otherwise keep steady.
		hungry := outboundBytes*4 >= existing.QuotaBytes*3
		if !hungry {
			if st, stErr := e.GetStatus(ctx); stErr == nil && st.StorageNeededBytes > 0 {
				hungry = true
			}
		}
		if hungry {
			proposedQuota = existing.QuotaBytes * 2
		} else {
			proposedQuota = existing.QuotaBytes
		}
	}

	// Respect per-peer admin max_storage_size override (in GB) when set.
	if peerMaxGB > 0 {
		capBytes := peerMaxGB * 1024 * 1024 * 1024
		if proposedQuota > capBytes {
			proposedQuota = capBytes
		}
	}

	// Respect server global max_storage_gb headroom when configured.
	if e.MaxStorageBytes > 0 {
		localTotal, peerTotal := e.GetTotalStorageUsed(ctx)
		var hostedForPeer int64
		_ = e.DB.QueryRowContext(ctx, "SELECT COALESCE(SUM(size), 0) FROM hosted_shards WHERE peer_id = ?", peerID).Scan(&hostedForPeer)
		// Total space we can offer this peer = already hosted for them + remaining global headroom.
		headroom := e.MaxStorageBytes - (localTotal + peerTotal)
		if headroom < 0 {
			headroom = 0
		}
		maxForPeer := hostedForPeer + headroom
		if proposedQuota > maxForPeer {
			proposedQuota = maxForPeer
		}
	}

	// Round down to whole pieces; if we cannot even offer 1 piece, decline renewal gracefully.
	proposedQuota = (proposedQuota / pieceSize) * pieceSize
	if proposedQuota < pieceSize {
		return 0, 0, false
	}

	return uint64(proposedQuota), uint64(proposedDur), true
}

// HandleNegotiateContract processes an incoming bilateral contract negotiation
// or renewal from callerPubKey. Both sides converge on min(caller, local) terms.
// When renew == false (or proposedQuota == 0), marks the contract non_renewing
// with ZERO reputation penalty so both peers can migrate pieces cleanly before expires_at.
func (e *Engine) HandleNegotiateContract(
	ctx context.Context,
	callerPubKey string,
	proposedQuota uint64,
	proposedDurSec uint64,
	renew bool,
) (accepted bool, agreedQuota uint64, agreedDurSec uint64) {
	peerID, err := e.GetPeerIDByPubKey(ctx, callerPubKey)
	if err != nil || peerID <= 0 {
		return false, 0, 0
	}

	// Polite non-renewal notice: zero reputation penalty, keep expires_at intact.
	if !renew || proposedQuota == 0 || proposedDurSec == 0 {
		_, _ = e.DB.ExecContext(ctx,
			"UPDATE peer_contracts SET status = ? WHERE peer_id = ? AND status = ?",
			ContractStatusNonRenewing, peerID, ContractStatusActive,
		)
		if e.Verbose {
			log.Printf("Contracts: Peer %d declined contract renewal (penalty-free migration until expiry).", peerID)
		}
		return false, 0, 0
	}

	myQuota, myDur, myRenew := e.ComputeContractProposal(ctx, peerID)
	if !myRenew || myQuota == 0 || myDur == 0 {
		_, _ = e.DB.ExecContext(ctx,
			"UPDATE peer_contracts SET status = ? WHERE peer_id = ? AND status = ?",
			ContractStatusNonRenewing, peerID, ContractStatusActive,
		)
		return false, 0, 0
	}

	agreedQuota = min(proposedQuota, myQuota)
	agreedDurSec = min(proposedDurSec, myDur)
	if agreedQuota == 0 || agreedDurSec == 0 {
		return false, 0, 0
	}

	e.applyAgreedContract(ctx, peerID, int64(agreedQuota), int64(agreedDurSec))
	return true, agreedQuota, agreedDurSec
}

func (e *Engine) applyAgreedContract(ctx context.Context, peerID int64, quotaBytes int64, durationSec int64) {
	now := time.Now().UTC()
	expiresAt := now.Add(time.Duration(durationSec) * time.Second)

	existing, _ := e.GetPeerContract(ctx, peerID)
	renewals := 0
	decoyThreshold := 0
	if existing != nil {
		renewals = existing.Renewals + 1
		decoyThreshold = existing.DecoyThreshold
	}

	_, err := e.DB.ExecContext(ctx, `
		INSERT INTO peer_contracts (peer_id, quota_bytes, duration_seconds, started_at, expires_at, status, renewals, decoy_threshold)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(peer_id) DO UPDATE SET
			quota_bytes = excluded.quota_bytes,
			duration_seconds = excluded.duration_seconds,
			started_at = excluded.started_at,
			expires_at = excluded.expires_at,
			status = excluded.status,
			renewals = excluded.renewals
	`, peerID, quotaBytes, durationSec, formatSQLiteTime(now), formatSQLiteTime(expiresAt), ContractStatusActive, renewals, decoyThreshold)
	if err != nil {
		log.Printf("Contracts: failed to persist agreed contract for peer %d: %v", peerID, err)
		return
	}

	if e.Verbose {
		log.Printf("Contracts: Peer %d contract active (quota=%d MB, duration=%ds, renewals=%d).",
			peerID, quotaBytes/(1024*1024), durationSec, renewals)
	}

	// If this peer has now crossed its secret decoy threshold, release any decoy pieces
	// so real RS shards can use the full contract quota.
	if decoyThreshold > 0 && renewals >= decoyThreshold {
		go e.ReleaseDecoyPiecesForPeer(context.Background(), peerID)
	}
}

// DeclineContractRenewal marks our local contract with peerID as non_renewing
// and sends a polite non-renewal notice to the peer (zero reputation penalty).
func (e *Engine) DeclineContractRenewal(ctx context.Context, peerID int64) error {
	if _, err := e.DB.ExecContext(ctx,
		"UPDATE peer_contracts SET status = ? WHERE peer_id = ? AND status = ?",
		ContractStatusNonRenewing, peerID, ContractStatusActive,
	); err != nil {
		return err
	}

	// Best-effort polite notice so the remote peer also gets the full notice window.
	if activeStub := e.GetActivePeer(peerID); activeStub.IsValid() {
		wrapper := &CapnpPeerClient{clientStub: activeStub}
		subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, _, _, _ = wrapper.NegotiateContract(subCtx, 0, 0, false)
		cancel()
	} else if e.Host != nil {
		subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		if client, err := e.GetOrDialPeer(subCtx, peerID); err == nil {
			_, _, _, _ = client.NegotiateContract(subCtx, 0, 0, false)
			_ = client.Close()
		}
		cancel()
	}
	return nil
}

// --- Zero-Disk Seeded Decoy Pieces ---

func deriveDecoyKeyAndNonce(seed []byte) (key []byte, nonce []byte) {
	kh := blake3.Sum256(append([]byte("tbr-decoy-key:"), seed...))
	nh := blake3.Sum256(append([]byte("tbr-decoy-nonce:"), seed...))
	return kh[:], nh[:24]
}

// GenerateDecoyBytes deterministically generates size bytes of indistinguishable
// XChaCha20 ciphertext from a 32-byte seed without storing anything on local disk.
func GenerateDecoyBytes(seed []byte, size int64) ([]byte, error) {
	if len(seed) == 0 || size <= 0 {
		return nil, fmt.Errorf("invalid decoy seed or size")
	}
	key, nonce := deriveDecoyKeyAndNonce(seed)
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, size)
	c.XORKeyStream(out, out)
	return out, nil
}

// DecoyChallengeSlice returns the exact 32-byte slice at offset of the decoy
// stream derived from seed in O(1) time and <100 bytes of RAM (zero local disk).
func DecoyChallengeSlice(seed []byte, offset uint64) ([]byte, error) {
	if len(seed) == 0 {
		return nil, fmt.Errorf("empty decoy seed")
	}
	key, nonce := deriveDecoyKeyAndNonce(seed)
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		return nil, err
	}
	blockIdx := offset / 64
	intra := offset % 64
	c.SetCounter(uint32(blockIdx))
	buf := make([]byte, intra+32)
	c.XORKeyStream(buf, buf)
	return append([]byte(nil), buf[intra:intra+32]...), nil
}

// RegisterDecoyPiece creates a 32-byte random seed for a zero-disk decoy piece,
// stores its hash+seed in decoy_pieces, and returns (pieceHashHex, seed, bytes).
func (e *Engine) RegisterDecoyPiece(ctx context.Context, peerID int64, size int64) (string, []byte, []byte, error) {
	seed := make([]byte, 32)
	if _, err := crypto_rand.Read(seed); err != nil {
		return "", nil, nil, err
	}
	data, err := GenerateDecoyBytes(seed, size)
	if err != nil {
		return "", nil, nil, err
	}
	hashHex := hex.EncodeToString(e.Hash(data))
	if _, err := e.DB.ExecContext(ctx,
		"INSERT OR REPLACE INTO decoy_pieces (piece_hash, peer_id, seed, size) VALUES (?, ?, ?, ?)",
		hashHex, peerID, seed, size,
	); err != nil {
		return "", nil, nil, err
	}
	return hashHex, seed, data, nil
}

// ReleaseDecoyPiecesForPeer releases all zero-disk decoy pieces held by peerID
// once the peer has crossed its secret decoy threshold.
func (e *Engine) ReleaseDecoyPiecesForPeer(ctx context.Context, peerID int64) {
	if e.DB == nil {
		return
	}
	rows, err := e.DB.QueryContext(ctx, "SELECT piece_hash FROM decoy_pieces WHERE peer_id = ?", peerID)
	if err != nil {
		return
	}
	var hashes []string
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err == nil {
			hashes = append(hashes, h)
		}
	}
	rows.Close()
	if len(hashes) == 0 {
		return
	}

	var client *CapnpPeerClient
	var activeWrapper *CapnpPeerClient
	if stub := e.GetActivePeer(peerID); stub.IsValid() {
		activeWrapper = &CapnpPeerClient{clientStub: stub}
	} else if e.Host != nil {
		dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		c, dialErr := e.GetOrDialPeer(dialCtx, peerID)
		cancel()
		if dialErr == nil {
			client = c
			defer client.Close()
		}
	}

	for _, h := range hashes {
		hashBytes, err := hex.DecodeString(h)
		if err == nil {
			relCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if activeWrapper != nil {
				_ = activeWrapper.ReleasePiece(relCtx, hashBytes)
			} else if client != nil {
				_ = client.ReleasePiece(relCtx, hashBytes)
			}
			cancel()
		}
		_, _ = e.DB.ExecContext(ctx, "DELETE FROM decoy_pieces WHERE piece_hash = ?", h)
	}
}

// --- Contract Worker (Renewals + Penalty-Free Pre-Expiry Migration) ---

// StartContractWorker periodically renews bilateral contracts entering their
// notice window and gracefully migrates pieces off non-renewing peers before expiry.
func (e *Engine) StartContractWorker(ctx context.Context) {
	interval := e.ContractCheckInterval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runContractSweep(ctx)
		}
	}
}

// TriggerContractCheck runs a single synchronous contract renewal & migration sweep.
func (e *Engine) TriggerContractCheck(ctx context.Context) {
	e.runContractSweep(ctx)
}

func (e *Engine) runContractSweep(ctx context.Context) {
	if e.DB == nil || e.StandaloneMode {
		return
	}
	now := time.Now().UTC()

	// 1. Renew active contracts entering the renewal notice window (final N% of duration).
	rows, err := e.DB.QueryContext(ctx, `
		SELECT peer_id, quota_bytes, duration_seconds, started_at, expires_at, status, renewals, decoy_threshold
		FROM peer_contracts
		WHERE status = ?
	`, ContractStatusActive)
	if err == nil {
		var due []PeerContract
		noticePct := e.ContractRenewalNotice
		if noticePct <= 0 || noticePct > 50 {
			noticePct = 25
		}
		for rows.Next() {
			var c PeerContract
			var startedRaw, expiresRaw string
			if err := rows.Scan(&c.PeerID, &c.QuotaBytes, &c.DurationSeconds, &startedRaw, &expiresRaw, &c.Status, &c.Renewals, &c.DecoyThreshold); err == nil {
				c.StartedAt = parseSQLiteTime(startedRaw)
				c.ExpiresAt = parseSQLiteTime(expiresRaw)
				noticeDur := time.Duration(c.DurationSeconds*int64(noticePct)/100) * time.Second
				if !c.ExpiresAt.IsZero() && now.Add(noticeDur).After(c.ExpiresAt) {
					due = append(due, c)
				}
			}
		}
		rows.Close()

		for _, c := range due {
			if ctx.Err() != nil {
				return
			}
			e.attemptContractRenewal(ctx, c.PeerID)
		}
	}

	// 2. Gracefully migrate pieces off non-renewing peers BEFORE expires_at (zero penalty).
	nrRows, err := e.DB.QueryContext(ctx, `
		SELECT peer_id, expires_at
		FROM peer_contracts
		WHERE status = ?
	`, ContractStatusNonRenewing)
	if err == nil {
		type nrPeer struct {
			id        int64
			expiresAt time.Time
		}
		var departing []nrPeer
		for nrRows.Next() {
			var id int64
			var expRaw string
			if err := nrRows.Scan(&id, &expRaw); err == nil {
				departing = append(departing, nrPeer{id: id, expiresAt: parseSQLiteTime(expRaw)})
			}
		}
		nrRows.Close()

		for _, dp := range departing {
			if ctx.Err() != nil {
				return
			}
			remaining := e.migratePiecesOffDepartingPeer(ctx, dp.id)
			if remaining == 0 && !dp.expiresAt.IsZero() && now.After(dp.expiresAt) {
				_, _ = e.DB.ExecContext(ctx,
					"UPDATE peer_contracts SET status = ? WHERE peer_id = ?",
					ContractStatusExpired, dp.id,
				)
			} else if !dp.expiresAt.IsZero() && now.After(dp.expiresAt) {
				// Contract expired with pieces still unmigrated; mark contract expired so
				// RepairWorker re-replicates without penalizing the peer's reputation.
				_, _ = e.DB.ExecContext(ctx,
					"UPDATE peer_contracts SET status = ? WHERE peer_id = ?",
					ContractStatusExpired, dp.id,
				)
			}
		}
	}
}

func (e *Engine) attemptContractRenewal(ctx context.Context, peerID int64) {
	propQuota, propDur, wantRenew := e.ComputeContractProposal(ctx, peerID)

	var (
		accepted    bool
		agreedQuota uint64
		agreedDur   uint64
		rpcErr      error
	)

	if stub := e.GetActivePeer(peerID); stub.IsValid() {
		wrapper := &CapnpPeerClient{clientStub: stub}
		subCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		accepted, agreedQuota, agreedDur, rpcErr = wrapper.NegotiateContract(subCtx, propQuota, propDur, wantRenew)
		cancel()
	} else if e.Host != nil {
		subCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		client, dialErr := e.GetOrDialPeer(subCtx, peerID)
		if dialErr != nil {
			cancel()
			return // Peer temporarily unreachable; retry on next sweep
		}
		accepted, agreedQuota, agreedDur, rpcErr = client.NegotiateContract(subCtx, propQuota, propDur, wantRenew)
		_ = client.Close()
		cancel()
	} else {
		return
	}

	if rpcErr != nil {
		return // Transient RPC error; retry on next sweep without penalizing
	}

	if accepted && agreedQuota > 0 && agreedDur > 0 {
		e.applyAgreedContract(ctx, peerID, int64(agreedQuota), int64(agreedDur))
	} else {
		// Peer (or we) declined renewal -> enter penalty-free non_renewing migration.
		_, _ = e.DB.ExecContext(ctx,
			"UPDATE peer_contracts SET status = ? WHERE peer_id = ?",
			ContractStatusNonRenewing, peerID,
		)
		if e.Verbose {
			log.Printf("Contracts: Peer %d contract not renewed; starting penalty-free pre-expiry migration.", peerID)
		}
	}
}

// migratePiecesOffDepartingPeer ensures each outbound piece hosted on a
// non-renewing peer is replicated to a healthy replacement peer BEFORE releasing
// the copy on the departing peer. Returns the number of pieces still hosted on peerID.
func (e *Engine) migratePiecesOffDepartingPeer(ctx context.Context, peerID int64) int {
	rows, err := e.DB.QueryContext(ctx, `
		SELECT op.shard_id, op.piece_index, op.piece_hash, s.mirrored
		FROM outbound_pieces op
		JOIN shards s ON s.id = op.shard_id
		WHERE op.peer_id = ? AND op.status = 'uploaded' AND s.status = 'sealed'
	`, peerID)
	if err != nil {
		return 0
	}
	type depPiece struct {
		shardID    int64
		pieceIndex int
		pieceHash  string
		mirrored   bool
	}
	var pieces []depPiece
	for rows.Next() {
		var p depPiece
		if err := rows.Scan(&p.shardID, &p.pieceIndex, &p.pieceHash, &p.mirrored); err == nil {
			pieces = append(pieces, p)
		}
	}
	rows.Close()

	if len(pieces) == 0 {
		return 0
	}

	requeuedShards := make(map[int64]bool)
	remaining := 0
	pieceSize := e.PieceSize()

	for _, p := range pieces {
		if ctx.Err() != nil {
			return remaining + 1
		}
		// Check if another healthy peer ALREADY holds an uploaded replacement copy of (shard_id, piece_index).
		var replacementCount int
		_ = e.DB.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM outbound_pieces
			WHERE shard_id = ? AND piece_index = ? AND peer_id != ? AND status = 'uploaded'
		`, p.shardID, p.pieceIndex, peerID).Scan(&replacementCount)

		if replacementCount > 0 {
			// Safe to release from departing peer! Zero redundancy drop!
			if p.pieceHash != "" {
				if hashBytes, err := hex.DecodeString(p.pieceHash); err == nil {
					if stub := e.GetActivePeer(peerID); stub.IsValid() {
						wrapper := &CapnpPeerClient{clientStub: stub}
						relCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
						_ = wrapper.ReleasePiece(relCtx, hashBytes)
						cancel()
					} else if e.Host != nil {
						relCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
						if c, dialErr := e.GetOrDialPeer(relCtx, peerID); dialErr == nil {
							_ = c.ReleasePiece(relCtx, hashBytes)
							_ = c.Close()
						}
						cancel()
					}
				}
			}
			_, _ = e.DB.ExecContext(ctx,
				"DELETE FROM outbound_pieces WHERE shard_id = ? AND piece_index = ? AND peer_id = ?",
				p.shardID, p.pieceIndex, peerID,
			)
			_, _ = e.DB.ExecContext(ctx,
				"DELETE FROM piece_challenges WHERE shard_id = ? AND piece_index = ? AND peer_id = ?",
				p.shardID, p.pieceIndex, peerID,
			)
			_, _ = e.DB.ExecContext(ctx,
				"UPDATE peers SET outbound_storage_size = MAX(0, outbound_storage_size - ?) WHERE id = ?",
				pieceSize, peerID,
			)
			continue
		}

		// Replacement not yet uploaded: ensure shard is local and enqueue piece in QueueDir
		// so OutboundWorker uploads it to another peer (departing peer is excluded by status='non_renewing').
		remaining++
		if !requeuedShards[p.shardID] {
			piecePath := filepath.Join(e.QueueDir, fmt.Sprintf("shard_%d_piece_%d", p.shardID, p.pieceIndex))
			if _, statErr := os.Stat(piecePath); os.IsNotExist(statErr) {
				if err := e.EnsureShardLocal(ctx, p.shardID); err == nil {
					e.wg.Add(1)
					e.encodeShard(p.shardID)
				}
			}
			requeuedShards[p.shardID] = true
		}
	}

	return remaining
}
