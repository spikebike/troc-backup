package server

import (
	"context"
	"fmt"
	"log"
	"time"
)

// StartRepairWorker periodically checks the health of the swarm and restores redundancy.
func (e *Engine) StartRepairWorker(ctx context.Context) {
	interval := e.RepairInterval
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runRepairCycle(ctx)
		}
	}
}

// TriggerRepair manually triggers a swarm health check and repair cycle.
func (e *Engine) TriggerRepair(ctx context.Context) {
	e.runRepairCycle(ctx)
}

func (e *Engine) runRepairCycle(ctx context.Context) {
	if e.Verbose {
		log.Println("RepairWorker: Starting swarm health check...")
	}

	// 1. Identify peers that exceeded their contract-scaled downtime budget (default 10%
	// of contract duration = 90% uptime: 2.4h on 1d, 16.8h on 1w, 3d on 30d; falling back
	// to PeerEvictionDuration for uncontracted peers) and mark their pieces as 'lost'.
	defaultEvictionSecs := int64(e.PeerEvictionDuration.Seconds())
	if defaultEvictionSecs <= 0 {
		if e.PeerEvictionHours > 0 {
			defaultEvictionSecs = int64(e.PeerEvictionHours) * 3600
		} else {
			defaultEvictionSecs = 24 * 3600
		}
	}
	minUptime := e.ContractMinUptimePct
	if minUptime <= 0 || minUptime >= 100 {
		minUptime = 90
	}
	allowedPct := 100 - minUptime

	_, err := e.DB.ExecContext(ctx, `
		UPDATE outbound_pieces
		SET status = 'lost'
		WHERE status = 'uploaded'
		AND peer_id IN (
			SELECT p.id
			FROM peers p
			LEFT JOIN peer_contracts pc ON pc.peer_id = p.id
			WHERE p.status != 'blocked'
			  AND p.last_seen IS NOT NULL
			  AND p.last_seen < datetime('now', '-' || (
				CASE
					WHEN pc.duration_seconds IS NOT NULL AND pc.duration_seconds > 0
						THEN MAX(1, (pc.duration_seconds * ?) / 100)
					ELSE ?
				END
			  ) || ' seconds')
		)
	`, allowedPct, defaultEvictionSecs)
	if err != nil {
		log.Printf("RepairWorker: failed to evict dead peers: %v", err)
	}

	// 1b. Also mark remaining pieces on expired bilateral contracts as 'lost' so
	// RepairWorker re-replicates them without penalizing the peer's reputation.
	_, _ = e.DB.ExecContext(ctx, `
		UPDATE outbound_pieces
		SET status = 'lost'
		WHERE status = 'uploaded'
		AND peer_id IN (
			SELECT peer_id FROM peer_contracts
			WHERE status = ?
		)
	`, ContractStatusExpired)

	if e.StandaloneMode {
		return
	}

	// 2a. For mirrored rescue shards (s.mirrored = 1), re-sync to any eligible peers
	// missing piece 0 via syncMirroredShards rather than comparing against N+K RS pieces.
	var unsyncedMirrored int
	_ = e.DB.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM shards s
		JOIN peers p ON p.status NOT IN ('blocked', 'rejected')
		LEFT JOIN outbound_pieces op ON op.shard_id = s.id AND op.piece_index = 0 AND op.peer_id = p.id AND op.status IN ('uploaded', 'pending')
		WHERE s.status = 'sealed' AND s.mirrored = 1 AND op.shard_id IS NULL
	`).Scan(&unsyncedMirrored)
	if unsyncedMirrored > 0 {
		e.syncMirroredShards(ctx)
	}

	// 2b. Identify standard RS shards (s.mirrored = 0) that have fewer than
	// (DataShards + ParityShards) distinct healthy uploaded pieces.
	targetRedundancy := e.DataShards + e.ParityShards

	// We only repair 'sealed' standard RS shards. 'open' shards are still being filled.
	rows, err := e.DB.QueryContext(ctx, `
		SELECT s.id, s.mirrored, COUNT(DISTINCT op.piece_index) as healthy_pieces
		FROM shards s
		LEFT JOIN (
			SELECT op2.shard_id, op2.piece_index
			FROM outbound_pieces op2
			JOIN peers p2 ON p2.id = op2.peer_id
			LEFT JOIN peer_contracts pc2 ON pc2.peer_id = op2.peer_id
			WHERE op2.status = 'uploaded'
			  AND p2.status NOT IN ('blocked', 'rejected')
			  AND COALESCE(pc2.status, '') NOT IN (?, ?)
		) op ON s.id = op.shard_id
		WHERE s.status = 'sealed' AND s.mirrored = 0
		GROUP BY s.id
		HAVING healthy_pieces < ?
	`, ContractStatusNonRenewing, ContractStatusExpired, targetRedundancy)
	if err != nil {
		log.Printf("RepairWorker: failed to query unhealthy shards: %v", err)
		return
	}
	defer rows.Close()

	type repairJob struct {
		id         int64
		isMirrored bool
	}
	var jobs []repairJob
	for rows.Next() {
		var j repairJob
		var healthyCount int
		if err := rows.Scan(&j.id, &j.isMirrored, &healthyCount); err == nil {
			// For mirrored shards, the target is "all peers".
			// We handle them slightly differently in the repair logic.
			jobs = append(jobs, j)
		}
	}
	rows.Close()

	if len(jobs) > 0 {
		log.Printf("RepairWorker: Found %d shards requiring redundancy restoration.", len(jobs))
	}

	for _, job := range jobs {
		if err := e.repairShard(ctx, job.id, job.isMirrored); err != nil {
			log.Printf("RepairWorker: Failed to repair shard %d: %v", job.id, err)
		}
	}
}

func (e *Engine) repairShard(ctx context.Context, shardID int64, isMirrored bool) error {
	if e.Verbose {
		log.Printf("RepairWorker: Repairing shard %d (mirrored=%v)...", shardID, isMirrored)
	}

	// 1. Ensure the full shard is available locally.
	// This will use EnsureShardLocal which handles both "already local" and "reconstruct from swarm" cases.
	if err := e.EnsureShardLocal(ctx, shardID); err != nil {
		return fmt.Errorf("ensure local: %w", err)
	}

	// 2. Re-trigger the encoding process.
	// This will re-generate all piece files in the queue directory.
	// Our OutboundWorker will then see these files and offer them to peers who don't have them.
	// We run this synchronously here to ensure the files are ready.
	e.wg.Add(1)
	e.encodeShard(shardID)

	if e.Verbose {
		log.Printf("RepairWorker: Successfully enqueued repair pieces for shard %d", shardID)
	}
	return nil
}
