package server

import (
	"context"
	"fmt"
	"log"
	"time"

	"p2p-backup/internal/rpc"
)

// FormatServerStatusLine formats a single-line human-readable server status
// heartbeat summarizing shard replication state, open shard fill, hosted peer
// shards, peer count vs required peers, and peers adopted during the last interval.
func FormatServerStatusLine(st rpc.StatusInfo, standalone bool, adoptedLastInterval int64) string {
	uptime := (time.Duration(st.UptimeSeconds) * time.Second).String()
	needingRepl := st.PartiallyReplicatedShards + st.UnreplicatedShards

	openStr := fmt.Sprintf("%s/%s", formatServerBytes(st.QueuedBytes), formatServerBytes(st.ShardTargetBytes))

	if standalone {
		return fmt.Sprintf(
			"[Status] uptime=%s | mode=standalone | shards: total=%d open=%s",
			uptime,
			st.TotalShards,
			openStr,
		)
	}

	peersNeeded := st.PeersNeeded()

	return fmt.Sprintf(
		"[Status] uptime=%s | shards: replicated=%d needing_repl=%d (partial=%d, unrepl=%d) storage_needed=%s open=%s hosted=%d | peers: trusted=%d/%d peers_needed=%d adopting=%d adopted_1m=%d",
		uptime,
		st.FullyReplicatedShards,
		needingRepl,
		st.PartiallyReplicatedShards,
		st.UnreplicatedShards,
		formatServerBytes(st.StorageNeededBytes),
		openStr,
		st.HostedPeerShards,
		st.TrustedPeers,
		st.RequiredPeers,
		peersNeeded,
		st.AdoptingPeers,
		adoptedLastInterval,
	)
}

// StartStatusReporter periodically logs a single-line server status summary
// every interval (defaults to 1 minute) until ctx is canceled.
func (e *Engine) StartStatusReporter(ctx context.Context, interval time.Duration, logf func(format string, args ...any)) {
	if interval <= 0 {
		interval = time.Minute
	}
	if logf == nil {
		logf = log.Printf
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	lastAdopted := e.PeersAdopted.Load()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st, err := e.GetStatus(ctx)
			if err != nil {
				if ctx.Err() == nil {
					logf("[Status] failed to collect server status: %v", err)
				}
				continue
			}
			curAdopted := e.PeersAdopted.Load()
			delta := curAdopted - lastAdopted
			lastAdopted = curAdopted
			if delta < 0 {
				delta = 0
			}
			logf("%s", FormatServerStatusLine(st, e.StandaloneMode, delta))
		}
	}
}

func formatServerBytes(b uint64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
