package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"lukechampine.com/blake3"
	"p2p-backup/internal/rpc"
)

//go:embed status_web.html
var statusWebHTML []byte

var statusWebCSP = buildStatusWebCSP(statusWebHTML)

func buildStatusWebCSP(html []byte) string {
	const openTag = "<script>"
	const closeTag = "</script>"
	scriptSrc := "'none'"
	if start := bytes.Index(html, []byte(openTag)); start >= 0 {
		body := html[start+len(openTag):]
		if end := bytes.Index(body, []byte(closeTag)); end >= 0 {
			sum := sha256.Sum256(body[:end])
			scriptSrc = "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
		}
	}
	return "default-src 'none'; script-src " + scriptSrc + "; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func constantTimeTokenMatch(got string, wantDigest [32]byte) bool {
	gotDigest := blake3.Sum256([]byte(got))
	return subtle.ConstantTimeCompare(gotDigest[:], wantDigest[:]) == 1
}

// StatusWebConfig configures the optional read-only HTTP status dashboard.
type StatusWebConfig struct {
	ListenAddress  string // e.g. "127.0.0.1:8081" or "127.0.0.1:0" for an ephemeral port
	RefreshSeconds int    // Browser poll interval in seconds (default 10)
	AuthToken      string // Optional Bearer / HTTP Basic password when exposed beyond loopback
	NodeName       string // Optional friendly node label shown in the page header
}

// StatusWebServer serves a strictly read-only graphical status dashboard and
// JSON status endpoint backed directly by Engine.GetStatus and Engine.ListPeers.
type StatusWebServer struct {
	listener net.Listener
	server   *http.Server
	url      string
}

// URL returns the base HTTP URL (e.g. "http://127.0.0.1:8081") the dashboard is listening on.
func (s *StatusWebServer) URL() string {
	return s.url
}

// Close gracefully shuts down the status web server.
func (s *StatusWebServer) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.server.Shutdown(ctx)
}

type statusWebServerInfo struct {
	NodeName         string `json:"node_name,omitempty"`
	PeerID           string `json:"peer_id,omitempty"`
	DataShards       int    `json:"data_shards"`
	ParityShards     int    `json:"parity_shards"`
	PieceSizeBytes   int64  `json:"piece_size_bytes"`
	ShardTargetBytes int64  `json:"shard_target_bytes"`
	StandaloneMode   bool   `json:"standalone_mode"`
	KeepLocalCopy    bool   `json:"keep_local_copy"`
	RefreshSeconds   int    `json:"refresh_seconds"`
	Timestamp        string `json:"timestamp"`
}

type statusWebMetrics struct {
	UptimeSeconds             uint64 `json:"uptime_seconds"`
	TotalShards               uint32 `json:"total_shards"`
	FullyReplicatedShards     uint32 `json:"fully_replicated_shards"`
	PartiallyReplicatedShards uint32 `json:"partially_replicated_shards"`
	UnreplicatedShards        uint32 `json:"unreplicated_shards"`
	HostedPeerShards          uint32 `json:"hosted_peer_shards"`
	QueuedBytes               uint64 `json:"queued_bytes"`
	ShardTargetBytes          uint64 `json:"shard_target_bytes"`
	AutoSealRemainingSeconds  uint64 `json:"auto_seal_remaining_seconds"`
	AutoSealReason            string `json:"auto_seal_reason"`
	TrustedPeers              uint32 `json:"trusted_peers"`
	AdoptingPeers             uint32 `json:"adopting_peers"`
	RejectedPeers             uint32 `json:"rejected_peers"`
	RequiredPeers             uint32 `json:"required_peers"`
	PeersNeeded               uint32 `json:"peers_needed"`
	StorageNeededBytes        uint64 `json:"storage_needed_bytes"`
}

type statusWebPeer struct {
	ID                  int64   `json:"id"`
	ShortKey            string  `json:"short_key"`
	Address             string  `json:"address"`
	Status              string  `json:"status"`
	Source              string  `json:"source"`
	IsManual            bool    `json:"is_manual"`
	RTTMs                 float64 `json:"rtt_ms"`
	AvailableStorageBytes int64   `json:"available_storage_bytes"`
	MaxStorageGB          int64   `json:"max_storage_gb"`
	CurrentStorageSize  int64   `json:"current_storage_size"`
	OutboundStorageSize int64   `json:"outbound_storage_size"`
	InboundBytes        int64   `json:"inbound_bytes"`
	OutboundBytes       int64   `json:"outbound_bytes"`
	ContactInfo         string  `json:"contact_info,omitempty"`
	ChallengesMade      uint32  `json:"challenges_made"`
	ChallengesPassed    uint32  `json:"challenges_passed"`
	ConnectionsOk       uint32  `json:"connections_ok"`
	IntegrityAttempts   uint32  `json:"integrity_attempts"`
	RejectionReason     string  `json:"rejection_reason,omitempty"`
	LastSeen            string  `json:"last_seen,omitempty"`
}

type statusWebPayload struct {
	Server     statusWebServerInfo `json:"server"`
	Status     statusWebMetrics    `json:"status"`
	TotalBlobs int64               `json:"total_blobs"`
	Peers      []statusWebPeer     `json:"peers"`
}

// StartStatusWebServer binds and starts the read-only HTTP status dashboard.
// The server shuts down automatically when ctx is cancelled or Close() is called.
func StartStatusWebServer(ctx context.Context, eng *Engine, cfg StatusWebConfig) (*StatusWebServer, error) {
	if eng == nil {
		return nil, fmt.Errorf("status web server requires non-nil Engine")
	}
	listenAddr := strings.TrimSpace(cfg.ListenAddress)
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8081"
	}
	refreshSec := cfg.RefreshSeconds
	if refreshSec <= 0 {
		refreshSec = 10
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen status web server on %s: %w", listenAddr, err)
	}
	if cfg.AuthToken == "" && (!isLoopbackListenAddr(listenAddr) || !isLoopbackListenAddr(ln.Addr().String())) {
		log.Printf("WARNING: status_web is listening on non-loopback address %s without status_web.auth_token configured; peer topology and storage metrics are exposed without authentication", ln.Addr().String())
	}

	mux := http.NewServeMux()
	authWrap := func(next http.HandlerFunc) http.HandlerFunc {
		if cfg.AuthToken == "" {
			return next
		}
		wantDigest := blake3.Sum256([]byte(cfg.AuthToken))
		return func(w http.ResponseWriter, r *http.Request) {
			authorized := false
			if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
				got := strings.TrimPrefix(auth, "Bearer ")
				if constantTimeTokenMatch(got, wantDigest) {
					authorized = true
				}
			}
			if !authorized {
				if _, pass, ok := r.BasicAuth(); ok {
					if constantTimeTokenMatch(pass, wantDigest) {
						authorized = true
					}
				}
			}
			if !authorized {
				w.Header().Set("WWW-Authenticate", `Basic realm="TBR Status"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", statusWebCSP)
		if r.Method == http.MethodGet {
			_, _ = w.Write(statusWebHTML)
		}
	}))

	mux.HandleFunc("/api/status", authWrap(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		payload, err := buildStatusWebPayload(r.Context(), eng, cfg.NodeName, refreshSec)
		if err != nil {
			http.Error(w, fmt.Sprintf("failed to collect status: %v", err), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(payload)
		}
	}))

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	url := formatStatusWebURL(ln.Addr().String())
	sws := &StatusWebServer{
		listener: ln,
		server:   httpSrv,
		url:      url,
	}

	go func() {
		_ = httpSrv.Serve(ln)
	}()
	go func() {
		<-ctx.Done()
		_ = sws.Close()
	}()

	return sws, nil
}

func formatStatusWebURL(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://" + addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func buildStatusWebPayload(ctx context.Context, eng *Engine, nodeName string, refreshSec int) (statusWebPayload, error) {
	st, err := eng.GetStatus(ctx)
	if err != nil {
		return statusWebPayload{}, err
	}
	peers, err := eng.ListPeers(ctx)
	if err != nil {
		return statusWebPayload{}, err
	}

	var totalBlobs int64
	if eng.DB != nil {
		_ = eng.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM blobs WHERE deleted_at IS NULL").Scan(&totalBlobs)
	}

	peerID := ""
	if eng.Host != nil {
		peerID = eng.Host.ID().String()
	}
	if nodeName == "" {
		nodeName = eng.ContactInfo
	}

	reasonStr := ""
	switch st.AutoSealReason {
	case rpc.AutoSealReasonIdle:
		reasonStr = "idle"
	case rpc.AutoSealReasonMaxAge:
		reasonStr = "max-age"
	}

	outPeers := make([]statusWebPeer, 0, len(peers))
	for _, p := range peers {
		shortKey := p.PublicKey
		if len(shortKey) > 16 {
			shortKey = shortKey[:16]
		}
		outPeers = append(outPeers, statusWebPeer{
			ID:                  p.ID,
			ShortKey:            shortKey,
			Address:             p.Address,
			Status:              p.Status,
			Source:              p.Source,
			IsManual:            p.IsManual,
			RTTMs:                 p.RTTMs,
			AvailableStorageBytes: p.AvailableStorageBytes,
			MaxStorageGB:          p.MaxStorageSize,
			CurrentStorageSize:  p.CurrentStorageSize,
			OutboundStorageSize: p.OutboundStorageSize,
			InboundBytes:        p.InboundBytes,
			OutboundBytes:       p.OutboundBytes,
			ContactInfo:         p.ContactInfo,
			ChallengesMade:      p.ChallengesMade,
			ChallengesPassed:    p.ChallengesPassed,
			ConnectionsOk:       p.ConnectionsOk,
			IntegrityAttempts:   p.IntegrityAttempts,
			RejectionReason:     p.RejectionReason,
			LastSeen:            p.LastSeen,
		})
	}

	return statusWebPayload{
		Server: statusWebServerInfo{
			NodeName:         nodeName,
			PeerID:           peerID,
			DataShards:       eng.DataShards,
			ParityShards:     eng.ParityShards,
			PieceSizeBytes:   eng.PieceSize(),
			ShardTargetBytes: eng.ShardSize,
			StandaloneMode:   eng.StandaloneMode,
			KeepLocalCopy:    eng.KeepLocalCopy,
			RefreshSeconds:   refreshSec,
			Timestamp:        time.Now().UTC().Format(time.RFC3339),
		},
		Status: statusWebMetrics{
			UptimeSeconds:             st.UptimeSeconds,
			TotalShards:               st.TotalShards,
			FullyReplicatedShards:     st.FullyReplicatedShards,
			PartiallyReplicatedShards: st.PartiallyReplicatedShards,
			UnreplicatedShards:        st.UnreplicatedShards,
			HostedPeerShards:          st.HostedPeerShards,
			QueuedBytes:               st.QueuedBytes,
			ShardTargetBytes:          st.ShardTargetBytes,
			AutoSealRemainingSeconds:  st.AutoSealRemainingSeconds,
			AutoSealReason:            reasonStr,
			TrustedPeers:              st.TrustedPeers,
			AdoptingPeers:             st.AdoptingPeers,
			RejectedPeers:             st.RejectedPeers,
			RequiredPeers:             st.RequiredPeers,
			PeersNeeded:               st.PeersNeeded(),
			StorageNeededBytes:        st.StorageNeededBytes,
		},
		TotalBlobs: totalBlobs,
		Peers:      outPeers,
	}, nil
}
