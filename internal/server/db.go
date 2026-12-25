package server

import (
	"database/sql"
	"fmt"
	"log"
	"os"
	"strings"

	_ "modernc.org/sqlite"
)

func isOnDiskSQLitePath(dbPath string) bool {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" || trimmed == ":memory:" || strings.HasPrefix(trimmed, "file:") || strings.Contains(trimmed, "mode=memory") {
		return false
	}
	return true
}

func ensurePrivateSQLiteFile(dbPath string) error {
	if !isOnDiskSQLitePath(dbPath) {
		return nil
	}
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("failed to open database file %s: %w", dbPath, err)
	}
	chmodErr := f.Chmod(0600)
	closeErr := f.Close()
	if chmodErr != nil {
		return fmt.Errorf("failed to set 0600 permissions on %s: %w", dbPath, chmodErr)
	}
	if closeErr != nil {
		return fmt.Errorf("failed to close database file %s: %w", dbPath, closeErr)
	}
	return nil
}

// InitDB initializes the server-side SQLite database and enforces 0600 owner-only permissions.
func InitDB(dbPath string) (*sql.DB, error) {
	if err := ensurePrivateSQLiteFile(dbPath); err != nil {
		return nil, err
	}
	// Enable WAL mode, busy timeout, synchronous=NORMAL on every pooled connection,
	// and IMMEDIATE write transactions so concurrent readers+writers (e.g. continuous
	// per-peer OutboundWorker uploads alongside QueueDir scans) wait on busy_timeout
	// instead of hitting SQLITE_BUSY_SNAPSHOT on deferred read->write upgrades.
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_txlock=immediate", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Create tables if they don't exist
	// We track blobs to avoid duplicate uploads (deduplication).
	query := `
	CREATE TABLE IF NOT EXISTS shards (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		status TEXT NOT NULL DEFAULT 'open', -- 'open' or 'sealed'
		size INTEGER NOT NULL DEFAULT 0,
		mirrored BOOLEAN NOT NULL DEFAULT 0,
		hash TEXT NOT NULL DEFAULT '',
		sequence INTEGER NOT NULL DEFAULT 0,
		total_pieces INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS blobs (
		hash TEXT PRIMARY KEY,
		size INTEGER NOT NULL,
		special BOOLEAN NOT NULL DEFAULT 0,
		ref_count INTEGER NOT NULL DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		deleted_at DATETIME
	);

	CREATE TABLE IF NOT EXISTS blob_owners (
		blob_hash TEXT NOT NULL,
		client_id INTEGER NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		deleted_at DATETIME,
		PRIMARY KEY (blob_hash, client_id),
		FOREIGN KEY(blob_hash) REFERENCES blobs(hash) ON DELETE CASCADE
	);

	CREATE INDEX IF NOT EXISTS idx_blob_owners_client ON blob_owners(client_id);

	CREATE TABLE IF NOT EXISTS blob_locations (
		blob_hash TEXT NOT NULL,
		shard_id INTEGER NOT NULL,
		piece_index INTEGER NOT NULL DEFAULT 0,
		offset INTEGER NOT NULL,
		length INTEGER NOT NULL,
		sequence INTEGER NOT NULL,
		FOREIGN KEY(blob_hash) REFERENCES blobs(hash),
		FOREIGN KEY(shard_id) REFERENCES shards(id)
	);

	CREATE INDEX IF NOT EXISTS idx_blob_locations_hash ON blob_locations(blob_hash);

	CREATE TABLE IF NOT EXISTS peers (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		ip_address TEXT NOT NULL,
		public_key TEXT UNIQUE NOT NULL,
		pq_public_key TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'untrusted',
		first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_seen DATETIME, -- Nullable to distinguish from 'never seen'
		offline_since DATETIME,
		max_storage_size INTEGER NOT NULL DEFAULT 0,
		current_storage_size INTEGER NOT NULL DEFAULT 0,
		outbound_storage_size INTEGER NOT NULL DEFAULT 0,
		inbound_bytes INTEGER NOT NULL DEFAULT 0,
		outbound_bytes INTEGER NOT NULL DEFAULT 0,
		contact_info TEXT NOT NULL DEFAULT '',
		total_shards INTEGER NOT NULL DEFAULT 0,
		current_shards INTEGER NOT NULL DEFAULT 0,
		is_manual INTEGER NOT NULL DEFAULT 0, -- 1 if explicitly added by user
		source TEXT NOT NULL DEFAULT 'manual', -- 'manual' or 'dht'
		adoption_status TEXT NOT NULL DEFAULT 'none',
		adoption_start_at DATETIME,
		adoption_stage INTEGER NOT NULL DEFAULT 0,
		adoption_total_stages INTEGER NOT NULL DEFAULT 3,
		adoption_next_check_at DATETIME,
		trust_tier INTEGER NOT NULL DEFAULT 0,
		trusted_since DATETIME,
		challenge_pass_streak INTEGER NOT NULL DEFAULT 0,
		challenge_pass_count INTEGER NOT NULL DEFAULT 0,
		challenge_fail_count INTEGER NOT NULL DEFAULT 0,
		last_challenge_pass_at DATETIME,
		rtt_ms REAL NOT NULL DEFAULT 0,
		rejection_reason TEXT NOT NULL DEFAULT '',
		available_storage_bytes INTEGER NOT NULL DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS clients (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		public_key TEXT UNIQUE NOT NULL,
		pq_public_key TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		max_storage_size INTEGER NOT NULL DEFAULT 0, -- In bytes
		current_storage_size INTEGER NOT NULL DEFAULT 0,
		last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS hosted_shards (
		hash TEXT NOT NULL,
		size INTEGER NOT NULL,
		peer_id INTEGER NOT NULL DEFAULT 0,
		is_special INTEGER NOT NULL DEFAULT 0,
		piece_index INTEGER NOT NULL DEFAULT 0,
		parent_shard_hash TEXT NOT NULL DEFAULT '',
		sequence INTEGER NOT NULL DEFAULT 0,
		total_pieces INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		ref_count INTEGER NOT NULL DEFAULT 1,
		PRIMARY KEY (hash, peer_id)
	);

	CREATE INDEX IF NOT EXISTS idx_hosted_shards_special ON hosted_shards(peer_id, is_special);
	
	CREATE TABLE IF NOT EXISTS adoption_tests (
		hash TEXT PRIMARY KEY,
		size INTEGER NOT NULL,
		peer_id INTEGER NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS adoption_challenges (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		peer_id INTEGER NOT NULL,
		piece_hash TEXT NOT NULL,
		offset INTEGER NOT NULL,
		expected_data BLOB NOT NULL,
		used INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(peer_id) REFERENCES peers(id)
	);

	CREATE TABLE IF NOT EXISTS outbound_pieces (
		shard_id INTEGER NOT NULL,
		piece_index INTEGER NOT NULL,
		peer_id INTEGER NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending',
		piece_hash TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(shard_id) REFERENCES shards(id),
		FOREIGN KEY(peer_id) REFERENCES peers(id),
		UNIQUE(shard_id, piece_index, peer_id)
	);

	CREATE TABLE IF NOT EXISTS piece_challenges (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		shard_id INTEGER NOT NULL,
		piece_index INTEGER NOT NULL,
		peer_id INTEGER NOT NULL,
		piece_hash TEXT NOT NULL,
		offset INTEGER NOT NULL,
		expected_data BLOB NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(shard_id) REFERENCES shards(id),
		FOREIGN KEY(peer_id) REFERENCES peers(id)
	);

	CREATE TABLE IF NOT EXISTS challenge_results (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		peer_id INTEGER NOT NULL,
		shard_id INTEGER NOT NULL,
		piece_index INTEGER NOT NULL,
		status TEXT NOT NULL,
		timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(peer_id) REFERENCES peers(id),
		FOREIGN KEY(shard_id) REFERENCES shards(id)
	);

	CREATE TABLE IF NOT EXISTS peer_contracts (
		peer_id INTEGER PRIMARY KEY,
		quota_bytes INTEGER NOT NULL DEFAULT 0,
		duration_seconds INTEGER NOT NULL DEFAULT 86400,
		started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		expires_at DATETIME NOT NULL,
		status TEXT NOT NULL DEFAULT 'active', -- 'active', 'non_renewing', 'expired'
		renewals INTEGER NOT NULL DEFAULT 0,
		decoy_threshold INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY(peer_id) REFERENCES peers(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS decoy_pieces (
		piece_hash TEXT PRIMARY KEY,
		peer_id INTEGER NOT NULL,
		seed BLOB NOT NULL,
		size INTEGER NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		FOREIGN KEY(peer_id) REFERENCES peers(id) ON DELETE CASCADE
	);
	`

	if _, err := db.Exec(query); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to create tables: %w", err)
	}

	if isOnDiskSQLitePath(dbPath) {
		_ = os.Chmod(dbPath, 0600)
		_ = os.Chmod(dbPath+"-wal", 0600)
		_ = os.Chmod(dbPath+"-shm", 0600)
	}

	log.Println("Server database initialized successfully")
	return db, nil
}
