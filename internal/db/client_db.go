package db

import (
	"database/sql"
	"fmt"
	"os"
	"strings"

	// Using the pure-Go SQLite driver (no CGO required)
	_ "modernc.org/sqlite"
)

const clientSchema = `
-- Enable foreign key constraints
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

-- Use Write-Ahead Logging for better concurrent read/write performance
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    start_time DATETIME NOT NULL,
    end_time DATETIME,
    status TEXT NOT NULL,
    offered_files INTEGER DEFAULT 0,
    uploaded_files INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS directories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_path TEXT UNIQUE NOT NULL,
    first_seen DATETIME NOT NULL,
    last_seen DATETIME NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT 0,
    deleted_at DATETIME
);

CREATE TABLE IF NOT EXISTS directory_backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    backup_id INTEGER NOT NULL,
    dir_id INTEGER NOT NULL,
    mtime INTEGER NOT NULL DEFAULT 0,
    mtime_ns INTEGER NOT NULL DEFAULT -1,
    uid INTEGER NOT NULL DEFAULT 0,
    gid INTEGER NOT NULL DEFAULT 0,
    mode INTEGER NOT NULL DEFAULT 0,
    deleted BOOLEAN NOT NULL DEFAULT 0,
    completed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(backup_id) REFERENCES backups(id) ON DELETE CASCADE,
    FOREIGN KEY(dir_id) REFERENCES directories(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dir_id INTEGER NOT NULL,
    filename TEXT NOT NULL,
    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
    deleted BOOLEAN DEFAULT 0,
    deleted_at DATETIME,
    is_stdin BOOLEAN NOT NULL DEFAULT 0,
    FOREIGN KEY(dir_id) REFERENCES directories(id),
    UNIQUE(dir_id, filename)
);

CREATE TABLE IF NOT EXISTS file_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id INTEGER NOT NULL,
    backup_id INTEGER NOT NULL,
    mtime INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL DEFAULT -1,
    size INTEGER NOT NULL,
    hash_plain TEXT NOT NULL,
    uid INTEGER NOT NULL DEFAULT 0,
    gid INTEGER NOT NULL DEFAULT 0,
    mode INTEGER NOT NULL DEFAULT 0,
    symlink_target TEXT NOT NULL DEFAULT '',
    dev INTEGER NOT NULL DEFAULT 0,
    inode INTEGER NOT NULL DEFAULT 0,
    deleted BOOLEAN NOT NULL DEFAULT 0,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(file_id) REFERENCES files(id) ON DELETE CASCADE,
    FOREIGN KEY(backup_id) REFERENCES backups(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS file_blobs (
    version_id INTEGER NOT NULL,
    hash_encrypted TEXT NOT NULL,
    size INTEGER NOT NULL,
    plain_size INTEGER NOT NULL DEFAULT 0,
    sequence INTEGER NOT NULL,
    compressed INTEGER NOT NULL DEFAULT 1,
    FOREIGN KEY(version_id) REFERENCES file_versions(id) ON DELETE CASCADE,
    PRIMARY KEY(version_id, sequence)
);

CREATE TABLE IF NOT EXISTS pinned_paths (
    path TEXT PRIMARY KEY,
    all_versions BOOLEAN NOT NULL DEFAULT 0,
    pinned_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- Indexes for fast lookups during directory crawls and syncs.
-- Note: directories(full_path) already has an implicit UNIQUE auto-index, so no
-- redundant secondary index is created.
CREATE INDEX IF NOT EXISTS idx_directory_backups_dir_id ON directory_backups(dir_id);
CREATE INDEX IF NOT EXISTS idx_file_versions_file_id ON file_versions(file_id);
CREATE INDEX IF NOT EXISTS idx_file_blobs_hash_encrypted ON file_blobs(hash_encrypted);
`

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

// InitClientDB opens the SQLite database, enforces 0600 owner-only file permissions,
// configures pragmas, and initializes the schema.
func InitClientDB(dbPath string) (*sql.DB, error) {
	if err := ensurePrivateSQLiteFile(dbPath); err != nil {
		return nil, err
	}

	// Add pragmas to DSN so they apply to ALL connection pool connections, not just the first one.
	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Verify the connection is valid
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	// Execute the schema creation and pragma setup
	if _, err := db.Exec(clientSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize schema: %w", err)
	}

	if isOnDiskSQLitePath(dbPath) {
		_ = os.Chmod(dbPath, 0600)
		_ = os.Chmod(dbPath+"-wal", 0600)
		_ = os.Chmod(dbPath+"-shm", 0600)
	}

	return db, nil
}

// OpenClientDBReadOnly opens an existing SQLite manifest database strictly for
// read-only queries without creating missing files or acquiring exclusive locks.
// It prefers PRAGMA query_only(ON) so SQLite WAL mode can map -shm alongside
// concurrent client backup writers, and falls back to mode=ro on read-only
// filesystems or directories.
func OpenClientDBReadOnly(dbPath string) (*sql.DB, error) {
	if isOnDiskSQLitePath(dbPath) {
		fi, err := os.Stat(dbPath)
		if err != nil {
			return nil, fmt.Errorf("backup database %s not found: %w", dbPath, err)
		}
		if fi.IsDir() {
			return nil, fmt.Errorf("backup database path %s is a directory", dbPath)
		}
	}

	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=query_only(ON)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err == nil {
		if pingErr := db.Ping(); pingErr == nil {
			return db, nil
		}
		_ = db.Close()
	}

	// Fallback for read-only media/directories where SQLite cannot open the file read-write.
	if isOnDiskSQLitePath(dbPath) {
		roDSN := fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(ON)", dbPath)
		roDB, roErr := sql.Open("sqlite", roDSN)
		if roErr != nil {
			return nil, fmt.Errorf("failed to open database read-only: %w", roErr)
		}
		if pingErr := roDB.Ping(); pingErr != nil {
			_ = roDB.Close()
			return nil, fmt.Errorf("failed to ping read-only database: %w", pingErr)
		}
		return roDB, nil
	}

	return nil, fmt.Errorf("failed to open database %s read-only: %w", dbPath, err)
}
