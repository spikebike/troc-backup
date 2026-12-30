package client

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	stdpath "path"
	"strings"
	"time"
)

// ErrMountUnsupported is returned on non-Linux platforms where FUSE mounting is not available.
var ErrMountUnsupported = errors.New("client mount (FUSE) is only supported on Linux; use 'client ls' and 'client restore' on this platform")

// MountOptions configures RunMount.
type MountOptions struct {
	DB                *sql.DB
	RPCClient         RPCClient
	DataKey           []byte
	MountPoint        string
	CacheMB           int    // Default 128 MiB when < 0; 0 disables LRU retention while keeping singleflight
	AllowOther        bool   // Default false (single-user kernel isolation); true enables kernel default_permissions
	FallbackBlockSize int64  // Fallback plaintext chunk size when plain_size == 0 (default 4 MiB)
	MaxChunkBytes     uint64 // Zstd per-chunk decompression cap (0 = DefaultMaxDecompressedChunkBytes)
	Verbose           bool
	// Ready is an optional channel closed once the FUSE filesystem is mounted and serving.
	Ready chan<- struct{}
}

type mountSnapshotInfo struct {
	ID        int64
	StartTime string
	Timestamp time.Time
	DateName  string
}

type mountDirEntry struct {
	Name      string
	FullPath  string
	Mtime     int64
	MtimeNs   int64
	UID       uint32
	GID       uint32
	Mode      uint32
	Synthetic bool
}

type mountFileEntry struct {
	FileID        int64
	VersionID     int64
	Name          string
	Size          int64
	PlainHash     string
	Mtime         int64
	MtimeNs       int64
	UID           uint32
	GID           uint32
	Mode          uint32
	SymlinkTarget string
	Dev           uint64
	Inode         uint64
}

type mountLookupResult struct {
	IsDir bool
	Dir   mountDirEntry
	File  mountFileEntry
}

func parseBackupStartTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Unix(0, 0).UTC()
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Unix(0, 0).UTC()
}

// formatSnapshotDateName formats a snapshot directory symlink name under by-date/,
// e.g. "2026-12-27T22-00-00_id2". Appending _id<id> guarantees uniqueness even when
// two backups occur within the same second.
func formatSnapshotDateName(id int64, startTime string) string {
	t := parseBackupStartTime(startTime)
	if !t.IsZero() && t.Unix() > 0 {
		return fmt.Sprintf("%s_id%d", t.Format("2006-01-02T15-04-05"), id)
	}
	sanitized := strings.TrimSpace(startTime)
	if sanitized == "" {
		return fmt.Sprintf("unknown_id%d", id)
	}
	sanitized = strings.ReplaceAll(sanitized, " ", "T")
	sanitized = strings.ReplaceAll(sanitized, ":", "-")
	sanitized = strings.ReplaceAll(sanitized, "/", "-")
	return fmt.Sprintf("%s_id%d", sanitized, id)
}

// listMountSnapshots returns all completed/finalized backup snapshots (hiding any
// in-flight concurrent backup with status = 'running') ordered oldest-to-newest.
func listMountSnapshots(ctx context.Context, database *sql.DB) ([]mountSnapshotInfo, error) {
	rows, err := database.QueryContext(ctx, `
		SELECT id, start_time
		FROM backups
		WHERE status NOT IN ('running', 'failed')
		ORDER BY id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []mountSnapshotInfo
	for rows.Next() {
		var s mountSnapshotInfo
		if err := rows.Scan(&s.ID, &s.StartTime); err != nil {
			return nil, err
		}
		s.Timestamp = parseBackupStartTime(s.StartTime)
		s.DateName = formatSnapshotDateName(s.ID, s.StartTime)
		out = append(out, s)
	}
	return out, rows.Err()
}

func getMountSnapshot(ctx context.Context, database *sql.DB, backupID int64) (mountSnapshotInfo, error) {
	var s mountSnapshotInfo
	err := database.QueryRowContext(ctx, `
		SELECT id, start_time
		FROM backups
		WHERE id = ? AND status NOT IN ('running', 'failed')
	`, backupID).Scan(&s.ID, &s.StartTime)
	if err != nil {
		return s, err
	}
	s.Timestamp = parseBackupStartTime(s.StartTime)
	s.DateName = formatSnapshotDateName(s.ID, s.StartTime)
	return s, nil
}

func normalizeMountDirPath(dirPath string) string {
	cleaned := stdpath.Clean("/" + strings.TrimSpace(dirPath))
	if cleaned == "" {
		return "/"
	}
	return cleaned
}

// liveDirAsOfClause evaluates whether a directories row (alias d) is live as of
// backupID: either its latest directory_backups record <= backupID has deleted = 0,
// or (for synthetic DBs without directory_backups rows) it holds at least one live
// file as of backupID. Requires 3 positional args: (backupID, backupID, backupID).
const liveDirAsOfClause = `(
	EXISTS (
		SELECT 1 FROM directory_backups db
		WHERE db.id = (
			SELECT db2.id FROM directory_backups db2
			WHERE db2.dir_id = d.id AND db2.backup_id <= ?
			ORDER BY db2.id DESC
			LIMIT 1
		) AND db.deleted = 0
	)
	OR (
		NOT EXISTS (
			SELECT 1 FROM directory_backups db0
			WHERE db0.dir_id = d.id AND db0.backup_id <= ?
		)
		AND EXISTS (
			SELECT 1 FROM files f
			JOIN file_versions v ON v.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.backup_id <= ?
				ORDER BY v2.id DESC
				LIMIT 1
			)
			WHERE f.dir_id = d.id AND v.deleted = 0
		)
	)
)`

// queryExactLiveDir fetches exact recorded metadata for dirPath as of backupID.
// Returns (entry, true, nil) if dirPath is a recorded live directory, or
// (zero, false, nil) if dirPath is not an exact live directory row.
func queryExactLiveDir(ctx context.Context, database *sql.DB, backupID int64, dirPath string, snapTime time.Time) (mountDirEntry, bool, error) {
	dirPath = normalizeMountDirPath(dirPath)
	var dirID int64
	if err := database.QueryRowContext(ctx, `SELECT id FROM directories WHERE full_path = ?`, dirPath).Scan(&dirID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return mountDirEntry{}, false, nil
		}
		return mountDirEntry{}, false, err
	}

	var mtime, mtimeNs int64
	var uid, gid, mode uint32
	var delInt int
	err := database.QueryRowContext(ctx, `
		SELECT mtime, mtime_ns, uid, gid, mode, deleted
		FROM directory_backups
		WHERE dir_id = ? AND backup_id <= ?
		ORDER BY id DESC
		LIMIT 1
	`, dirID, backupID).Scan(&mtime, &mtimeNs, &uid, &gid, &mode, &delInt)
	if err == nil {
		if delInt != 0 {
			return mountDirEntry{}, false, nil
		}
		return mountDirEntry{
			Name:     stdpath.Base(dirPath),
			FullPath: dirPath,
			Mtime:    mtime,
			MtimeNs:  mtimeNs,
			UID:      uid,
			GID:      gid,
			Mode:     mode,
		}, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mountDirEntry{}, false, err
	}

	// Fallback when no directory_backups row exists: check if any live file exists in dirID.
	var hasLiveFile int
	err = database.QueryRowContext(ctx, `
		SELECT 1
		FROM files f
		JOIN file_versions v ON v.id = (
			SELECT v2.id FROM file_versions v2
			WHERE v2.file_id = f.id AND v2.backup_id <= ?
			ORDER BY v2.id DESC
			LIMIT 1
		)
		WHERE f.dir_id = ? AND v.deleted = 0
		LIMIT 1
	`, backupID, dirID).Scan(&hasLiveFile)
	if errors.Is(err, sql.ErrNoRows) {
		return mountDirEntry{}, false, nil
	}
	if err != nil {
		return mountDirEntry{}, false, err
	}

	return mountDirEntry{
		Name:      stdpath.Base(dirPath),
		FullPath:  dirPath,
		Mtime:     snapTime.Unix(),
		MtimeNs:   int64(snapTime.Nanosecond()),
		Mode:      0555,
		Synthetic: true,
	}, true, nil
}

// listMountChildDirs lazily enumerates direct child directories of dirPath as of
// backupID using B-tree skip-seek iteration over directories(full_path). This runs
// in O(K log D) where K is the number of direct child directories, synthesizing
// intermediate ancestor prefixes (e.g. /home, /home/bill above /home/bill/docs)
// without loading the manifest into memory.
func listMountChildDirs(ctx context.Context, database *sql.DB, backupID int64, dirPath string, snapTime time.Time) ([]mountDirEntry, error) {
	dirPath = normalizeMountDirPath(dirPath)

	var prefix, upper string
	if dirPath == "/" {
		prefix = "/"
		upper = "0" // '/' (0x2F) + 1 == '0' (0x30)
	} else {
		prefix = dirPath + "/"
		upper = dirPath + "0"
	}

	cursor := prefix
	emitted := make(map[string]struct{})
	var children []mountDirEntry

	query := `
		SELECT d.full_path
		FROM directories d
		WHERE d.full_path >= ? AND d.full_path < ?
		  AND d.full_path != '/'
		  AND ` + liveDirAsOfClause + `
		ORDER BY d.full_path ASC
		LIMIT 1
	`

	for cursor < upper {
		var fullPath string
		err := database.QueryRowContext(ctx, query, cursor, upper, backupID, backupID, backupID).Scan(&fullPath)
		if errors.Is(err, sql.ErrNoRows) {
			break
		}
		if err != nil {
			return nil, err
		}

		if !strings.HasPrefix(fullPath, prefix) {
			break
		}
		rel := fullPath[len(prefix):]
		if rel == "" {
			cursor = fullPath + "\x01"
			continue
		}

		slashIdx := strings.IndexByte(rel, '/')
		var childName string
		if slashIdx >= 0 {
			childName = rel[:slashIdx]
		} else {
			childName = rel
		}

		var childFullPath string
		if dirPath == "/" {
			childFullPath = "/" + childName
		} else {
			childFullPath = dirPath + "/" + childName
		}

		if _, seen := emitted[childName]; !seen {
			emitted[childName] = struct{}{}
			entry, ok, err := queryExactLiveDir(ctx, database, backupID, childFullPath, snapTime)
			if err != nil {
				return nil, err
			}
			if !ok {
				entry = mountDirEntry{
					Name:      childName,
					FullPath:  childFullPath,
					Mtime:     snapTime.Unix(),
					MtimeNs:   int64(snapTime.Nanosecond()),
					Mode:      0555,
					Synthetic: true,
				}
			}
			children = append(children, entry)
		}

		// Advance cursor safely across ASCII ordering:
		// '-' (0x2D) and '.' (0x2E) sort before '/' (0x2F), while '0' (0x30) sorts after '/'.
		// - If fullPath was an exact child match (no '/' in rel), advance to childFullPath+"\x01"
		//   so siblings like "app-old" or "app.bak" are not skipped.
		// - If fullPath is inside childFullPath+"/" (slashIdx >= 0), all siblings in
		//   (childFullPath, childFullPath+"/") have already been visited, so jump straight
		//   past the entire subtree to childFullPath+"0".
		var nextCursor string
		if slashIdx >= 0 {
			nextCursor = childFullPath + "0"
		} else {
			nextCursor = childFullPath + "\x01"
		}
		if nextCursor <= cursor {
			break
		}
		cursor = nextCursor
	}

	return children, nil
}

// listMountDirectFiles returns all live files/symlinks directly inside dirPath as of backupID.
func listMountDirectFiles(ctx context.Context, database *sql.DB, backupID int64, dirPath string) ([]mountFileEntry, error) {
	dirPath = normalizeMountDirPath(dirPath)
	var dirID int64
	if err := database.QueryRowContext(ctx, `SELECT id FROM directories WHERE full_path = ?`, dirPath).Scan(&dirID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}

	rows, err := database.QueryContext(ctx, `
		SELECT f.id, f.filename, v.id, v.size, v.hash_plain, v.mtime, v.mtime_ns,
		       v.uid, v.gid, v.mode, v.symlink_target, v.dev, v.inode
		FROM files f
		JOIN file_versions v ON v.id = (
			SELECT v2.id FROM file_versions v2
			WHERE v2.file_id = f.id AND v2.backup_id <= ?
			ORDER BY v2.id DESC
			LIMIT 1
		)
		WHERE f.dir_id = ? AND v.deleted = 0
		ORDER BY f.filename ASC
	`, backupID, dirID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var files []mountFileEntry
	for rows.Next() {
		var fe mountFileEntry
		var devI64, inoI64 int64
		if err := rows.Scan(
			&fe.FileID, &fe.Name, &fe.VersionID, &fe.Size, &fe.PlainHash,
			&fe.Mtime, &fe.MtimeNs, &fe.UID, &fe.GID, &fe.Mode,
			&fe.SymlinkTarget, &devI64, &inoI64,
		); err != nil {
			return nil, err
		}
		fe.Dev = uint64(devI64)
		fe.Inode = uint64(inoI64)
		files = append(files, fe)
	}
	return files, rows.Err()
}

// lookupMountEntry resolves a single direct child (file, symlink, recorded directory,
// or synthetic ancestor directory) under parentDirPath as of backupID.
func lookupMountEntry(ctx context.Context, database *sql.DB, backupID int64, parentDirPath, name string, snapTime time.Time) (mountLookupResult, error) {
	if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') {
		return mountLookupResult{}, sql.ErrNoRows
	}
	parentDirPath = normalizeMountDirPath(parentDirPath)

	// 1. Check direct file/symlink in parentDirPath.
	var fe mountFileEntry
	var devI64, inoI64 int64
	err := database.QueryRowContext(ctx, `
		SELECT f.id, f.filename, v.id, v.size, v.hash_plain, v.mtime, v.mtime_ns,
		       v.uid, v.gid, v.mode, v.symlink_target, v.dev, v.inode
		FROM directories d
		JOIN files f ON f.dir_id = d.id
		JOIN file_versions v ON v.id = (
			SELECT v2.id FROM file_versions v2
			WHERE v2.file_id = f.id AND v2.backup_id <= ?
			ORDER BY v2.id DESC
			LIMIT 1
		)
		WHERE d.full_path = ? AND f.filename = ? AND v.deleted = 0
		LIMIT 1
	`, backupID, parentDirPath, name).Scan(
		&fe.FileID, &fe.Name, &fe.VersionID, &fe.Size, &fe.PlainHash,
		&fe.Mtime, &fe.MtimeNs, &fe.UID, &fe.GID, &fe.Mode,
		&fe.SymlinkTarget, &devI64, &inoI64,
	)
	if err == nil {
		fe.Dev = uint64(devI64)
		fe.Inode = uint64(inoI64)
		return mountLookupResult{IsDir: false, File: fe}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return mountLookupResult{}, err
	}

	// 2. Check exact recorded live directory at childPath.
	var childPath string
	if parentDirPath == "/" {
		childPath = "/" + name
	} else {
		childPath = parentDirPath + "/" + name
	}
	if dirEntry, ok, dErr := queryExactLiveDir(ctx, database, backupID, childPath, snapTime); dErr != nil {
		return mountLookupResult{}, dErr
	} else if ok {
		return mountLookupResult{IsDir: true, Dir: dirEntry}, nil
	}

	// 3. Check synthetic ancestor directory prefix (any live descendant under childPath/).
	var dummy int
	prefix := childPath + "/"
	upper := childPath + "0"
	err = database.QueryRowContext(ctx, `
		SELECT 1
		FROM directories d
		WHERE d.full_path >= ? AND d.full_path < ?
		  AND `+liveDirAsOfClause+`
		LIMIT 1
	`, prefix, upper, backupID, backupID, backupID).Scan(&dummy)
	if err == nil {
		return mountLookupResult{
			IsDir: true,
			Dir: mountDirEntry{
				Name:      name,
				FullPath:  childPath,
				Mtime:     snapTime.Unix(),
				MtimeNs:   int64(snapTime.Nanosecond()),
				Mode:      0555,
				Synthetic: true,
			},
		}, nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return mountLookupResult{}, sql.ErrNoRows
	}
	return mountLookupResult{}, err
}
