package client

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"p2p-backup/internal/db"
)

// --- Crawler Queries ---

type dirFileState struct {
	Mtime         int64
	MtimeNs       int64
	Size          int64
	Mode          uint32
	SymlinkTarget string
	Dev           uint64
	Inode         uint64
}

// getDirectoryFileStates fetches the latest modification time (including sub-second
// nanoseconds), size, mode, symlink target, and (dev, inode) identity for each active file in dirPath.
func getDirectoryFileStates(database *sql.DB, dirPath string) (map[string]dirFileState, error) {
	query := `
		SELECT f.filename, v.mtime, v.mtime_ns, v.size, v.mode, v.symlink_target, v.dev, v.inode
		FROM files f
		JOIN file_versions v ON v.file_id = f.id
		JOIN directories d ON d.id = f.dir_id
		WHERE d.full_path = ? AND f.deleted = 0 AND f.is_stdin = 0
		  AND v.id = (SELECT MAX(id) FROM file_versions WHERE file_id = f.id AND deleted = 0)
	`
	rows, err := database.Query(query, dirPath)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	dbFiles := make(map[string]dirFileState)
	for rows.Next() {
		var name string
		var st dirFileState
		var devI64, inoI64 int64
		if err := rows.Scan(&name, &st.Mtime, &st.MtimeNs, &st.Size, &st.Mode, &st.SymlinkTarget, &devI64, &inoI64); err == nil {
			st.Dev = uint64(devI64)
			st.Inode = uint64(inoI64)
			dbFiles[name] = st
		}
	}
	return dbFiles, nil
}

type dirMetaState struct {
	Exists      bool
	DirDeleted  bool
	HasSnapshot bool
	SnapDeleted bool
	Mtime       int64
	MtimeNs     int64
	UID         uint32
	GID         uint32
	Mode        uint32
}

// getDirectoryMetaState fetches the latest recorded metadata snapshot for dirPath
// so unchanged directories incur zero SQLite writes during incremental crawls.
func getDirectoryMetaState(database *sql.DB, dirPath string) (dirMetaState, error) {
	var st dirMetaState
	var dirDel, hasSnap, snapDel int
	err := database.QueryRow(`
		SELECT d.deleted,
		       CASE WHEN db.id IS NOT NULL THEN 1 ELSE 0 END,
		       COALESCE(db.deleted, 0),
		       COALESCE(db.mtime, 0),
		       COALESCE(db.mtime_ns, -1),
		       COALESCE(db.uid, 0),
		       COALESCE(db.gid, 0),
		       COALESCE(db.mode, 0)
		FROM directories d
		LEFT JOIN directory_backups db ON db.id = (
			SELECT db2.id FROM directory_backups db2
			WHERE db2.dir_id = d.id
			ORDER BY db2.id DESC
			LIMIT 1
		)
		WHERE d.full_path = ?
	`, dirPath).Scan(&dirDel, &hasSnap, &snapDel, &st.Mtime, &st.MtimeNs, &st.UID, &st.GID, &st.Mode)
	if err == sql.ErrNoRows {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.Exists = true
	st.DirDeleted = dirDel != 0
	st.HasSnapshot = hasSnap != 0
	st.SnapDeleted = snapDel != 0
	return st, nil
}

// recordDirectorySnapshot upserts an active directory row and appends a point-in-time
// directory_backups metadata snapshot via DBWriter without blocking scanner threads.
func recordDirectorySnapshot(dbJobChan chan<- db.DBJob, dirPath string, backupID, mtime, mtimeNs int64, uid, gid, mode uint32) {
	dbJobChan <- db.DBJob{
		Query: `
			INSERT INTO directories (full_path, first_seen, last_seen, deleted, deleted_at)
			VALUES (?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0, NULL)
			ON CONFLICT(full_path) DO UPDATE SET
				last_seen = CURRENT_TIMESTAMP,
				deleted = 0,
				deleted_at = NULL
		`,
		Args:       []any{dirPath},
		ResultChan: make(chan db.DBResult, 1),
	}
	dbJobChan <- db.DBJob{
		Query: `
			INSERT INTO directory_backups (backup_id, dir_id, mtime, mtime_ns, uid, gid, mode, deleted, completed_at)
			SELECT ?, id, ?, ?, ?, ?, ?, 0, CURRENT_TIMESTAMP
			FROM directories
			WHERE full_path = ?
		`,
		Args:       []any{backupID, mtime, mtimeNs, uid, gid, mode, dirPath},
		ResultChan: make(chan db.DBResult, 1),
	}
}

// markDirectoryDeleted records a point-in-time directory deletion tombstone in
// directory_backups (when backupID > 0 and the directory is currently active)
// and marks directories.deleted = 1.
func markDirectoryDeleted(dbJobChan chan<- db.DBJob, dirPath string, backupID int64) {
	if backupID > 0 {
		dbJobChan <- db.DBJob{
			Query: `
				INSERT INTO directory_backups (backup_id, dir_id, mtime, mtime_ns, uid, gid, mode, deleted, completed_at)
				SELECT ?, id, 0, -1, 0, 0, 0, 1, CURRENT_TIMESTAMP
				FROM directories
				WHERE full_path = ? AND deleted = 0
			`,
			Args:       []any{backupID, dirPath},
			ResultChan: make(chan db.DBResult, 1),
		}
	}
	dbJobChan <- db.DBJob{
		Query: `
			UPDATE directories
			SET deleted = 1,
			    deleted_at = COALESCE(deleted_at, CURRENT_TIMESTAMP),
			    last_seen = CURRENT_TIMESTAMP
			WHERE full_path = ? AND deleted = 0
		`,
		Args:       []any{dirPath},
		ResultChan: make(chan db.DBResult, 1),
	}
}

// getActiveDirsUnderRoots returns all directory paths under roots that are currently
// active (d.deleted = 0, including empty directories) or still hold active files.
func getActiveDirsUnderRoots(database *sql.DB, roots []string) ([]string, error) {
	if database == nil || len(roots) == 0 {
		return nil, nil
	}

	sep := string(os.PathSeparator)
	var clauses []string
	var args []any

	for _, raw := range roots {
		root := filepath.Clean(raw)
		if root == "" {
			continue
		}
		if strings.HasSuffix(root, sep) {
			clauses = append(clauses, "d.full_path LIKE ?")
			args = append(args, root+"%")
		} else {
			prefix := root + sep
			upper := root + string(sep[0]+1)
			clauses = append(clauses, "(d.full_path = ? OR (d.full_path >= ? AND d.full_path < ?))")
			args = append(args, root, prefix, upper)
		}
	}
	if len(clauses) == 0 {
		return nil, nil
	}

	q := `
		SELECT d.full_path
		FROM directories d
		WHERE (` + strings.Join(clauses, " OR ") + `)
		  AND (d.deleted = 0 OR EXISTS (SELECT 1 FROM files f WHERE f.dir_id = d.id AND f.deleted = 0 AND f.is_stdin = 0))
		  AND NOT EXISTS (SELECT 1 FROM files fs WHERE fs.dir_id = d.id AND fs.deleted = 0 AND fs.is_stdin = 1)
	`
	rows, err := database.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var dirs []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		dirs = append(dirs, p)
	}
	return dirs, rows.Err()
}

// --- Uploader Queries ---

// updateBackupOfferedCount increments the offered files count for a backup.
func updateBackupOfferedCount(dbJobChan chan<- db.DBJob, backupID int64, count int) {
	dbJobChan <- db.DBJob{
		Query:      "UPDATE backups SET offered_files = offered_files + ? WHERE id = ?",
		Args:       []interface{}{count, backupID},
		ResultChan: make(chan db.DBResult, 1),
	}
}

// updateBackupUploadedCount increments the uploaded files count for a backup.
func updateBackupUploadedCount(dbJobChan chan<- db.DBJob, backupID int64, count int) {
	dbJobChan <- db.DBJob{
		Query:      "UPDATE backups SET uploaded_files = uploaded_files + ? WHERE id = ?",
		Args:       []interface{}{count, backupID},
		ResultChan: make(chan db.DBResult, 1),
	}
}

// rollbackFailedUploadVersions deletes any file_versions rows created in backupID
// whose file_blobs reference any hash in failedHashes (cascading file_blobs via
// ON DELETE CASCADE), and removes brand-new files rows left with zero versions.
// All SQL executes sequentially via
// DBWriter so pending StateManager inserts are flushed first without lock contention.
func rollbackFailedUploadVersions(dbJobChan chan<- db.DBJob, backupID int64, failedHashes []string) (int64, error) {
	if dbJobChan == nil || len(failedHashes) == 0 {
		return 0, nil
	}

	const chunkSize = 400
	var totalRolledBack int64
	var pendingRes []chan db.DBResult

	for start := 0; start < len(failedHashes); start += chunkSize {
		end := min(start+chunkSize, len(failedHashes))
		slice := failedHashes[start:end]
		placeholders := strings.TrimRight(strings.Repeat("?,", len(slice)), ",")

		// Args for queries taking (backupID, hash1, hash2, ...).
		backupAndHashes := make([]any, 0, len(slice)+1)
		backupAndHashes = append(backupAndHashes, backupID)
		for _, h := range slice {
			backupAndHashes = append(backupAndHashes, h)
		}

		// 1. Synchronous Scan barrier flushes prior DBWriter batches (including StateManager
		//    insertFileBlob rows) and counts exact versions rolled back in this slice.
		countCh := make(chan db.DBResult, 1)
		var sliceCount int64
		dbJobChan <- db.DBJob{
			Query: `
				SELECT COUNT(DISTINCT v.id)
				FROM file_versions v
				JOIN file_blobs fb ON fb.version_id = v.id
				WHERE v.backup_id = ?
				  AND fb.hash_encrypted IN (` + placeholders + `)
			`,
			Args:       backupAndHashes,
			ResultChan: countCh,
			Scan: func(row *sql.Row) error {
				return row.Scan(&sliceCount)
			},
		}
		if res := <-countCh; res.Err != nil {
			return totalRolledBack, fmt.Errorf("count failed upload versions: %w", res.Err)
		}
		totalRolledBack += sliceCount

		// 2. Delete incomplete file_versions rows (ON DELETE CASCADE removes file_blobs).
		delVerCh := make(chan db.DBResult, 1)
		dbJobChan <- db.DBJob{
			Query: `
				DELETE FROM file_versions
				WHERE backup_id = ?
				  AND id IN (
					SELECT version_id FROM file_blobs
					WHERE hash_encrypted IN (` + placeholders + `)
				  )
			`,
			Args:       backupAndHashes,
			ResultChan: delVerCh,
		}
		pendingRes = append(pendingRes, delVerCh)
	}

	// 3. Remove brand-new files rows whose sole version was rolled back.
	delFilesCh := make(chan db.DBResult, 1)
	dbJobChan <- db.DBJob{
		Query: `
			DELETE FROM files
			WHERE NOT EXISTS (
				SELECT 1 FROM file_versions v WHERE v.file_id = files.id
			)
		`,
		ResultChan: delFilesCh,
	}
	pendingRes = append(pendingRes, delFilesCh)

	// 5. Synchronous Scan barrier forces DBWriter to commit the DELETE batch immediately.
	syncCh := make(chan db.DBResult, 1)
	dbJobChan <- db.DBJob{
		Query:      "SELECT 1",
		ResultChan: syncCh,
		Scan: func(row *sql.Row) error {
			var one int
			return row.Scan(&one)
		},
	}
	if res := <-syncCh; res.Err != nil {
		return totalRolledBack, fmt.Errorf("flush rollback transaction: %w", res.Err)
	}

	var firstErr error
	for _, ch := range pendingRes {
		if res := <-ch; res.Err != nil && firstErr == nil {
			firstErr = res.Err
		}
	}
	return totalRolledBack, firstErr
}

// --- State Manager Queries ---

// fetchDirID syncronously queries for a dir_id.
func fetchDirID(database *sql.DB, dirPath string) (int64, error) {
	var dirID int64
	err := database.QueryRow("SELECT id FROM directories WHERE full_path = ?", dirPath).Scan(&dirID)
	return dirID, err
}

// insertDirID synchronously inserts or updates an active directory and returns its ID.
func insertDirID(dbJobChan chan<- db.DBJob, dirPath string) (int64, error) {
	resChan := make(chan db.DBResult)
	var dirID int64
	dbJobChan <- db.DBJob{
		Query: `
			INSERT INTO directories (full_path, first_seen, last_seen, deleted, deleted_at)
			VALUES (?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0, NULL)
			ON CONFLICT(full_path) DO UPDATE SET
				last_seen = CURRENT_TIMESTAMP,
				deleted = 0,
				deleted_at = NULL
			RETURNING id;
		`,
		Args:       []interface{}{dirPath},
		ResultChan: resChan,
		Scan: func(row *sql.Row) error {
			return row.Scan(&dirID)
		},
	}
	res := <-resChan
	return dirID, res.Err
}

// markFileDeleted asynchronously records a point-in-time deletion tombstone in
// file_versions (when backupID > 0 and the file is currently active) and marks
// the file deleted with deleted_at = CURRENT_TIMESTAMP.
func markFileDeleted(dbJobChan chan<- db.DBJob, dirID int64, fileName string, backupID int64) {
	if backupID > 0 {
		dbJobChan <- db.DBJob{
			Query: `
				INSERT INTO file_versions (file_id, backup_id, mtime, mtime_ns, size, hash_plain, uid, gid, mode, symlink_target, deleted)
				SELECT id, ?, 0, -1, 0, '', 0, 0, 0, '', 1
				FROM files
				WHERE dir_id = ? AND filename = ? AND deleted = 0
			`,
			Args:       []interface{}{backupID, dirID, fileName},
			ResultChan: make(chan db.DBResult, 1),
		}
	}
	dbJobChan <- db.DBJob{
		Query: `
			UPDATE files
			SET deleted = 1,
			    deleted_at = COALESCE(deleted_at, CURRENT_TIMESTAMP),
			    last_seen = CURRENT_TIMESTAMP
			WHERE dir_id = ? AND filename = ? AND deleted = 0
		`,
		Args:       []interface{}{dirID, fileName},
		ResultChan: make(chan db.DBResult, 1),
	}
}

// insertFile syncronously inserts or updates an on-disk file and returns its ID.
func insertFile(dbJobChan chan<- db.DBJob, dirID int64, fileName string) (int64, error) {
	return insertFileWithOrigin(dbJobChan, dirID, fileName, false)
}

// insertStdinFile synchronously inserts or updates a virtual --stdin stream file
// (marking is_stdin = 1 so subsequent filesystem crawls never mark it deleted).
func insertStdinFile(dbJobChan chan<- db.DBJob, dirID int64, fileName string) (int64, error) {
	return insertFileWithOrigin(dbJobChan, dirID, fileName, true)
}

func insertFileWithOrigin(dbJobChan chan<- db.DBJob, dirID int64, fileName string, isStdin bool) (int64, error) {
	isStdinInt := 0
	if isStdin {
		isStdinInt = 1
	}
	resChan := make(chan db.DBResult)
	var fileID int64
	dbJobChan <- db.DBJob{
		Query: `
			INSERT INTO files (dir_id, filename, first_seen, last_seen, deleted, deleted_at, is_stdin)
			VALUES (?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 0, NULL, ?)
			ON CONFLICT(dir_id, filename) DO UPDATE SET
				last_seen = CURRENT_TIMESTAMP,
				deleted = 0,
				deleted_at = NULL,
				is_stdin = excluded.is_stdin
			RETURNING id
		`,
		Args:       []interface{}{dirID, fileName, isStdinInt},
		ResultChan: resChan,
		Scan: func(row *sql.Row) error {
			return row.Scan(&fileID)
		},
	}
	res := <-resChan
	return fileID, res.Err
}

// ensureStdinDirectorySnapshot records a live 0700 directory_backups snapshot for
// a virtual --stdin directory if it does not already have an active snapshot.
func ensureStdinDirectorySnapshot(database *sql.DB, dbJobChan chan<- db.DBJob, dirPath string, backupID, mtime, mtimeNs int64, uid, gid uint32) {
	if database == nil || dbJobChan == nil || backupID <= 0 {
		return
	}
	st, err := getDirectoryMetaState(database, dirPath)
	if err != nil {
		return
	}
	if !st.Exists || st.DirDeleted || !st.HasSnapshot || st.SnapDeleted {
		recordDirectorySnapshot(dbJobChan, dirPath, backupID, mtime, mtimeNs, uid, gid, 0700)
	}
}

// insertFileVersion synchronously inserts a file version and returns its ID.
func insertFileVersion(dbJobChan chan<- db.DBJob, fileID, backupID int64, mtime, mtimeNs, size int64, plainHash string, uid, gid uint32, mode uint32, symlinkTarget string, dev, inode uint64) (int64, error) {
	resChan := make(chan db.DBResult)
	var versionID int64
	dbJobChan <- db.DBJob{
		Query: `
			INSERT INTO file_versions (file_id, backup_id, mtime, mtime_ns, size, hash_plain, uid, gid, mode, symlink_target, dev, inode)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			RETURNING id
		`,
		Args:       []interface{}{fileID, backupID, mtime, mtimeNs, size, plainHash, uid, gid, mode, symlinkTarget, int64(dev), int64(inode)},
		ResultChan: resChan,
		Scan: func(row *sql.Row) error {
			return row.Scan(&versionID)
		},
	}
	res := <-resChan
	return versionID, res.Err
}

// insertFileBlob asynchronously links a chunk to a file version.
func insertFileBlob(dbJobChan chan<- db.DBJob, versionID int64, encHash string, size int, plainSize int, sequence int, compressed bool) {
	compressedInt := 0
	if compressed {
		compressedInt = 1
	}
	dbJobChan <- db.DBJob{
		Query:      "INSERT INTO file_blobs (version_id, hash_encrypted, size, plain_size, sequence, compressed) VALUES (?, ?, ?, ?, ?, ?)",
		Args:       []interface{}{versionID, encHash, size, plainSize, sequence, compressedInt},
		ResultChan: make(chan db.DBResult, 1),
	}
}

// --- Restorer Queries ---

// CheckRestorableFile checks if a specific file exists as a live (non-deleted)
// file at dirPath/fileName (as of targetBackupID when > 0, or currently active when 0).
func CheckRestorableFile(db *sql.DB, ctx context.Context, dirPath, fileName string, targetBackupID int64) (int, error) {
	dirPath = filepath.Clean(dirPath)
	var count int
	var err error
	if targetBackupID > 0 {
		err = db.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM files f
			JOIN directories d ON f.dir_id = d.id
			JOIN file_versions v ON v.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.backup_id <= ?
				ORDER BY v2.id DESC
				LIMIT 1
			)
			WHERE d.full_path = ? AND f.filename = ? AND v.deleted = 0
		`, targetBackupID, dirPath, fileName).Scan(&count)
	} else {
		err = db.QueryRowContext(ctx, `
			SELECT COUNT(*)
			FROM files f
			JOIN directories d ON f.dir_id = d.id
			WHERE d.full_path = ? AND f.filename = ? AND f.deleted = 0
		`, dirPath, fileName).Scan(&count)
	}
	return count, err
}

// RestorableFileEntry holds a live file path and its hardlink/content identity
// as of a specific backup snapshot so Restorer can reconstruct hardlink groups.
type RestorableFileEntry struct {
	FullPath      string
	Dev           uint64
	Inode         uint64
	Size          int64
	PlainHash     string
	SymlinkTarget string
}

// FindRestorableFiles finds all live (non-deleted) files inside targetPath or its
// strict child subdirectories (respecting targetBackupID when > 0), returning each
// file's (dev, inode, size, hash_plain, symlink_target) for hardlink reconstruction.
func FindRestorableFiles(db *sql.DB, ctx context.Context, targetPath string, targetBackupID int64) ([]RestorableFileEntry, error) {
	targetPath = filepath.Clean(targetPath)
	sep := string(os.PathSeparator)

	var wherePath string
	var pathArgs []any
	if strings.HasSuffix(targetPath, sep) {
		wherePath = "d.full_path LIKE ?"
		pathArgs = append(pathArgs, targetPath+"%")
	} else {
		prefix := targetPath + sep
		upper := targetPath + string(sep[0]+1)
		wherePath = "(d.full_path = ? OR (d.full_path >= ? AND d.full_path < ?))"
		pathArgs = append(pathArgs, targetPath, prefix, upper)
	}

	var query string
	var args []any
	if targetBackupID > 0 {
		query = `
			SELECT d.full_path, f.filename, v.dev, v.inode, v.size, v.hash_plain, v.symlink_target
			FROM files f
			JOIN directories d ON f.dir_id = d.id
			JOIN file_versions v ON v.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.backup_id <= ?
				ORDER BY v2.id DESC
				LIMIT 1
			)
			WHERE ` + wherePath + ` AND v.deleted = 0
			ORDER BY d.full_path ASC, f.filename ASC
		`
		args = append(args, targetBackupID)
		args = append(args, pathArgs...)
	} else {
		query = `
			SELECT d.full_path, f.filename,
			       COALESCE(v.dev, 0), COALESCE(v.inode, 0),
			       COALESCE(v.size, 0), COALESCE(v.hash_plain, ''), COALESCE(v.symlink_target, '')
			FROM files f
			JOIN directories d ON f.dir_id = d.id
			LEFT JOIN file_versions v ON v.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.deleted = 0
				ORDER BY v2.id DESC
				LIMIT 1
			)
			WHERE ` + wherePath + ` AND f.deleted = 0
			ORDER BY d.full_path ASC, f.filename ASC
		`
		args = append(args, pathArgs...)
	}

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var entries []RestorableFileEntry
	for rows.Next() {
		var dPath, fName string
		var devI64, inoI64 int64
		var e RestorableFileEntry
		if err := rows.Scan(&dPath, &fName, &devI64, &inoI64, &e.Size, &e.PlainHash, &e.SymlinkTarget); err != nil {
			return nil, err
		}
		e.FullPath = filepath.Join(dPath, fName)
		e.Dev = uint64(devI64)
		e.Inode = uint64(inoI64)
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// FindRestorablePaths finds all live (non-deleted) files inside targetPath or its
// strict child subdirectories (avoiding sibling prefix collisions like /data/photos
// matching /data/photos_old, and respecting targetBackupID so files created in later
// backups or deleted on/before targetBackupID are excluded).
func FindRestorablePaths(db *sql.DB, ctx context.Context, targetPath string, targetBackupID int64) ([]string, error) {
	entries, err := FindRestorableFiles(db, ctx, targetPath, targetBackupID)
	if err != nil {
		return nil, err
	}
	files := make([]string, len(entries))
	for i, e := range entries {
		files[i] = e.FullPath
	}
	return files, nil
}

// RestorableDirMeta holds recorded directory metadata (including empty directories)
// as of a specific backup snapshot.
type RestorableDirMeta struct {
	FullPath string
	Mtime    int64
	MtimeNs  int64
	UID      int
	GID      int
	Mode     uint32
}

// FindRestorableDirectories returns all live (non-deleted) directories inside
// targetPath or its strict child subdirectories as of targetBackupID (0 = latest),
// including empty directories with zero files.
func FindRestorableDirectories(db *sql.DB, ctx context.Context, targetPath string, targetBackupID int64) ([]RestorableDirMeta, error) {
	targetPath = filepath.Clean(targetPath)
	sep := string(os.PathSeparator)

	var wherePath string
	var pathArgs []any
	if strings.HasSuffix(targetPath, sep) {
		wherePath = "d.full_path LIKE ?"
		pathArgs = append(pathArgs, targetPath+"%")
	} else {
		prefix := targetPath + sep
		upper := targetPath + string(sep[0]+1)
		wherePath = "(d.full_path = ? OR (d.full_path >= ? AND d.full_path < ?))"
		pathArgs = append(pathArgs, targetPath, prefix, upper)
	}

	var query string
	var args []any
	if targetBackupID > 0 {
		query = `
			SELECT d.full_path, db.mtime, db.mtime_ns, db.uid, db.gid, db.mode
			FROM directories d
			JOIN directory_backups db ON db.id = (
				SELECT db2.id FROM directory_backups db2
				WHERE db2.dir_id = d.id AND db2.backup_id <= ?
				ORDER BY db2.id DESC
				LIMIT 1
			)
			WHERE ` + wherePath + ` AND db.deleted = 0
			ORDER BY d.full_path ASC
		`
		args = append(args, targetBackupID)
		args = append(args, pathArgs...)
	} else {
		query = `
			SELECT d.full_path, db.mtime, db.mtime_ns, db.uid, db.gid, db.mode
			FROM directories d
			JOIN directory_backups db ON db.id = (
				SELECT db2.id FROM directory_backups db2
				WHERE db2.dir_id = d.id
				ORDER BY db2.id DESC
				LIMIT 1
			)
			WHERE ` + wherePath + ` AND d.deleted = 0 AND db.deleted = 0
			ORDER BY d.full_path ASC
		`
		args = append(args, pathArgs...)
	}

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var dirs []RestorableDirMeta
	for rows.Next() {
		var dm RestorableDirMeta
		if err := rows.Scan(&dm.FullPath, &dm.Mtime, &dm.MtimeNs, &dm.UID, &dm.GID, &dm.Mode); err != nil {
			return nil, err
		}
		dirs = append(dirs, dm)
	}
	return dirs, rows.Err()
}

// GetFileIDByPathAndName fetches the file ID for exact dirPath + fileName.
func GetFileIDByPathAndName(db *sql.DB, ctx context.Context, dirPath, fileName string) (int64, error) {
	dirPath = filepath.Clean(dirPath)
	var fileID int64
	err := db.QueryRowContext(ctx, `
		SELECT f.id
		FROM files f
		JOIN directories d ON f.dir_id = d.id
		WHERE d.full_path = ? AND f.filename = ?
		LIMIT 1
	`, dirPath, fileName).Scan(&fileID)
	return fileID, err
}

// FileVersionMeta holds file metadata from database.
type FileVersionMeta struct {
	VersionID     int64
	OriginalSize  int64
	PlainHash     string
	Mtime         int64
	MtimeNs       int64
	UID           int
	GID           int
	Mode          uint32
	SymlinkTarget string
	Dev           uint64
	Inode         uint64
}

// GetFileVersionMeta fetches the requested live version (returning sql.ErrNoRows
// if no version exists at/before targetBackupID or if the file was deleted as of
// targetBackupID).
func GetFileVersionMeta(db *sql.DB, ctx context.Context, fileID, targetBackupID int64) (FileVersionMeta, error) {
	var meta FileVersionMeta
	var delInt int
	var devI64, inoI64 int64
	var err error
	if targetBackupID > 0 {
		err = db.QueryRowContext(ctx, `
			SELECT id, size, hash_plain, mtime, mtime_ns, uid, gid, mode, symlink_target, dev, inode, deleted
			FROM file_versions 
			WHERE file_id = ? AND backup_id <= ?
			ORDER BY id DESC 
			LIMIT 1
		`, fileID, targetBackupID).Scan(&meta.VersionID, &meta.OriginalSize, &meta.PlainHash, &meta.Mtime, &meta.MtimeNs, &meta.UID, &meta.GID, &meta.Mode, &meta.SymlinkTarget, &devI64, &inoI64, &delInt)
	} else {
		err = db.QueryRowContext(ctx, `
			SELECT v.id, v.size, v.hash_plain, v.mtime, v.mtime_ns, v.uid, v.gid, v.mode, v.symlink_target, v.dev, v.inode,
			       CASE WHEN f.deleted != 0 OR v.deleted != 0 THEN 1 ELSE 0 END
			FROM file_versions v
			JOIN files f ON f.id = v.file_id
			WHERE v.file_id = ? 
			ORDER BY v.id DESC 
			LIMIT 1
		`, fileID).Scan(&meta.VersionID, &meta.OriginalSize, &meta.PlainHash, &meta.Mtime, &meta.MtimeNs, &meta.UID, &meta.GID, &meta.Mode, &meta.SymlinkTarget, &devI64, &inoI64, &delInt)
	}
	if err != nil {
		return meta, err
	}
	if delInt != 0 {
		return FileVersionMeta{}, sql.ErrNoRows
	}
	meta.Dev = uint64(devI64)
	meta.Inode = uint64(inoI64)
	return meta, nil
}

// FileChunkRef identifies an ordered encrypted chunk belonging to a file version,
// its uncompressed plaintext byte length (when recorded), and whether its decrypted
// payload is zstd-compressed.
type FileChunkRef struct {
	Hash       string
	PlainSize  int
	Compressed bool
}

// GetFileChunks retrieves all ordered chunk references (hash + plain size + compression flag)
// for a file version.
func GetFileChunks(db *sql.DB, ctx context.Context, versionID int64) ([]FileChunkRef, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT hash_encrypted, plain_size, compressed
		FROM file_blobs
		WHERE version_id = ?
		ORDER BY sequence ASC
	`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var chunks []FileChunkRef
	for rows.Next() {
		var hash string
		var plainSize int
		var compInt int
		if err := rows.Scan(&hash, &plainSize, &compInt); err != nil {
			return nil, err
		}
		chunks = append(chunks, FileChunkRef{
			Hash:       hash,
			PlainSize:  plainSize,
			Compressed: compInt != 0,
		})
	}
	return chunks, rows.Err()
}

// GetFileChunkHashes retrieves all chunk hashes for a file version.
func GetFileChunkHashes(db *sql.DB, ctx context.Context, versionID int64) ([]string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT hash_encrypted 
		FROM file_blobs 
		WHERE version_id = ? 
		ORDER BY sequence ASC
	`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var chunkHashes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, err
		}
		chunkHashes = append(chunkHashes, hash)
	}
	return chunkHashes, nil
}

// VersionHistoryRow holds data for a file version.
type VersionHistoryRow struct {
	VersionID int64
	BackupID  int64
	Date      string
	Size      int64
	Hash      string
	Deleted   bool
}

// GetFileVersionHistory fetches all versions of a file.
func GetFileVersionHistory(db *sql.DB, ctx context.Context, fileID int64) ([]VersionHistoryRow, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT v.id, v.backup_id, b.start_time, v.size, v.hash_plain, v.deleted
		FROM file_versions v
		JOIN backups b ON v.backup_id = b.id
		WHERE v.file_id = ?
		ORDER BY v.id DESC
	`, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var history []VersionHistoryRow
	for rows.Next() {
		var row VersionHistoryRow
		var delInt int
		if err := rows.Scan(&row.VersionID, &row.BackupID, &row.Date, &row.Size, &row.Hash, &delInt); err == nil {
			row.Deleted = delInt != 0
			history = append(history, row)
		}
	}
	return history, nil
}

// BackedUpFileEntry represents one file snapshot returned by `client ls`.
type BackedUpFileEntry struct {
	FullPath       string
	BackupID       int64
	Size           int64
	Mtime          int64
	Deleted        bool
	Pinned         bool
	PinAllVersions bool
	VersionCount   int
	SymlinkTarget  string
}

// ListBackedUpFiles lists files present in the client SQLite manifest, filtered
// optionally by pathPrefix and point-in-time targetBackupID (0 = latest).
func ListBackedUpFiles(db *sql.DB, ctx context.Context, pathPrefix string, targetBackupID int64, includeDeleted bool) ([]BackedUpFileEntry, error) {
	var query string
	var args []any

	if targetBackupID > 0 {
		query = `
			SELECT d.full_path, f.filename, vs.backup_id,
			       COALESCE(vc_last.size, vs.size),
			       COALESCE(vc_last.mtime, vs.mtime),
			       vs.deleted,
			       (SELECT COUNT(*) FROM file_versions vc WHERE vc.file_id = f.id AND vc.backup_id <= ? AND vc.deleted = 0) AS ver_cnt,
			       COALESCE(vc_last.symlink_target, '')
			FROM files f
			JOIN directories d ON f.dir_id = d.id
			JOIN file_versions vs ON vs.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.backup_id <= ?
				ORDER BY v2.id DESC
				LIMIT 1
			)
			LEFT JOIN file_versions vc_last ON vc_last.id = (
				SELECT v3.id FROM file_versions v3
				WHERE v3.file_id = f.id AND v3.backup_id <= ? AND v3.deleted = 0
				ORDER BY v3.id DESC
				LIMIT 1
			)
			WHERE 1=1
		`
		args = append(args, targetBackupID, targetBackupID, targetBackupID)
		if !includeDeleted {
			query += " AND vs.deleted = 0"
		}
	} else {
		query = `
			SELECT d.full_path, f.filename, v.backup_id, v.size, v.mtime, f.deleted,
			       (SELECT COUNT(*) FROM file_versions vc WHERE vc.file_id = f.id AND vc.deleted = 0) AS ver_cnt,
			       v.symlink_target
			FROM files f
			JOIN directories d ON f.dir_id = d.id
			JOIN file_versions v ON v.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.deleted = 0
				ORDER BY v2.id DESC
				LIMIT 1
			)
			WHERE 1=1
		`
		if !includeDeleted {
			query += " AND f.deleted = 0"
		}
	}

	if pathPrefix != "" {
		query += " AND (d.full_path LIKE ? OR (d.full_path || '/' || f.filename) LIKE ?)"
		likePat := "%" + pathPrefix + "%"
		args = append(args, likePat, likePat)
	}

	query += " ORDER BY d.full_path ASC, f.filename ASC"

	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	pinRules, err := LoadPinnedPaths(ctx, db)
	if err != nil {
		return nil, err
	}

	var entries []BackedUpFileEntry
	for rows.Next() {
		var dPath, fName string
		var e BackedUpFileEntry
		var delInt int
		if err := rows.Scan(&dPath, &fName, &e.BackupID, &e.Size, &e.Mtime, &delInt, &e.VersionCount, &e.SymlinkTarget); err != nil {
			return nil, err
		}
		e.Deleted = delInt != 0
		if dPath == "/" {
			e.FullPath = "/" + fName
		} else {
			e.FullPath = dPath + "/" + fName
		}
		if len(pinRules) > 0 {
			e.Pinned, e.PinAllVersions = matchFilePin(pinRules, e.FullPath)
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// HistoricalChurnStat summarizes historical backup churn for a single directory
// recorded in backup.db.
type HistoricalChurnStat struct {
	Dir         string
	Versions    int64
	UniqueFiles int64
	TotalBytes  int64
}

// QueryHistoricalChurn inspects file_versions in backup.db and returns the top
// directories ranked by number of recorded file versions and by total versioned
// bytes. When days > 0, only backups started within the last N days are counted.
func QueryHistoricalChurn(db *sql.DB, ctx context.Context, pathPrefix string, days int, limit int) (byVersions []HistoricalChurnStat, byBytes []HistoricalChurnStat, err error) {
	if limit <= 0 {
		limit = 15
	}

	whereClauses := []string{"v.deleted = 0"}
	var baseArgs []any

	if days > 0 {
		whereClauses = append(whereClauses, "b.start_time >= datetime('now', ?)")
		baseArgs = append(baseArgs, fmt.Sprintf("-%d days", days))
	}

	if trimmed := strings.TrimSpace(pathPrefix); trimmed != "" {
		clean := filepath.Clean(trimmed)
		sep := string(filepath.Separator)
		if filepath.IsAbs(clean) {
			if clean == sep {
				// Root matches everything; no filter needed.
			} else {
				whereClauses = append(whereClauses, "(d.full_path = ? OR d.full_path LIKE ?)")
				baseArgs = append(baseArgs, clean, clean+sep+"%")
			}
		} else {
			whereClauses = append(whereClauses, "d.full_path LIKE ?")
			baseArgs = append(baseArgs, "%"+trimmed+"%")
		}
	}

	whereSQL := ""
	if len(whereClauses) > 0 {
		whereSQL = " WHERE " + strings.Join(whereClauses, " AND ")
	}

	runQuery := func(orderBy string) ([]HistoricalChurnStat, error) {
		q := `
			SELECT d.full_path, COUNT(v.id) AS versions, COUNT(DISTINCT f.id) AS unique_files, COALESCE(SUM(v.size), 0) AS total_bytes
			FROM file_versions v
			JOIN files f ON v.file_id = f.id
			JOIN directories d ON f.dir_id = d.id
			JOIN backups b ON v.backup_id = b.id
		` + whereSQL + `
			GROUP BY d.full_path
			ORDER BY ` + orderBy + `
			LIMIT ?
		`
		args := append(append([]any(nil), baseArgs...), limit)
		rows, err := db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		var out []HistoricalChurnStat
		for rows.Next() {
			var st HistoricalChurnStat
			if err := rows.Scan(&st.Dir, &st.Versions, &st.UniqueFiles, &st.TotalBytes); err != nil {
				return nil, err
			}
			out = append(out, st)
		}
		return out, rows.Err()
	}

	byVersions, err = runQuery("versions DESC, total_bytes DESC, d.full_path ASC")
	if err != nil {
		return nil, nil, err
	}
	byBytes, err = runQuery("total_bytes DESC, versions DESC, d.full_path ASC")
	if err != nil {
		return nil, nil, err
	}
	return byVersions, byBytes, nil
}
