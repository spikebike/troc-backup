package client

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PinRule represents a pinned file or directory path recorded in backup.db.
// Pinned paths are protected from keep_deleted_days expiration (and from GFS
// version aging when AllVersions is true) during client prune.
type PinRule struct {
	Path        string
	AllVersions bool
	PinnedAt    time.Time
}

// PinPathSummary summarizes the files, versions, and deduplicated storage
// footprint protected by a single pinned path.
type PinPathSummary struct {
	Path           string
	IsDir          bool
	AllVersions    bool
	PinnedAt       time.Time
	State          string // "active" or "deleted"
	ActiveFiles    int
	DeletedFiles   int
	PinnedVersions int
	LogicalBytes   int64
	EncryptedBytes int64
	UniqueChunks   int
}

// PinListReport contains all pinned paths and their deduplicated global totals.
type PinListReport struct {
	Pins                []PinPathSummary
	TotalFiles          int
	TotalVersions       int
	TotalLogicalBytes   int64
	TotalEncryptedBytes int64
	TotalUniqueChunks   int
}

// ClientManifestStatus summarizes local backup.db snapshot, file, retained
// storage, and pinned storage totals for `client status`.
type ClientManifestStatus struct {
	CompletedBackups      int
	LatestBackupID        int64
	LatestBackupTime      string
	ActiveFiles           int64
	ActiveLogicalBytes    int64
	DeletedFiles          int64
	DeletedLogicalBytes   int64
	TotalRetainedVersions int64
	TotalUniqueChunks     int64
	TotalEncryptedBytes   int64
	PinnedPaths           int
	PinnedFiles           int64
	PinnedDeletedFiles    int64
	PinnedVersions        int64
	PinnedLogicalBytes    int64
	PinnedUniqueChunks    int64
	PinnedEncryptedBytes  int64
}

func isMissingPinnedPathsTable(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no such table: pinned_paths")
}

func joinManifestPath(dirPath, fileName string) string {
	if dirPath == "/" {
		return "/" + fileName
	}
	if dirPath == "" {
		return fileName
	}
	return dirPath + "/" + fileName
}

// pathMatchesPinPrefix reports whether fullPath equals pinPath or is a strict
// descendant under pinPath on a path-segment boundary (so "/data/tax" never
// matches "/data/taxes").
func pathMatchesPinPrefix(fullPath, pinPath string) bool {
	if pinPath == "" || fullPath == "" {
		return false
	}
	cleanFull := filepath.Clean(fullPath)
	cleanPin := filepath.Clean(pinPath)
	if cleanFull == cleanPin {
		return true
	}
	if cleanPin == "/" || cleanPin == string(os.PathSeparator) {
		return strings.HasPrefix(cleanFull, "/") || strings.HasPrefix(cleanFull, string(os.PathSeparator))
	}
	sep := string(os.PathSeparator)
	if strings.HasPrefix(cleanFull, cleanPin+sep) {
		return true
	}
	if sep != "/" && strings.HasPrefix(cleanFull, cleanPin+"/") {
		return true
	}
	return false
}

// matchFilePin checks whether fullFilePath is covered by any PinRule.
// Union semantics: allVersions is true if any matching rule has AllVersions.
func matchFilePin(rules []PinRule, fullFilePath string) (pinned bool, allVersions bool) {
	if len(rules) == 0 {
		return false, false
	}
	for _, r := range rules {
		if pathMatchesPinPrefix(fullFilePath, r.Path) {
			pinned = true
			if r.AllVersions {
				allVersions = true
			}
		}
	}
	return pinned, allVersions
}

// matchDirPin checks whether dirFullPath is covered by any PinRule.
// Directories equal to or under a pin inherit AllVersions; ancestor directories
// of a pinned file or subdirectory are kept (latest metadata) so parent POSIX
// permissions/mtimes are retained without forcing all-versions on the parent.
func matchDirPin(rules []PinRule, dirFullPath string) (pinned bool, allVersions bool) {
	if len(rules) == 0 {
		return false, false
	}
	for _, r := range rules {
		if pathMatchesPinPrefix(dirFullPath, r.Path) {
			pinned = true
			if r.AllVersions {
				allVersions = true
			}
		} else if pathMatchesPinPrefix(r.Path, dirFullPath) {
			pinned = true
		}
	}
	return pinned, allVersions
}

// LoadPinnedPaths loads all pinned_paths rules ordered by path.
func LoadPinnedPaths(ctx context.Context, database *sql.DB) ([]PinRule, error) {
	if database == nil {
		return nil, nil
	}
	rows, err := database.QueryContext(ctx, `SELECT path, all_versions, pinned_at FROM pinned_paths ORDER BY path ASC`)
	if err != nil {
		if isMissingPinnedPathsTable(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("query pinned_paths: %w", err)
	}
	defer rows.Close()

	var rules []PinRule
	for rows.Next() {
		var r PinRule
		var allVerInt int
		var rawTS any
		if err := rows.Scan(&r.Path, &allVerInt, &rawTS); err != nil {
			return nil, fmt.Errorf("scan pinned_paths row: %w", err)
		}
		r.Path = filepath.Clean(r.Path)
		r.AllVersions = allVerInt != 0
		r.PinnedAt = parseSQLiteTimestamp(rawTS)
		rules = append(rules, r)
	}
	return rules, rows.Err()
}

// IsPathPinned reports whether cleanPath is covered by any pin in backup.db.
func IsPathPinned(ctx context.Context, database *sql.DB, cleanPath string) (pinned bool, allVersions bool, err error) {
	rules, err := LoadPinnedPaths(ctx, database)
	if err != nil {
		return false, false, err
	}
	p, av := matchFilePin(rules, filepath.Clean(cleanPath))
	return p, av, nil
}

func expandLeadingTilde(p string) string {
	if p == "" || p[0] != '~' {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if p[1] == '/' || p[1] == os.PathSeparator {
		return filepath.Join(home, p[2:])
	}
	return p
}

func isPinnedExact(ctx context.Context, database *sql.DB, cleanPath string) bool {
	if database == nil {
		return false
	}
	var one int
	err := database.QueryRowContext(ctx, `SELECT 1 FROM pinned_paths WHERE path = ? LIMIT 1`, filepath.Clean(cleanPath)).Scan(&one)
	return err == nil
}

// manifestHasPathOrSubtree reports whether cleanPath matches any backed-up file
// (with at least one non-tombstone content version) or any backed-up directory
// (exact or ancestor prefix), including deleted entries so users can pin paths
// even after deleting them locally.
func manifestHasPathOrSubtree(ctx context.Context, database *sql.DB, cleanPath string) (bool, error) {
	if database == nil {
		return false, nil
	}
	cleanPath = filepath.Clean(cleanPath)

	// 1. Check exact file match with at least one content version.
	dirPath := filepath.Dir(cleanPath)
	fileName := filepath.Base(cleanPath)
	var one int
	err := database.QueryRowContext(ctx, `
		SELECT 1
		FROM files f
		JOIN directories d ON d.id = f.dir_id
		WHERE d.full_path = ? AND f.filename = ?
		  AND EXISTS (SELECT 1 FROM file_versions v WHERE v.file_id = f.id AND v.deleted = 0)
		LIMIT 1
	`, dirPath, fileName).Scan(&one)
	if err == nil {
		return true, nil
	}
	if err != sql.ErrNoRows {
		return false, fmt.Errorf("check file in manifest: %w", err)
	}

	// 2. Check exact directory or descendant directory match.
	sep := string(os.PathSeparator)
	if strings.HasSuffix(cleanPath, sep) {
		err = database.QueryRowContext(ctx, `SELECT 1 FROM directories WHERE full_path LIKE ? LIMIT 1`, cleanPath+"%").Scan(&one)
	} else {
		prefix := cleanPath + sep
		upper := cleanPath + string(sep[0]+1)
		err = database.QueryRowContext(ctx, `
			SELECT 1 FROM directories
			WHERE full_path = ? OR (full_path >= ? AND full_path < ?)
			LIMIT 1
		`, cleanPath, prefix, upper).Scan(&one)
	}
	if err == nil {
		return true, nil
	}
	if err != sql.ErrNoRows {
		return false, fmt.Errorf("check directory in manifest: %w", err)
	}
	return false, nil
}

// ResolvePinTargetPath normalizes a user-supplied path for `client pin` or
// `client unpin` (supporting ~, relative paths, and /stdin shorthand even when
// the target has already been deleted locally).
func ResolvePinTargetPath(ctx context.Context, database *sql.DB, rawTarget string) (string, error) {
	trimmed := strings.TrimSpace(rawTarget)
	if trimmed == "" {
		return "", fmt.Errorf("empty path")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("path must not contain NUL bytes")
	}

	expanded := expandLeadingTilde(trimmed)
	absTarget, err := filepath.Abs(expanded)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", rawTarget, err)
	}
	absTarget = filepath.Clean(absTarget)

	isBareRelative := database != nil &&
		!filepath.IsAbs(expanded) &&
		!strings.HasPrefix(trimmed, "./") &&
		!strings.HasPrefix(trimmed, "../") &&
		trimmed != "." && trimmed != ".."

	if !isBareRelative {
		return absTarget, nil
	}

	if isPinnedExact(ctx, database, absTarget) {
		return absTarget, nil
	}
	if exists, mErr := manifestHasPathOrSubtree(ctx, database, absTarget); mErr == nil && exists {
		return absTarget, nil
	}

	// Fallback to /stdin/<rawTarget> (handles both single --stdin files and /stdin subdirs).
	normRel := strings.Trim(strings.ReplaceAll(trimmed, "\\", "/"), "/")
	if normRel != "" && !strings.Contains(normRel, "..") {
		stdinCandidate := filepath.Clean(DefaultStdinDir + "/" + normRel)
		if isPinnedExact(ctx, database, stdinCandidate) {
			return stdinCandidate, nil
		}
		if exists, mErr := manifestHasPathOrSubtree(ctx, database, stdinCandidate); mErr == nil && exists {
			return stdinCandidate, nil
		}
	}

	return absTarget, nil
}

// PinPath pins cleanPath in backup.db so client prune never expires it.
// Returns the computed PinPathSummary, whether an existing pin was updated, and any error.
func PinPath(ctx context.Context, database *sql.DB, cleanPath string, allVersions bool) (*PinPathSummary, bool, error) {
	if database == nil {
		return nil, false, fmt.Errorf("database is nil")
	}
	cleanPath = filepath.Clean(cleanPath)

	exists, err := manifestHasPathOrSubtree(ctx, database, cleanPath)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, fmt.Errorf("path %s not found in backup database (back it up before pinning)", cleanPath)
	}

	alreadyPinned := isPinnedExact(ctx, database, cleanPath)
	allVerInt := 0
	if allVersions {
		allVerInt = 1
	}

	_, err = database.ExecContext(ctx, `
		INSERT INTO pinned_paths (path, all_versions, pinned_at)
		VALUES (?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(path) DO UPDATE SET
			all_versions = excluded.all_versions,
			pinned_at = CURRENT_TIMESTAMP
	`, cleanPath, allVerInt)
	if err != nil {
		return nil, false, fmt.Errorf("save pinned path %s: %w", cleanPath, err)
	}

	report, err := ListPinnedPaths(ctx, database)
	if err != nil {
		return nil, alreadyPinned, err
	}
	for i := range report.Pins {
		if report.Pins[i].Path == cleanPath {
			summary := report.Pins[i]
			return &summary, alreadyPinned, nil
		}
	}
	return &PinPathSummary{
		Path:        cleanPath,
		AllVersions: allVersions,
		State:       "active",
	}, alreadyPinned, nil
}

// UnpinPath removes cleanPath from pinned_paths. If cleanPath is not directly
// pinned, coveringParent reports the deepest pinned ancestor (if any).
func UnpinPath(ctx context.Context, database *sql.DB, cleanPath string) (removed bool, coveringParent string, hasDeletedEntries bool, err error) {
	if database == nil {
		return false, "", false, fmt.Errorf("database is nil")
	}
	cleanPath = filepath.Clean(cleanPath)

	rules, err := LoadPinnedPaths(ctx, database)
	if err != nil {
		return false, "", false, err
	}

	exactFound := false
	for _, r := range rules {
		if r.Path == cleanPath {
			exactFound = true
			break
		}
		if pathMatchesPinPrefix(cleanPath, r.Path) && len(r.Path) > len(coveringParent) {
			coveringParent = r.Path
		}
	}
	if !exactFound {
		return false, coveringParent, false, nil
	}

	// Check if any matched file or directory is currently marked deleted so the CLI
	// can warn the user that standard keep_deleted_days retention now applies.
	hasDeletedEntries = pinHasDeletedEntries(ctx, database, cleanPath)

	res, err := database.ExecContext(ctx, `DELETE FROM pinned_paths WHERE path = ?`, cleanPath)
	if err != nil {
		return false, "", false, fmt.Errorf("delete pinned path %s: %w", cleanPath, err)
	}
	affected, _ := res.RowsAffected()
	return affected > 0, "", hasDeletedEntries, nil
}

func pinHasDeletedEntries(ctx context.Context, database *sql.DB, cleanPath string) bool {
	// Check exact file.
	var one int
	if err := database.QueryRowContext(ctx, `
		SELECT 1
		FROM files f
		JOIN directories d ON d.id = f.dir_id
		WHERE d.full_path = ? AND f.filename = ? AND f.deleted = 1
		LIMIT 1
	`, filepath.Dir(cleanPath), filepath.Base(cleanPath)).Scan(&one); err == nil {
		return true
	}

	// Check deleted files or directories under cleanPath.
	sep := string(os.PathSeparator)
	var whereDir string
	var args []any
	if strings.HasSuffix(cleanPath, sep) {
		whereDir = "d.full_path LIKE ?"
		args = append(args, cleanPath+"%")
	} else {
		prefix := cleanPath + sep
		upper := cleanPath + string(sep[0]+1)
		whereDir = "(d.full_path = ? OR (d.full_path >= ? AND d.full_path < ?))"
		args = append(args, cleanPath, prefix, upper)
	}

	if err := database.QueryRowContext(ctx, `
		SELECT 1 FROM directories d WHERE `+whereDir+` AND d.deleted = 1 LIMIT 1
	`, args...).Scan(&one); err == nil {
		return true
	}
	if err := database.QueryRowContext(ctx, `
		SELECT 1 FROM files f JOIN directories d ON d.id = f.dir_id
		WHERE `+whereDir+` AND f.deleted = 1 LIMIT 1
	`, args...).Scan(&one); err == nil {
		return true
	}
	return false
}

// computeManifestAndPins performs a 2-scan sequential pass over backup.db to
// populate both ClientManifestStatus and PinListReport with exact chunk-level
// deduplication.
func computeManifestAndPins(ctx context.Context, database *sql.DB, includePerPin bool) (*ClientManifestStatus, *PinListReport, error) {
	status := &ClientManifestStatus{}
	report := &PinListReport{}
	if database == nil {
		return status, report, nil
	}

	// 1. Completed backup counts & latest backup metadata.
	if err := database.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(MAX(id), 0)
		FROM backups
		WHERE status NOT IN ('running', 'failed')
	`).Scan(&status.CompletedBackups, &status.LatestBackupID); err != nil {
		return nil, nil, fmt.Errorf("query completed backups: %w", err)
	}
	if status.LatestBackupID > 0 {
		_ = database.QueryRowContext(ctx, `SELECT start_time FROM backups WHERE id = ?`, status.LatestBackupID).Scan(&status.LatestBackupTime)
	}

	// 2. Load pin rules.
	rules, err := LoadPinnedPaths(ctx, database)
	if err != nil {
		return nil, nil, err
	}
	status.PinnedPaths = len(rules)

	type dirStateFlags struct {
		hasAnyDir    bool
		hasActiveDir bool
	}
	pinDirFlags := make([]dirStateFlags, len(rules))
	if includePerPin && len(rules) > 0 {
		report.Pins = make([]PinPathSummary, len(rules))
		for i, r := range rules {
			report.Pins[i] = PinPathSummary{
				Path:        r.Path,
				AllVersions: r.AllVersions,
				PinnedAt:    r.PinnedAt,
			}
		}

		// Inspect directories so empty pinned directories show accurate IsDir and State.
		dirRows, dErr := database.QueryContext(ctx, `SELECT full_path, deleted FROM directories`)
		if dErr != nil {
			return nil, nil, fmt.Errorf("query directories for pin summary: %w", dErr)
		}
		for dirRows.Next() {
			var fullPath string
			var delInt int
			if err := dirRows.Scan(&fullPath, &delInt); err != nil {
				dirRows.Close()
				return nil, nil, fmt.Errorf("scan directory for pin summary: %w", err)
			}
			for i, r := range rules {
				if pathMatchesPinPrefix(fullPath, r.Path) {
					pinDirFlags[i].hasAnyDir = true
					if delInt == 0 {
						pinDirFlags[i].hasActiveDir = true
					}
				}
			}
		}
		dirRows.Close()
		if err := dirRows.Err(); err != nil {
			return nil, nil, err
		}
	}

	// 3. First sequential scan: all retained content versions ordered (file_id ASC, id DESC).
	//    The first row for each file_id is its latest content version.
	verRows, err := database.QueryContext(ctx, `
		SELECT f.id, d.full_path, f.filename, f.deleted, v.id, v.size
		FROM file_versions v
		JOIN files f ON f.id = v.file_id
		JOIN directories d ON d.id = f.dir_id
		WHERE v.deleted = 0
		ORDER BY f.id ASC, v.id DESC
	`)
	if err != nil {
		return nil, nil, fmt.Errorf("query file_versions for manifest status: %w", err)
	}

	pinnedVersionSet := make(map[int64]bool)
	var versionToPinIndices map[int64][]int
	if includePerPin && len(rules) > 0 {
		versionToPinIndices = make(map[int64][]int)
	}

	var curFileID int64 = -1
	var curFilePinned bool
	var curFileAllVer bool
	var curMatchedPins []int

	for verRows.Next() {
		var fileID, verID, size int64
		var dirPath, fileName string
		var delInt int
		if err := verRows.Scan(&fileID, &dirPath, &fileName, &delInt, &verID, &size); err != nil {
			verRows.Close()
			return nil, nil, fmt.Errorf("scan file_version row: %w", err)
		}

		status.TotalRetainedVersions++
		isLatest := fileID != curFileID

		if isLatest {
			curFileID = fileID
			isDeleted := delInt != 0
			if isDeleted {
				status.DeletedFiles++
				status.DeletedLogicalBytes += size
			} else {
				status.ActiveFiles++
				status.ActiveLogicalBytes += size
			}

			curFilePinned = false
			curFileAllVer = false
			curMatchedPins = curMatchedPins[:0]

			if len(rules) > 0 {
				fullPath := joinManifestPath(dirPath, fileName)
				for i, r := range rules {
					if pathMatchesPinPrefix(fullPath, r.Path) {
						curFilePinned = true
						if r.AllVersions {
							curFileAllVer = true
						}
						if includePerPin {
							curMatchedPins = append(curMatchedPins, i)
							if isDeleted {
								report.Pins[i].DeletedFiles++
							} else {
								report.Pins[i].ActiveFiles++
							}
						}
					}
				}
				if curFilePinned {
					status.PinnedFiles++
					if isDeleted {
						status.PinnedDeletedFiles++
					}
				}
			}
		}

		if curFilePinned && (isLatest || curFileAllVer) {
			pinnedVersionSet[verID] = true
			status.PinnedVersions++
			status.PinnedLogicalBytes += size
		}

		if includePerPin && len(curMatchedPins) > 0 {
			for _, idx := range curMatchedPins {
				if isLatest || rules[idx].AllVersions {
					report.Pins[idx].PinnedVersions++
					report.Pins[idx].LogicalBytes += size
					versionToPinIndices[verID] = append(versionToPinIndices[verID], idx)
				}
			}
		}
	}
	verRows.Close()
	if err := verRows.Err(); err != nil {
		return nil, nil, err
	}

	// 4. Second sequential scan: deduplicated encrypted chunk bytes in file_blobs.
	blobRows, err := database.QueryContext(ctx, `SELECT version_id, hash_encrypted, size FROM file_blobs`)
	if err != nil {
		return nil, nil, fmt.Errorf("query file_blobs for manifest status: %w", err)
	}

	allChunks := make(map[string]int64)
	pinnedChunks := make(map[string]int64)
	var perPinChunks []map[string]int64
	if includePerPin && len(rules) > 0 {
		perPinChunks = make([]map[string]int64, len(rules))
		for i := range perPinChunks {
			perPinChunks[i] = make(map[string]int64)
		}
	}

	for blobRows.Next() {
		var verID, encSize int64
		var hashEnc string
		if err := blobRows.Scan(&verID, &hashEnc, &encSize); err != nil {
			blobRows.Close()
			return nil, nil, fmt.Errorf("scan file_blobs row: %w", err)
		}
		if prev, ok := allChunks[hashEnc]; !ok || encSize > prev {
			allChunks[hashEnc] = encSize
		}
		if pinnedVersionSet[verID] {
			if prev, ok := pinnedChunks[hashEnc]; !ok || encSize > prev {
				pinnedChunks[hashEnc] = encSize
			}
		}
		if includePerPin && len(versionToPinIndices) > 0 {
			for _, idx := range versionToPinIndices[verID] {
				if prev, ok := perPinChunks[idx][hashEnc]; !ok || encSize > prev {
					perPinChunks[idx][hashEnc] = encSize
				}
			}
		}
	}
	blobRows.Close()
	if err := blobRows.Err(); err != nil {
		return nil, nil, err
	}

	status.TotalUniqueChunks = int64(len(allChunks))
	for _, sz := range allChunks {
		status.TotalEncryptedBytes += sz
	}
	status.PinnedUniqueChunks = int64(len(pinnedChunks))
	for _, sz := range pinnedChunks {
		status.PinnedEncryptedBytes += sz
	}

	if includePerPin {
		for i := range report.Pins {
			p := &report.Pins[i]
			p.IsDir = pinDirFlags[i].hasAnyDir
			if p.ActiveFiles > 0 || pinDirFlags[i].hasActiveDir {
				p.State = "active"
			} else if p.DeletedFiles > 0 || pinDirFlags[i].hasAnyDir {
				p.State = "deleted"
			} else {
				p.State = "missing"
			}
			p.UniqueChunks = len(perPinChunks[i])
			for _, sz := range perPinChunks[i] {
				p.EncryptedBytes += sz
			}
		}
		report.TotalFiles = int(status.PinnedFiles)
		report.TotalVersions = int(status.PinnedVersions)
		report.TotalLogicalBytes = status.PinnedLogicalBytes
		report.TotalEncryptedBytes = status.PinnedEncryptedBytes
		report.TotalUniqueChunks = int(status.PinnedUniqueChunks)
	}

	return status, report, nil
}

// ListPinnedPaths returns all pinned paths with per-path and deduplicated
// global storage totals.
func ListPinnedPaths(ctx context.Context, database *sql.DB) (*PinListReport, error) {
	_, report, err := computeManifestAndPins(ctx, database, true)
	return report, err
}

// ComputeClientManifestStatus returns local backup.db manifest and storage
// totals including pinned storage.
func ComputeClientManifestStatus(ctx context.Context, database *sql.DB) (*ClientManifestStatus, error) {
	status, _, err := computeManifestAndPins(ctx, database, false)
	return status, err
}

// --- Pinned Restore Fallback Queries ---

// GetLatestContentVersionMeta returns the newest non-tombstone content version
// for fileID regardless of files.deleted (used when restoring a pinned deleted file
// without an explicit -b backup ID).
func GetLatestContentVersionMeta(database *sql.DB, ctx context.Context, fileID int64) (FileVersionMeta, error) {
	var meta FileVersionMeta
	var devI64, inoI64 int64
	err := database.QueryRowContext(ctx, `
		SELECT id, size, hash_plain, mtime, mtime_ns, uid, gid, mode, symlink_target, dev, inode
		FROM file_versions
		WHERE file_id = ? AND deleted = 0
		ORDER BY id DESC
		LIMIT 1
	`, fileID).Scan(
		&meta.VersionID, &meta.OriginalSize, &meta.PlainHash,
		&meta.Mtime, &meta.MtimeNs, &meta.UID, &meta.GID, &meta.Mode,
		&meta.SymlinkTarget, &devI64, &inoI64,
	)
	if err != nil {
		return FileVersionMeta{}, err
	}
	meta.Dev = uint64(devI64)
	meta.Inode = uint64(inoI64)
	return meta, nil
}

// CheckPinnedRestorableFile checks whether dirPath/fileName is a pinned file
// with at least one retained content version (even if marked deleted locally).
func CheckPinnedRestorableFile(database *sql.DB, ctx context.Context, dirPath, fileName string) (int, error) {
	dirPath = filepath.Clean(dirPath)
	fullPath := joinManifestPath(dirPath, fileName)
	pinned, _, err := IsPathPinned(ctx, database, fullPath)
	if err != nil || !pinned {
		return 0, err
	}
	var count int
	err = database.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM files f
		JOIN directories d ON f.dir_id = d.id
		WHERE d.full_path = ? AND f.filename = ?
		  AND EXISTS (SELECT 1 FROM file_versions v WHERE v.file_id = f.id AND v.deleted = 0)
	`, dirPath, fileName).Scan(&count)
	return count, err
}

// FindPinnedRestorableFiles finds all pinned files inside targetPath (or its
// strict child subdirectories) that have at least one retained content version,
// returning their latest non-tombstone version metadata.
func FindPinnedRestorableFiles(database *sql.DB, ctx context.Context, targetPath string) ([]RestorableFileEntry, error) {
	rules, err := LoadPinnedPaths(ctx, database)
	if err != nil || len(rules) == 0 {
		return nil, err
	}

	targetPath = filepath.Clean(targetPath)
	sep := string(os.PathSeparator)

	var wherePath string
	var args []any
	if strings.HasSuffix(targetPath, sep) {
		wherePath = "d.full_path LIKE ?"
		args = append(args, targetPath+"%")
	} else {
		prefix := targetPath + sep
		upper := targetPath + string(sep[0]+1)
		wherePath = "(d.full_path = ? OR (d.full_path >= ? AND d.full_path < ?))"
		args = append(args, targetPath, prefix, upper)
	}

	rows, err := database.QueryContext(ctx, `
		SELECT d.full_path, f.filename,
		       v.dev, v.inode, v.size, v.hash_plain, v.symlink_target
		FROM files f
		JOIN directories d ON f.dir_id = d.id
		JOIN file_versions v ON v.id = (
			SELECT v2.id FROM file_versions v2
			WHERE v2.file_id = f.id AND v2.deleted = 0
			ORDER BY v2.id DESC
			LIMIT 1
		)
		WHERE `+wherePath+`
		ORDER BY d.full_path ASC, f.filename ASC
	`, args...)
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
		fullPath := joinManifestPath(dPath, fName)
		if pinned, _ := matchFilePin(rules, fullPath); !pinned {
			continue
		}
		e.FullPath = filepath.Join(dPath, fName)
		e.Dev = uint64(devI64)
		e.Inode = uint64(inoI64)
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// FindPinnedRestorableDirectories finds all pinned directories (including empty
// directories) inside targetPath or its strict child subdirectories, returning
// their latest non-tombstone directory_backups metadata.
func FindPinnedRestorableDirectories(database *sql.DB, ctx context.Context, targetPath string) ([]RestorableDirMeta, error) {
	rules, err := LoadPinnedPaths(ctx, database)
	if err != nil || len(rules) == 0 {
		return nil, err
	}

	targetPath = filepath.Clean(targetPath)
	sep := string(os.PathSeparator)

	var wherePath string
	var args []any
	if strings.HasSuffix(targetPath, sep) {
		wherePath = "d.full_path LIKE ?"
		args = append(args, targetPath+"%")
	} else {
		prefix := targetPath + sep
		upper := targetPath + string(sep[0]+1)
		wherePath = "(d.full_path = ? OR (d.full_path >= ? AND d.full_path < ?))"
		args = append(args, targetPath, prefix, upper)
	}

	rows, err := database.QueryContext(ctx, `
		SELECT d.full_path, db.mtime, db.mtime_ns, db.uid, db.gid, db.mode
		FROM directories d
		JOIN directory_backups db ON db.id = (
			SELECT db2.id FROM directory_backups db2
			WHERE db2.dir_id = d.id AND db2.deleted = 0
			ORDER BY db2.id DESC
			LIMIT 1
		)
		WHERE `+wherePath+`
		ORDER BY d.full_path ASC
	`, args...)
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
		if pinned, _ := matchDirPin(rules, dm.FullPath); !pinned {
			continue
		}
		dirs = append(dirs, dm)
	}
	return dirs, rows.Err()
}
