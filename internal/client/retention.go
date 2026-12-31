package client

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"p2p-backup/internal/config"
)

// RetentionPolicy configures GFS (Grandfather-Father-Son) per-file version
// retention. A version is retained if ANY enabled rule selects it; live
// (non-deleted) files always retain at least their latest version.
type RetentionPolicy struct {
	KeepAll         bool
	KeepLast        int
	KeepDaily       int
	KeepWeekly      int
	KeepMonthly     int
	KeepYearly      int
	KeepDeletedDays int
}

// RetentionPolicyFromConfig builds an effective RetentionPolicy from ClientConfig.
func RetentionPolicyFromConfig(cfg *config.ClientConfig) RetentionPolicy {
	if cfg == nil {
		return RetentionPolicy{
			KeepLast:        config.DefaultRetentionKeepLast,
			KeepDaily:       config.DefaultRetentionKeepDaily,
			KeepWeekly:      config.DefaultRetentionKeepWeekly,
			KeepMonthly:     config.DefaultRetentionKeepMonthly,
			KeepYearly:      config.DefaultRetentionKeepYearly,
			KeepDeletedDays: config.DefaultRetentionKeepDeletedDays,
		}
	}
	return RetentionPolicy{
		KeepAll:         cfg.Retention.KeepAll,
		KeepLast:        cfg.EffectiveKeepLast(),
		KeepDaily:       cfg.EffectiveKeepDaily(),
		KeepWeekly:      cfg.EffectiveKeepWeekly(),
		KeepMonthly:     cfg.EffectiveKeepMonthly(),
		KeepYearly:      cfg.EffectiveKeepYearly(),
		KeepDeletedDays: cfg.EffectiveKeepDeletedDays(),
	}
}

// PruneOptions controls how ExecutePrune runs.
type PruneOptions struct {
	DryRun bool
	Now    time.Time // Optional clock override for deterministic tests (defaults to time.Now().UTC())
}

// PrunePlan holds the read-only outcome of evaluating a RetentionPolicy against backup.db.
type PrunePlan struct {
	TotalFilesEvaluated   int
	KeptVersions          int
	PinnedFiles           int
	PinnedVersions        int
	ExpiredVersionIDs     []int64
	ExpiredTombstoneIDs   []int64
	ExpiredDeletedFileIDs []int64
	ExpiredDirBackupIDs   []int64
	ExpiredDeletedDirIDs  []int64
	RemainingActiveHashes map[string]bool
}

// PruneResult summarizes a completed (or dry-run) prune operation.
type PruneResult struct {
	DryRun               bool
	TotalFilesEvaluated  int
	KeptVersions         int
	PinnedFiles          int
	PinnedVersions       int
	ExpiredVersions      int
	ExpiredDeletedFiles  int
	ServerBlobsChecked   int
	OrphanBlobsToDelete  int
	DeletedServerBlobs   int
}

type retentionFileRow struct {
	id             int64
	fullPath       string
	deleted        bool
	deletedAt      time.Time
	pinned         bool
	pinAllVersions bool
}

type retentionVersionRow struct {
	id        int64
	fileID    int64
	timestamp time.Time
	deleted   bool
}

func parseSQLiteTimestamp(raw any) time.Time {
	switch v := raw.(type) {
	case time.Time:
		return v.UTC()
	case []byte:
		return parseTimestampString(string(v))
	case string:
		return parseTimestampString(v)
	default:
		return time.Time{}
	}
}

func parseTimestampString(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05-07:00",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// selectKeptVersions evaluates GFS rules over versions ordered newest-first.
// Returns a slice of booleans aligned with versions (true = keep, false = expire).
func selectKeptVersions(versions []retentionVersionRow, deleted bool, policy RetentionPolicy) []bool {
	keep := make([]bool, len(versions))
	if len(versions) == 0 {
		return keep
	}
	if policy.KeepAll {
		for i := range keep {
			keep[i] = true
		}
		return keep
	}

	// Safety floor: an active (non-deleted) file ALWAYS keeps its latest version.
	if !deleted {
		keep[0] = true
	}

	// Rule 1: keep_last
	for i := 0; i < len(versions) && i < policy.KeepLast; i++ {
		keep[i] = true
	}

	type dayKey struct {
		year int
		day  int
	}
	type weekKey struct {
		year int
		week int
	}
	type monthKey struct {
		year  int
		month time.Month
	}

	seenDays := make(map[dayKey]bool)
	seenWeeks := make(map[weekKey]bool)
	seenMonths := make(map[monthKey]bool)
	seenYears := make(map[int]bool)

	for i, v := range versions {
		ts := v.timestamp.UTC()
		if ts.IsZero() {
			// Never drop versions with an unparseable/missing timestamp unexpectedly.
			keep[i] = true
			continue
		}

		if policy.KeepDaily > 0 {
			dk := dayKey{ts.Year(), ts.YearDay()}
			if !seenDays[dk] && len(seenDays) < policy.KeepDaily {
				seenDays[dk] = true
				keep[i] = true
			}
		}
		if policy.KeepWeekly > 0 {
			iy, iw := ts.ISOWeek()
			wk := weekKey{iy, iw}
			if !seenWeeks[wk] && len(seenWeeks) < policy.KeepWeekly {
				seenWeeks[wk] = true
				keep[i] = true
			}
		}
		if policy.KeepMonthly > 0 {
			mk := monthKey{ts.Year(), ts.Month()}
			if !seenMonths[mk] && len(seenMonths) < policy.KeepMonthly {
				seenMonths[mk] = true
				keep[i] = true
			}
		}
		if policy.KeepYearly > 0 {
			yk := ts.Year()
			if !seenYears[yk] && len(seenYears) < policy.KeepYearly {
				seenYears[yk] = true
				keep[i] = true
			}
		}
	}

	return keep
}

// PlanRetention performs a strictly read-only evaluation of policy against backup.db,
// identifying expired file_versions, expired deleted files, and the remaining active
// encrypted chunk hashes that must stay on the server.
func PlanRetention(ctx context.Context, database *sql.DB, policy RetentionPolicy, now time.Time) (*PrunePlan, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	// 0. Load pinned path rules (if any) so pinned files and directories are
	//    exempted from keep_deleted_days expiration (and GFS aging when all_versions=1).
	pinRules, err := LoadPinnedPaths(ctx, database)
	if err != nil {
		return nil, err
	}

	// 1a. Load all directories first so file full paths can be resolved without a JOIN.
	dirRows, err := database.QueryContext(ctx, `SELECT id, full_path, deleted, deleted_at FROM directories`)
	if err != nil {
		return nil, fmt.Errorf("query directories for retention: %w", err)
	}
	dirs := make(map[int64]retentionFileRow)
	for dirRows.Next() {
		var id int64
		var fullPath string
		var deleted bool
		var rawDeletedAt any
		if err := dirRows.Scan(&id, &fullPath, &deleted, &rawDeletedAt); err != nil {
			dirRows.Close()
			return nil, fmt.Errorf("scan directory row: %w", err)
		}
		dirPinned, dirAllVer := matchDirPin(pinRules, fullPath)
		dirs[id] = retentionFileRow{
			id:             id,
			fullPath:       fullPath,
			deleted:        deleted,
			deletedAt:      parseSQLiteTimestamp(rawDeletedAt),
			pinned:         dirPinned,
			pinAllVersions: dirAllVer,
		}
	}
	dirRows.Close()

	// 1b. Load all files (id, dir_id, filename, deleted, deleted_at).
	fileRows, err := database.QueryContext(ctx, `SELECT id, dir_id, filename, deleted, deleted_at FROM files`)
	if err != nil {
		return nil, fmt.Errorf("query files for retention: %w", err)
	}
	files := make(map[int64]retentionFileRow)
	for fileRows.Next() {
		var id, dirID int64
		var filename string
		var deleted bool
		var rawDeletedAt any
		if err := fileRows.Scan(&id, &dirID, &filename, &deleted, &rawDeletedAt); err != nil {
			fileRows.Close()
			return nil, fmt.Errorf("scan file row: %w", err)
		}
		var pinned, pinAllVer bool
		if len(pinRules) > 0 {
			fullFilePath := joinManifestPath(dirs[dirID].fullPath, filename)
			pinned, pinAllVer = matchFilePin(pinRules, fullFilePath)
		}
		files[id] = retentionFileRow{
			id:             id,
			deleted:        deleted,
			deletedAt:      parseSQLiteTimestamp(rawDeletedAt),
			pinned:         pinned,
			pinAllVersions: pinAllVer,
		}
	}
	fileRows.Close()

	// 2. Load all file versions newest-first per file, using backup start_time (fallback to version created_at).
	verRows, err := database.QueryContext(ctx, `
		SELECT v.id, v.file_id, COALESCE(b.start_time, v.created_at), v.deleted
		FROM file_versions v
		LEFT JOIN backups b ON b.id = v.backup_id
		ORDER BY v.file_id ASC, v.id DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("query file_versions for retention: %w", err)
	}
	versionsByFile := make(map[int64][]retentionVersionRow, len(files))
	for verRows.Next() {
		var v retentionVersionRow
		var rawTS any
		var delInt int
		if err := verRows.Scan(&v.id, &v.fileID, &rawTS, &delInt); err != nil {
			verRows.Close()
			return nil, fmt.Errorf("scan file_version row: %w", err)
		}
		v.timestamp = parseSQLiteTimestamp(rawTS)
		v.deleted = delInt != 0
		versionsByFile[v.fileID] = append(versionsByFile[v.fileID], v)
	}
	verRows.Close()

	plan := &PrunePlan{
		TotalFilesEvaluated:   len(files),
		RemainingActiveHashes: make(map[string]bool),
	}
	expiredSet := make(map[int64]bool)
	deleteCutoff := time.Duration(policy.KeepDeletedDays) * 24 * time.Hour

	for fileID, f := range files {
		allVersions := versionsByFile[fileID]
		var contentVersions []retentionVersionRow
		var tombstoneIDs []int64
		for _, v := range allVersions {
			if v.deleted {
				tombstoneIDs = append(tombstoneIDs, v.id)
			} else {
				contentVersions = append(contentVersions, v)
			}
		}

		if f.pinned {
			plan.PinnedFiles++
		}

		// Deleted file older than keep_deleted_days: expire all versions, tombstones, & file row
		// (unless pinned or keep_all is enabled).
		if !f.pinned && !policy.KeepAll && f.deleted && policy.KeepDeletedDays > 0 && !f.deletedAt.IsZero() && now.Sub(f.deletedAt) > deleteCutoff {
			for _, v := range contentVersions {
				plan.ExpiredVersionIDs = append(plan.ExpiredVersionIDs, v.id)
				expiredSet[v.id] = true
			}
			for _, tID := range tombstoneIDs {
				plan.ExpiredTombstoneIDs = append(plan.ExpiredTombstoneIDs, tID)
				expiredSet[tID] = true
			}
			plan.ExpiredDeletedFileIDs = append(plan.ExpiredDeletedFileIDs, fileID)
			continue
		}

		var keepMask []bool
		if f.pinAllVersions {
			keepMask = make([]bool, len(contentVersions))
			for i := range keepMask {
				keepMask[i] = true
			}
		} else {
			keepMask = selectKeptVersions(contentVersions, f.deleted && !f.pinned, policy)
		}
		keptForFile := 0
		var oldestKeptVerID int64
		for i, v := range contentVersions {
			if keepMask[i] {
				plan.KeptVersions++
				keptForFile++
				if oldestKeptVerID == 0 || v.id < oldestKeptVerID {
					oldestKeptVerID = v.id
				}
			} else {
				plan.ExpiredVersionIDs = append(plan.ExpiredVersionIDs, v.id)
				expiredSet[v.id] = true
			}
		}
		if f.pinned {
			plan.PinnedVersions += keptForFile
		}
		if f.deleted && keptForFile == 0 {
			for _, tID := range tombstoneIDs {
				plan.ExpiredTombstoneIDs = append(plan.ExpiredTombstoneIDs, tID)
				expiredSet[tID] = true
			}
			plan.ExpiredDeletedFileIDs = append(plan.ExpiredDeletedFileIDs, fileID)
		} else if !policy.KeepAll && !f.pinAllVersions && oldestKeptVerID > 0 {
			// Any tombstone older than the oldest kept content version has no earlier
			// content version left to mask and can be cleaned up safely.
			for _, tID := range tombstoneIDs {
				if tID < oldestKeptVerID {
					plan.ExpiredTombstoneIDs = append(plan.ExpiredTombstoneIDs, tID)
					expiredSet[tID] = true
				}
			}
		}
	}

	// 3. Evaluate directory metadata snapshots & deleted directories under the same GFS/pin policy.
	dirSnapRows, err := database.QueryContext(ctx, `
		SELECT db.id, db.dir_id, COALESCE(b.start_time, db.completed_at), db.deleted
		FROM directory_backups db
		LEFT JOIN backups b ON b.id = db.backup_id
		ORDER BY db.dir_id ASC, db.id DESC
	`)
	if err != nil {
		return nil, fmt.Errorf("query directory_backups for retention: %w", err)
	}
	snapsByDir := make(map[int64][]retentionVersionRow, len(dirs))
	for dirSnapRows.Next() {
		var s retentionVersionRow
		var rawTS any
		var delInt int
		if err := dirSnapRows.Scan(&s.id, &s.fileID, &rawTS, &delInt); err != nil {
			dirSnapRows.Close()
			return nil, fmt.Errorf("scan directory_backups row: %w", err)
		}
		s.timestamp = parseSQLiteTimestamp(rawTS)
		s.deleted = delInt != 0
		snapsByDir[s.fileID] = append(snapsByDir[s.fileID], s)
	}
	dirSnapRows.Close()

	for dirID, d := range dirs {
		allSnaps := snapsByDir[dirID]
		var contentSnaps []retentionVersionRow
		var tombstoneIDs []int64
		for _, s := range allSnaps {
			if s.deleted {
				tombstoneIDs = append(tombstoneIDs, s.id)
			} else {
				contentSnaps = append(contentSnaps, s)
			}
		}

		if !d.pinned && !policy.KeepAll && d.deleted && policy.KeepDeletedDays > 0 && !d.deletedAt.IsZero() && now.Sub(d.deletedAt) > deleteCutoff {
			for _, s := range contentSnaps {
				plan.ExpiredDirBackupIDs = append(plan.ExpiredDirBackupIDs, s.id)
			}
			plan.ExpiredDirBackupIDs = append(plan.ExpiredDirBackupIDs, tombstoneIDs...)
			plan.ExpiredDeletedDirIDs = append(plan.ExpiredDeletedDirIDs, dirID)
			continue
		}

		var keepMask []bool
		if d.pinAllVersions {
			keepMask = make([]bool, len(contentSnaps))
			for i := range keepMask {
				keepMask[i] = true
			}
		} else {
			keepMask = selectKeptVersions(contentSnaps, d.deleted && !d.pinned, policy)
		}
		keptForDir := 0
		var oldestKeptID int64
		for i, s := range contentSnaps {
			if keepMask[i] {
				keptForDir++
				if oldestKeptID == 0 || s.id < oldestKeptID {
					oldestKeptID = s.id
				}
			} else {
				plan.ExpiredDirBackupIDs = append(plan.ExpiredDirBackupIDs, s.id)
			}
		}
		if d.deleted && keptForDir == 0 {
			plan.ExpiredDirBackupIDs = append(plan.ExpiredDirBackupIDs, tombstoneIDs...)
			plan.ExpiredDeletedDirIDs = append(plan.ExpiredDeletedDirIDs, dirID)
		} else if !policy.KeepAll && !d.pinAllVersions && oldestKeptID > 0 {
			for _, tID := range tombstoneIDs {
				if tID < oldestKeptID {
					plan.ExpiredDirBackupIDs = append(plan.ExpiredDirBackupIDs, tID)
				}
			}
		}
	}

	// 4. Single sequential scan over file_blobs to compute remaining active hashes.
	blobRows, err := database.QueryContext(ctx, `SELECT version_id, hash_encrypted FROM file_blobs`)
	if err != nil {
		return nil, fmt.Errorf("query file_blobs for retention: %w", err)
	}
	for blobRows.Next() {
		var verID int64
		var hashEnc string
		if err := blobRows.Scan(&verID, &hashEnc); err != nil {
			blobRows.Close()
			return nil, fmt.Errorf("scan file_blobs row: %w", err)
		}
		if !expiredSet[verID] {
			plan.RemainingActiveHashes[hashEnc] = true
		}
	}
	blobRows.Close()

	return plan, nil
}

// ApplyRetentionPlan commits the planned version and deleted-file expirations to
// backup.db in a single atomic transaction (ON DELETE CASCADE removes expired
// file_blobs rows).
func ApplyRetentionPlan(ctx context.Context, database *sql.DB, plan *PrunePlan) error {
	if plan == nil || (len(plan.ExpiredVersionIDs) == 0 &&
		len(plan.ExpiredTombstoneIDs) == 0 &&
		len(plan.ExpiredDeletedFileIDs) == 0 &&
		len(plan.ExpiredDirBackupIDs) == 0 &&
		len(plan.ExpiredDeletedDirIDs) == 0) {
		return nil
	}

	tx, err := database.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin retention tx: %w", err)
	}
	defer tx.Rollback()

	allVerIDs := make([]int64, 0, len(plan.ExpiredVersionIDs)+len(plan.ExpiredTombstoneIDs))
	allVerIDs = append(allVerIDs, plan.ExpiredVersionIDs...)
	allVerIDs = append(allVerIDs, plan.ExpiredTombstoneIDs...)

	const chunkSize = 500
	for start := 0; start < len(allVerIDs); start += chunkSize {
		end := min(start+chunkSize, len(allVerIDs))
		slice := allVerIDs[start:end]
		placeholders := strings.TrimRight(strings.Repeat("?,", len(slice)), ",")
		args := make([]any, len(slice))
		for i, id := range slice {
			args[i] = id
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM file_versions WHERE id IN ("+placeholders+")", args...); err != nil {
			return fmt.Errorf("delete expired file_versions: %w", err)
		}
	}

	for start := 0; start < len(plan.ExpiredDeletedFileIDs); start += chunkSize {
		end := start + chunkSize
		if end > len(plan.ExpiredDeletedFileIDs) {
			end = len(plan.ExpiredDeletedFileIDs)
		}
		slice := plan.ExpiredDeletedFileIDs[start:end]
		placeholders := strings.TrimRight(strings.Repeat("?,", len(slice)), ",")
		args := make([]any, len(slice))
		for i, id := range slice {
			args[i] = id
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM files WHERE deleted = 1 AND id IN ("+placeholders+") AND NOT EXISTS (SELECT 1 FROM file_versions v WHERE v.file_id = files.id)", args...); err != nil {
			return fmt.Errorf("delete expired deleted files: %w", err)
		}
	}

	for start := 0; start < len(plan.ExpiredDirBackupIDs); start += chunkSize {
		end := min(start+chunkSize, len(plan.ExpiredDirBackupIDs))
		slice := plan.ExpiredDirBackupIDs[start:end]
		placeholders := strings.TrimRight(strings.Repeat("?,", len(slice)), ",")
		args := make([]any, len(slice))
		for i, id := range slice {
			args[i] = id
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM directory_backups WHERE id IN ("+placeholders+")", args...); err != nil {
			return fmt.Errorf("delete expired directory_backups: %w", err)
		}
	}

	for start := 0; start < len(plan.ExpiredDeletedDirIDs); start += chunkSize {
		end := min(start+chunkSize, len(plan.ExpiredDeletedDirIDs))
		slice := plan.ExpiredDeletedDirIDs[start:end]
		placeholders := strings.TrimRight(strings.Repeat("?,", len(slice)), ",")
		args := make([]any, len(slice))
		for i, id := range slice {
			args[i] = id
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM directories WHERE deleted = 1 AND id IN ("+placeholders+") AND NOT EXISTS (SELECT 1 FROM files f WHERE f.dir_id = directories.id)", args...); err != nil {
			return fmt.Errorf("delete expired deleted directories: %w", err)
		}
	}

	return tx.Commit()
}

// ExecutePrune evaluates retention rules against backup.db, diffs remaining active
// blobs against the server's blob inventory, marks orphaned blobs for deletion on
// the server FIRST (so backup.db is never mutated if the server rejects deletion
// e.g. under disable_client_delete), and then commits expired version cleanup locally.
func ExecutePrune(ctx context.Context, database *sql.DB, rpcClient RPCClient, policy RetentionPolicy, opts PruneOptions) (*PruneResult, error) {
	plan, err := PlanRetention(ctx, database, policy, opts.Now)
	if err != nil {
		return nil, err
	}

	serverHashes, err := rpcClient.ListAllItems(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch server blobs: %w", err)
	}

	var orphanHashes []string
	for _, h := range serverHashes {
		if !plan.RemainingActiveHashes[h] {
			orphanHashes = append(orphanHashes, h)
		}
	}

	res := &PruneResult{
		DryRun:              opts.DryRun,
		TotalFilesEvaluated: plan.TotalFilesEvaluated,
		KeptVersions:        plan.KeptVersions,
		PinnedFiles:         plan.PinnedFiles,
		PinnedVersions:      plan.PinnedVersions,
		ExpiredVersions:     len(plan.ExpiredVersionIDs),
		ExpiredDeletedFiles: len(plan.ExpiredDeletedFileIDs),
		ServerBlobsChecked:  len(serverHashes),
		OrphanBlobsToDelete: len(orphanHashes),
	}

	if opts.DryRun {
		return res, nil
	}

	// Mark unreferenced blobs deleted on the server FIRST. If the server rejects
	// DeleteItems (e.g., disable_client_delete=true) or disconnects, backup.db
	// stays completely intact.
	if len(orphanHashes) > 0 {
		if err := rpcClient.DeleteItems(ctx, orphanHashes); err != nil {
			return nil, fmt.Errorf("delete orphaned blobs on server: %w", err)
		}
		res.DeletedServerBlobs = len(orphanHashes)
	}

	if err := ApplyRetentionPlan(ctx, database, plan); err != nil {
		return nil, err
	}

	return res, nil
}
