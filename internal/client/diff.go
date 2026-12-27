package client

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DiffChangeKind classifies how a path changed between two backup snapshots.
type DiffChangeKind string

const (
	DiffAdded    DiffChangeKind = "added"    // +
	DiffRemoved  DiffChangeKind = "removed"  // -
	DiffModified DiffChangeKind = "modified" // M (content, size, file<->symlink type, or symlink target)
	DiffMetadata DiffChangeKind = "metadata" // U (mode, uid/gid, or mtime with identical content)
)

// DiffOptions configures DiffSnapshots.
type DiffOptions struct {
	OldBackupID     int64  // 0 = auto-select second-newest backup (when NewBackupID == 0)
	NewBackupID     int64  // 0 = newest backup in backup.db
	PathFilter      string // Optional directory/file prefix or substring filter
	IncludeMetadata bool   // Include metadata-only (mode/uid:gid/mtime) entries in Entries
}

// DiffEntry describes a single file or directory difference between OldBackupID and NewBackupID.
type DiffEntry struct {
	Path    string
	IsDir   bool
	Kind    DiffChangeKind
	OldSize int64
	NewSize int64
	Detail  string
}

// DiffReport summarizes all differences between two backup snapshots in backup.db.
type DiffReport struct {
	OldBackupID      int64
	OldBackupTime    string
	NewBackupID      int64
	NewBackupTime    string
	PathFilter       string
	IncludeMetadata  bool
	UnchangedFiles   int
	AddedFiles       int
	RemovedFiles     int
	ModifiedFiles    int
	MetadataFiles    int
	AddedDirs        int
	RemovedDirs      int
	MetadataDirs     int
	OldTotalBytes    int64
	NewTotalBytes    int64
	AddedBytes       int64
	RemovedBytes     int64
	Entries          []DiffEntry
}

// NetBytes returns the net logical size delta (NewTotalBytes - OldTotalBytes).
func (r *DiffReport) NetBytes() int64 {
	return r.NewTotalBytes - r.OldTotalBytes
}

// HasChanges reports whether any files or directories differed between the two snapshots
// (counting metadata-only changes when IncludeMetadata is true).
func (r *DiffReport) HasChanges() bool {
	if r.AddedFiles > 0 || r.RemovedFiles > 0 || r.ModifiedFiles > 0 || r.AddedDirs > 0 || r.RemovedDirs > 0 {
		return true
	}
	if r.IncludeMetadata && (r.MetadataFiles > 0 || r.MetadataDirs > 0) {
		return true
	}
	return false
}

type snapFileRow struct {
	size          int64
	plainHash     string
	symlinkTarget string
	mode          uint32
	uid           int
	gid           int
	mtime         int64
	mtimeNs       int64
}

type snapDirRow struct {
	mode    uint32
	uid     int
	gid     int
	mtime   int64
	mtimeNs int64
}

func resolveBackupMeta(ctx context.Context, database *sql.DB, id int64) (string, error) {
	var startTime string
	err := database.QueryRowContext(ctx, "SELECT start_time FROM backups WHERE id = ?", id).Scan(&startTime)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("backup #%d not found in local database (run 'client backup --list' to see available backups)", id)
	}
	if err != nil {
		return "", fmt.Errorf("query backup #%d: %w", id, err)
	}
	return startTime, nil
}

// resolveDiffBackupIDs resolves (OldBackupID, NewBackupID) defaults:
//   - (0, 0): compares the two most recent backups (previous -> latest)
//   - (X, 0): compares backup #X -> latest
//   - (X, Y): compares backup #X -> backup #Y
func resolveDiffBackupIDs(ctx context.Context, database *sql.DB, oldID, newID int64) (int64, string, int64, string, error) {
	if oldID == 0 && newID == 0 {
		rows, err := database.QueryContext(ctx, "SELECT id, start_time FROM backups ORDER BY id DESC LIMIT 2")
		if err != nil {
			return 0, "", 0, "", fmt.Errorf("query recent backups: %w", err)
		}
		defer rows.Close()

		type bRow struct {
			id int64
			ts string
		}
		var recent []bRow
		for rows.Next() {
			var r bRow
			if err := rows.Scan(&r.id, &r.ts); err != nil {
				return 0, "", 0, "", err
			}
			recent = append(recent, r)
		}
		if len(recent) < 2 {
			return 0, "", 0, "", fmt.Errorf("at least 2 backups are required when no backup IDs are specified (found %d)", len(recent))
		}
		return recent[1].id, recent[1].ts, recent[0].id, recent[0].ts, nil
	}

	if newID == 0 {
		err := database.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM backups").Scan(&newID)
		if err != nil {
			return 0, "", 0, "", fmt.Errorf("query latest backup: %w", err)
		}
		if newID == 0 {
			return 0, "", 0, "", fmt.Errorf("no backups found in local database")
		}
	}
	if oldID == 0 {
		return 0, "", 0, "", fmt.Errorf("starting backup ID must be >= 1")
	}

	oldTS, err := resolveBackupMeta(ctx, database, oldID)
	if err != nil {
		return 0, "", 0, "", err
	}
	newTS, err := resolveBackupMeta(ctx, database, newID)
	if err != nil {
		return 0, "", 0, "", err
	}
	return oldID, oldTS, newID, newTS, nil
}

func buildDiffPathFilter(raw string) func(fullPath string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return func(string) bool { return true }
	}
	sep := string(os.PathSeparator)
	if filepath.IsAbs(trimmed) {
		clean := filepath.Clean(trimmed)
		if clean == sep {
			return func(string) bool { return true }
		}
		prefix := clean + sep
		return func(fullPath string) bool {
			return fullPath == clean || strings.HasPrefix(fullPath, prefix)
		}
	}
	return func(fullPath string) bool {
		return strings.Contains(fullPath, trimmed)
	}
}

func loadSnapshotFiles(ctx context.Context, database *sql.DB, backupID int64, matchPath func(string) bool) (map[string]snapFileRow, error) {
	rows, err := database.QueryContext(ctx, `
		SELECT d.full_path, f.filename, v.size, v.hash_plain, v.symlink_target,
		       v.mode, v.uid, v.gid, v.mtime, v.mtime_ns
		FROM files f
		JOIN directories d ON d.id = f.dir_id
		JOIN file_versions v ON v.id = (
			SELECT v2.id FROM file_versions v2
			WHERE v2.file_id = f.id AND v2.backup_id <= ?
			ORDER BY v2.id DESC
			LIMIT 1
		)
		WHERE v.deleted = 0
	`, backupID)
	if err != nil {
		return nil, fmt.Errorf("query files for backup #%d: %w", backupID, err)
	}
	defer rows.Close()

	out := make(map[string]snapFileRow)
	for rows.Next() {
		var dPath, fName string
		var r snapFileRow
		if err := rows.Scan(&dPath, &fName, &r.size, &r.plainHash, &r.symlinkTarget, &r.mode, &r.uid, &r.gid, &r.mtime, &r.mtimeNs); err != nil {
			return nil, err
		}
		full := filepath.Join(dPath, fName)
		if matchPath(full) {
			out[full] = r
		}
	}
	return out, rows.Err()
}

func loadSnapshotDirs(ctx context.Context, database *sql.DB, backupID int64, matchPath func(string) bool) (map[string]snapDirRow, error) {
	rows, err := database.QueryContext(ctx, `
		SELECT d.full_path, db.mode, db.uid, db.gid, db.mtime, db.mtime_ns
		FROM directories d
		JOIN directory_backups db ON db.id = (
			SELECT db2.id FROM directory_backups db2
			WHERE db2.dir_id = d.id AND db2.backup_id <= ?
			ORDER BY db2.id DESC
			LIMIT 1
		)
		WHERE db.deleted = 0
	`, backupID)
	if err != nil {
		return nil, fmt.Errorf("query directories for backup #%d: %w", backupID, err)
	}
	defer rows.Close()

	out := make(map[string]snapDirRow)
	for rows.Next() {
		var full string
		var r snapDirRow
		if err := rows.Scan(&full, &r.mode, &r.uid, &r.gid, &r.mtime, &r.mtimeNs); err != nil {
			return nil, err
		}
		full = filepath.Clean(full)
		if matchPath(full) {
			out[full] = r
		}
	}
	return out, rows.Err()
}

func describeMetadataDiff(oldMode, newMode uint32, oldUID, oldGID, newUID, newGID int, oldMt, oldMtNs, newMt, newMtNs int64) string {
	var parts []string
	if oldMode != newMode {
		parts = append(parts, fmt.Sprintf("mode %04o -> %04o", oldMode, newMode))
	}
	if oldUID != newUID || oldGID != newGID {
		parts = append(parts, fmt.Sprintf("owner %d:%d -> %d:%d", oldUID, oldGID, newUID, newGID))
	}
	mtimeDiff := oldMt != newMt || (oldMtNs >= 0 && newMtNs >= 0 && oldMtNs != newMtNs)
	if mtimeDiff {
		parts = append(parts, "mtime changed")
	}
	return strings.Join(parts, ", ")
}

// DiffSnapshots compares two point-in-time backup snapshots recorded in local
// backup.db completely offline (no server connection required).
func DiffSnapshots(ctx context.Context, database *sql.DB, opts DiffOptions) (*DiffReport, error) {
	oldID, oldTS, newID, newTS, err := resolveDiffBackupIDs(ctx, database, opts.OldBackupID, opts.NewBackupID)
	if err != nil {
		return nil, err
	}

	matchPath := buildDiffPathFilter(opts.PathFilter)

	oldDirs, err := loadSnapshotDirs(ctx, database, oldID, matchPath)
	if err != nil {
		return nil, err
	}
	newDirs, err := loadSnapshotDirs(ctx, database, newID, matchPath)
	if err != nil {
		return nil, err
	}

	oldFiles, err := loadSnapshotFiles(ctx, database, oldID, matchPath)
	if err != nil {
		return nil, err
	}
	newFiles, err := loadSnapshotFiles(ctx, database, newID, matchPath)
	if err != nil {
		return nil, err
	}

	rep := &DiffReport{
		OldBackupID:     oldID,
		OldBackupTime:   oldTS,
		NewBackupID:     newID,
		NewBackupTime:   newTS,
		PathFilter:      opts.PathFilter,
		IncludeMetadata: opts.IncludeMetadata,
	}

	// 1. Compare directories.
	for p, nd := range newDirs {
		od, existed := oldDirs[p]
		if !existed {
			rep.AddedDirs++
			rep.Entries = append(rep.Entries, DiffEntry{
				Path:  p,
				IsDir: true,
				Kind:  DiffAdded,
			})
			continue
		}
		detail := describeMetadataDiff(od.mode, nd.mode, od.uid, od.gid, nd.uid, nd.gid, od.mtime, od.mtimeNs, nd.mtime, nd.mtimeNs)
		if detail != "" {
			rep.MetadataDirs++
			if opts.IncludeMetadata {
				rep.Entries = append(rep.Entries, DiffEntry{
					Path:   p,
					IsDir:  true,
					Kind:   DiffMetadata,
					Detail: detail,
				})
			}
		}
	}
	for p := range oldDirs {
		if _, exists := newDirs[p]; !exists {
			rep.RemovedDirs++
			rep.Entries = append(rep.Entries, DiffEntry{
				Path:  p,
				IsDir: true,
				Kind:  DiffRemoved,
			})
		}
	}

	// 2. Compare files and symlinks.
	for _, of := range oldFiles {
		rep.OldTotalBytes += of.size
	}
	for _, nf := range newFiles {
		rep.NewTotalBytes += nf.size
	}

	for p, nf := range newFiles {
		of, existed := oldFiles[p]
		if !existed {
			rep.AddedFiles++
			rep.AddedBytes += nf.size
			detail := formatBytes(nf.size)
			if nf.symlinkTarget != "" {
				detail = "-> " + nf.symlinkTarget
			}
			rep.Entries = append(rep.Entries, DiffEntry{
				Path:    p,
				Kind:    DiffAdded,
				NewSize: nf.size,
				Detail:  detail,
			})
			continue
		}

		oldIsLink := of.symlinkTarget != ""
		newIsLink := nf.symlinkTarget != ""
		var modReason string
		switch {
		case oldIsLink && !newIsLink:
			modReason = fmt.Sprintf("symlink -> file (%s)", formatBytes(nf.size))
		case !oldIsLink && newIsLink:
			modReason = fmt.Sprintf("file -> symlink (-> %s)", nf.symlinkTarget)
		case oldIsLink && newIsLink && of.symlinkTarget != nf.symlinkTarget:
			modReason = fmt.Sprintf("symlink %q -> %q", of.symlinkTarget, nf.symlinkTarget)
		case !oldIsLink && (of.size != nf.size || of.plainHash != nf.plainHash):
			if of.size != nf.size {
				modReason = fmt.Sprintf("%s -> %s", formatBytes(of.size), formatBytes(nf.size))
			} else {
				modReason = fmt.Sprintf("content changed (%s)", formatBytes(nf.size))
			}
		}

		if modReason != "" {
			rep.ModifiedFiles++
			if nf.size > of.size {
				rep.AddedBytes += nf.size - of.size
			} else if of.size > nf.size {
				rep.RemovedBytes += of.size - nf.size
			}
			rep.Entries = append(rep.Entries, DiffEntry{
				Path:    p,
				Kind:    DiffModified,
				OldSize: of.size,
				NewSize: nf.size,
				Detail:  modReason,
			})
			continue
		}

		metaDetail := describeMetadataDiff(of.mode, nf.mode, of.uid, of.gid, nf.uid, nf.gid, of.mtime, of.mtimeNs, nf.mtime, nf.mtimeNs)
		if metaDetail != "" {
			rep.MetadataFiles++
			if opts.IncludeMetadata {
				rep.Entries = append(rep.Entries, DiffEntry{
					Path:    p,
					Kind:    DiffMetadata,
					OldSize: of.size,
					NewSize: nf.size,
					Detail:  metaDetail,
				})
			}
		} else {
			rep.UnchangedFiles++
		}
	}

	for p, of := range oldFiles {
		if _, exists := newFiles[p]; !exists {
			rep.RemovedFiles++
			rep.RemovedBytes += of.size
			detail := formatBytes(of.size)
			if of.symlinkTarget != "" {
				detail = "-> " + of.symlinkTarget
			}
			rep.Entries = append(rep.Entries, DiffEntry{
				Path:    p,
				Kind:    DiffRemoved,
				OldSize: of.size,
				Detail:  detail,
			})
		}
	}

	sort.Slice(rep.Entries, func(i, j int) bool {
		if rep.Entries[i].Path != rep.Entries[j].Path {
			return rep.Entries[i].Path < rep.Entries[j].Path
		}
		return rep.Entries[i].IsDir && !rep.Entries[j].IsDir
	})

	return rep, nil
}

// FormatDiffReport renders a human-readable snapshot diff summary and change list to w.
func FormatDiffReport(w io.Writer, rep *DiffReport, quiet bool, showAll bool) {
	fmt.Fprintf(w, "\n=== Snapshot Diff: Backup #%d -> Backup #%d ===\n", rep.OldBackupID, rep.NewBackupID)
	fmt.Fprintf(w, "Backup #%-4d:  %s (%s)\n", rep.OldBackupID, rep.OldBackupTime, formatBytes(rep.OldTotalBytes))
	fmt.Fprintf(w, "Backup #%-4d:  %s (%s)\n", rep.NewBackupID, rep.NewBackupTime, formatBytes(rep.NewTotalBytes))
	if rep.PathFilter != "" {
		fmt.Fprintf(w, "Filter:        %s\n", rep.PathFilter)
	}
	fmt.Fprintln(w, strings.Repeat("-", 54))
	fmt.Fprintf(w, "Files:         +%d added, -%d removed, ~%d modified, %d unchanged\n",
		rep.AddedFiles, rep.RemovedFiles, rep.ModifiedFiles, rep.UnchangedFiles)
	if rep.AddedDirs > 0 || rep.RemovedDirs > 0 || (rep.IncludeMetadata && rep.MetadataDirs > 0) {
		if rep.IncludeMetadata && rep.MetadataDirs > 0 {
			fmt.Fprintf(w, "Directories:   +%d added, -%d removed, ~%d metadata\n", rep.AddedDirs, rep.RemovedDirs, rep.MetadataDirs)
		} else {
			fmt.Fprintf(w, "Directories:   +%d added, -%d removed\n", rep.AddedDirs, rep.RemovedDirs)
		}
	}
	if rep.IncludeMetadata && rep.MetadataFiles > 0 {
		fmt.Fprintf(w, "Metadata-only: %d file(s)\n", rep.MetadataFiles)
	} else if !rep.IncludeMetadata && (rep.MetadataFiles > 0 || rep.MetadataDirs > 0) {
		fmt.Fprintf(w, "Metadata-only: %d file(s), %d dir(s) (re-run with --metadata to list)\n", rep.MetadataFiles, rep.MetadataDirs)
	}

	net := rep.NetBytes()
	sign := "+"
	absNet := net
	if net < 0 {
		sign = "-"
		absNet = -net
	}
	fmt.Fprintf(w, "Size delta:    +%s / -%s (net %s%s)\n",
		formatBytes(rep.AddedBytes), formatBytes(rep.RemovedBytes), sign, formatBytes(absNet))
	fmt.Fprintln(w, strings.Repeat("=", 54))

	if quiet {
		return
	}
	if len(rep.Entries) == 0 {
		fmt.Fprintln(w, "No differences.")
		return
	}

	const defaultMaxLines = 100
	printed := 0
	omitted := 0
	for _, e := range rep.Entries {
		if !showAll && printed >= defaultMaxLines {
			omitted++
			continue
		}
		sym := " "
		switch e.Kind {
		case DiffAdded:
			sym = "+"
		case DiffRemoved:
			sym = "-"
		case DiffModified:
			sym = "M"
		case DiffMetadata:
			sym = "U"
		}
		p := e.Path
		if e.IsDir && !strings.HasSuffix(p, string(os.PathSeparator)) {
			p += string(os.PathSeparator)
		}
		if e.Detail != "" {
			fmt.Fprintf(w, "  %s %s (%s)\n", sym, p, e.Detail)
		} else {
			fmt.Fprintf(w, "  %s %s\n", sym, p)
		}
		printed++
	}
	if omitted > 0 {
		fmt.Fprintf(w, "  ... and %d more change(s) (re-run with -v to list all)\n", omitted)
	}
}
