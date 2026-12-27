package client

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PreviousBackupCounts holds the directory and live file counts recorded in
// backup.db for a set of backup roots prior to the current run.
type PreviousBackupCounts struct {
	Dirs  int64
	Files int64
}

// HasBaseline returns true when at least one directory or file was recorded
// in a previous backup for these roots.
func (p PreviousBackupCounts) HasBaseline() bool {
	return p.Dirs > 0 || p.Files > 0
}

// QueryPreviousBackupCounts returns the distinct directory and active (non-deleted)
// file counts currently recorded in backup.db under the given backup roots.
// Uses prefix range comparisons on the indexed directories.full_path column so
// it completes quickly even on backups with millions of files.
func QueryPreviousBackupCounts(database *sql.DB, roots []string) PreviousBackupCounts {
	if database == nil || len(roots) == 0 {
		return PreviousBackupCounts{}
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
			// Filesystem root such as "/" or "C:\"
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
		return PreviousBackupCounts{}
	}

	where := strings.Join(clauses, " OR ")
	var counts PreviousBackupCounts

	dirQuery := "SELECT COUNT(*) FROM directories d WHERE " + where
	_ = database.QueryRow(dirQuery, args...).Scan(&counts.Dirs)

	fileQuery := "SELECT COUNT(*) FROM files f JOIN directories d ON f.dir_id = d.id WHERE f.deleted = 0 AND (" + where + ")"
	_ = database.QueryRow(fileQuery, args...).Scan(&counts.Files)

	return counts
}

// FormatBackupProgressLine formats a single-line human-readable backup progress
// heartbeat showing elapsed time, walked dirs/files (with percentages based on
// the previous backup when available), churn (new+changed files/bytes),
// encryption/upload file queue depths, and files/bytes uploaded.
func FormatBackupProgressLine(
	elapsed time.Duration,
	m CrawlMetrics,
	baseline PreviousBackupCounts,
	queuedEncrypt int,
	queuedUpload int64,
	filesUploaded int64,
	bytesUploaded int64,
) string {
	elapsedStr := elapsed.Round(time.Second).String()
	totalFiles := m.TotalFiles()
	totalBytes := m.TotalBytes()
	changedFiles := m.NewFiles + m.ChangedFiles
	changedBytes := m.NewBytes + m.ChangedBytes

	var dirsPart, filesPart string
	if baseline.Dirs > 0 {
		pct := float64(m.DirsWalked) * 100.0 / float64(baseline.Dirs)
		dirsPart = fmt.Sprintf("dirs=%d/%d (%.1f%%)", m.DirsWalked, baseline.Dirs, pct)
	} else {
		dirsPart = fmt.Sprintf("dirs=%d", m.DirsWalked)
	}

	if baseline.Files > 0 {
		pct := float64(totalFiles) * 100.0 / float64(baseline.Files)
		filesPart = fmt.Sprintf("files=%d/%d (%.1f%%, %s)", totalFiles, baseline.Files, pct, formatBytes(totalBytes))
	} else {
		filesPart = fmt.Sprintf("files=%d (%s)", totalFiles, formatBytes(totalBytes))
	}

	churnPart := fmt.Sprintf("changed=%d (%s)", changedFiles, formatBytes(changedBytes))
	if m.DeletedFiles > 0 {
		churnPart += fmt.Sprintf(" deleted=%d", m.DeletedFiles)
	}

	secs := elapsed.Seconds()
	if secs <= 0 {
		secs = 0.001
	}
	uploadMBs := float64(bytesUploaded) / (secs * 1024 * 1024)

	if queuedUpload < 0 {
		queuedUpload = 0
	}

	return fmt.Sprintf(
		"[Progress] elapsed=%s | %s | %s | %s | queued: encrypt=%d upload=%d | uploaded=%d files (%s, %.1f MB/s)",
		elapsedStr,
		dirsPart,
		filesPart,
		churnPart,
		queuedEncrypt,
		queuedUpload,
		filesUploaded,
		formatBytes(bytesUploaded),
		uploadMBs,
	)
}

// StartBackupProgressReporter launches a background goroutine that logs a
// periodic progress summary every interval (e.g. 1 minute) until the returned
// stop function is called or ctx is canceled.
func StartBackupProgressReporter(
	ctx context.Context,
	interval time.Duration,
	crawler *Crawler,
	baseline PreviousBackupCounts,
	jobChan <-chan FileJob,
	stats *BackupStats,
	logf func(format string, args ...any),
) func() {
	if interval <= 0 {
		interval = time.Minute
	}
	if logf == nil {
		logf = log.Printf
	}
	if baseline.HasBaseline() {
		logf("Progress percentages based on previous backup (%d dirs, %d files).", baseline.Dirs, baseline.Files)
	}

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				var m CrawlMetrics
				if crawler != nil {
					m = crawler.Metrics()
				}
				var startTime time.Time
				var queuedUpload, filesUploaded, bytesUploaded int64
				if stats != nil {
					startTime = stats.StartTime
					queuedUpload = stats.FilesQueuedUpload.Load()
					filesUploaded = stats.FilesUploaded.Load()
					bytesUploaded = stats.BytesUploaded.Load()
				}
				var elapsed time.Duration
				if !startTime.IsZero() {
					elapsed = time.Since(startTime)
				}
				line := FormatBackupProgressLine(
					elapsed,
					m,
					baseline,
					len(jobChan),
					queuedUpload,
					filesUploaded,
					bytesUploaded,
				)
				logf("%s", line)
			}
		}
	}()

	return func() {
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
		<-doneCh
	}
}
