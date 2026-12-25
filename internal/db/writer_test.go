package db

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStartDBWriterFlushesAllBufferedWritesOnClose(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	database, err := InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB failed: %v", err)
	}

	jobChan := make(chan DBJob, 64)
	done := StartDBWriter(database, jobChan)

	resCh := make(chan DBResult, 1)
	jobChan <- DBJob{
		Query:      "INSERT INTO backups (start_time, status) VALUES (CURRENT_TIMESTAMP, 'running')",
		ResultChan: resCh,
	}
	res := <-resCh
	if res.Err != nil {
		t.Fatalf("insert backup failed: %v", res.Err)
	}
	backupID := res.ID

	// Queue 12 fire-and-forget updates (below flushSize=100) and close immediately
	// without waiting for the 50ms flush ticker.
	for i := 0; i < 12; i++ {
		jobChan <- DBJob{
			Query: "UPDATE backups SET uploaded_files = uploaded_files + 1 WHERE id = ?",
			Args:  []interface{}{backupID},
		}
	}
	jobChan <- DBJob{
		Query: "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
		Args:  []interface{}{backupID},
	}

	close(jobChan)
	<-done

	_, _ = database.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	if err := database.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	// Re-open and verify every buffered write was durably committed.
	reopened, err := InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer reopened.Close()

	var status string
	var endTime string
	var uploaded int
	if err := reopened.QueryRow("SELECT status, COALESCE(end_time, ''), uploaded_files FROM backups WHERE id = ?", backupID).Scan(&status, &endTime, &uploaded); err != nil {
		t.Fatalf("query backup row: %v", err)
	}
	if status != "completed" || endTime == "" || uploaded != 12 {
		t.Fatalf("unexpected backup row: status=%q end_time=%q uploaded=%d (want completed, non-empty, 12)", status, endTime, uploaded)
	}
}

func TestInitClientDBEnforces0600Permissions(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "backup.db")

	// 1. Fresh DB creation must be strictly 0600 (along with -wal/-shm sidecars if present).
	database, err := InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB fresh: %v", err)
	}
	if _, err := database.Exec("INSERT INTO backups (start_time, status) VALUES (CURRENT_TIMESTAMP, 'completed')"); err != nil {
		database.Close()
		t.Fatalf("insert row: %v", err)
	}
	for _, candidate := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		fi, statErr := os.Stat(candidate)
		if os.IsNotExist(statErr) {
			continue
		}
		if statErr != nil {
			database.Close()
			t.Fatalf("stat %s: %v", candidate, statErr)
		}
		if perm := fi.Mode().Perm(); perm != 0600 {
			database.Close()
			t.Fatalf("expected %s permissions 0600, got %04o", candidate, perm)
		}
	}
	_ = database.Close()

	// 2. Pre-existing world-readable 0644 backup.db must be automatically tightened to 0600 on open.
	if err := os.Chmod(dbPath, 0644); err != nil {
		t.Fatalf("chmod 0644: %v", err)
	}
	reopened, err := InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB reopen: %v", err)
	}
	defer reopened.Close()

	fi, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat reopened db: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0600 {
		t.Fatalf("expected reopened %s tightened from 0644 to 0600, got %04o", dbPath, perm)
	}
}
