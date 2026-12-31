package client

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	stdpath "path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lukechampine.com/blake3"
)

const (
	// DefaultStdinDir is the default virtual parent directory for relative --stdin-filename values.
	DefaultStdinDir = "/stdin"
	// DefaultStdinFileName is the default filename when --stdin-filename is omitted.
	DefaultStdinFileName = "stdin"
)

// ResolveStdinVirtualPath normalizes --stdin-filename into a clean POSIX
// (dirPath, fileName, fullPath) tuple suitable for backup.db:
//   - "" (omitted)             -> ("/stdin", "stdin", "/stdin/stdin")
//   - "mydb.sql"               -> ("/stdin", "mydb.sql", "/stdin/mydb.sql")
//   - "postgres/mydb.sql"      -> ("/stdin/postgres", "mydb.sql", "/stdin/postgres/mydb.sql")
//   - "/var/backups/mydb.sql"  -> ("/var/backups", "mydb.sql", "/var/backups/mydb.sql")
func ResolveStdinVirtualPath(raw string) (dirPath, fileName, fullPath string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultStdinDir, DefaultStdinFileName, DefaultStdinDir + "/" + DefaultStdinFileName, nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", "", "", fmt.Errorf("--stdin-filename must not contain NUL bytes")
	}

	norm := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasSuffix(norm, "/") {
		return "", "", "", fmt.Errorf("--stdin-filename %q must name a file, not a directory", raw)
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return "", "", "", fmt.Errorf("--stdin-filename %q must not contain '..' traversal segments", raw)
		}
	}

	if strings.HasPrefix(norm, "/") {
		fullPath = stdpath.Clean(norm)
	} else {
		fullPath = stdpath.Clean(DefaultStdinDir + "/" + norm)
	}
	if fullPath == "/" || fullPath == "." || fullPath == DefaultStdinDir {
		return "", "", "", fmt.Errorf("--stdin-filename %q must name a file, not a directory", raw)
	}

	dirPath = stdpath.Dir(fullPath)
	fileName = stdpath.Base(fullPath)
	if fileName == "" || fileName == "." || fileName == ".." || fileName == "/" {
		return "", "", "", fmt.Errorf("--stdin-filename %q must name a file, not a directory", raw)
	}
	return dirPath, fileName, fullPath, nil
}

// ResolveUserTargetWithStdinFallback resolves a user-supplied restore/history target.
// If rawTarget is a bare relative name (e.g. "mydb.sql" or "postgres/mydb.sql") that
// does not match the current working directory in backup.db, it falls back to
// "/stdin/<rawTarget>" when that virtual path exists in backup.db.
func ResolveUserTargetWithStdinFallback(ctx context.Context, database *sql.DB, rawTarget string, targetBackupID int64) (string, error) {
	absTarget, err := filepath.Abs(rawTarget)
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(rawTarget)
	if database == nil || trimmed == "" || filepath.IsAbs(trimmed) ||
		strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") ||
		trimmed == "." || trimmed == ".." {
		return absTarget, nil
	}

	// Check if absTarget exists in backup.db first (prefer exact CWD match).
	if targetExistsInDB(ctx, database, absTarget, targetBackupID) {
		return absTarget, nil
	}

	// Fallback to /stdin/<rawTarget> if recorded in backup.db.
	if _, _, stdinFull, sErr := ResolveStdinVirtualPath(trimmed); sErr == nil {
		if targetExistsInDB(ctx, database, stdinFull, targetBackupID) {
			return stdinFull, nil
		}
	}
	return absTarget, nil
}

func targetExistsInDB(ctx context.Context, database *sql.DB, cleanPath string, targetBackupID int64) bool {
	cleanPath = filepath.Clean(cleanPath)
	dirPath := filepath.Dir(cleanPath)
	fileName := filepath.Base(cleanPath)

	if targetBackupID >= 0 {
		if cnt, err := CheckRestorableFile(database, ctx, dirPath, fileName, targetBackupID); err == nil && cnt > 0 {
			return true
		}
		if files, err := FindRestorableFiles(database, ctx, cleanPath, targetBackupID); err == nil && len(files) > 0 {
			return true
		}
		if dirs, err := FindRestorableDirectories(database, ctx, cleanPath, targetBackupID); err == nil && len(dirs) > 0 {
			return true
		}
	}
	// Also check historical (including deleted) file and directory rows for `client history` / `client restore` of pinned deleted paths.
	if _, err := GetFileIDByPathAndName(database, ctx, dirPath, fileName); err == nil {
		return true
	}
	if exists, err := manifestHasPathOrSubtree(ctx, database, cleanPath); err == nil && exists {
		return true
	}
	return false
}

// ArchiveStream streams bytes from r (e.g. os.Stdin) in BlockSize chunks through
// CryptoPool's compression, convergent encryption, and upload pipeline with
// bounded RAM and multi-core chunk fan-out. On clean io.EOF with zero errors,
// it emits a single FileArchive (with IsStdin = true) to p.ArchiveChan.
// On read error or ctx cancellation, it aborts without emitting FileArchive.
func (p *CryptoPool) ArchiveStream(ctx context.Context, r io.Reader, backupID int64, dirPath, fileName string, modTime time.Time) (int64, error) {
	if r == nil {
		return 0, fmt.Errorf("stdin reader is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if modTime.IsZero() {
		modTime = time.Now()
	}

	fullPlainHasher := blake3.New(32, nil)
	tracker := NewFileUploadTracker(p.Stats)
	defer tracker.FinishReading()

	var totalRead int64
	var chunks []ChunkArchive
	var streamErr error

	if p.chunkJobChan != nil {
		state := &largeFileState{}
		inFlightSem := make(chan struct{}, max(2, p.NumWorkers*2))
		var fileWG sync.WaitGroup
		sequence := 0

		for {
			if err := ctx.Err(); err != nil {
				streamErr = err
				state.recordError(err)
				break
			}
			if state.aborted.Load() {
				break
			}

			inFlightSem <- struct{}{}
			buf := p.rawChunkPool.Get().([]byte)
			n, readErr := io.ReadFull(r, buf)
			if n > 0 {
				totalRead += int64(n)
				fullPlainHasher.Write(buf[:n])
				curSeq := sequence
				fileWG.Add(1)
				p.chunkJobChan <- chunkWorkItem{
					seq:     curSeq,
					buf:     buf,
					rawLen:  n,
					state:   state,
					sem:     inFlightSem,
					fileWG:  &fileWG,
					tracker: tracker,
				}
				sequence++
			} else {
				p.rawChunkPool.Put(buf)
				<-inFlightSem
			}

			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				break
			}
			if readErr != nil {
				streamErr = fmt.Errorf("stdin read error: %w", readErr)
				state.recordError(streamErr)
				break
			}
		}

		fileWG.Wait()
		if streamErr != nil {
			return totalRead, streamErr
		}
		if state.firstErr != nil {
			return totalRead, state.firstErr
		}
		if err := ctx.Err(); err != nil {
			return totalRead, err
		}
		if sequence > 0 {
			chunks = state.chunks[:sequence]
		}
	} else {
		chunkBuf := p.rawChunkPool.Get().([]byte)
		defer p.rawChunkPool.Put(chunkBuf)
		sequence := 0

		for {
			if err := ctx.Err(); err != nil {
				return totalRead, err
			}
			n, readErr := io.ReadFull(r, chunkBuf)
			if n > 0 {
				totalRead += int64(n)
				rawChunk := chunkBuf[:n]
				fullPlainHasher.Write(rawChunk)

				ca, procErr := p.processChunk(sequence, rawChunk, tracker)
				if procErr != nil {
					return totalRead, procErr
				}
				chunks = append(chunks, ca)
				sequence++
			}
			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				break
			}
			if readErr != nil {
				return totalRead, fmt.Errorf("stdin read error: %w", readErr)
			}
		}
		if err := ctx.Err(); err != nil {
			return totalRead, err
		}
	}

	if p.Stats != nil {
		p.Stats.AddFileRead(totalRead)
	}

	p.ArchiveChan <- FileArchive{
		DirPath:   dirPath,
		FileName:  fileName,
		BackupID:  backupID,
		Mtime:     modTime.Unix(),
		MtimeNs:   int64(modTime.Nanosecond()),
		Size:      totalRead,
		UID:       uint32(os.Getuid()),
		GID:       uint32(os.Getgid()),
		Mode:      0600,
		PlainHash: hex.EncodeToString(fullPlainHasher.Sum(nil)),
		IsStdin:   true,
		Chunks:    chunks,
	}
	return totalRead, nil
}
