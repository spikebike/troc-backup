package client

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"p2p-backup/internal/db"
	stdpath "path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
)

// cacheDirTagSignature is the standard 43-byte header defined by the
// Cache Directory Tagging Specification (https://bford.info/cachedir/).
const cacheDirTagSignature = "Signature: 8a477f597d28d172789f06886806bc55"

// DirChurnStat summarizes new/changed file churn observed in a single directory.
type DirChurnStat struct {
	Dir   string
	Files int64
	Bytes int64
}

// CrawlMetrics tracks file/byte counts classified during a directory crawl.
type CrawlMetrics struct {
	DirsWalked       int64
	SkippedCacheDirs int64
	SkippedMountDirs int64
	UnchangedFiles   int64
	UnchangedBytes   int64
	NewFiles         int64
	NewBytes         int64
	ChangedFiles     int64
	ChangedBytes     int64
	DeletedFiles     int64
	DeletedBytes     int64
}

// TotalFiles returns all live files found on disk (unchanged + new + changed).
func (m CrawlMetrics) TotalFiles() int64 {
	return m.UnchangedFiles + m.NewFiles + m.ChangedFiles
}

// TotalBytes returns the total size of all live files found on disk.
func (m CrawlMetrics) TotalBytes() int64 {
	return m.UnchangedBytes + m.NewBytes + m.ChangedBytes
}

// FileJob represents a file that needs to be processed (either backed up or marked deleted).
type FileJob struct {
	DirPath  string
	FileName string
	BackupID int64
	Deleted  bool
}

// Crawler is responsible for walking the filesystem and finding files to backup.
type Crawler struct {
	DB              *sql.DB
	DBJobChan       chan<- db.DBJob
	BackupDirs      []string
	Excludes        map[string][]string // rootDir -> patterns
	GlobalExcludes  []string            // paths or glob patterns excluded across all roots
	ExcludeCaches   bool                // Skip directories containing valid CACHEDIR.TAG or .nobackup (default true)
	OneFileSystem   bool                // Default mount-boundary setting when not overridden per root (-x / one_file_system)
	rootOneFS       map[string]bool     // cleanRootDir -> per-directory one_file_system override
	ScanThreads     int
	JobChan         chan<- FileJob
	CurrentBackupID int64
	Verbose         bool

	dirsWalked       atomic.Int64
	skippedCacheDirs atomic.Int64
	skippedMountDirs atomic.Int64
	unchangedFiles   atomic.Int64
	unchangedBytes   atomic.Int64
	newFiles         atomic.Int64
	newBytes         atomic.Int64
	changedFiles     atomic.Int64
	changedBytes     atomic.Int64
	deletedFiles     atomic.Int64
	deletedBytes     atomic.Int64

	churnMu  sync.Mutex
	dirChurn map[string]DirChurnStat

	walkMu          sync.Mutex
	walkedDirs      map[string]struct{}
	activeRootSet   map[string]struct{}
	skippedSubtrees []string

	// Optional unexported device-ID hook for deterministic rootless cross-mount unit tests.
	devLookup func(path string, info os.FileInfo) uint64
}

// Metrics returns a snapshot of the files and bytes classified by the crawler.
func (c *Crawler) Metrics() CrawlMetrics {
	return CrawlMetrics{
		DirsWalked:       c.dirsWalked.Load(),
		SkippedCacheDirs: c.skippedCacheDirs.Load(),
		SkippedMountDirs: c.skippedMountDirs.Load(),
		UnchangedFiles:   c.unchangedFiles.Load(),
		UnchangedBytes:   c.unchangedBytes.Load(),
		NewFiles:         c.newFiles.Load(),
		NewBytes:         c.newBytes.Load(),
		ChangedFiles:     c.changedFiles.Load(),
		ChangedBytes:     c.changedBytes.Load(),
		DeletedFiles:     c.deletedFiles.Load(),
		DeletedBytes:     c.deletedBytes.Load(),
	}
}

// TopChurnDirs returns the top directories by new+changed file count and by
// new+changed bytes observed during this crawl.
func (c *Crawler) TopChurnDirs(limit int) (byFiles []DirChurnStat, byBytes []DirChurnStat) {
	if limit <= 0 {
		limit = 10
	}
	c.churnMu.Lock()
	all := make([]DirChurnStat, 0, len(c.dirChurn))
	for _, st := range c.dirChurn {
		if st.Files > 0 {
			all = append(all, st)
		}
	}
	c.churnMu.Unlock()

	if len(all) == 0 {
		return nil, nil
	}

	byFiles = append([]DirChurnStat(nil), all...)
	sort.Slice(byFiles, func(i, j int) bool {
		if byFiles[i].Files != byFiles[j].Files {
			return byFiles[i].Files > byFiles[j].Files
		}
		if byFiles[i].Bytes != byFiles[j].Bytes {
			return byFiles[i].Bytes > byFiles[j].Bytes
		}
		return byFiles[i].Dir < byFiles[j].Dir
	})
	if len(byFiles) > limit {
		byFiles = byFiles[:limit]
	}

	byBytes = append([]DirChurnStat(nil), all...)
	sort.Slice(byBytes, func(i, j int) bool {
		if byBytes[i].Bytes != byBytes[j].Bytes {
			return byBytes[i].Bytes > byBytes[j].Bytes
		}
		if byBytes[i].Files != byBytes[j].Files {
			return byBytes[i].Files > byBytes[j].Files
		}
		return byBytes[i].Dir < byBytes[j].Dir
	})
	if len(byBytes) > limit {
		byBytes = byBytes[:limit]
	}

	return byFiles, byBytes
}

// PrintTopChurnDirs writes a concise summary of the highest-churn directories
// (by changed file count and by bytes) to w.
func PrintTopChurnDirs(w io.Writer, byFiles, byBytes []DirChurnStat) {
	if len(byFiles) == 0 && len(byBytes) == 0 {
		return
	}
	if len(byFiles) > 0 {
		fmt.Fprintln(w, "Top Churn Directories (by new/changed files):")
		for _, st := range byFiles {
			fmt.Fprintf(w, "  %8d files (%10s)  %s\n", st.Files, formatBytes(st.Bytes), st.Dir)
		}
	}
	if len(byBytes) > 0 {
		fmt.Fprintln(w, "Top Churn Directories (by new/changed bytes):")
		for _, st := range byBytes {
			fmt.Fprintf(w, "  %10s (%8d files)  %s\n", formatBytes(st.Bytes), st.Files, st.Dir)
		}
	}
}

// NewCrawler creates a new Crawler instance.
func NewCrawler(db *sql.DB, dbJobChan chan<- db.DBJob, backupDirs []string, jobChan chan<- FileJob, scanThreads int, verbose bool) *Crawler {
	if scanThreads <= 0 {
		scanThreads = 4
	}
	return &Crawler{
		DB:            db,
		DBJobChan:     dbJobChan,
		BackupDirs:    backupDirs,
		Excludes:      make(map[string][]string),
		ExcludeCaches: true,
		rootOneFS:     make(map[string]bool),
		ScanThreads:   scanThreads,
		JobChan:       jobChan,
		Verbose:       verbose,
		dirChurn:      make(map[string]DirChurnStat),
	}
}

// AddGlobalExcludes appends global exclude paths or glob patterns (e.g. "**/.cache").
func (c *Crawler) AddGlobalExcludes(patterns []string) {
	for _, p := range patterns {
		if strings.TrimSpace(p) != "" {
			c.GlobalExcludes = append(c.GlobalExcludes, p)
		}
	}
}

// SetExcludes sets the exclusion patterns for a specific root directory.
func (c *Crawler) SetExcludes(rootDir string, patterns []string) {
	c.Excludes[filepath.Clean(rootDir)] = patterns
}

// SetOneFileSystem sets a per-directory one_file_system override for rootDir.
func (c *Crawler) SetOneFileSystem(rootDir string, enabled bool) {
	if c.rootOneFS == nil {
		c.rootOneFS = make(map[string]bool)
	}
	c.rootOneFS[filepath.Clean(rootDir)] = enabled
}

func (c *Crawler) isOneFileSystemForRoot(cleanRoot string) bool {
	if c.rootOneFS != nil {
		if enabled, ok := c.rootOneFS[cleanRoot]; ok {
			return enabled
		}
	}
	return c.OneFileSystem
}

func (c *Crawler) deviceID(path string, info os.FileInfo) uint64 {
	if c.devLookup != nil {
		return c.devLookup(path, info)
	}
	dev, _, _ := extractDevInoNlink(info)
	return dev
}

func (c *Crawler) isActiveRoot(cleanPath string) bool {
	c.walkMu.Lock()
	_, ok := c.activeRootSet[cleanPath]
	c.walkMu.Unlock()
	return ok
}

// ExcludeSQLiteDB excludes a SQLite database file and its WAL/SHM/journal sidecar
// files from crawling across all roots (prevents a client from backing up its own
// actively-written backup.db during a crawl; a clean checkpointed copy is uploaded
// separately at the end of the backup as a special recovery blob).
func (c *Crawler) ExcludeSQLiteDB(dbPath string) {
	if dbPath == "" || dbPath == ":memory:" {
		return
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		absPath = filepath.Clean(dbPath)
	}
	c.GlobalExcludes = append(c.GlobalExcludes,
		absPath,
		absPath+"-wal",
		absPath+"-shm",
		absPath+"-journal",
		absPath+".lock",
	)
}

// HasGlobMeta reports whether pattern contains wildcard glob metacharacters.
func HasGlobMeta(pattern string) bool {
	return strings.ContainsAny(pattern, "*?[")
}

// MatchExcludePattern checks whether fullPath matches an exclude rule.
// Supports:
//   - Literal paths (exact match or descendant directory prefix)
//   - Basename globs without path separators (e.g. "*.tmp", "*.swp")
//   - Multi-segment / recursive "**" globs (e.g. "**/.cache", "**/Code Cache",
//     "**/storage/default/*/cache")
func MatchExcludePattern(fullPath, pattern string) bool {
	if pattern == "" {
		return false
	}
	normPath := filepath.ToSlash(filepath.Clean(fullPath))
	normPat := filepath.ToSlash(pattern)
	if len(normPat) > 1 {
		normPat = strings.TrimRight(normPat, "/")
	}

	if !HasGlobMeta(normPat) {
		return normPath == normPat || strings.HasPrefix(normPath, normPat+"/")
	}

	if !strings.Contains(normPat, "/") {
		ok, err := stdpath.Match(normPat, stdpath.Base(normPath))
		return err == nil && ok
	}

	pathSegs := splitSlashSegments(normPath)
	patSegs := splitSlashSegments(normPat)
	return matchPathSegments(pathSegs, patSegs)
}

func splitSlashSegments(p string) []string {
	raw := strings.Split(strings.Trim(p, "/"), "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func matchPathSegments(pathSegs, patSegs []string) bool {
	if len(patSegs) == 0 {
		return true // Matched path itself or an ancestor directory
	}
	if patSegs[0] == "**" {
		for len(patSegs) > 1 && patSegs[1] == "**" {
			patSegs = patSegs[1:]
		}
		if len(patSegs) == 1 {
			return true
		}
		for i := 0; i <= len(pathSegs); i++ {
			if matchPathSegments(pathSegs[i:], patSegs[1:]) {
				return true
			}
		}
		return false
	}
	if len(pathSegs) == 0 {
		return false
	}
	ok, err := stdpath.Match(patSegs[0], pathSegs[0])
	if err != nil || !ok {
		return false
	}
	return matchPathSegments(pathSegs[1:], patSegs[1:])
}

// isCacheTaggedDir checks whether entries contains a ".nobackup" marker or a
// valid Cache Directory Tagging Spec "CACHEDIR.TAG" file.
func isCacheTaggedDir(dirPath string, entries []os.DirEntry) (bool, string) {
	for _, entry := range entries {
		name := entry.Name()
		if name == ".nobackup" {
			return true, ".nobackup"
		}
		if name == "CACHEDIR.TAG" && !entry.IsDir() {
			f, err := os.Open(filepath.Join(dirPath, name))
			if err != nil {
				continue
			}
			var buf [len(cacheDirTagSignature)]byte
			n, _ := io.ReadFull(f, buf[:])
			_ = f.Close()
			if n == len(cacheDirTagSignature) && string(buf[:]) == cacheDirTagSignature {
				return true, "CACHEDIR.TAG"
			}
		}
	}
	return false, ""
}

// isExcluded checks if a path matches any global or root-scoped exclusion patterns.
func (c *Crawler) isExcluded(path string) bool {
	for _, p := range c.GlobalExcludes {
		if MatchExcludePattern(path, p) {
			return true
		}
	}
	sep := string(os.PathSeparator)
	for root, patterns := range c.Excludes {
		if path == root || strings.HasPrefix(path, root+sep) || root == sep {
			for _, p := range patterns {
				if MatchExcludePattern(path, p) {
					return true
				}
			}
		}
	}
	return false
}

type crawlDirTask struct {
	path       string
	rootDev    uint64
	enforceDev bool
}

// Start begins the crawling process across all configured directories.
func (c *Crawler) Start(backupID int64) {
	if c.Verbose {
		log.Printf("Crawler launching %d parallel scanner threads", c.ScanThreads)
	}

	c.CurrentBackupID = backupID
	log.Printf("Started backup job #%d", c.CurrentBackupID)

	activeRootSet := make(map[string]struct{}, len(c.BackupDirs))
	var rootTasks []crawlDirTask
	var activeRoots []string
	for _, dir := range c.BackupDirs {
		cleanRoot := filepath.Clean(dir)
		if c.isExcluded(cleanRoot) {
			if c.Verbose {
				log.Printf("Skipping excluded root directory: %s", cleanRoot)
			}
			continue
		}
		if _, dup := activeRootSet[cleanRoot]; dup {
			continue
		}
		enforce := c.isOneFileSystemForRoot(cleanRoot)
		var rootDev uint64
		if enforce {
			if rInfo, err := os.Stat(cleanRoot); err == nil {
				rootDev = c.deviceID(cleanRoot, rInfo)
			}
		}
		activeRootSet[cleanRoot] = struct{}{}
		activeRoots = append(activeRoots, cleanRoot)
		rootTasks = append(rootTasks, crawlDirTask{
			path:       cleanRoot,
			rootDev:    rootDev,
			enforceDev: enforce && rootDev != 0,
		})
	}

	c.walkMu.Lock()
	c.walkedDirs = make(map[string]struct{})
	c.activeRootSet = activeRootSet
	c.skippedSubtrees = nil
	c.walkMu.Unlock()

	dirQueue := make(chan crawlDirTask, 10000)
	var wg sync.WaitGroup

	// Spawn scanner workers
	for i := 0; i < c.ScanThreads; i++ {
		go c.crawlerWorker(dirQueue, &wg)
	}

	for _, rt := range rootTasks {
		log.Printf("Syncing directory root: %s", rt.path)
		wg.Add(1)
		dirQueue <- rt
	}

	wg.Wait()
	close(dirQueue)

	// Sweep previously backed-up subdirectories under activeRoots that were
	// completely deleted (or replaced by a file/symlink) so their files are marked deleted.
	c.sweepDeletedDirectories(activeRoots)

	// Close the channel to signal workers that scanning is complete
	close(c.JobChan)
	log.Printf("Crawler backup indexing complete. Job channel closed.")
}

func (c *Crawler) crawlerWorker(dirQueue chan crawlDirTask, wg *sync.WaitGroup) {
	for task := range dirQueue {
		subDirs := c.syncDirectory(task)
		for _, sd := range subDirs {
			wg.Add(1)
			go func(t crawlDirTask) {
				dirQueue <- t
			}(sd)
		}
		wg.Done()
	}
}

// syncDirectory compares the filesystem state with the database state for a single directory.
// Returns a slice of found subdirectories to be enqueued.
func (c *Crawler) syncDirectory(task crawlDirTask) []crawlDirTask {
	cleanDir := filepath.Clean(task.path)
	c.walkMu.Lock()
	if c.walkedDirs != nil {
		if _, already := c.walkedDirs[cleanDir]; already {
			c.walkMu.Unlock()
			return nil
		}
		c.walkedDirs[cleanDir] = struct{}{}
	}
	c.walkMu.Unlock()
	c.dirsWalked.Add(1)

	var subDirs []crawlDirTask

	// 1. Stat directory via Lstat (refusing to follow mid-crawl symlink swaps)
	dirInfo, err := os.Lstat(cleanDir)
	if err != nil {
		if !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
			c.recordSkippedSubtree(cleanDir)
		}
		log.Printf("Failed to stat dir %s: %v", cleanDir, err)
		return nil
	}
	if !dirInfo.IsDir() {
		return nil
	}

	// 2. Fetch DB state for this directory by joining on full_path (100% read-only)
	dbFiles, err := getDirectoryFileStates(c.DB, cleanDir)
	if err != nil {
		log.Printf("DB query error for %s: %v", cleanDir, err)
		return nil
	}

	// 3. Read filesystem state
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		if !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
			c.recordSkippedSubtree(cleanDir)
		}
		log.Printf("Failed to read dir %s: %v", cleanDir, err)
		return nil
	}

	// Honor CACHEDIR.TAG (Cache Directory Tagging Spec) and .nobackup markers.
	if c.ExcludeCaches {
		if tagged, marker := isCacheTaggedDir(cleanDir, entries); tagged {
			c.skippedCacheDirs.Add(1)
			c.recordSkippedSubtree(cleanDir)
			if c.Verbose {
				log.Printf("Skipping cache/excluded directory (%s): %s", marker, cleanDir)
			}
			return nil
		}
	}

	// Record directory metadata (including empty directories) whenever new, revived,
	// or changed since the previous backup; dry-run passes DBJobChan == nil so no
	// SQLite writes occur.
	if c.DBJobChan != nil && c.CurrentBackupID > 0 && c.DB != nil {
		dirUID, dirGID, dirMode := extractOwnerAndMode(dirInfo)
		dirMtime := dirInfo.ModTime().Unix()
		dirMtimeNs := int64(dirInfo.ModTime().Nanosecond())
		dbDirSt, metaErr := getDirectoryMetaState(c.DB, cleanDir)
		if metaErr != nil {
			log.Printf("DB directory meta query error for %s: %v", cleanDir, metaErr)
		} else {
			metaChanged := !dbDirSt.Exists || dbDirSt.DirDeleted || !dbDirSt.HasSnapshot || dbDirSt.SnapDeleted ||
				dbDirSt.Mtime != dirMtime || dbDirSt.MtimeNs != dirMtimeNs ||
				dbDirSt.UID != dirUID || dbDirSt.GID != dirGID || dbDirSt.Mode != dirMode
			if metaChanged {
				recordDirectorySnapshot(c.DBJobChan, cleanDir, c.CurrentBackupID, dirMtime, dirMtimeNs, dirUID, dirGID, dirMode)
			}
		}
	}

	fsFiles := make(map[string]os.DirEntry)
	for _, entry := range entries {
		fullPath := filepath.Join(cleanDir, entry.Name())
		if c.isExcluded(fullPath) {
			if entry.IsDir() {
				c.recordSkippedSubtree(filepath.Clean(fullPath))
			} else {
				delete(dbFiles, entry.Name())
			}
			continue
		}

		if entry.IsDir() {
			cleanSub := filepath.Clean(fullPath)
			// If cleanSub is itself an explicitly configured backup root, let its own
			// root task crawl it with its own one_file_system / device setting.
			if c.isActiveRoot(cleanSub) {
				continue
			}
			if task.enforceDev {
				subInfo, sErr := os.Lstat(cleanSub)
				if sErr != nil {
					if !os.IsNotExist(sErr) && !errors.Is(sErr, syscall.ENOTDIR) {
						c.recordSkippedSubtree(cleanSub)
					}
					log.Printf("Failed to stat subdir %s: %v", cleanSub, sErr)
					continue
				}
				subDev := c.deviceID(cleanSub, subInfo)
				if subDev != 0 && subDev != task.rootDev {
					c.skippedMountDirs.Add(1)
					c.recordSkippedSubtree(cleanSub)
					if c.Verbose {
						log.Printf("Skipping cross-filesystem mountpoint (-x / one_file_system): %s", cleanSub)
					}
					continue
				}
			}
			subDirs = append(subDirs, crawlDirTask{
				path:       cleanSub,
				rootDev:    task.rootDev,
				enforceDev: task.enforceDev,
			})
		} else {
			typ := entry.Type()
			// Only back up regular files and symbolic links; skip FIFOs/named pipes,
			// Unix sockets, and device nodes so os.Open never hangs or errors on them.
			if typ.IsRegular() || typ&os.ModeSymlink != 0 {
				fsFiles[entry.Name()] = entry
			}
		}
	}

	// 3. Compare FS vs DB (Find new, changed, or unchanged files)
	var dirNewChangedFiles int64
	var dirNewChangedBytes int64
	for name, entry := range fsFiles {
		info, err := entry.Info()
		if err != nil {
			continue // Skip files we can't stat
		}

		fullFilePath := filepath.Join(cleanDir, name)
		fileDev := c.deviceID(fullFilePath, info)
		if task.enforceDev && fileDev != 0 && fileDev != task.rootDev {
			// Skip single-file bind mounts from another filesystem without marking deleted.
			delete(dbFiles, name)
			if c.Verbose {
				log.Printf("Skipping cross-filesystem mounted file (-x / one_file_system): %s", fullFilePath)
			}
			continue
		}

		dbState, exists := dbFiles[name]
		fsMtime := info.ModTime().Unix()
		fsMtimeNs := int64(info.ModTime().Nanosecond())
		fsSize := info.Size()
		_, _, fsMode := extractOwnerAndMode(info)
		fsDev, fsIno, _ := extractDevInoNlink(info)
		isSymlink := info.Mode()&os.ModeSymlink != 0

		changed := false
		if exists {
			wasSymlink := dbState.SymlinkTarget != ""
			if isSymlink != wasSymlink {
				// Replaced a symlink with a regular file or vice versa
				changed = true
			} else if fsMtime != dbState.Mtime || (dbState.MtimeNs >= 0 && fsMtimeNs != dbState.MtimeNs) {
				// Newer or older mtime (e.g. tar/cp -p/git checkout) or sub-second modification
				changed = true
			} else if dbState.Inode != 0 && fsIno != 0 && (fsDev != dbState.Dev || fsIno != dbState.Inode) {
				// Underlying inode changed (e.g. broken hardlink or atomic temp-file rename with preserved mtime/size)
				changed = true
			} else if !isSymlink && dbState.Mode != 0 && fsMode != dbState.Mode {
				// File permissions or special bits (setuid/setgid/sticky) changed via chmod
				changed = true
			} else if isSymlink {
				if target, rlErr := os.Readlink(filepath.Join(cleanDir, name)); rlErr == nil && target != dbState.SymlinkTarget {
					changed = true
				}
			} else if fsSize != dbState.Size {
				// Size changed even with identical mtime
				changed = true
			}
		}

		if !exists {
			c.newFiles.Add(1)
			c.newBytes.Add(fsSize)
			dirNewChangedFiles++
			dirNewChangedBytes += fsSize
			c.JobChan <- FileJob{
				DirPath:  cleanDir,
				FileName: name,
				BackupID: c.CurrentBackupID,
				Deleted:  false,
			}
		} else if changed {
			c.changedFiles.Add(1)
			c.changedBytes.Add(fsSize)
			dirNewChangedFiles++
			dirNewChangedBytes += fsSize
			c.JobChan <- FileJob{
				DirPath:  cleanDir,
				FileName: name,
				BackupID: c.CurrentBackupID,
				Deleted:  false,
			}
		} else {
			c.unchangedFiles.Add(1)
			c.unchangedBytes.Add(fsSize)
		}
	}

	if dirNewChangedFiles > 0 {
		c.churnMu.Lock()
		c.dirChurn[cleanDir] = DirChurnStat{
			Dir:   cleanDir,
			Files: dirNewChangedFiles,
			Bytes: dirNewChangedBytes,
		}
		c.churnMu.Unlock()
	}

	// 4. Compare DB vs FS (Find deleted files)
	for name, dbState := range dbFiles {
		if _, exists := fsFiles[name]; !exists {
			c.deletedFiles.Add(1)
			c.deletedBytes.Add(dbState.Size)
			// Mark as deleted in state manager later
			c.JobChan <- FileJob{
				DirPath:  cleanDir,
				FileName: name,
				BackupID: c.CurrentBackupID,
				Deleted:  true,
			}
		}
	}

	return subDirs
}

func (c *Crawler) recordSkippedSubtree(cleanPath string) {
	c.walkMu.Lock()
	c.skippedSubtrees = append(c.skippedSubtrees, cleanPath)
	c.walkMu.Unlock()
}

func isSameOrDescendant(path, prefix string) bool {
	if path == prefix {
		return true
	}
	sep := string(os.PathSeparator)
	if strings.HasSuffix(prefix, sep) {
		return strings.HasPrefix(path, prefix)
	}
	return strings.HasPrefix(path, prefix+sep)
}

func isUnderAnyPrefix(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if isSameOrDescendant(path, p) {
			return true
		}
	}
	return false
}

// isDirectoryGoneUnderRoot walks path components from root down to targetDir using
// os.Lstat (never following symlinks) and returns true only when targetDir or an
// ancestor no longer exists on disk or was replaced by a non-directory (regular
// file or symlink). Permission errors return false so unreadable directories never
// trigger false deletions.
func isDirectoryGoneUnderRoot(root, targetDir string) bool {
	fi, err := os.Lstat(root)
	if err != nil {
		return os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR)
	}
	if !fi.IsDir() {
		return true
	}
	rel, err := filepath.Rel(root, targetDir)
	if err != nil || rel == "." {
		return false
	}
	cur := root
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err = os.Lstat(cur)
		if err != nil {
			return os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR)
		}
		if !fi.IsDir() {
			return true
		}
	}
	return false
}

// sweepDeletedDirectories marks active files inside previously backed-up
// subdirectories under activeRoots as deleted when those subdirectories were
// removed from disk (or replaced by a file/symlink), while skipping excluded,
// cache-tagged, or unreadable subtrees.
func (c *Crawler) sweepDeletedDirectories(activeRoots []string) {
	if c.DB == nil || len(activeRoots) == 0 {
		return
	}
	dbDirs, err := getActiveDirsUnderRoots(c.DB, activeRoots)
	if err != nil {
		log.Printf("DB query error checking deleted directories: %v", err)
		return
	}

	c.walkMu.Lock()
	walked := c.walkedDirs
	skipped := append([]string(nil), c.skippedSubtrees...)
	c.walkMu.Unlock()

	for _, dbDir := range dbDirs {
		cleanDBDir := filepath.Clean(dbDir)
		if _, ok := walked[cleanDBDir]; ok {
			continue
		}
		if c.isExcluded(cleanDBDir) || isUnderAnyPrefix(cleanDBDir, skipped) {
			continue
		}
		var matchedRoot string
		for _, r := range activeRoots {
			if isSameOrDescendant(cleanDBDir, r) {
				matchedRoot = r
				break
			}
		}
		if matchedRoot == "" || !isDirectoryGoneUnderRoot(matchedRoot, cleanDBDir) {
			continue
		}

		dbFiles, err := getDirectoryFileStates(c.DB, dbDir)
		if err != nil {
			log.Printf("DB query error for deleted dir %s: %v", dbDir, err)
			continue
		}
		for name, dbState := range dbFiles {
			c.deletedFiles.Add(1)
			c.deletedBytes.Add(dbState.Size)
			c.JobChan <- FileJob{
				DirPath:  dbDir,
				FileName: name,
				BackupID: c.CurrentBackupID,
				Deleted:  true,
			}
		}
		if c.DBJobChan != nil && c.CurrentBackupID > 0 {
			markDirectoryDeleted(c.DBJobChan, dbDir, c.CurrentBackupID)
		}
	}
}
