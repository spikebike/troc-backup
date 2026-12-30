package client

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
	"lukechampine.com/blake3"
	"p2p-backup/internal/crypto"
)

const (
	// defaultBlockSize is the default 4MB chunk size for file splitting.
	defaultBlockSize = 4 * 1024 * 1024
	// defaultLargeFileChunks is the chunk count threshold (4 chunks = 16 MiB at 4 MiB blocks)
	// above which CryptoPool fans chunks out across its shared chunk worker pool
	// instead of processing the file serially on a single core.
	defaultLargeFileChunks = 4
	// defaultMaxSessionCache caps completed chunk entries kept in memory for
	// intra-session deduplication (131,072 entries ≈ 16 MiB RAM, covering 512 GiB
	// of unique 4 MiB chunks while keeping memory flat on petabyte-scale backups).
	defaultMaxSessionCache = 131072
	// cipherOverhead is the nonce (24 bytes) + Poly1305 tag (16 bytes).
	cipherOverhead = crypto.NonceSizeX + 16
	// maxConsistentReadAttempts is the maximum number of open+read passes per regular
	// file when concurrent in-place writes are detected mid-read (1 initial + 1 retry).
	maxConsistentReadAttempts = 2
)

// ErrFileModifiedDuringRead indicates a file changed in-place across all read attempts
// and was skipped rather than recording a torn multi-chunk snapshot in backup.db.
var ErrFileModifiedDuringRead = errors.New("file modified concurrently while reading; skipping torn snapshot")

var errNotRegularFile = errors.New("not a regular file")

// UploadJob represents an encrypted chunk that is ready to be uploaded.
type UploadJob struct {
	Hash        string // Blob hash
	Size        int64  // Blob size
	Data        []byte // Encrypted data in memory
	IsSpecial   bool
	Release     func()             // Returns the Data buffer to the pool (nil if not pooled)
	OnFail      func()             // Optional callback invoked when offering/uploading this chunk fails
	FileTracker *FileUploadTracker // Optional per-file upload progress tracker
}

// FileArchive represents a completed file ready to be saved to local state.
type FileArchive struct {
	DirPath       string
	FileName      string
	BackupID      int64
	Deleted       bool
	Mtime         int64
	MtimeNs       int64
	Size          int64
	UID           uint32
	GID           uint32
	Mode          uint32
	Dev           uint64
	Inode         uint64
	PlainHash     string
	SymlinkTarget string
	IsStdin       bool
	Chunks        []ChunkArchive
}

type ChunkArchive struct {
	Sequence   int
	EncHash    string
	Size       int
	PlainSize  int
	Compressed bool
}

type sessionHashEntry struct {
	encHashHex string
	err        error
	done       chan struct{}
}

// chunkKey is the 32-byte keyed (or fallback unkeyed) BLAKE3 hash of a chunk's
// post-compression plaintext, used as the in-session dedup key without hex encoding.
type chunkKey [32]byte

func (k chunkKey) String() string { return hex.EncodeToString(k[:]) }

// sessionDedupCache provides concurrency-safe in-flight and recent-chunk session
// deduplication with a strict O(1) FIFO eviction cap on completed entries.
// In-flight entries are never evicted until they complete or fail.
type sessionDedupCache struct {
	mu         sync.Mutex
	entries    map[chunkKey]*sessionHashEntry
	ring       []chunkKey
	ringUsed   []bool
	pos        int
	maxEntries int
}

func newSessionDedupCache(maxEntries int) *sessionDedupCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxSessionCache
	}
	return &sessionDedupCache{
		entries:    make(map[chunkKey]*sessionHashEntry),
		ring:       make([]chunkKey, maxEntries),
		ringUsed:   make([]bool, maxEntries),
		maxEntries: maxEntries,
	}
}

func (c *sessionDedupCache) lookupOrClaim(key chunkKey) (*sessionHashEntry, bool) {
	c.mu.Lock()
	if existing, ok := c.entries[key]; ok {
		c.mu.Unlock()
		return existing, true
	}
	entry := &sessionHashEntry{done: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()
	return entry, false
}

func (c *sessionDedupCache) complete(key chunkKey, entry *sessionHashEntry, encHashHex string) {
	entry.encHashHex = encHashHex
	close(entry.done)

	c.mu.Lock()
	if c.ringUsed[c.pos] && c.ring[c.pos] != key {
		oldKey := c.ring[c.pos]
		if oldEntry, ok := c.entries[oldKey]; ok {
			// Only evict completed entries; never evict an in-flight entry.
			select {
			case <-oldEntry.done:
				delete(c.entries, oldKey)
			default:
			}
		}
	}
	c.ring[c.pos] = key
	c.ringUsed[c.pos] = true
	c.pos = (c.pos + 1) % c.maxEntries
	c.mu.Unlock()
}

func (c *sessionDedupCache) fail(key chunkKey, entry *sessionHashEntry, err error) {
	entry.err = err
	close(entry.done)

	c.mu.Lock()
	if c.entries[key] == entry {
		delete(c.entries, key)
	}
	c.mu.Unlock()
}

func (c *sessionDedupCache) evict(key chunkKey) {
	c.mu.Lock()
	if existing, ok := c.entries[key]; ok {
		// Only evict completed entries; never evict a newer in-flight entry.
		select {
		case <-existing.done:
			delete(c.entries, key)
		default:
		}
	}
	c.mu.Unlock()
}

func (c *sessionDedupCache) len() int {
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	return n
}

type hardlinkSnapshotKey struct {
	backupID int64
	dev      uint64
	ino      uint64
	mtime    int64
	mtimeNs  int64
	size     int64
}

type hardlinkSnapshotEntry struct {
	plainHash string
	chunks    []ChunkArchive
	ok        bool
	done      chan struct{}
}

// hardlinkDedupCache avoids re-reading, re-hashing, and re-compressing multi-linked
// inodes (st_nlink > 1) multiple times within a backup run. Single-link files
// (st_nlink <= 1) bypass this map entirely so memory stays O(multi-linked inodes).
type hardlinkDedupCache struct {
	mu      sync.Mutex
	entries map[hardlinkSnapshotKey]*hardlinkSnapshotEntry
}

func newHardlinkDedupCache() *hardlinkDedupCache {
	return &hardlinkDedupCache{
		entries: make(map[hardlinkSnapshotKey]*hardlinkSnapshotEntry),
	}
}

func (c *hardlinkDedupCache) lookupOrClaim(key hardlinkSnapshotKey) (*hardlinkSnapshotEntry, bool) {
	c.mu.Lock()
	if existing, ok := c.entries[key]; ok {
		c.mu.Unlock()
		return existing, true
	}
	entry := &hardlinkSnapshotEntry{done: make(chan struct{})}
	c.entries[key] = entry
	c.mu.Unlock()
	return entry, false
}

func (c *hardlinkDedupCache) complete(key hardlinkSnapshotKey, entry *hardlinkSnapshotEntry, plainHash string, chunks []ChunkArchive) {
	cloned := make([]ChunkArchive, len(chunks))
	copy(cloned, chunks)
	entry.plainHash = plainHash
	entry.chunks = cloned
	entry.ok = true
	close(entry.done)
}

func (c *hardlinkDedupCache) fail(key hardlinkSnapshotKey, entry *hardlinkSnapshotEntry) {
	entry.ok = false
	close(entry.done)

	c.mu.Lock()
	if c.entries[key] == entry {
		delete(c.entries, key)
	}
	c.mu.Unlock()
}

func (c *hardlinkDedupCache) evictByChunkHash(encHashHex string) {
	c.mu.Lock()
	for k, e := range c.entries {
		select {
		case <-e.done:
			for _, ch := range e.chunks {
				if ch.EncHash == encHashHex {
					delete(c.entries, k)
					break
				}
			}
		default:
		}
	}
	c.mu.Unlock()
}

type chunkWorkItem struct {
	seq     int
	buf     []byte
	rawLen  int
	state   *largeFileState
	sem     chan struct{}
	fileWG  *sync.WaitGroup
	tracker *FileUploadTracker
}

type largeFileState struct {
	mu       sync.Mutex
	chunks   []ChunkArchive
	firstErr error
	aborted  atomic.Bool
}

func (s *largeFileState) recordChunk(ca ChunkArchive) {
	s.mu.Lock()
	if ca.Sequence >= len(s.chunks) {
		newCap := max(ca.Sequence+1, max(16, cap(s.chunks)*2))
		grown := make([]ChunkArchive, ca.Sequence+1, newCap)
		copy(grown, s.chunks)
		s.chunks = grown
	}
	s.chunks[ca.Sequence] = ca
	s.mu.Unlock()
}

func (s *largeFileState) recordError(err error) {
	if err == nil {
		return
	}
	s.aborted.Store(true)
	s.mu.Lock()
	if s.firstErr == nil {
		s.firstErr = err
	}
	s.mu.Unlock()
}

type CryptoPool struct {
	Key                []byte
	NumWorkers         int
	BlockSize          int   // Chunk size in bytes (defaults to 4 MiB; configured via SetBlockSize)
	LargeFileThreshold int64 // Files strictly larger than this fan chunks across chunk workers (default 4 * BlockSize)
	UploadChan         chan<- UploadJob
	ArchiveChan        chan<- FileArchive
	Verbose            bool
	Compress           bool
	Stats              *BackupStats
	wg                 sync.WaitGroup
	chunkWG            sync.WaitGroup
	chunkJobChan       chan chunkWorkItem
	encryptor          *crypto.ChunkEncryptor
	sessionCache       *sessionDedupCache
	hardlinkCache      *hardlinkDedupCache
	cipherSem          chan struct{} // Caps total in-flight ciphertext buffers without upfront allocation
	cipherFree         chan []byte   // Lazy reusable free-list of ciphertext buffers
	cipherBufCap       int
	cipherAllocated    atomic.Int64 // Count of lazily allocated ciphertext buffers (observability/tests)
	zstdSem            chan struct{}
	zstdFree           chan *zstdScratch
	zstdAllocated      atomic.Int64 // Count of lazily allocated Zstd encoders/buffers (observability/tests)
	skippedTornFiles   atomic.Int64 // Count of files skipped due to continuous concurrent writes while reading
	rawChunkPool       sync.Pool    // Reusable raw chunk read buffers
	zeroChunk          atomic.Pointer[cachedZeroChunk]

	// Unexported deterministic test hooks (nil in production).
	testBeforeOpenHook     func(fullPath string, attempt int)
	testAfterChunkReadHook func(fullPath string, attempt int, seq int)
}

type zstdScratch struct {
	encoder *zstd.Encoder
	buf     []byte
}

type cachedZeroChunk struct {
	rawLen     int
	encHash    string
	size       int
	compressed bool
}

// isAllZeros reports whether b consists entirely of zero bytes using a fast
// 8-byte word scan (exits on the first non-zero word for normal data).
func isAllZeros(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

func NewCryptoPool(key []byte, numWorkers int, uploadChan chan<- UploadJob, archiveChan chan<- FileArchive, verbose bool, compress bool, stats *BackupStats, batchSize int, numUploaders int) *CryptoPool {
	if numWorkers <= 0 {
		numWorkers = 1
	}
	// Pool capacity must accommodate:
	// 1. Chunks buffered in UploadChan (cap(uploadChan))
	// 2. Chunks concurrently encrypted by file workers + chunk workers (numWorkers * 2)
	// 3. Chunks held in uploader batches (numUploaders * batchSize)
	// Buffers are allocated LAZILY on demand, so idle or small incremental backups
	// allocate 0 MiB upfront instead of hundreds of MiB.
	poolSize := cap(uploadChan) + (numWorkers * 2) + (numUploaders * batchSize) + 10
	if poolSize < 16 {
		poolSize = 16
	}
	enc, _ := crypto.NewChunkEncryptor(key)

	p := &CryptoPool{
		Key:          key,
		NumWorkers:   numWorkers,
		UploadChan:   uploadChan,
		ArchiveChan:  archiveChan,
		Verbose:      verbose,
		Compress:     compress,
		Stats:        stats,
		encryptor:     enc,
		sessionCache:  newSessionDedupCache(defaultMaxSessionCache),
		hardlinkCache: newHardlinkDedupCache(),
		cipherSem:    make(chan struct{}, poolSize),
		cipherFree:   make(chan []byte, poolSize),
		zstdSem:      make(chan struct{}, numWorkers),
		zstdFree:     make(chan *zstdScratch, numWorkers),
	}
	p.SetBlockSize(defaultBlockSize)
	return p
}

// SetBlockSize configures the chunk size used for file splitting and buffer sizing.
// Must be called before Start(). Non-positive values fall back to defaultBlockSize (4 MiB).
func (p *CryptoPool) SetBlockSize(blockSize int) {
	if blockSize <= 0 {
		blockSize = defaultBlockSize
	}
	p.BlockSize = blockSize
	p.LargeFileThreshold = int64(defaultLargeFileChunks) * int64(blockSize)
	p.cipherBufCap = blockSize + cipherOverhead + 1024
	bs := blockSize
	p.rawChunkPool = sync.Pool{
		New: func() any {
			return make([]byte, bs)
		},
	}
}

// SetMaxSessionCache caps the number of completed chunk hashes retained in
// memory for intra-session deduplication. Must be called before Start().
func (p *CryptoPool) SetMaxSessionCache(maxEntries int) {
	p.sessionCache = newSessionDedupCache(maxEntries)
}

func (p *CryptoPool) acquireCipherBuf() []byte {
	p.cipherSem <- struct{}{}
	select {
	case buf := <-p.cipherFree:
		return buf[:0]
	default:
		p.cipherAllocated.Add(1)
		return make([]byte, 0, p.cipherBufCap)
	}
}

func (p *CryptoPool) releaseCipherBuf(buf []byte) {
	if buf != nil && cap(buf) <= p.cipherBufCap*2 {
		select {
		case p.cipherFree <- buf[:0]:
		default:
		}
	}
	<-p.cipherSem
}

func (p *CryptoPool) acquireZstdScratch() (*zstdScratch, error) {
	p.zstdSem <- struct{}{}
	select {
	case zs := <-p.zstdFree:
		return zs, nil
	default:
		enc, err := newChunkZstdEncoder()
		if err != nil {
			<-p.zstdSem
			return nil, fmt.Errorf("failed to initialize zstd encoder: %w", err)
		}
		p.zstdAllocated.Add(1)
		return &zstdScratch{
			encoder: enc,
			buf:     make([]byte, 0, p.BlockSize),
		}, nil
	}
}

func (p *CryptoPool) releaseZstdScratch(zs *zstdScratch) {
	if zs == nil {
		return
	}
	if cap(zs.buf) > p.BlockSize*2 {
		zs.buf = make([]byte, 0, p.BlockSize)
	} else {
		zs.buf = zs.buf[:0]
	}
	select {
	case p.zstdFree <- zs:
	default:
		zs.encoder.Close()
	}
	<-p.zstdSem
}

func (p *CryptoPool) closeZstdPool() {
	for {
		select {
		case zs := <-p.zstdFree:
			if zs != nil && zs.encoder != nil {
				zs.encoder.Close()
			}
		default:
			return
		}
	}
}

func (p *CryptoPool) invalidateCachedChunk(key chunkKey, encHashHex string) {
	if p.sessionCache != nil {
		p.sessionCache.evict(key)
	}
	if p.hardlinkCache != nil {
		p.hardlinkCache.evictByChunkHash(encHashHex)
	}
	if z := p.zeroChunk.Load(); z != nil && z.encHash == encHashHex {
		p.zeroChunk.CompareAndSwap(z, nil)
	}
}

// Start launches the worker goroutines (plus shared chunk-crypto workers for
// parallelizing large files when NumWorkers > 1).
func (p *CryptoPool) Start(jobChan <-chan FileJob) {
	if p.NumWorkers > 1 {
		p.chunkJobChan = make(chan chunkWorkItem, p.NumWorkers*2)
		for i := 0; i < p.NumWorkers; i++ {
			p.chunkWG.Add(1)
			go p.chunkWorker(i + 1)
		}
	}

	// Launch file workers
	for i := 0; i < p.NumWorkers; i++ {
		p.wg.Add(1)
		if p.Verbose {
			log.Printf("Checksum/Encryption thread %d of %d launched", i+1, p.NumWorkers)
		}
		go p.worker(jobChan, &p.wg, i+1)
	}
}

// Wait blocks until all file and chunk workers finish processing jobs.
func (p *CryptoPool) Wait() {
	p.wg.Wait()
	if p.chunkJobChan != nil {
		close(p.chunkJobChan)
		p.chunkWG.Wait()
	}
	p.closeZstdPool()
	log.Println("Crypto pool finished processing all jobs.")
}

// newChunkZstdEncoder creates a per-worker Zstandard encoder tuned for
// high-throughput parallel chunk pipelines: single-threaded internally
// (CryptoPool already runs one encoder per worker goroutine) and SpeedFastest
// (level 1) for high throughput with strong compression on 4 MiB chunks.
func newChunkZstdEncoder() (*zstd.Encoder, error) {
	return zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.SpeedFastest),
		zstd.WithEncoderConcurrency(1),
	)
}

func (p *CryptoPool) worker(jobChan <-chan FileJob, wg *sync.WaitGroup, workerID int) {
	defer wg.Done()

	for job := range jobChan {
		err := p.processFile(job)
		if err != nil {
			log.Printf("[Worker %d] Error processing %s/%s: %v", workerID, job.DirPath, job.FileName, err)
		} else {
			if p.Verbose {
				log.Printf("[Worker %d] Successfully processed %s/%s", workerID, job.DirPath, job.FileName)
			}
		}
	}
}

func (p *CryptoPool) chunkWorker(workerID int) {
	defer p.chunkWG.Done()

	for item := range p.chunkJobChan {
		if !item.state.aborted.Load() {
			ca, err := p.processChunk(item.seq, item.buf[:item.rawLen], item.tracker)
			if err != nil {
				item.state.recordError(err)
			} else {
				item.state.recordChunk(ca)
			}
		}
		p.rawChunkPool.Put(item.buf)
		<-item.sem
		item.fileWG.Done()
	}
}

func (p *CryptoPool) processChunk(sequence int, rawChunk []byte, tracker *FileUploadTracker) (ChunkArchive, error) {
	// Fast path for sparse-file holes / repeated full-size all-zero chunks:
	// skip redundant Zstd compression, keyed BLAKE3, and session cache lookups
	// after the first full-size all-zero chunk has been processed & queued.
	isFullZero := len(rawChunk) > 0 && len(rawChunk) == p.BlockSize && isAllZeros(rawChunk)
	if isFullZero {
		if z := p.zeroChunk.Load(); z != nil && z.rawLen == len(rawChunk) && z.compressed == p.Compress {
			return ChunkArchive{
				Sequence:   sequence,
				EncHash:    z.encHash,
				Size:       z.size,
				PlainSize:  z.rawLen,
				Compressed: z.compressed,
			}, nil
		}
	}

	// Compress with zstd (reusing lazily pooled encoder + buffer, capped at
	// NumWorkers total across file and chunk workers) if enabled.
	var zs *zstdScratch
	releaseZstd := func() {
		if zs != nil {
			p.releaseZstdScratch(zs)
			zs = nil
		}
	}
	defer releaseZstd()

	var chunk []byte
	if p.Compress {
		var err error
		zs, err = p.acquireZstdScratch()
		if err != nil {
			return ChunkArchive{}, err
		}
		zs.buf = zs.encoder.EncodeAll(rawChunk, zs.buf[:0])
		chunk = zs.buf
	} else {
		chunk = rawChunk
	}

	// Compute one 32-byte keyed BLAKE3 hash per chunk: all 32 bytes serve
	// as the local dedup key, and the first 24 bytes are the convergent
	// XChaCha20-Poly1305 nonce (eliminating a redundant 4 MiB BLAKE3 pass).
	var keyedHash [32]byte
	var plainKey chunkKey
	if p.encryptor != nil {
		keyedHash = p.encryptor.KeyedChunkHash(chunk)
		plainKey = chunkKey(keyedHash)
	} else {
		copy(plainKey[:], crypto.Hash(chunk))
	}

	// Check bounded session deduplication cache (prevents duplicate concurrent
	// encryption while capping RAM flat even on petabyte-scale backups).
	var encHashHex string
	ciphertextSize := len(chunk) + cipherOverhead

	entry, loaded := p.sessionCache.lookupOrClaim(plainKey)
	if loaded {
		// Release the Zstd encoder/buffer before waiting on another worker.
		releaseZstd()
		// Another worker is processing (or recently finished) this hash
		select {
		case <-entry.done:
			if entry.err != nil {
				return ChunkArchive{}, entry.err
			}
			encHashHex = entry.encHashHex
		case <-time.After(5 * time.Minute):
			return ChunkArchive{}, fmt.Errorf("timeout waiting for concurrent worker to process hash %s", plainKey)
		}
	} else {
		// We own this hash for this session — encrypt it using the pre-computed keyed nonce
		cipherBuf := p.acquireCipherBuf()
		var ciphertext []byte
		var encErr error
		if p.encryptor != nil {
			ciphertext, encErr = p.encryptor.EncryptWithNonce(chunk, keyedHash[:crypto.NonceSizeX], cipherBuf)
		} else {
			ciphertext, encErr = crypto.EncryptTo(p.Key, chunk, cipherBuf)
		}
		// Done reading compressed plaintext; return Zstd encoder/buffer before hashing/uploading.
		releaseZstd()
		if encErr != nil {
			err := fmt.Errorf("encryption error: %w", encErr)
			p.releaseCipherBuf(cipherBuf)
			p.sessionCache.fail(plainKey, entry, err)
			return ChunkArchive{}, err
		}

		// Hash ciphertext chunk
		encHash := crypto.Hash(ciphertext)
		encHashHex = hex.EncodeToString(encHash)

		// Publish result to waiters and record in bounded eviction ring
		p.sessionCache.complete(plainKey, entry, encHashHex)

		// Queue for upload (In-Memory) — uploader calls Release to return buffer
		tracker.AddChunk()
		pool := p
		pKey := plainKey
		eHash := encHashHex
		p.UploadChan <- UploadJob{
			Hash:      encHashHex,
			Size:      int64(ciphertextSize),
			Data:      ciphertext,
			IsSpecial: false,
			Release: func() {
				pool.releaseCipherBuf(ciphertext)
			},
			OnFail: func() {
				pool.invalidateCachedChunk(pKey, eHash)
			},
			FileTracker: tracker,
		}
	}

	if isFullZero {
		p.zeroChunk.Store(&cachedZeroChunk{
			rawLen:     len(rawChunk),
			encHash:    encHashHex,
			size:       ciphertextSize,
			compressed: p.Compress,
		})
	}

	return ChunkArchive{
		Sequence:   sequence,
		EncHash:    encHashHex,
		Size:       ciphertextSize,
		PlainSize:  len(rawChunk),
		Compressed: p.Compress,
	}, nil
}

// SkippedTornFiles returns the number of files skipped because they were actively
// modified in-place across all consistent-read attempts.
func (p *CryptoPool) SkippedTornFiles() int64 {
	return p.skippedTornFiles.Load()
}

// openRegularNoFollow opens fullPath without following terminal symlinks (O_NOFOLLOW)
// and without blocking if the path was swapped for a FIFO/device node after Lstat
// (O_NONBLOCK), verifies via fstat on the opened descriptor that the inode is a
// regular file, clears O_NONBLOCK, and returns the opened *os.File and its FileInfo.
func openRegularNoFollow(fullPath string) (*os.File, os.FileInfo, error) {
	var fd int
	var err error
	for {
		fd, err = syscall.Open(fullPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		return nil, nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
	}

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = syscall.Close(fd)
		return nil, nil, &os.PathError{Op: "fstat", Path: fullPath, Err: err}
	}
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFREG {
		_ = syscall.Close(fd)
		return nil, nil, errNotRegularFile
	}

	_ = syscall.SetNonblock(fd, false)
	f := os.NewFile(uintptr(fd), fullPath)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

const (
	posixModePerm   uint32 = 0o0777
	posixModeSticky uint32 = 0o1000
	posixModeSetgid uint32 = 0o2000
	posixModeSetuid uint32 = 0o4000
	posixModeMask12 uint32 = 0o7777
)

// extractOwnerAndMode extracts uid, gid, and the full 12-bit POSIX permission
// mask (07777: rwx + setuid 04000 + setgid 02000 + sticky 01000).
func extractOwnerAndMode(info os.FileInfo) (uid, gid, mode uint32) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Uid, stat.Gid, uint32(stat.Mode) & posixModeMask12
	}
	fm := info.Mode()
	mode = uint32(fm.Perm())
	if fm&os.ModeSticky != 0 {
		mode |= posixModeSticky
	}
	if fm&os.ModeSetgid != 0 {
		mode |= posixModeSetgid
	}
	if fm&os.ModeSetuid != 0 {
		mode |= posixModeSetuid
	}
	return 0, 0, mode
}

func extractDevInoNlink(info os.FileInfo) (dev, ino, nlink uint64) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(stat.Dev), uint64(stat.Ino), uint64(stat.Nlink)
	}
	return 0, 0, 1
}

func (p *CryptoPool) archiveSymlink(job FileJob, fullPath string, info os.FileInfo) error {
	target, err := os.Readlink(fullPath)
	if err != nil {
		return fmt.Errorf("readlink error: %w", err)
	}
	fileUID, fileGID, fileMode := extractOwnerAndMode(info)
	dev, ino, _ := extractDevInoNlink(info)
	targetSize := int64(len(target))
	p.ArchiveChan <- FileArchive{
		DirPath:       job.DirPath,
		FileName:      job.FileName,
		BackupID:      job.BackupID,
		Deleted:       false,
		Mtime:         info.ModTime().Unix(),
		MtimeNs:       int64(info.ModTime().Nanosecond()),
		Size:          targetSize,
		UID:           fileUID,
		GID:           fileGID,
		Mode:          fileMode,
		Dev:           dev,
		Inode:         ino,
		PlainHash:     hex.EncodeToString(crypto.Hash([]byte(target))),
		SymlinkTarget: target,
	}
	if p.Stats != nil {
		p.Stats.AddFileRead(targetSize)
	}
	return nil
}

func (p *CryptoPool) processFile(job FileJob) error {
	fullPath := filepath.Join(job.DirPath, job.FileName)

	if job.Deleted {
		p.ArchiveChan <- FileArchive{
			DirPath:  job.DirPath,
			FileName: job.FileName,
			BackupID: job.BackupID,
			Deleted:  true,
		}
		return nil
	}

	// 1. Read file stats (Lstat to avoid following symlinks)
	info, err := os.Lstat(fullPath)
	if err != nil {
		return err
	}

	// Handle symbolic links without following them (handles file symlinks,
	// directory symlinks, relative links, and dangling links safely with 0 blobs).
	if info.Mode()&os.ModeSymlink != 0 {
		return p.archiveSymlink(job, fullPath, info)
	}

	// Skip non-regular special files (FIFOs/named pipes, sockets, device nodes).
	if !info.Mode().IsRegular() {
		if p.Verbose {
			log.Printf("Skipping non-regular file: %s (mode=%v)", fullPath, info.Mode())
		}
		return nil
	}

	// 2. Open and stream with O_NOFOLLOW + fstat pre/post consistency check so:
	//    - TOCTOU swaps to symlinks or FIFOs between Lstat and open never follow
	//      symlinks outside the backup root or block on named pipes.
	//    - Concurrent in-place modifications while reading chunks are retried once
	//      and never committed as torn snapshots into backup.db.
	for attempt := 1; attempt <= maxConsistentReadAttempts; attempt++ {
		if p.testBeforeOpenHook != nil {
			p.testBeforeOpenHook(fullPath, attempt)
		}

		archive, totalRead, modified, err := p.readAndEncryptRegularFile(job, fullPath, attempt)
		if err != nil {
			if errors.Is(err, errNotRegularFile) {
				if p.Verbose {
					log.Printf("Skipping non-regular file (swapped before open): %s", fullPath)
				}
				return nil
			}
			if errors.Is(err, syscall.ELOOP) {
				if linfo, lerr := os.Lstat(fullPath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
					return p.archiveSymlink(job, fullPath, linfo)
				}
			}
			return err
		}

		if !modified {
			p.ArchiveChan <- archive
			if p.Stats != nil {
				p.Stats.AddFileRead(totalRead)
			}
			return nil
		}

		if p.Verbose {
			log.Printf("Detected concurrent modification while reading %s (attempt %d/%d)", fullPath, attempt, maxConsistentReadAttempts)
		}
	}

	p.skippedTornFiles.Add(1)
	return fmt.Errorf("%w: %s", ErrFileModifiedDuringRead, fullPath)
}

func (p *CryptoPool) readAndEncryptRegularFile(job FileJob, fullPath string, attempt int) (FileArchive, int64, bool, error) {
	inFile, openInfo, err := openRegularNoFollow(fullPath)
	if err != nil {
		return FileArchive{}, 0, false, err
	}
	defer func() {
		if inFile != nil {
			_ = inFile.Close()
		}
	}()

	fileUID, fileGID, fileMode := extractOwnerAndMode(openInfo)
	dev, ino, nlink := extractDevInoNlink(openInfo)
	preMtime := openInfo.ModTime().Unix()
	preMtimeNs := int64(openInfo.ModTime().Nanosecond())
	preSize := openInfo.Size()

	archive := FileArchive{
		DirPath:  job.DirPath,
		FileName: job.FileName,
		BackupID: job.BackupID,
		Deleted:  false,
		Mtime:    preMtime,
		MtimeNs:  preMtimeNs,
		Size:     preSize,
		UID:      fileUID,
		GID:      fileGID,
		Mode:     fileMode,
		Dev:      dev,
		Inode:    ino,
		Chunks:   []ChunkArchive{},
	}

	var hlKey hardlinkSnapshotKey
	var hlEntry *hardlinkSnapshotEntry
	if nlink > 1 && ino != 0 && p.hardlinkCache != nil {
		hlKey = hardlinkSnapshotKey{
			backupID: job.BackupID,
			dev:      dev,
			ino:      ino,
			mtime:    preMtime,
			mtimeNs:  preMtimeNs,
			size:     preSize,
		}
		var loaded bool
		hlEntry, loaded = p.hardlinkCache.lookupOrClaim(hlKey)
		if loaded {
			// Release FD while waiting on the primary hardlink reader.
			_ = inFile.Close()
			inFile = nil
			select {
			case <-hlEntry.done:
				if hlEntry.ok {
					chunksCopy := make([]ChunkArchive, len(hlEntry.chunks))
					copy(chunksCopy, hlEntry.chunks)
					archive.PlainHash = hlEntry.plainHash
					archive.Chunks = chunksCopy
					return archive, 0, false, nil
				}
			case <-time.After(5 * time.Minute):
				return FileArchive{}, 0, false, fmt.Errorf("timeout waiting for hardlink peer (%d:%d)", dev, ino)
			}
			// Primary reader observed a mid-read mutation or error; reopen and read normally.
			inFile, openInfo, err = openRegularNoFollow(fullPath)
			if err != nil {
				return FileArchive{}, 0, false, err
			}
			fileUID, fileGID, fileMode = extractOwnerAndMode(openInfo)
			dev, ino, _ = extractDevInoNlink(openInfo)
			preMtime = openInfo.ModTime().Unix()
			preMtimeNs = int64(openInfo.ModTime().Nanosecond())
			preSize = openInfo.Size()
			archive.Mtime = preMtime
			archive.MtimeNs = preMtimeNs
			archive.Size = preSize
			archive.UID = fileUID
			archive.GID = fileGID
			archive.Mode = fileMode
			archive.Dev = dev
			archive.Inode = ino
			hlEntry = nil
		} else {
			defer func() {
				if hlEntry != nil {
					p.hardlinkCache.fail(hlKey, hlEntry)
				}
			}()
		}
	}

	fullPlainHasher := blake3.New(32, nil)

	threshold := p.LargeFileThreshold
	if threshold <= 0 {
		threshold = int64(defaultLargeFileChunks) * int64(p.BlockSize)
	}

	// Process in BlockSize (default 4 MiB) blocks:
	// - Large files fan out chunk compression/hashing/encryption across all
	//   shared chunk workers so a single giant file saturates multiple cores.
	// - Small/medium files run inline with zero extra channel overhead.
	tracker := NewFileUploadTracker(p.Stats)
	defer tracker.FinishReading()

	var totalRead int64
	if p.chunkJobChan != nil && preSize > threshold {
		totalRead, err = p.processLargeFileChunks(inFile, fullPath, attempt, preSize, fullPlainHasher, &archive, tracker)
		if err != nil {
			return FileArchive{}, 0, false, err
		}
	} else {
		chunkBuf := p.rawChunkPool.Get().([]byte)
		defer p.rawChunkPool.Put(chunkBuf)
		sequence := 0

		for {
			n, readErr := io.ReadFull(inFile, chunkBuf)
			if n > 0 {
				totalRead += int64(n)
				if totalRead > preSize {
					// File grew while reading; stop early rather than chasing an appending writer.
					return FileArchive{}, totalRead, true, nil
				}
				rawChunk := chunkBuf[:n]
				fullPlainHasher.Write(rawChunk)

				ca, procErr := p.processChunk(sequence, rawChunk, tracker)
				if procErr != nil {
					return FileArchive{}, 0, false, procErr
				}
				archive.Chunks = append(archive.Chunks, ca)
				if p.testAfterChunkReadHook != nil {
					p.testAfterChunkReadHook(fullPath, attempt, sequence)
				}
				sequence++
			}
			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				break
			}
			if readErr != nil {
				return FileArchive{}, 0, false, fmt.Errorf("file read error: %w", readErr)
			}
		}
	}

	postInfo, err := inFile.Stat()
	if err != nil {
		return FileArchive{}, 0, false, fmt.Errorf("post-read fstat error: %w", err)
	}
	postMtime := postInfo.ModTime().Unix()
	postMtimeNs := int64(postInfo.ModTime().Nanosecond())
	if totalRead != preSize || postInfo.Size() != totalRead || postMtime != preMtime || postMtimeNs != preMtimeNs {
		return FileArchive{}, totalRead, true, nil
	}

	archive.Size = totalRead
	archive.PlainHash = hex.EncodeToString(fullPlainHasher.Sum(nil))
	if hlEntry != nil {
		p.hardlinkCache.complete(hlKey, hlEntry, archive.PlainHash, archive.Chunks)
		hlEntry = nil
	}
	return archive, totalRead, false, nil
}

func (p *CryptoPool) processLargeFileChunks(inFile *os.File, fullPath string, attempt int, fileSize int64, fullPlainHasher *blake3.Hasher, archive *FileArchive, tracker *FileUploadTracker) (int64, error) {
	blockSize := int64(p.BlockSize)
	if blockSize <= 0 {
		blockSize = defaultBlockSize
	}
	estChunks := int((fileSize + blockSize - 1) / blockSize)
	if estChunks < 0 {
		estChunks = 0
	}
	state := &largeFileState{
		chunks: make([]ChunkArchive, estChunks),
	}
	// Cap in-flight raw read buffers per large file to bound RAM on multi-TB files.
	inFlightSem := make(chan struct{}, p.NumWorkers*2)
	var fileWG sync.WaitGroup
	sequence := 0
	var totalRead int64
	var readErr error

	for {
		if state.aborted.Load() {
			break
		}
		inFlightSem <- struct{}{}
		buf := p.rawChunkPool.Get().([]byte)
		n, err := io.ReadFull(inFile, buf)
		if n > 0 {
			totalRead += int64(n)
			if totalRead > fileSize {
				// File grew past pre-read fstat size; release buffer and abort early.
				p.rawChunkPool.Put(buf)
				<-inFlightSem
				break
			}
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
			if p.testAfterChunkReadHook != nil {
				p.testAfterChunkReadHook(fullPath, attempt, curSeq)
			}
			sequence++
		} else {
			p.rawChunkPool.Put(buf)
			<-inFlightSem
		}

		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			readErr = fmt.Errorf("file read error: %w", err)
			state.recordError(readErr)
			break
		}
	}

	fileWG.Wait()
	if readErr != nil {
		return totalRead, readErr
	}
	if state.firstErr != nil {
		return totalRead, state.firstErr
	}
	archive.Chunks = state.chunks[:sequence]
	return totalRead, nil
}
