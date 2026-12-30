package client

import (
	"bytes"
	"container/list"
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/singleflight"
	"lukechampine.com/blake3"
	"p2p-backup/internal/crypto"
)

const (
	defaultMountCacheMB   = 128
	mountChunkFetchTimout = 2 * time.Minute
	mountZstdPoolSize     = 8
)

// mountChunkSpan describes the plaintext byte range [start, end) of one ordered
// chunk within a backed-up file version.
type mountChunkSpan struct {
	start      int64 // inclusive plaintext byte offset
	end        int64 // exclusive plaintext byte offset
	hash       string
	compressed bool
}

// buildMountChunkSpans computes exact cumulative plaintext byte spans for a file
// version's ordered chunks. When plain_size is recorded (> 0, all new backups),
// it uses exact per-chunk plaintext lengths so random-access seeks remain accurate
// even if crypto.block_size_bytes changed across backups. When plain_size == 0
// (e.g. synthetic test rows), it falls back to fallbackBlockSize (default 4 MiB).
func buildMountChunkSpans(chunks []FileChunkRef, fileSize int64, fallbackBlockSize int64) []mountChunkSpan {
	if len(chunks) == 0 {
		return nil
	}
	if fallbackBlockSize <= 0 {
		fallbackBlockSize = defaultBlockSize
	}

	spans := make([]mountChunkSpan, 0, len(chunks))
	var cursor int64
	for i, c := range chunks {
		var chunkLen int64
		if c.PlainSize > 0 {
			chunkLen = int64(c.PlainSize)
		} else {
			rem := fileSize - cursor
			if rem < 0 {
				rem = 0
			}
			if i == len(chunks)-1 || rem < fallbackBlockSize {
				chunkLen = rem
			} else {
				chunkLen = fallbackBlockSize
			}
		}
		spans = append(spans, mountChunkSpan{
			start:      cursor,
			end:        cursor + chunkLen,
			hash:       c.Hash,
			compressed: c.Compressed,
		})
		cursor += chunkLen
	}
	return spans
}

// readFromChunkSpans serves a random-access read of [off, off+reqLen) from a file's
// ordered chunk spans using cache. For reads contained within a single chunk (the
// common case for 128 KiB kernel FUSE reads against 4 MiB chunks), it returns a
// zero-copy subslice of the cache's immutable plaintext buffer.
func readFromChunkSpans(ctx context.Context, spans []mountChunkSpan, fileSize int64, cache *mountChunkCache, off int64, reqLen int) ([]byte, error) {
	if off < 0 {
		return nil, fmt.Errorf("negative read offset %d", off)
	}
	if off >= fileSize || reqLen <= 0 {
		return nil, nil
	}

	reqEnd := off + int64(reqLen)
	if reqEnd > fileSize {
		reqEnd = fileSize
	}
	want := int(reqEnd - off)
	if want <= 0 {
		return nil, nil
	}

	if len(spans) == 0 || off >= spans[len(spans)-1].end {
		return nil, fmt.Errorf("missing chunk spans for offset %d (file size %d)", off, fileSize)
	}

	firstIdx := sort.Search(len(spans), func(i int) bool {
		return spans[i].end > off
	})
	if firstIdx >= len(spans) {
		return nil, fmt.Errorf("offset %d exceeds chunk span coverage", off)
	}

	// Zero-copy fast path when the read falls strictly within one chunk.
	first := spans[firstIdx]
	if reqEnd <= first.end {
		data, err := cache.GetChunk(ctx, first.hash, first.compressed)
		if err != nil {
			return nil, err
		}
		localStart := off - first.start
		localEnd := reqEnd - first.start
		if localStart < 0 || localEnd > int64(len(data)) {
			return nil, fmt.Errorf("chunk %s plaintext length %d shorter than requested range [%d:%d)", first.hash, len(data), localStart, localEnd)
		}
		return data[localStart:localEnd], nil
	}

	// Multi-chunk boundary path: assemble across adjacent chunks.
	out := make([]byte, want)
	written := 0
	curOff := off
	for i := firstIdx; i < len(spans) && written < want; i++ {
		sp := spans[i]
		if curOff < sp.start || curOff >= sp.end {
			return nil, fmt.Errorf("non-contiguous chunk spans at offset %d", curOff)
		}
		data, err := cache.GetChunk(ctx, sp.hash, sp.compressed)
		if err != nil {
			return nil, err
		}
		localStart := curOff - sp.start
		chunkAvail := sp.end - curOff
		need := int64(want - written)
		take := min(chunkAvail, need)
		localEnd := localStart + take
		if localStart < 0 || localEnd > int64(len(data)) {
			return nil, fmt.Errorf("chunk %s plaintext length %d shorter than requested range [%d:%d)", sp.hash, len(data), localStart, localEnd)
		}
		copy(out[written:written+int(take)], data[localStart:localEnd])
		written += int(take)
		curOff += take
	}

	if written < want {
		return nil, fmt.Errorf("short chunk span coverage: read %d of %d bytes at offset %d", written, want, off)
	}
	return out, nil
}

type mountCacheEntry struct {
	hash string
	data []byte // strictly immutable once published
}

// MountCacheStats reports runtime statistics for mountChunkCache.
type MountCacheStats struct {
	Hits         uint64
	Misses       uint64
	Downloads    uint64
	CachedBytes  int64
	CachedChunks int
}

// mountChunkCache is a bounded in-memory LRU cache of decompressed plaintext chunks
// keyed by hash_encrypted, paired with singleflight so concurrent kernel readahead
// requests for the same chunk perform only one RPC download, decrypt, and decompress.
type mountChunkCache struct {
	baseCtx       context.Context
	rpcClient     RPCClient
	key           []byte
	encryptor     *crypto.ChunkEncryptor
	maxBytes      int64
	maxChunkBytes uint64

	group singleflight.Group

	mu       sync.Mutex
	lru      *list.List
	items    map[string]*list.Element
	curBytes int64

	zstdPool chan *zstd.Decoder

	hits      atomic.Uint64
	misses    atomic.Uint64
	downloads atomic.Uint64
}

func newMountChunkCache(baseCtx context.Context, rpcClient RPCClient, key []byte, maxBytes int64, maxChunkBytes uint64) *mountChunkCache {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if maxBytes < 0 {
		maxBytes = 0
	}
	if maxChunkBytes == 0 {
		maxChunkBytes = DefaultMaxDecompressedChunkBytes
	}
	var enc *crypto.ChunkEncryptor
	if len(key) == crypto.KeySize {
		if e, err := crypto.NewChunkEncryptor(key); err == nil {
			enc = e
		}
	}
	return &mountChunkCache{
		baseCtx:       baseCtx,
		rpcClient:     rpcClient,
		key:           key,
		encryptor:     enc,
		maxBytes:      maxBytes,
		maxChunkBytes: maxChunkBytes,
		lru:           list.New(),
		items:         make(map[string]*list.Element),
		zstdPool:      make(chan *zstd.Decoder, mountZstdPoolSize),
	}
}

func (c *mountChunkCache) acquireZstdDecoder() (*zstd.Decoder, error) {
	select {
	case dec := <-c.zstdPool:
		return dec, nil
	default:
		return zstd.NewReader(nil,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxMemory(c.maxChunkBytes),
			zstd.WithDecoderMaxWindow(c.maxChunkBytes),
		)
	}
}

func (c *mountChunkCache) releaseZstdDecoder(dec *zstd.Decoder) {
	if dec == nil {
		return
	}
	select {
	case c.zstdPool <- dec:
	default:
		dec.Close()
	}
}

// Close releases all pooled Zstandard decoders.
func (c *mountChunkCache) Close() {
	for {
		select {
		case dec := <-c.zstdPool:
			if dec != nil {
				dec.Close()
			}
		default:
			return
		}
	}
}

// Stats returns a point-in-time snapshot of cache performance counters.
func (c *mountChunkCache) Stats() MountCacheStats {
	c.mu.Lock()
	cachedBytes := c.curBytes
	cachedChunks := len(c.items)
	c.mu.Unlock()
	return MountCacheStats{
		Hits:         c.hits.Load(),
		Misses:       c.misses.Load(),
		Downloads:    c.downloads.Load(),
		CachedBytes:  cachedBytes,
		CachedChunks: cachedChunks,
	}
}

func (c *mountChunkCache) lookupLocked(hash string) ([]byte, bool) {
	elem, ok := c.items[hash]
	if !ok {
		return nil, false
	}
	c.lru.MoveToFront(elem)
	return elem.Value.(*mountCacheEntry).data, true
}

func (c *mountChunkCache) store(hash string, plain []byte) {
	chunkBytes := int64(len(plain))
	if c.maxBytes <= 0 || chunkBytes > c.maxBytes {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[hash]; ok {
		c.lru.MoveToFront(elem)
		return
	}

	for c.curBytes+chunkBytes > c.maxBytes && c.lru.Len() > 0 {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		ev := oldest.Value.(*mountCacheEntry)
		c.lru.Remove(oldest)
		delete(c.items, ev.hash)
		c.curBytes -= int64(len(ev.data))
	}

	elem := c.lru.PushFront(&mountCacheEntry{
		hash: hash,
		data: plain,
	})
	c.items[hash] = elem
	c.curBytes += chunkBytes
}

// GetChunk returns the immutable decompressed plaintext bytes for hash_encrypted.
// Concurrent requests for the same uncached chunk coalesce via singleflight so
// only one DownloadItems RPC, ciphertext BLAKE3 verification, XChaCha20-Poly1305
// decryption, and Zstandard decompression is executed.
func (c *mountChunkCache) GetChunk(ctx context.Context, hash string, compressed bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	c.mu.Lock()
	if data, ok := c.lookupLocked(hash); ok {
		c.mu.Unlock()
		c.hits.Add(1)
		return data, nil
	}
	c.mu.Unlock()

	v, err, shared := c.group.Do(hash, func() (any, error) {
		// Re-check LRU inside singleflight in case another goroutine populated it just before Do ran.
		c.mu.Lock()
		if data, ok := c.lookupLocked(hash); ok {
			c.mu.Unlock()
			c.hits.Add(1)
			return data, nil
		}
		c.mu.Unlock()

		c.misses.Add(1)
		plain, fetchErr := c.fetchAndDecodeChunk(hash, compressed)
		if fetchErr != nil {
			return nil, fetchErr
		}
		c.store(hash, plain)
		return plain, nil
	})
	if err != nil {
		return nil, err
	}
	if shared {
		c.hits.Add(1)
	}
	return v.([]byte), nil
}

func (c *mountChunkCache) fetchAndDecodeChunk(hash string, compressed bool) ([]byte, error) {
	if c.rpcClient == nil {
		return nil, fmt.Errorf("RPC client is nil")
	}

	expectedHashBytes, err := hex.DecodeString(hash)
	if err != nil || len(expectedHashBytes) != 32 {
		return nil, fmt.Errorf("invalid chunk hash %q", hash)
	}

	// Derive from mount lifecycle baseCtx (not individual FUSE request ctx) so
	// canceling one caller never aborts sibling waiters sharing this singleflight.
	fetchCtx, cancel := context.WithTimeout(c.baseCtx, mountChunkFetchTimout)
	defer cancel()

	c.downloads.Add(1)
	items, missing, err := c.rpcClient.DownloadItems(fetchCtx, []string{hash})
	if err != nil {
		return nil, fmt.Errorf("download chunk %s: %w", hash, err)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("chunk %s missing on server", hash)
	}
	var ciphertext []byte
	for _, it := range items {
		if it.Meta.Hash == hash {
			ciphertext = it.Data
			break
		}
	}
	if len(ciphertext) == 0 && len(items) == 1 && items[0].Meta.Hash == "" {
		ciphertext = items[0].Data
	}
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("chunk %s missing from server response", hash)
	}

	actualHash := blake3.Sum256(ciphertext)
	if !bytes.Equal(actualHash[:], expectedHashBytes) {
		return nil, fmt.Errorf("ciphertext BLAKE3 mismatch for chunk %s", hash)
	}

	var decrypted []byte
	if c.encryptor != nil {
		decrypted, err = c.encryptor.DecryptTo(ciphertext, nil)
	} else {
		decrypted, err = crypto.Decrypt(c.key, ciphertext)
	}
	if err != nil {
		return nil, fmt.Errorf("decrypt chunk %s: %w", hash, err)
	}

	if !compressed {
		return decrypted, nil
	}

	dec, err := c.acquireZstdDecoder()
	if err != nil {
		return nil, fmt.Errorf("init zstd decoder: %w", err)
	}
	plain, err := dec.DecodeAll(decrypted, nil)
	c.releaseZstdDecoder(dec)
	if err != nil {
		return nil, fmt.Errorf("decompress chunk %s: %w", hash, err)
	}
	if uint64(len(plain)) > c.maxChunkBytes {
		return nil, fmt.Errorf("decompressed chunk %s size %d exceeds cap %d", hash, len(plain), c.maxChunkBytes)
	}
	return plain, nil
}
