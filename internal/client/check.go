package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lukechampine.com/blake3"
	"p2p-backup/internal/crypto"
)

// CheckIssueKind classifies an integrity failure detected by RunRemoteCheck.
type CheckIssueKind string

const (
	CheckIssueSQLite       CheckIssueKind = "sqlite"
	CheckIssueManifest     CheckIssueKind = "manifest"
	CheckIssueMissingBlob  CheckIssueKind = "missing_blob"
	CheckIssueCorruptChunk CheckIssueKind = "corrupt_chunk"
	CheckIssueFileAssembly CheckIssueKind = "file_assembly"
)

// CheckIssue describes a single integrity discrepancy discovered during client check.
type CheckIssue struct {
	Kind   CheckIssueKind
	Target string
	Detail string
}

// CheckOptions configures RunRemoteCheck.
type CheckOptions struct {
	DB            *sql.DB
	RPCClient     RPCClient
	DataKey       []byte
	BackupID      int64   // > 0 checks live snapshot as of BackupID; 0 checks all retained versions (unless LatestOnly)
	LatestOnly    bool    // When true and BackupID == 0, check only the newest backup snapshot
	ReadData      bool    // Download, decrypt, decompress, and verify 100% of referenced chunks
	SamplePercent float64 // When > 0 (and !ReadData), verify a random percentage (0 < pct <= 100) of unique chunks
	Workers       int     // Concurrent download/verify workers (<= 0 defaults to min(max(NumCPU, 2), 4))
	MaxChunkBytes uint64  // Per-chunk decompression cap (0 defaults to DefaultMaxDecompressedChunkBytes)
}

// CheckReport summarizes the outcome of RunRemoteCheck.
type CheckReport struct {
	ScopeLabel             string
	SQLiteIntegrityOK      bool
	BackupsCount           int
	VersionsChecked        int
	UniqueChunksReferenced int
	ServerBlobsOwned       int
	OrphanServerBlobs      int
	RecoveryBundles        int
	MissingServerBlobs     int
	ChunksSampled          int
	ChunksVerified         int
	ChunkBytesVerified     int64
	CorruptChunks          int
	ManifestErrors         int
	Runtime                time.Duration
	Issues                 []CheckIssue
}

// OK reports whether every integrity check passed with zero issues.
func (r *CheckReport) OK() bool {
	return r != nil &&
		r.SQLiteIntegrityOK &&
		r.MissingServerBlobs == 0 &&
		r.CorruptChunks == 0 &&
		r.ManifestErrors == 0 &&
		len(r.Issues) == 0
}

// ParseSamplePercent parses a percentage string such as "5%", "5", or "12.5%".
func ParseSamplePercent(raw string) (float64, error) {
	s := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw), "%"))
	if s == "" {
		return 0, fmt.Errorf("empty sample percentage")
	}
	pct, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(pct) || math.IsInf(pct, 0) || pct <= 0 || pct > 100 {
		return 0, fmt.Errorf("sample percentage %q must be between 0 and 100 (e.g. 5%% or 10)", raw)
	}
	return pct, nil
}

type checkVersionRecord struct {
	versionID     int64
	backupID      int64
	fullPath      string
	size          int64
	plainHash     string
	symlinkTarget string
	chunks        []FileChunkRef
}

type verifiedChunkResult struct {
	plainLen  int64
	plainHash [32]byte
}

func cryptoRandIdx(n int) int {
	if n <= 1 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return int(uint64(time.Now().UnixNano()) % uint64(n))
	}
	return int(binary.LittleEndian.Uint64(b[:]) % uint64(n))
}

func sampleChunkRefs(all []FileChunkRef, pct float64) []FileChunkRef {
	if len(all) == 0 || pct <= 0 {
		return nil
	}
	if pct >= 100 {
		out := make([]FileChunkRef, len(all))
		copy(out, all)
		return out
	}
	k := int(math.Ceil(float64(len(all)) * pct / 100.0))
	if k < 1 {
		k = 1
	}
	if k >= len(all) {
		out := make([]FileChunkRef, len(all))
		copy(out, all)
		return out
	}
	pool := make([]FileChunkRef, len(all))
	copy(pool, all)
	// Partial Fisher-Yates shuffle using crypto/rand for unbiased random sampling.
	for i := 0; i < k; i++ {
		j := i + cryptoRandIdx(len(pool)-i)
		pool[i], pool[j] = pool[j], pool[i]
	}
	return pool[:k]
}

// RunRemoteCheck audits local backup.db consistency, verifies against the server
// that all referenced encrypted chunks are present and actively owned by this
// client (plus checks special recovery bundle availability), and optionally
// downloads, decrypts, decompresses, and cryptographically verifies a random
// sample (--sample N%) or 100% (--read-data) of chunks in memory without writing to disk.
func RunRemoteCheck(ctx context.Context, opts CheckOptions) (*CheckReport, error) {
	if opts.DB == nil {
		return nil, fmt.Errorf("database is required")
	}
	if opts.RPCClient == nil {
		return nil, fmt.Errorf("RPC client is required")
	}
	if !opts.ReadData && opts.SamplePercent < 0 {
		return nil, fmt.Errorf("sample percentage cannot be negative")
	}
	if !opts.ReadData && opts.SamplePercent > 100 {
		return nil, fmt.Errorf("sample percentage cannot exceed 100")
	}

	start := time.Now()
	rep := &CheckReport{
		SQLiteIntegrityOK: true,
	}

	// 1. Local SQLite structural & foreign-key integrity check.
	var integrityMsg string
	if err := opts.DB.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&integrityMsg); err != nil {
		return nil, fmt.Errorf("sqlite integrity_check failed: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(integrityMsg), "ok") {
		rep.SQLiteIntegrityOK = false
		rep.Issues = append(rep.Issues, CheckIssue{
			Kind:   CheckIssueSQLite,
			Target: "backup.db",
			Detail: fmt.Sprintf("PRAGMA integrity_check: %s", integrityMsg),
		})
	}

	fkRows, err := opts.DB.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err == nil {
		for fkRows.Next() {
			var tbl, parent string
			var rowID, fkID sql.NullInt64
			_ = fkRows.Scan(&tbl, &rowID, &parent, &fkID)
			rep.SQLiteIntegrityOK = false
			rep.Issues = append(rep.Issues, CheckIssue{
				Kind:   CheckIssueSQLite,
				Target: tbl,
				Detail: fmt.Sprintf("foreign key violation referencing %s (rowid=%d)", parent, rowID.Int64),
			})
		}
		fkRows.Close()
	}

	if err := opts.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM backups").Scan(&rep.BackupsCount); err != nil {
		return nil, fmt.Errorf("count backups: %w", err)
	}

	// Resolve target scope (all retained versions vs a specific point-in-time snapshot).
	targetBackupID := opts.BackupID
	if targetBackupID == 0 && opts.LatestOnly {
		if err := opts.DB.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM backups").Scan(&targetBackupID); err != nil {
			return nil, fmt.Errorf("query latest backup: %w", err)
		}
		if targetBackupID == 0 {
			rep.ScopeLabel = "latest backup (empty database)"
			rep.Runtime = time.Since(start)
			return rep, nil
		}
	}
	if targetBackupID > 0 {
		var exists int
		if err := opts.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM backups WHERE id = ?", targetBackupID).Scan(&exists); err != nil {
			return nil, fmt.Errorf("query backup #%d: %w", targetBackupID, err)
		}
		if exists == 0 {
			return nil, fmt.Errorf("backup #%d not found in local database", targetBackupID)
		}
		rep.ScopeLabel = fmt.Sprintf("backup #%d", targetBackupID)
	} else {
		rep.ScopeLabel = "all retained backups"
	}

	// 2. Load in-scope live file_versions and their ordered file_blobs.
	var verRows *sql.Rows
	if targetBackupID > 0 {
		verRows, err = opts.DB.QueryContext(ctx, `
			SELECT v.id, v.backup_id, d.full_path, f.filename, v.size, v.hash_plain, v.symlink_target
			FROM files f
			JOIN directories d ON d.id = f.dir_id
			JOIN file_versions v ON v.id = (
				SELECT v2.id FROM file_versions v2
				WHERE v2.file_id = f.id AND v2.backup_id <= ?
				ORDER BY v2.id DESC
				LIMIT 1
			)
			WHERE v.deleted = 0
			ORDER BY v.id ASC
		`, targetBackupID)
	} else {
		verRows, err = opts.DB.QueryContext(ctx, `
			SELECT v.id, v.backup_id, d.full_path, f.filename, v.size, v.hash_plain, v.symlink_target
			FROM file_versions v
			JOIN files f ON f.id = v.file_id
			JOIN directories d ON d.id = f.dir_id
			WHERE v.deleted = 0
			ORDER BY v.id ASC
		`)
	}
	if err != nil {
		return nil, fmt.Errorf("query file_versions: %w", err)
	}

	versions := make([]checkVersionRecord, 0, 256)
	verIdxByID := make(map[int64]int)
	for verRows.Next() {
		var vr checkVersionRecord
		var dPath, fName string
		if err := verRows.Scan(&vr.versionID, &vr.backupID, &dPath, &fName, &vr.size, &vr.plainHash, &vr.symlinkTarget); err != nil {
			verRows.Close()
			return nil, fmt.Errorf("scan file_version: %w", err)
		}
		if dPath == "/" {
			vr.fullPath = "/" + fName
		} else {
			vr.fullPath = dPath + "/" + fName
		}
		verIdxByID[vr.versionID] = len(versions)
		versions = append(versions, vr)
	}
	verRows.Close()
	rep.VersionsChecked = len(versions)

	blobRows, err := opts.DB.QueryContext(ctx, `
		SELECT version_id, hash_encrypted, compressed
		FROM file_blobs
		ORDER BY version_id ASC, sequence ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query file_blobs: %w", err)
	}
	uniqueRefsMap := make(map[FileChunkRef]struct{})
	uniqueHashesMap := make(map[string]struct{})
	for blobRows.Next() {
		var verID int64
		var h string
		var compInt int
		if err := blobRows.Scan(&verID, &h, &compInt); err != nil {
			blobRows.Close()
			return nil, fmt.Errorf("scan file_blob: %w", err)
		}
		idx, inScope := verIdxByID[verID]
		if !inScope {
			continue
		}
		ref := FileChunkRef{Hash: h, Compressed: compInt != 0}
		versions[idx].chunks = append(versions[idx].chunks, ref)
		uniqueRefsMap[ref] = struct{}{}
		uniqueHashesMap[h] = struct{}{}
	}
	blobRows.Close()
	rep.UniqueChunksReferenced = len(uniqueHashesMap)

	// Validate manifest structural invariants (symlinks, 0-byte files, non-empty files with 0 chunks).
	emptyHashHex := hex.EncodeToString(blake3.New(32, nil).Sum(nil))
	for _, vr := range versions {
		switch {
		case vr.symlinkTarget != "":
			if int64(len(vr.symlinkTarget)) != vr.size {
				rep.ManifestErrors++
				rep.Issues = append(rep.Issues, CheckIssue{
					Kind:   CheckIssueManifest,
					Target: vr.fullPath,
					Detail: fmt.Sprintf("backup #%d symlink target length %d != recorded size %d", vr.backupID, len(vr.symlinkTarget), vr.size),
				})
			} else if vr.plainHash != "" && hex.EncodeToString(crypto.Hash([]byte(vr.symlinkTarget))) != vr.plainHash {
				rep.ManifestErrors++
				rep.Issues = append(rep.Issues, CheckIssue{
					Kind:   CheckIssueManifest,
					Target: vr.fullPath,
					Detail: fmt.Sprintf("backup #%d symlink target BLAKE3 mismatch", vr.backupID),
				})
			}
		case vr.size == 0:
			if len(vr.chunks) != 0 {
				rep.ManifestErrors++
				rep.Issues = append(rep.Issues, CheckIssue{
					Kind:   CheckIssueManifest,
					Target: vr.fullPath,
					Detail: fmt.Sprintf("backup #%d 0-byte file unexpectedly references %d chunk(s)", vr.backupID, len(vr.chunks)),
				})
			} else if vr.plainHash != "" && vr.plainHash != emptyHashHex {
				rep.ManifestErrors++
				rep.Issues = append(rep.Issues, CheckIssue{
					Kind:   CheckIssueManifest,
					Target: vr.fullPath,
					Detail: fmt.Sprintf("backup #%d 0-byte file has non-empty BLAKE3 hash %s", vr.backupID, vr.plainHash),
				})
			}
		case vr.size > 0 && len(vr.chunks) == 0:
			rep.ManifestErrors++
			rep.Issues = append(rep.Issues, CheckIssue{
				Kind:   CheckIssueManifest,
				Target: vr.fullPath,
				Detail: fmt.Sprintf("backup #%d %d-byte file has 0 chunks in file_blobs", vr.backupID, vr.size),
			})
		}
	}

	// 3. Query remote server blob inventory owned by this client + special recovery bundles.
	serverHashes, err := opts.RPCClient.ListAllItems(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch server blob inventory: %w", err)
	}
	rep.ServerBlobsOwned = len(serverHashes)
	serverSet := make(map[string]struct{}, len(serverHashes))
	for _, h := range serverHashes {
		serverSet[h] = struct{}{}
	}

	if specialItems, sErr := opts.RPCClient.ListSpecialItems(ctx); sErr == nil {
		rep.RecoveryBundles = len(specialItems)
	}

	missingSet := make(map[string]struct{})
	for h := range uniqueHashesMap {
		if _, ok := serverSet[h]; !ok {
			missingSet[h] = struct{}{}
		}
	}
	if len(missingSet) > 0 {
		missingList := make([]string, 0, len(missingSet))
		for h := range missingSet {
			missingList = append(missingList, h)
		}
		sort.Strings(missingList)
		rep.MissingServerBlobs = len(missingList)
		for _, h := range missingList {
			rep.Issues = append(rep.Issues, CheckIssue{
				Kind:   CheckIssueMissingBlob,
				Target: h,
				Detail: "referenced by backup.db but missing from server inventory for this client",
			})
		}
	}

	// Only compute orphan server blobs when auditing all retained backups (otherwise
	// blobs belonging to other snapshots would appear unreferenced).
	if targetBackupID == 0 {
		for h := range serverSet {
			if _, referenced := uniqueHashesMap[h]; !referenced {
				rep.OrphanServerBlobs++
			}
		}
	}

	// 4. Optional cryptographic data read & verification (--sample N% or --read-data).
	effectivePct := opts.SamplePercent
	if opts.ReadData {
		effectivePct = 100
	}
	if effectivePct <= 0 || len(uniqueRefsMap) == 0 {
		rep.Runtime = time.Since(start)
		return rep, nil
	}

	// Collect all non-missing unique chunk refs in deterministic order before sampling.
	presentRefs := make([]FileChunkRef, 0, len(uniqueRefsMap))
	for ref := range uniqueRefsMap {
		if _, missing := missingSet[ref.Hash]; !missing {
			presentRefs = append(presentRefs, ref)
		}
	}
	sort.Slice(presentRefs, func(i, j int) bool {
		if presentRefs[i].Hash != presentRefs[j].Hash {
			return presentRefs[i].Hash < presentRefs[j].Hash
		}
		return !presentRefs[i].Compressed && presentRefs[j].Compressed
	})

	toVerify := sampleChunkRefs(presentRefs, effectivePct)
	rep.ChunksSampled = len(toVerify)
	if len(toVerify) == 0 {
		rep.Runtime = time.Since(start)
		return rep, nil
	}

	var enc *crypto.ChunkEncryptor
	if len(opts.DataKey) == crypto.KeySize {
		enc, _ = crypto.NewChunkEncryptor(opts.DataKey)
	}
	maxChunkBytes := opts.MaxChunkBytes
	if maxChunkBytes == 0 {
		maxChunkBytes = DefaultMaxDecompressedChunkBytes
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 2 {
			workers = 2
		}
		if workers > defaultRestoreWorkers {
			workers = defaultRestoreWorkers
		}
	}

	const batchSize = 10
	var batches [][]FileChunkRef
	for startIdx := 0; startIdx < len(toVerify); startIdx += batchSize {
		endIdx := min(startIdx+batchSize, len(toVerify))
		batches = append(batches, toVerify[startIdx:endIdx])
	}
	if workers > len(batches) {
		workers = len(batches)
	}

	streamer, hasStreamer := opts.RPCClient.(StreamingDownloader)

	var (
		resMu          sync.Mutex
		verifiedChunks = make(map[FileChunkRef]verifiedChunkResult, len(toVerify))
		chunkIssues    []CheckIssue
		verifiedCount  atomic.Int64
		verifiedBytes  atomic.Int64
		corruptCount   atomic.Int64
	)

	recordChunkFailure := func(hash string, detail string) {
		corruptCount.Add(1)
		resMu.Lock()
		chunkIssues = append(chunkIssues, CheckIssue{
			Kind:   CheckIssueCorruptChunk,
			Target: hash,
			Detail: detail,
		})
		resMu.Unlock()
	}

	verifyOnePayload := func(ref FileChunkRef, ciphertext []byte, scratch *restoreScratch) {
		actualEncHash := hex.EncodeToString(crypto.Hash(ciphertext))
		if actualEncHash != ref.Hash {
			recordChunkFailure(ref.Hash, fmt.Sprintf("ciphertext BLAKE3 mismatch: got %s", actualEncHash))
			return
		}

		var (
			decrypted []byte
			decErr    error
		)
		if enc != nil {
			decrypted, decErr = enc.DecryptTo(ciphertext, scratch.decryptBuf)
		} else {
			decrypted, decErr = crypto.Decrypt(opts.DataKey, ciphertext)
		}
		if decErr != nil {
			recordChunkFailure(ref.Hash, fmt.Sprintf("XChaCha20-Poly1305 authentication/decryption failed: %v", decErr))
			return
		}
		if cap(decrypted) > cap(scratch.decryptBuf) {
			scratch.decryptBuf = decrypted[:0]
		}

		// Verify convergent 24-byte keyed BLAKE3 nonce matches decrypted payload.
		if enc != nil && len(ciphertext) >= crypto.NonceSizeX {
			expectedKeyed := enc.KeyedChunkHash(decrypted)
			if !bytes.Equal(ciphertext[:crypto.NonceSizeX], expectedKeyed[:crypto.NonceSizeX]) {
				recordChunkFailure(ref.Hash, "convergent keyed BLAKE3 nonce mismatch after AEAD decrypt")
				return
			}
		}

		rawPlain := decrypted
		if ref.Compressed {
			zdec, zErr := scratch.ensureZstdDecoder(maxChunkBytes)
			if zErr != nil {
				recordChunkFailure(ref.Hash, fmt.Sprintf("init zstd decoder: %v", zErr))
				return
			}
			decompressed, zErr := zdec.DecodeAll(decrypted, scratch.decompressBuf[:0])
			if zErr != nil {
				recordChunkFailure(ref.Hash, fmt.Sprintf("zstd decompression failed: %v", zErr))
				return
			}
			scratch.decompressBuf = decompressed[:0]
			rawPlain = decompressed
		}

		var plainSum [32]byte
		copy(plainSum[:], crypto.Hash(rawPlain))

		verifiedCount.Add(1)
		verifiedBytes.Add(int64(len(ciphertext)))
		resMu.Lock()
		verifiedChunks[ref] = verifiedChunkResult{
			plainLen:  int64(len(rawPlain)),
			plainHash: plainSum,
		}
		resMu.Unlock()
	}

	batchCh := make(chan []FileChunkRef, len(batches))
	for _, b := range batches {
		batchCh <- b
	}
	close(batchCh)

	var (
		wg       sync.WaitGroup
		rpcErrMu sync.Mutex
		rpcErr   error
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			scratch := &restoreScratch{}
			defer scratch.close()

			for batch := range batchCh {
				if ctx.Err() != nil {
					return
				}

				// Map hash -> requested FileChunkRef(s) in this batch (almost always 1:1).
				refsByHash := make(map[string][]FileChunkRef, len(batch))
				hashes := make([]string, 0, len(batch))
				for _, ref := range batch {
					if _, seen := refsByHash[ref.Hash]; !seen {
						hashes = append(hashes, ref.Hash)
					}
					refsByHash[ref.Hash] = append(refsByHash[ref.Hash], ref)
				}
				returnedHashes := make(map[string]bool, len(hashes))

				if hasStreamer {
					missing, dErr := streamer.DownloadItemsStreamed(ctx, hashes, func(hash string, data []byte) error {
						returnedHashes[hash] = true
						for _, ref := range refsByHash[hash] {
							verifyOnePayload(ref, data, scratch)
						}
						return nil
					})
					if dErr != nil {
						rpcErrMu.Lock()
						if rpcErr == nil {
							rpcErr = dErr
						}
						rpcErrMu.Unlock()
						return
					}
					for _, mh := range missing {
						returnedHashes[mh] = true
						recordChunkFailure(mh, "server reported chunk missing/unreadable during stream pull")
					}
				} else {
					found, missing, dErr := opts.RPCClient.DownloadItems(ctx, hashes)
					if dErr != nil {
						rpcErrMu.Lock()
						if rpcErr == nil {
							rpcErr = dErr
						}
						rpcErrMu.Unlock()
						return
					}
					for _, item := range found {
						returnedHashes[item.Meta.Hash] = true
						for _, ref := range refsByHash[item.Meta.Hash] {
							verifyOnePayload(ref, item.Data, scratch)
						}
					}
					for _, mh := range missing {
						returnedHashes[mh] = true
						recordChunkFailure(mh, "server reported chunk missing/unreadable during download")
					}
				}

				for _, h := range hashes {
					if !returnedHashes[h] {
						recordChunkFailure(h, "server returned neither chunk payload nor missing marker")
					}
				}
			}
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if rpcErr != nil {
		return nil, fmt.Errorf("download chunks during check: %w", rpcErr)
	}

	sort.Slice(chunkIssues, func(i, j int) bool {
		return chunkIssues[i].Target < chunkIssues[j].Target
	})
	rep.ChunksVerified = int(verifiedCount.Load())
	rep.ChunkBytesVerified = verifiedBytes.Load()
	rep.CorruptChunks = int(corruptCount.Load())
	rep.Issues = append(rep.Issues, chunkIssues...)

	// 5. In full --read-data mode, cross-check every file_version's reconstructed
	//    plaintext byte length (and single-chunk whole-file BLAKE3 hash_plain).
	if opts.ReadData {
		for _, vr := range versions {
			if vr.symlinkTarget != "" || vr.size == 0 || len(vr.chunks) == 0 {
				continue
			}
			var sumPlain int64
			allPresent := true
			for _, ref := range vr.chunks {
				vc, ok := verifiedChunks[ref]
				if !ok {
					allPresent = false
					break
				}
				sumPlain += vc.plainLen
			}
			if !allPresent {
				continue // Already reported as missing/corrupt chunk
			}
			if sumPlain != vr.size {
				rep.ManifestErrors++
				rep.Issues = append(rep.Issues, CheckIssue{
					Kind:   CheckIssueFileAssembly,
					Target: vr.fullPath,
					Detail: fmt.Sprintf("backup #%d decompressed chunk sum %d != recorded file size %d", vr.backupID, sumPlain, vr.size),
				})
				continue
			}
			if len(vr.chunks) == 1 && vr.plainHash != "" {
				vc := verifiedChunks[vr.chunks[0]]
				gotHex := hex.EncodeToString(vc.plainHash[:])
				if gotHex != vr.plainHash {
					rep.ManifestErrors++
					rep.Issues = append(rep.Issues, CheckIssue{
						Kind:   CheckIssueFileAssembly,
						Target: vr.fullPath,
						Detail: fmt.Sprintf("backup #%d plaintext BLAKE3 mismatch: got %s, expected %s", vr.backupID, gotHex, vr.plainHash),
					})
				}
			}
		}
	}

	rep.Runtime = time.Since(start)
	return rep, nil
}

// FormatCheckReport writes a human-readable integrity check summary and any issues to w.
func FormatCheckReport(w io.Writer, rep *CheckReport, quiet bool, showAll bool) {
	statusLabel := "PASSED"
	if !rep.OK() {
		statusLabel = "FAILED"
	}
	sqliteStr := "OK"
	if !rep.SQLiteIntegrityOK {
		sqliteStr = "FAILED"
	}

	fmt.Fprintf(w, "\n=== Remote Integrity Check (%s) ===\n", statusLabel)
	fmt.Fprintf(w, "Scope:                 %s\n", rep.ScopeLabel)
	fmt.Fprintf(w, "Runtime:               %s\n", rep.Runtime.Round(time.Millisecond))
	fmt.Fprintln(w, strings.Repeat("-", 54))
	fmt.Fprintf(w, "Local SQLite DB:       %s (%d backup(s), %d file version(s))\n", sqliteStr, rep.BackupsCount, rep.VersionsChecked)
	fmt.Fprintf(w, "Manifest structure:    %d error(s)\n", rep.ManifestErrors)
	fmt.Fprintf(w, "Referenced chunks:     %d unique\n", rep.UniqueChunksReferenced)
	fmt.Fprintf(w, "Server owned chunks:   %d (%d missing", rep.ServerBlobsOwned, rep.MissingServerBlobs)
	if rep.OrphanServerBlobs > 0 {
		fmt.Fprintf(w, ", %d unreferenced/prunable", rep.OrphanServerBlobs)
	}
	fmt.Fprintln(w, ")")
	fmt.Fprintf(w, "Recovery bundles:      %d on server\n", rep.RecoveryBundles)
	if rep.ChunksSampled > 0 {
		fmt.Fprintf(w, "Data chunks verified:  %d / %d (%s ciphertext, %d corrupt)\n",
			rep.ChunksVerified, rep.ChunksSampled, formatBytes(rep.ChunkBytesVerified), rep.CorruptChunks)
	}
	fmt.Fprintln(w, strings.Repeat("=", 54))

	if rep.BackupsCount > 0 && rep.RecoveryBundles == 0 {
		fmt.Fprintln(w, "Warning: 0 special recovery bundles found on server (run 'client backup' to upload a fresh backup.db recovery bundle).")
	}

	if quiet || len(rep.Issues) == 0 {
		return
	}

	const defaultLimit = 50
	printed := 0
	omitted := 0
	for _, iss := range rep.Issues {
		if !showAll && printed >= defaultLimit {
			omitted++
			continue
		}
		tag := strings.ToUpper(string(iss.Kind))
		fmt.Fprintf(w, "  [%s] %s: %s\n", tag, iss.Target, iss.Detail)
		printed++
	}
	if omitted > 0 {
		fmt.Fprintf(w, "  ... and %d more issue(s) (re-run with -v to list all)\n", omitted)
	}
}
