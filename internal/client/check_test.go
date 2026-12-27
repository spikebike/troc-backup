package client

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"p2p-backup/internal/crypto"
	clientdb "p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

type checkTestRPC struct {
	*streamingMemRPC
	special []rpc.Metadata
}

func (c *checkTestRPC) ListAllItems(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.blobs))
	for h := range c.blobs {
		out = append(out, h)
	}
	return out, nil
}

func (c *checkTestRPC) ListSpecialItems(ctx context.Context) ([]rpc.Metadata, error) {
	return append([]rpc.Metadata(nil), c.special...), nil
}

func TestParseSamplePercent(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want float64
	}{
		{"5%", 5},
		{" 12.5% ", 12.5},
		{"100", 100},
		{"0.5%", 0.5},
	} {
		got, err := ParseSamplePercent(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseSamplePercent(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"", "%", "0", "0%", "-5%", "100.1%", "abc"} {
		if _, err := ParseSamplePercent(bad); err == nil {
			t.Fatalf("expected ParseSamplePercent(%q) to fail", bad)
		}
	}
}

func TestRunRemoteCheckInventorySamplingFullReadAndCorruptionDetection(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}

	const blockSize = 32 * 1024
	key := bytes.Repeat([]byte{0x9A}, 32)

	// Populate empty file, symlink, multi-chunk file, and 8 distinct single-chunk files.
	if err := os.WriteFile(filepath.Join(srcDir, "empty.txt"), nil, 0644); err != nil {
		t.Fatalf("write empty.txt: %v", err)
	}
	if err := os.Symlink("empty.txt", filepath.Join(srcDir, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	multi := make([]byte, 3*blockSize+777)
	for i := range multi {
		multi[i] = byte((i*19 + 5) & 0xff)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "multi.bin"), multi, 0644); err != nil {
		t.Fatalf("write multi.bin: %v", err)
	}
	for i := 0; i < 8; i++ {
		payload := bytes.Repeat([]byte{byte(0x20 + i), byte(0x70 - i)}, 2048+i*33)
		if err := os.WriteFile(filepath.Join(srcDir, "chunk_"+string(rune('a'+i))+".dat"), payload, 0644); err != nil {
			t.Fatalf("write chunk file %d: %v", i, err)
		}
	}

	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	baseRPC := newMemBlobRPC()
	// Backup #1 (compressed) + Backup #2 (add an uncompressed file for mixed-mode verification).
	runTestBackupCycle(t, database, baseRPC, key, srcDir, blockSize, 1, true)
	if err := os.WriteFile(filepath.Join(srcDir, "raw_uncompressed.dat"), bytes.Repeat([]byte("RAW-CHECK-DATA-"), 900), 0644); err != nil {
		t.Fatalf("write raw_uncompressed.dat: %v", err)
	}
	runTestBackupCycle(t, database, baseRPC, key, srcDir, blockSize, 2, false)

	// Seed 1 unreferenced orphan blob on server + 1 special recovery bundle.
	orphanHash := strings.Repeat("f", 64)
	baseRPC.blobs[orphanHash] = []byte("orphan-blob")
	testRPC := &checkTestRPC{
		streamingMemRPC: &streamingMemRPC{memBlobRPC: baseRPC},
		special:         []rpc.Metadata{{Hash: strings.Repeat("a", 64), Size: 4096, IsSpecial: true}},
	}

	// 1. Fast inventory-only mode: 0 stream downloads, reports 1 orphan blob & 1 recovery bundle, passes!
	repFast, err := RunRemoteCheck(ctx, CheckOptions{
		DB:        database,
		RPCClient: testRPC,
		DataKey:   key,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck fast: %v", err)
	}
	if !repFast.OK() || repFast.OrphanServerBlobs != 1 || repFast.RecoveryBundles != 1 || repFast.ChunksSampled != 0 {
		t.Fatalf("unexpected fast check report: %+v", repFast)
	}
	if testRPC.streamCalls.Load() != 0 {
		t.Fatalf("expected 0 stream downloads in fast inventory mode, got %d", testRPC.streamCalls.Load())
	}

	// 2. Sampled mode (--sample 25%): verifies ceil(0.25 * uniqueChunks) chunks via StreamingDownloader!
	repSample, err := RunRemoteCheck(ctx, CheckOptions{
		DB:            database,
		RPCClient:     testRPC,
		DataKey:       key,
		SamplePercent: 25,
		Workers:       3,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck sample: %v", err)
	}
	if !repSample.OK() || repSample.ChunksSampled < 3 || repSample.ChunksSampled >= repSample.UniqueChunksReferenced ||
		repSample.ChunksVerified != repSample.ChunksSampled {
		t.Fatalf("unexpected sample check report: %+v", repSample)
	}

	// 3. Full --read-data mode: verifies 100% of unique chunks + file sizes + single-chunk hash_plain!
	repFull, err := RunRemoteCheck(ctx, CheckOptions{
		DB:        database,
		RPCClient: testRPC,
		DataKey:   key,
		ReadData:  true,
		Workers:   4,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck full: %v", err)
	}
	if !repFull.OK() || repFull.ChunksVerified != repFull.UniqueChunksReferenced || repFull.ChunkBytesVerified <= 0 {
		t.Fatalf("unexpected full --read-data report: %+v", repFull)
	}
	var formatted bytes.Buffer
	FormatCheckReport(&formatted, repFull, false, true)
	if !strings.Contains(formatted.String(), "Remote Integrity Check (PASSED)") {
		t.Fatalf("expected PASSED banner in formatted report:\n%s", formatted.String())
	}

	// 4. Corruption Case A: Delete a referenced blob from the server -> MissingServerBlobs == 1, !OK().
	var victimHash string
	var victimData []byte
	for h, b := range baseRPC.blobs {
		if h != orphanHash {
			victimHash = h
			victimData = append([]byte(nil), b...)
			break
		}
	}
	delete(baseRPC.blobs, victimHash)

	repMissing, err := RunRemoteCheck(ctx, CheckOptions{
		DB:        database,
		RPCClient: testRPC,
		DataKey:   key,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck missing blob: %v", err)
	}
	if repMissing.OK() || repMissing.MissingServerBlobs != 1 {
		t.Fatalf("expected 1 missing server blob failure, got %+v", repMissing)
	}

	// 5. Corruption Case B: Restore blob on server with a bit-flip -> ciphertext BLAKE3 mismatch caught by --read-data!
	corrupted := append([]byte(nil), victimData...)
	corrupted[len(corrupted)/2] ^= 0x55
	baseRPC.blobs[victimHash] = corrupted

	repBitrot, err := RunRemoteCheck(ctx, CheckOptions{
		DB:        database,
		RPCClient: testRPC,
		DataKey:   key,
		ReadData:  true,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck bitrot: %v", err)
	}
	if repBitrot.OK() || repBitrot.CorruptChunks != 1 {
		t.Fatalf("expected 1 corrupt chunk from ciphertext bitrot, got %+v", repBitrot)
	}

	// Restore intact ciphertext on server.
	baseRPC.blobs[victimHash] = victimData

	// 6. Corruption Case C: Wrong DataKey -> XChaCha20-Poly1305 AEAD decryption failure caught!
	wrongKey := bytes.Repeat([]byte{0x11}, 32)
	repWrongKey, err := RunRemoteCheck(ctx, CheckOptions{
		DB:        database,
		RPCClient: testRPC,
		DataKey:   wrongKey,
		ReadData:  true,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck wrong key: %v", err)
	}
	if repWrongKey.OK() || repWrongKey.CorruptChunks != repWrongKey.UniqueChunksReferenced {
		t.Fatalf("expected all chunks to fail AEAD authentication under wrong key, got %+v", repWrongKey)
	}

	// 7. Corruption Case D: Validly encrypted chunk whose content doesn't match file_versions.hash_plain
	//    (e.g. manifest tampering / swapped hash_plain) -> caught by --read-data file-assembly check!
	tamperedPlainHash := hex.EncodeToString(crypto.Hash([]byte("tampered-expected-hash")))
	if _, err := database.Exec(`
		UPDATE file_versions SET hash_plain = ?
		WHERE file_id = (SELECT id FROM files WHERE filename = 'raw_uncompressed.dat')
	`, tamperedPlainHash); err != nil {
		t.Fatalf("tamper hash_plain: %v", err)
	}
	repAssembly, err := RunRemoteCheck(ctx, CheckOptions{
		DB:        database,
		RPCClient: testRPC,
		DataKey:   key,
		ReadData:  true,
	})
	if err != nil {
		t.Fatalf("RunRemoteCheck assembly mismatch: %v", err)
	}
	if repAssembly.OK() || repAssembly.ManifestErrors != 1 {
		t.Fatalf("expected 1 file_assembly hash_plain mismatch error, got %+v (issues=%+v)", repAssembly, repAssembly.Issues)
	}
}
