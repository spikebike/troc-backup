package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	capnp "capnproto.org/go/capnp/v3"
	capnprpc "capnproto.org/go/capnp/v3/rpc"
	"capnproto.org/go/capnp/v3/rpc/transport"
	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"p2p-backup/internal/client"
	"p2p-backup/internal/crypto"
	clientdb "p2p-backup/internal/db"
	"p2p-backup/internal/p2p"
	"p2p-backup/internal/server"
)

type pjdBoundedCodec struct {
	decoder *capnp.Decoder
	encoder *capnp.Encoder
	closer  func() error
}

func (c *pjdBoundedCodec) Encode(m *capnp.Message) error { return c.encoder.Encode(m) }
func (c *pjdBoundedCodec) Decode() (*capnp.Message, error) {
	msg, err := c.decoder.Decode()
	if err != nil {
		return nil, err
	}
	msg.TraverseLimit = p2p.MaxRPCMessageSize
	return msg, nil
}
func (c *pjdBoundedCodec) Close() error { return c.closer() }

func locatePJDFSTestBinary(t *testing.T) string {
	t.Helper()
	var candidates []string
	if envBin := strings.TrimSpace(os.Getenv("PJDFSTEST_BIN")); envBin != "" {
		candidates = append(candidates, envBin)
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "git", "pjdfstest", "pjdfstest"))
	}
	if pathBin, err := exec.LookPath("pjdfstest"); err == nil {
		candidates = append(candidates, pathBin)
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() && fi.Mode()&0111 != 0 {
			return c
		}
	}
	t.Skip("pjdfstest binary not found (set PJDFSTEST_BIN or build ~/git/pjdfstest/pjdfstest)")
	return ""
}

type pjdStat struct {
	Type    string
	Mode    string
	UID     string
	GID     string
	Nlink   int64
	Inode   uint64
	Size    int64
	Blocks  int64
	Mtime   int64
	MtimeNs int64
}

func TestPJDFSTestPOSIXBackupAndRestoreFidelity(t *testing.T) {
	pjdBin := locatePJDFSTestBinary(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	runPJD := func(workDir string, args ...string) string {
		t.Helper()
		fullArgs := append([]string{"-U", "0", "--"}, args...)
		cmd := exec.CommandContext(ctx, pjdBin, fullArgs...)
		cmd.Dir = workDir
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("pjdfstest %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
		}
		return strings.TrimSpace(stdout.String())
	}

	lstatPJD := func(path string) pjdStat {
		t.Helper()
		out := runPJD(filepath.Dir(path), "lstat", filepath.Base(path), "type,mode,uid,gid,nlink,inode,size,blocks,mtime,mtime_ns")
		parts := strings.Split(out, ",")
		if len(parts) != 10 {
			t.Fatalf("unexpected pjdfstest lstat output for %s: %q", path, out)
		}
		nl, _ := strconv.ParseInt(parts[4], 10, 64)
		ino, _ := strconv.ParseUint(parts[5], 10, 64)
		sz, _ := strconv.ParseInt(parts[6], 10, 64)
		blks, _ := strconv.ParseInt(parts[7], 10, 64)
		mt, _ := strconv.ParseInt(parts[8], 10, 64)
		mtNs, _ := strconv.ParseInt(parts[9], 10, 64)
		return pjdStat{
			Type:    parts[0],
			Mode:    parts[1],
			UID:     parts[2],
			GID:     parts[3],
			Nlink:   nl,
			Inode:   ino,
			Size:    sz,
			Blocks:  blks,
			Mtime:   mt,
			MtimeNs: mtNs,
		}
	}

	setMtimePJD := func(path string, sec, nsec int64) {
		t.Helper()
		runPJD(
			filepath.Dir(path),
			"open", ".", "O_RDONLY", ":",
			"utimensat", "0", filepath.Base(path),
			strconv.FormatInt(sec, 10), strconv.FormatInt(nsec, 10),
			strconv.FormatInt(sec, 10), strconv.FormatInt(nsec, 10),
			"AT_SYMLINK_NOFOLLOW",
		)
	}

	// 1. Spin up a real PQ-TLS libp2p Server + CapnpRPCClient (exercising real streaming upload & pooled concurrent restore).
	mSrv, _ := crypto.GenerateMnemonic()
	mCli, _ := crypto.GenerateMnemonic()
	idSrv, _ := crypto.DeriveIdentity(mSrv, true)
	idCli, _ := crypto.DeriveIdentity(mCli, true)

	tmpDir := t.TempDir()
	// Ensure any 0500 read-only test directories are made writable before TempDir RemoveAll runs.
	t.Cleanup(func() {
		_ = filepath.WalkDir(tmpDir, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0700)
			}
			return nil
		})
	})
	srvDB, err := server.InitDB(filepath.Join(tmpDir, "srv.db"))
	if err != nil {
		t.Fatalf("server.InitDB: %v", err)
	}
	defer srvDB.Close()

	srvRM, _ := p2p.NewServerResourceManager(16)
	srvHost, err := libp2p.New(
		libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"),
		libp2p.Identity(idSrv.Libp2pPrivKey),
		p2p.TLSOnlySecurity(),
		libp2p.ResourceManager(srvRM),
	)
	if err != nil {
		t.Fatalf("srvHost: %v", err)
	}
	defer srvHost.Close()

	eng := server.NewEngine(server.EngineConfig{
		DB:               srvDB,
		BlobStoreDir:     filepath.Join(tmpDir, "blobs"),
		SpoolDir:         filepath.Join(tmpDir, "spool"),
		QueueDir:         filepath.Join(tmpDir, "queue"),
		DataShards:       2,
		ParityShards:     1,
		ShardSize:        64 * 1024 * 1024,
		KeepLocalCopy:    true,
		P2PHost:          srvHost,
		StandaloneMode:   true,
		MasterKey:        idSrv.MasterKey,
		PQTLSCert:        idSrv.PQTLSCert,
		PQKeyFingerprint: idSrv.PQKeyFingerprint,
	})
	defer eng.Wait()

	if _, err := srvDB.ExecContext(ctx,
		"INSERT INTO clients (public_key, pq_public_key, status, max_storage_size) VALUES (?, ?, 'trusted', 0)",
		idCli.PubKeyHex, idCli.PQKeyFingerprint); err != nil {
		t.Fatalf("authorize client: %v", err)
	}

	srvHost.SetStreamHandler(p2p.ProtocolRPC, func(s network.Stream) {
		defer s.Close()
		pubKeyHex, kErr := crypto.PubKeyHexForStream(srvHost, s)
		if kErr != nil {
			return
		}
		pqConn, _, wErr := p2p.WrapServerStream(ctx, s, idSrv.PQTLSCert, eng.GetPinnedPQKey(ctx, pubKeyHex))
		if wErr != nil {
			return
		}
		defer pqConn.Close()
		dec := capnp.NewDecoder(pqConn)
		dec.MaxMessageSize = p2p.MaxRPCMessageSize
		enc := capnp.NewEncoder(pqConn)
		codec := &pjdBoundedCodec{decoder: dec, encoder: enc, closer: pqConn.Close}
		rpcConn := capnprpc.NewConn(transport.New(codec), &capnprpc.Options{
			BootstrapClient: capnp.NewClient(server.NewRPCHandler(eng, pubKeyHex).NewServer()),
		})
		defer rpcConn.Close()
		<-rpcConn.Done()
	})
	srvHost.SetStreamHandler(p2p.ProtocolStream, func(s network.Stream) {
		eng.HandleUnifiedStream(s)
	})

	cliRM, _ := p2p.NewClientResourceManager(8)
	cliHost, err := libp2p.New(
		libp2p.NoListenAddrs,
		libp2p.Identity(idCli.Libp2pPrivKey),
		p2p.TLSOnlySecurity(),
		libp2p.ResourceManager(cliRM),
	)
	if err != nil {
		t.Fatalf("cliHost: %v", err)
	}
	defer cliHost.Close()

	srvAddr := fmt.Sprintf("%s/p2p/%s", srvHost.Addrs()[0].String(), srvHost.ID().String())
	rpcClient, err := client.NewCapnpRPCClient(ctx, cliHost, srvAddr, idSrv.PubKeyHex, idSrv.PQKeyFingerprint, idCli.PQTLSCert, false, false)
	if err != nil {
		t.Fatalf("NewCapnpRPCClient: %v", err)
	}
	defer rpcClient.Close()

	clientDB, err := clientdb.InitClientDB(filepath.Join(tmpDir, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer clientDB.Close()

	runBackup := func(rootDir string) int64 {
		t.Helper()
		dbJobChan := make(chan clientdb.DBJob, 256)
		dbDone := clientdb.StartDBWriter(clientDB, dbJobChan)
		resCh := make(chan clientdb.DBResult, 1)
		dbJobChan <- clientdb.DBJob{
			Query:      "INSERT INTO backups (start_time, status) VALUES (CURRENT_TIMESTAMP, 'running')",
			ResultChan: resCh,
		}
		res := <-resCh
		if res.Err != nil {
			t.Fatalf("start backup row: %v", res.Err)
		}
		backupID := res.ID

		jobChan := make(chan client.FileJob, 128)
		uploadChan := make(chan client.UploadJob, 128)
		archiveChan := make(chan client.FileArchive, 128)

		crawler := client.NewCrawler(clientDB, dbJobChan, []string{rootDir}, jobChan, 4, false)
		cryptoPool := client.NewCryptoPool(idCli.MasterKey, 4, uploadChan, archiveChan, false, true, nil, 16, 1)
		uploader := client.NewUploader(dbJobChan, uploadChan, rpcClient, 2, 16, false, false, backupID, nil)
		stateMgr := client.NewStateManager(clientDB, dbJobChan, archiveChan, false)

		go stateMgr.Start()
		uploader.Start()
		cryptoPool.Start(jobChan)
		crawler.Start(backupID)
		cryptoPool.Wait()
		close(uploadChan)
		close(archiveChan)
		uploader.Wait()
		stateMgr.Wait()
		if failed := uploader.FailedBatches(); failed > 0 {
			t.Fatalf("uploader had %d failed batches in backup %d (hashes=%v)", failed, backupID, uploader.FailedHashes())
		}

		finCh := make(chan clientdb.DBResult, 1)
		dbJobChan <- clientdb.DBJob{
			Query:      "UPDATE backups SET end_time = CURRENT_TIMESTAMP, status = 'completed' WHERE id = ?",
			Args:       []any{backupID},
			ResultChan: finCh,
		}
		<-finCh
		close(dbJobChan)
		<-dbDone
		return backupID
	}

	// 2. Populate POSIX torture corpus using pjdfstest syscalls!
	srcDir := filepath.Join(tmpDir, "posix_corpus")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}

	// Query filesystem's exact _PC_NAME_MAX via pjdfstest pathconf!
	nameMaxStr := runPJD(srcDir, "pathconf", ".", "_PC_NAME_MAX")
	nameMax, err := strconv.Atoi(nameMaxStr)
	if err != nil || nameMax <= 0 || nameMax > 255 {
		nameMax = 255
	}

	// 2a. Empty 0-byte file + 1ns timestamp precision.
	runPJD(srcDir, "create", "empty.bin", "0600")
	setMtimePJD(filepath.Join(srcDir, "empty.bin"), 1700000001, 1)

	// 2b. Permission matrix (including read-only 0400, executable 0500/0750/0755, and 0777 with -U 0).
	runPJD(srcDir, "mkdir", "perms", "0755")
	permModes := []string{"0400", "0500", "0600", "0640", "0644", "0750", "0755", "0777"}
	for i, modeStr := range permModes {
		fname := fmt.Sprintf("mode_%s.sh", modeStr)
		fpath := filepath.Join(srcDir, "perms", fname)
		runPJD(filepath.Join(srcDir, "perms"),
			"open", fname, "O_CREAT,O_RDWR", "0600", ":",
			"write", "0", fmt.Sprintf("#!/bin/sh\necho mode %s\n", modeStr), ":",
			"chmod", fname, modeStr,
		)
		setMtimePJD(fpath, 1700000100+int64(i), int64(100000000+i*12345))
	}

	// 2c. Chunk boundary & multi-chunk files (4 MiB exact, 4 MiB + 1 byte, and 9.5 MiB mixed entropy).
	runPJD(srcDir, "mkdir", "boundaries", "0755")
	const chunkSize = 4 * 1024 * 1024
	boundarySpecs := []struct {
		name string
		size int
		nsec int64
	}{
		{"exact_4mib.bin", chunkSize, 222222222},
		{"4mib_plus_1.bin", chunkSize + 1, 333333333},
		{"multi_9_5mib.bin", 2*chunkSize + chunkSize/2, 444444444},
	}
	for idx, sp := range boundarySpecs {
		fpath := filepath.Join(srcDir, "boundaries", sp.name)
		runPJD(filepath.Join(srcDir, "boundaries"), "create", sp.name, "0640")
		payload := make([]byte, sp.size)
		// Mix compressible runs and cryptographic random entropy across chunk boundaries.
		copy(payload[:min(sp.size, chunkSize/2)], bytes.Repeat([]byte("POSIX-CHUNK-BOUNDARY-"), chunkSize/40))
		_, _ = rand.Read(payload[min(sp.size, chunkSize/2):])
		if err := os.WriteFile(fpath, payload, 0640); err != nil {
			t.Fatalf("write %s: %v", sp.name, err)
		}
		runPJD(filepath.Join(srcDir, "boundaries"), "chmod", sp.name, "0640")
		setMtimePJD(fpath, 1700000200+int64(idx), sp.nsec)
	}

	// 2d. Sparse files constructed via pjdfstest truncate + pwrite across multiple 4 MiB chunks!
	runPJD(srcDir, "mkdir", "sparse", "0755")
	// 12 MiB file with two tiny islands at 0 and 8 MiB + 17 (middle 4 MiB chunk and tail are sparse holes!).
	runPJD(filepath.Join(srcDir, "sparse"),
		"open", "sparse_islands_12m.bin", "O_CREAT,O_RDWR", "0644", ":",
		"ftruncate", "0", strconv.Itoa(3*chunkSize), ":",
		"pwrite", "0", "HEAD-ISLAND-DATA", "0", ":",
		"pwrite", "0", "TAIL-ISLAND-AT-8MIB-PLUS-17", strconv.Itoa(2*chunkSize+17),
	)
	setMtimePJD(filepath.Join(srcDir, "sparse", "sparse_islands_12m.bin"), 1700000301, 555555555)

	// 8 MiB pure sparse hole (0 physical data blocks written).
	runPJD(filepath.Join(srcDir, "sparse"),
		"create", "pure_hole_8m.bin", "0600", ":",
		"truncate", "pure_hole_8m.bin", strconv.Itoa(2*chunkSize),
	)
	setMtimePJD(filepath.Join(srcDir, "sparse", "pure_hole_8m.bin"), 1700000302, 666666666)

	// 2e. Symbolic links via pjdfstest symlink (valid relative, deep nested, and dangling).
	runPJD(srcDir, "mkdir", "links", "0755")
	runPJD(filepath.Join(srcDir, "links"), "symlink", "../empty.bin", "rel_to_empty.lnk")
	runPJD(filepath.Join(srcDir, "links"), "symlink", "../perms/mode_0755.sh", "rel_to_exec.lnk")
	runPJD(filepath.Join(srcDir, "links"), "symlink", "/nonexistent/pjdfstest/dangling/target", "dangling.lnk")

	// 2f. Tricky POSIX filenames via pjdfstest (spaces, quotes, leading dot, leading dash, UTF-8, and NAME_MAX 255 chars).
	runPJD(srcDir, "mkdir", "names", "0755")
	maxLenName := strings.Repeat("n", nameMax-4) + ".txt"
	trickyNames := []string{
		"spaces & (parens) 'single' \"double\".txt",
		".dotfile_hidden",
		"日本語_🦀_über_café.dat",
		maxLenName,
	}
	for idx, nm := range trickyNames {
		runPJD(filepath.Join(srcDir, "names"),
			"open", nm, "O_CREAT,O_RDWR", "0644", ":",
			"write", "0", fmt.Sprintf("tricky-filename-payload-%d:%s", idx, nm),
		)
		setMtimePJD(filepath.Join(srcDir, "names", nm), 1700000400+int64(idx), int64(700000000+idx))
	}
	// Leading-dash filename passed via ./-leading-dash.txt so getopt doesn't parse it as a flag.
	runPJD(filepath.Join(srcDir, "names"),
		"open", "./-leading-dash.txt", "O_CREAT,O_RDWR", "0644", ":",
		"write", "0", "leading-dash-content",
	)
	setMtimePJD(filepath.Join(srcDir, "names", "-leading-dash.txt"), 1700000499, 799999999)

	// 2g. Files that will undergo sub-second utimensat edit, rename, and unlink between Backup #1 and Backup #2.
	runPJD(srcDir, "mkdir", "churn", "0755")
	runPJD(filepath.Join(srcDir, "churn"),
		"open", "subsec_edit.txt", "O_CREAT,O_RDWR", "0640", ":",
		"write", "0", "VERSION-1-SAME-LEN",
	)
	setMtimePJD(filepath.Join(srcDir, "churn", "subsec_edit.txt"), 1710000500, 111111111)

	runPJD(filepath.Join(srcDir, "churn"),
		"open", "before_rename.txt", "O_CREAT,O_RDWR", "0644", ":",
		"write", "0", "payload-moved-across-rename",
	)
	setMtimePJD(filepath.Join(srcDir, "churn", "before_rename.txt"), 1710000501, 222222222)

	runPJD(filepath.Join(srcDir, "churn"),
		"open", "deleted_in_v2.txt", "O_CREAT,O_RDWR", "0600", ":",
		"write", "0", "ephemeral-v1-only-secret",
	)
	setMtimePJD(filepath.Join(srcDir, "churn", "deleted_in_v2.txt"), 1710000502, 333333333)

	// 2h. Empty directories (0700, nested 0750/0500, and ephemeral empty dir deleted via rmdir in v2)
	//     plus a read-only 0500 directory containing a 0400 file (exercising two-phase bottom-up restore).
	runPJD(srcDir, "mkdir", "empty_dirs", "0755")
	runPJD(filepath.Join(srcDir, "empty_dirs"), "mkdir", "vault_0700", "0700")
	setMtimePJD(filepath.Join(srcDir, "empty_dirs", "vault_0700"), 1710000601, 123123123)

	runPJD(filepath.Join(srcDir, "empty_dirs"), "mkdir", "nested_0750", "0750")
	runPJD(filepath.Join(srcDir, "empty_dirs", "nested_0750"), "mkdir", "leaf_empty_0500", "0500")
	setMtimePJD(filepath.Join(srcDir, "empty_dirs", "nested_0750", "leaf_empty_0500"), 1710000602, 234234234)
	setMtimePJD(filepath.Join(srcDir, "empty_dirs", "nested_0750"), 1710000603, 345345345)

	runPJD(filepath.Join(srcDir, "empty_dirs"), "mkdir", "ephemeral_v1_empty", "0750")
	setMtimePJD(filepath.Join(srcDir, "empty_dirs", "ephemeral_v1_empty"), 1710000604, 456456456)
	setMtimePJD(filepath.Join(srcDir, "empty_dirs"), 1710000605, 567567567)

	runPJD(srcDir, "mkdir", "readonly_0500", "0700")
	runPJD(filepath.Join(srcDir, "readonly_0500"),
		"open", "locked_secret.txt", "O_CREAT,O_RDWR", "0600", ":",
		"write", "0", "immutable-file-inside-0500-directory", ":",
		"chmod", "locked_secret.txt", "0400",
	)
	setMtimePJD(filepath.Join(srcDir, "readonly_0500", "locked_secret.txt"), 1710000610, 678678678)

	// 2i. Hardlinks via pjdfstest link:
	//     - Multi-directory 4-way regular hardlink group (including one link inside readonly_0500!)
	//     - Hardlinked symbolic links (linkat without AT_SYMLINK_FOLLOW -> nlink=2 on symlink inode)
	runPJD(srcDir, "mkdir", "hardlinks", "0755")
	runPJD(filepath.Join(srcDir, "hardlinks"), "mkdir", "sub_0700", "0700")
	runPJD(filepath.Join(srcDir, "hardlinks"),
		"open", "origin.dat", "O_CREAT,O_RDWR", "0600", ":",
		"write", "0", "SHARED-INODE-PAYLOAD-ACROSS-4-HARDLINKS", ":",
		"chmod", "origin.dat", "0440",
	)
	setMtimePJD(filepath.Join(srcDir, "hardlinks", "origin.dat"), 1710000650, 777666555)
	runPJD(filepath.Join(srcDir, "hardlinks"), "link", "origin.dat", "sibling_link.dat")
	runPJD(srcDir, "link", "hardlinks/origin.dat", "hardlinks/sub_0700/cross_dir_link.dat")
	runPJD(srcDir, "link", "hardlinks/origin.dat", "readonly_0500/linked_in_0500.dat")
	runPJD(srcDir, "link", "links/rel_to_empty.lnk", "hardlinks/hardlink_to_symlink.lnk")

	setMtimePJD(filepath.Join(srcDir, "hardlinks", "sub_0700"), 1710000651, 111222333)
	setMtimePJD(filepath.Join(srcDir, "hardlinks"), 1710000652, 222333444)

	setMtimePJD(filepath.Join(srcDir, "readonly_0500"), 1710000611, 789789789)
	runPJD(srcDir, "chmod", "readonly_0500", "0500")

	// 2j. Special permission bits (setuid 04000, setgid 02000, sticky 01000) on directories and files via pjdfstest!
	runPJD(srcDir, "mkdir", "special_bits", "0755")
	runPJD(filepath.Join(srcDir, "special_bits"), "mkdir", "sticky_dir_1777", "01777")
	setMtimePJD(filepath.Join(srcDir, "special_bits", "sticky_dir_1777"), 1710000660, 101010101)
	runPJD(filepath.Join(srcDir, "special_bits"), "mkdir", "setgid_dir_2770", "0770", ":", "chmod", "setgid_dir_2770", "02770")
	setMtimePJD(filepath.Join(srcDir, "special_bits", "setgid_dir_2770"), 1710000661, 202020202)

	specialFiles := []struct {
		name string
		mode string
	}{
		{"sticky_1755.sh", "01755"},
		{"suid_4755.bin", "04755"},
		{"sgid_2755.bin", "02755"},
		{"all_special_7755.bin", "07755"},
	}
	for idx, sf := range specialFiles {
		runPJD(filepath.Join(srcDir, "special_bits"),
			"open", sf.name, "O_CREAT,O_RDWR", "0600", ":",
			"write", "0", fmt.Sprintf("special-mode-%s", sf.mode), ":",
			"chmod", sf.name, sf.mode,
		)
		setMtimePJD(filepath.Join(srcDir, "special_bits", sf.name), 1710000670+int64(idx), int64(303030303+idx))
	}
	setMtimePJD(filepath.Join(srcDir, "special_bits"), 1710000679, 404040404)

	// Set deterministic mtimes on all remaining parent directories AFTER their children exist.
	for idx, dirRel := range []string{"perms", "boundaries", "sparse", "links", "names", "churn", "."} {
		setMtimePJD(filepath.Join(srcDir, dirRel), 1710000700+int64(idx), int64(800000000+idx*11111))
	}

	// Snapshot full expected state of srcDir (BOTH files AND all directories, including empty dirs!) before Backup #1.
	type fileSnapshot struct {
		Stat       pjdStat
		Blake3Hex  string
		LinkTarget string
	}
	captureTree := func(root string) map[string]fileSnapshot {
		t.Helper()
		snap := make(map[string]fileSnapshot)
		err := filepath.WalkDir(root, func(p string, d os.DirEntry, wErr error) error {
			if wErr != nil {
				return wErr
			}
			rel, rErr := filepath.Rel(root, p)
			if rErr != nil {
				return rErr
			}
			st := lstatPJD(p)
			fs := fileSnapshot{Stat: st}
			switch st.Type {
			case "regular":
				raw, readErr := os.ReadFile(p)
				if readErr != nil {
					return readErr
				}
				fs.Blake3Hex = hex.EncodeToString(crypto.Hash(raw))
			case "symlink":
				target, rlErr := os.Readlink(p)
				if rlErr != nil {
					return rlErr
				}
				fs.LinkTarget = target
			}
			snap[rel] = fs
			return nil
		})
		if err != nil {
			t.Fatalf("captureTree(%s): %v", root, err)
		}
		return snap
	}

	snapV1 := captureTree(srcDir)
	backupID1 := runBackup(srcDir)

	// 3. Mutate corpus via pjdfstest for Backup #2:
	//    - Same-second, same-size edit changing ONLY mtime_ns (111111111 -> 999999999) + bytes!
	//    - POSIX rename(2) before_rename.txt -> after_rename.txt
	//    - POSIX unlink(2) deleted_in_v2.txt
	runPJD(filepath.Join(srcDir, "churn"),
		"open", "subsec_edit.txt", "O_RDWR,O_TRUNC", ":",
		"write", "0", "VERSION-2-SAME-LEN",
	)
	setMtimePJD(filepath.Join(srcDir, "churn", "subsec_edit.txt"), 1710000500, 999999999)
	runPJD(filepath.Join(srcDir, "churn"), "rename", "before_rename.txt", "after_rename.txt")
	runPJD(filepath.Join(srcDir, "churn"), "unlink", "deleted_in_v2.txt")
	setMtimePJD(filepath.Join(srcDir, "churn"), 1710000901, 911111111)

	// Mutate empty directories via pjdfstest rmdir + chmod + utimensat for Backup #2!
	runPJD(filepath.Join(srcDir, "empty_dirs"), "rmdir", "ephemeral_v1_empty")
	runPJD(filepath.Join(srcDir, "empty_dirs"), "chmod", "vault_0700", "0750")
	setMtimePJD(filepath.Join(srcDir, "empty_dirs", "vault_0700"), 1710000902, 922222222)
	setMtimePJD(filepath.Join(srcDir, "empty_dirs"), 1710000903, 933333333)

	// Mutate hardlinks via pjdfstest link + unlink for Backup #2:
	//  a) Create a new hardlink to Backup #1's UNCHANGED empty.bin (nlink 1 -> 2 without touching empty.bin's mtime!)
	//  b) Break hardlinks/sibling_link.dat and replace it with an independent inode of the EXACT same size & mtime!
	runPJD(srcDir, "link", "empty.bin", "hardlinks/added_in_v2_to_v1_empty.bin")
	runPJD(filepath.Join(srcDir, "hardlinks"), "unlink", "sibling_link.dat")
	runPJD(filepath.Join(srcDir, "hardlinks"),
		"open", "sibling_link.dat", "O_CREAT,O_RDWR", "0440", ":",
		"write", "0", "BROKEN-HARDLINK-NEW-INODE-SAME-BYTE-LEN", ":",
		"chmod", "sibling_link.dat", "0440",
	)
	setMtimePJD(filepath.Join(srcDir, "hardlinks", "sibling_link.dat"), 1710000650, 777666555)
	setMtimePJD(filepath.Join(srcDir, "hardlinks"), 1710000904, 944444444)

	// Mutate ONLY special permission bits via pjdfstest chmod (no mtime or size change!) for Backup #2!
	runPJD(filepath.Join(srcDir, "special_bits"), "chmod", "sticky_1755.sh", "04755")

	snapV2 := captureTree(srcDir)
	backupID2 := runBackup(srcDir)
	if backupID2 <= backupID1 {
		t.Fatalf("expected backupID2 (%d) > backupID1 (%d)", backupID2, backupID1)
	}

	// 4a. First verify hardened default non-root behavior (PreserveSetuid=false):
	//     sticky (01777 dir, 01755 file) and directory setgid (02770) are preserved, while
	//     regular-file setuid/setgid bits are stripped to 0755 when running as non-root.
	if os.Geteuid() != 0 {
		outHardened := filepath.Join(tmpDir, "restore_v1_hardened_default")
		rHardened := client.NewRestorer(clientDB, rpcClient, idCli.MasterKey, outHardened, false)
		rHardened.SetWorkers(4)
		if err := rHardened.Restore(ctx, srcDir, backupID1); err != nil {
			t.Fatalf("Restore(hardened default) failed: %v", err)
		}
		if st := lstatPJD(filepath.Join(outHardened, "special_bits", "sticky_dir_1777")); st.Mode != "01777" {
			t.Fatalf("hardened default sticky_dir_1777 mode=%s, want 01777", st.Mode)
		}
		if st := lstatPJD(filepath.Join(outHardened, "special_bits", "setgid_dir_2770")); st.Mode != "02770" {
			t.Fatalf("hardened default setgid_dir_2770 mode=%s, want 02770", st.Mode)
		}
		if st := lstatPJD(filepath.Join(outHardened, "special_bits", "sticky_1755.sh")); st.Mode != "01755" {
			t.Fatalf("hardened default sticky_1755.sh mode=%s, want 01755", st.Mode)
		}
		if st := lstatPJD(filepath.Join(outHardened, "special_bits", "suid_4755.bin")); st.Mode != "0755" {
			t.Fatalf("hardened default expected suid_4755.bin stripped to 0755, got %s", st.Mode)
		}
		if st := lstatPJD(filepath.Join(outHardened, "special_bits", "all_special_7755.bin")); st.Mode != "01755" {
			t.Fatalf("hardened default expected all_special_7755.bin stripped to sticky-only 01755, got %s", st.Mode)
		}
	}

	// 4b. Restore BOTH latest (Backup #2) and historical point-in-time (Backup #1) with PreserveSetuid=true,
	//     and verify every entry (including 04755/02755/07755/01777/02770 modes) with pjdfstest lstat!
	verifyRestore := func(label string, targetBackupID int64, want map[string]fileSnapshot) string {
		t.Helper()
		outDir := filepath.Join(tmpDir, label)
		restorer := client.NewRestorer(clientDB, rpcClient, idCli.MasterKey, outDir, false)
		restorer.SetWorkers(4)
		restorer.SetPreserveSetuid(true)
		if err := restorer.Restore(ctx, srcDir, targetBackupID); err != nil {
			t.Fatalf("Restore(%s, backupID=%d) failed: %v", label, targetBackupID, err)
		}
		got := captureTree(outDir)
		if len(got) != len(want) {
			t.Fatalf("%s: restored file count = %d, want %d\ngot keys: %v", label, len(got), len(want), mapKeys(got))
		}
		for rel, exp := range want {
			act, ok := got[rel]
			if !ok {
				t.Fatalf("%s: missing restored entry %q", label, rel)
			}
			if act.Stat.Type != exp.Stat.Type {
				t.Fatalf("%s [%s]: type=%s, want %s", label, rel, act.Stat.Type, exp.Stat.Type)
			}
			if act.Stat.UID != exp.Stat.UID || act.Stat.GID != exp.Stat.GID {
				t.Fatalf("%s [%s]: uid:gid=%s:%s, want %s:%s", label, rel, act.Stat.UID, act.Stat.GID, exp.Stat.UID, exp.Stat.GID)
			}
			if act.Stat.Type == "regular" {
				if act.Stat.Mode != exp.Stat.Mode {
					t.Fatalf("%s [%s]: mode=%s, want %s", label, rel, act.Stat.Mode, exp.Stat.Mode)
				}
				if act.Stat.Nlink != exp.Stat.Nlink {
					t.Fatalf("%s [%s]: nlink=%d, want %d", label, rel, act.Stat.Nlink, exp.Stat.Nlink)
				}
				if act.Stat.Size != exp.Stat.Size {
					t.Fatalf("%s [%s]: size=%d, want %d", label, rel, act.Stat.Size, exp.Stat.Size)
				}
				if act.Stat.Mtime != exp.Stat.Mtime || act.Stat.MtimeNs != exp.Stat.MtimeNs {
					t.Fatalf("%s [%s]: mtime=%d.%09d, want %d.%09d",
						label, rel, act.Stat.Mtime, act.Stat.MtimeNs, exp.Stat.Mtime, exp.Stat.MtimeNs)
				}
				if act.Blake3Hex != exp.Blake3Hex {
					t.Fatalf("%s [%s]: BLAKE3 content mismatch: got %s, want %s", label, rel, act.Blake3Hex, exp.Blake3Hex)
				}
			} else if act.Stat.Type == "dir" {
				if act.Stat.Mode != exp.Stat.Mode {
					t.Fatalf("%s [dir %s]: mode=%s, want %s", label, rel, act.Stat.Mode, exp.Stat.Mode)
				}
				if act.Stat.Mtime != exp.Stat.Mtime || act.Stat.MtimeNs != exp.Stat.MtimeNs {
					t.Fatalf("%s [dir %s]: mtime=%d.%09d, want %d.%09d",
						label, rel, act.Stat.Mtime, act.Stat.MtimeNs, exp.Stat.Mtime, exp.Stat.MtimeNs)
				}
			} else if act.Stat.Type == "symlink" {
				if act.Stat.Nlink != exp.Stat.Nlink {
					t.Fatalf("%s [symlink %s]: nlink=%d, want %d", label, rel, act.Stat.Nlink, exp.Stat.Nlink)
				}
				if act.LinkTarget != exp.LinkTarget {
					t.Fatalf("%s [%s]: symlink target=%q, want %q", label, rel, act.LinkTarget, exp.LinkTarget)
				}
			}
		}

		// Verify exact hardlink inode equivalence classes across all non-directory entries:
		// two restored paths share an inode iff they shared an inode in the source snapshot!
		nonDirRels := make([]string, 0, len(want))
		for rel, exp := range want {
			if exp.Stat.Type != "dir" {
				nonDirRels = append(nonDirRels, rel)
			}
		}
		for i := 0; i < len(nonDirRels); i++ {
			for j := i + 1; j < len(nonDirRels); j++ {
				a, b := nonDirRels[i], nonDirRels[j]
				wantSame := want[a].Stat.Inode == want[b].Stat.Inode
				gotSame := got[a].Stat.Inode == got[b].Stat.Inode
				if gotSame != wantSame {
					t.Fatalf("%s: hardlink topology mismatch between %q and %q: gotSameInode=%v (%d vs %d), wantSameInode=%v (%d vs %d)",
						label, a, b, gotSame, got[a].Stat.Inode, got[b].Stat.Inode, wantSame, want[a].Stat.Inode, want[b].Stat.Inode)
				}
			}
		}
		return outDir
	}

	outV2 := verifyRestore("restore_v2_latest", 0, snapV2)
	outV1 := verifyRestore("restore_v1_point_in_time", backupID1, snapV1)

	// 5. Verify sparse holes stayed genuinely sparse on disk according to pjdfstest lstat `blocks`!
	for _, outRoot := range []string{outV1, outV2} {
		pureHoleSt := lstatPJD(filepath.Join(outRoot, "sparse", "pure_hole_8m.bin"))
		if pureHoleSt.Blocks != 0 {
			t.Fatalf("expected 8 MiB pure sparse hole to allocate 0 blocks on restore, pjdfstest lstat reported %d blocks", pureHoleSt.Blocks)
		}
		islandSt := lstatPJD(filepath.Join(outRoot, "sparse", "sparse_islands_12m.bin"))
		// Chunk 1 (middle 4 MiB) is 100% zeros so TBR skips writing it via Seek (saving >= 8,192 512B blocks),
		// while Chunks 0 and 2 contain non-zero islands (2 * 4 MiB = 16,384 blocks).
		full12MiBBlocks := int64((3 * chunkSize) / 512) // 24,576 512B blocks if fully materialized
		maxExpectedBlocks := int64((2*chunkSize)/512) + 64
		if islandSt.Blocks >= full12MiBBlocks || islandSt.Blocks > maxExpectedBlocks {
			t.Fatalf("expected 12 MiB sparse island file's 4 MiB middle hole to stay sparse (<= %d blocks, full=%d), pjdfstest lstat reported %d blocks",
				maxExpectedBlocks, full12MiBBlocks, islandSt.Blocks)
		}
	}

	// Ensure unused sql import guard if needed
	var _ *sql.DB = clientDB
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
