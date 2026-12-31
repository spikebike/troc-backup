package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"lukechampine.com/blake3"
	"p2p-backup/internal/client"
	"p2p-backup/internal/config"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/db"
	"p2p-backup/internal/rpc"
)

func TestParseSubcommandFlags(t *testing.T) {
	t.Run("trailing equals flag", func(t *testing.T) {
		fs := flag.NewFlagSet("updateclient", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		maxGB := fs.Uint64("max", 0, "max GB")

		pos, err := parseSubcommandFlags(fs, []string{"1", "trusted", "--max=2500"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if *maxGB != 2500 {
			t.Fatalf("expected maxGB=2500, got %d", *maxGB)
		}
		wantPos := []string{"1", "trusted"}
		if !reflect.DeepEqual(pos, wantPos) {
			t.Fatalf("expected positional %v, got %v", wantPos, pos)
		}
	})

	t.Run("trailing space-separated flag", func(t *testing.T) {
		fs := flag.NewFlagSet("updateclient", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		maxGB := fs.Uint64("max", 0, "max GB")

		pos, err := parseSubcommandFlags(fs, []string{"1", "trusted", "--max", "2500"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if *maxGB != 2500 {
			t.Fatalf("expected maxGB=2500, got %d", *maxGB)
		}
		wantPos := []string{"1", "trusted"}
		if !reflect.DeepEqual(pos, wantPos) {
			t.Fatalf("expected positional %v, got %v", wantPos, pos)
		}
	})

	t.Run("interspersed bool and value flags", func(t *testing.T) {
		fs := flag.NewFlagSet("ls", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		backupID := fs.Int64("b", 0, "backup id")
		all := fs.Bool("a", false, "include deleted")

		pos, err := parseSubcommandFlags(fs, []string{"-a", "/data/docs", "-b", "7"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !*all || *backupID != 7 {
			t.Fatalf("expected all=true backupID=7, got all=%v backupID=%d", *all, *backupID)
		}
		wantPos := []string{"/data/docs"}
		if !reflect.DeepEqual(pos, wantPos) {
			t.Fatalf("expected positional %v, got %v", wantPos, pos)
		}
	})

	t.Run("double dash stops flag parsing", func(t *testing.T) {
		fs := flag.NewFlagSet("restore", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		backupID := fs.Int64("b", 0, "backup id")

		pos, err := parseSubcommandFlags(fs, []string{"-b", "3", "--", "-weird-file", "--max=99"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if *backupID != 3 {
			t.Fatalf("expected backupID=3, got %d", *backupID)
		}
		wantPos := []string{"-weird-file", "--max=99"}
		if !reflect.DeepEqual(pos, wantPos) {
			t.Fatalf("expected positional %v, got %v", wantPos, pos)
		}
	})

	t.Run("unknown flag fails", func(t *testing.T) {
		fs := flag.NewFlagSet("updateclient", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		_ = fs.Uint64("max", 0, "max GB")

		if _, err := parseSubcommandFlags(fs, []string{"1", "trusted", "--bogus=5"}); err == nil {
			t.Fatal("expected error for unknown flag, got nil")
		}
	})
}

func TestExpandHomeAndResolveExcludes(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no user home dir available")
	}

	if got := expandHomePath("~"); got != home {
		t.Fatalf("expandHomePath(~) = %q, want %q", got, home)
	}
	if got := expandHomePath("~/models"); got != filepath.Join(home, "models") {
		t.Fatalf("expandHomePath(~/models) = %q, want %q", got, filepath.Join(home, "models"))
	}
	if got := expandHomePath("/abs/path"); got != "/abs/path" {
		t.Fatalf("expandHomePath(/abs/path) = %q, want /abs/path", got)
	}

	gotEx := resolveExcludesForRoot(home, []string{
		"~/models",
		".cache",
		"work/tmp/",
		filepath.Join(home, "models"), // duplicate should be deduplicated
		"/var/tmp/skip",
		"**/.cache",
		"**/Code Cache",
		"*.tmp",
		"projects/*/tmp",
	})
	wantEx := []string{
		filepath.Join(home, "models"),
		filepath.Join(home, ".cache"),
		filepath.Join(home, "work", "tmp"),
		"/var/tmp/skip",
		"**/.cache",
		"**/Code Cache",
		"*.tmp",
		filepath.Join(home, "projects", "*", "tmp"),
	}
	if !reflect.DeepEqual(gotEx, wantEx) {
		t.Fatalf("resolveExcludesForRoot = %v, want %v", gotEx, wantEx)
	}

	gotGlobal := resolveGlobalExcludes([]string{
		"~/models",
		"**/.cache",
		"*.swp",
		"**/.cache",
	})
	wantGlobal := []string{
		filepath.Join(home, "models"),
		"**/.cache",
		"*.swp",
	}
	if !reflect.DeepEqual(gotGlobal, wantGlobal) {
		t.Fatalf("resolveGlobalExcludes = %v, want %v", gotGlobal, wantGlobal)
	}

	// Repeatable --exclude flag parsing
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var excludes stringSliceFlag
	fs.Var(&excludes, "exclude", "exclude path")
	pos, err := parseSubcommandFlags(fs, []string{"~", "--exclude", "~/models", "--exclude=.cache"})
	if err != nil {
		t.Fatalf("parseSubcommandFlags: %v", err)
	}
	if !reflect.DeepEqual(pos, []string{"~"}) {
		t.Fatalf("pos = %v, want [~]", pos)
	}
	if !reflect.DeepEqual([]string(excludes), []string{"~/models", ".cache"}) {
		t.Fatalf("excludes = %v, want [~/models .cache]", excludes)
	}
}

func TestCLIHelperProcess(t *testing.T) {
	if os.Getenv("TBR_CLI_HELPER_PROCESS") != "1" {
		return
	}
	// Strip test runner arguments up to "--" and invoke main() with the CLI args.
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
			main()
			os.Exit(0)
		}
	}
	os.Exit(2)
}

func runCLISubprocess(t *testing.T, cliArgs ...string) (string, int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmdArgs := append([]string{"-test.run=^TestCLIHelperProcess$", "--"}, cliArgs...)
	cmd := exec.Command(exe, cmdArgs...)
	cmd.Env = append(os.Environ(), "TBR_CLI_HELPER_PROCESS=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("unexpected subprocess execution error: %v\n%s", err, string(out))
	return "", -1
}

func TestClientCLIExitCodesOnFailuresAndSuccess(t *testing.T) {
	if verifyReportExitCode(&client.VerifyReport{IdenticalCount: 5, ExtraCount: 2}) != 0 {
		t.Fatal("expected exit code 0 when only ExtraCount > 0")
	}
	if verifyReportExitCode(&client.VerifyReport{MissingCount: 1}) != 1 {
		t.Fatal("expected exit code 1 when MissingCount > 0")
	}
	if verifyReportExitCode(&client.VerifyReport{ChangedCount: 1}) != 1 {
		t.Fatal("expected exit code 1 when ChangedCount > 0")
	}

	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	helloPath := filepath.Join(srcDir, "hello.txt")
	content := []byte("verified content")
	if err := os.WriteFile(helloPath, content, 0644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}

	mnem, err := crypto.GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic: %v", err)
	}
	cfgPath := filepath.Join(tmp, "client.yaml")
	dbPath := filepath.Join(tmp, "backup.db")
	if err := os.WriteFile(cfgPath, []byte("mnemonic: \""+mnem+"\"\n"), 0600); err != nil {
		t.Fatalf("write client.yaml: %v", err)
	}

	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	sum := blake3.Sum256(content)
	hashHex := hex.EncodeToString(sum[:])
	_, err = database.Exec(`INSERT INTO backups (id, start_time, end_time, status) VALUES (1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'completed')`)
	if err == nil {
		_, err = database.Exec(`INSERT INTO directories (id, full_path, first_seen, last_seen) VALUES (1, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`, srcDir)
	}
	if err == nil {
		_, err = database.Exec(`INSERT INTO files (id, dir_id, filename, deleted) VALUES (1, 1, 'hello.txt', 0)`)
	}
	if err == nil {
		_, err = database.Exec(`INSERT INTO file_versions (id, file_id, backup_id, mtime, size, hash_plain) VALUES (1, 1, 1, 1700000000, ?, ?)`, len(content), hashHex)
	}
	if err == nil {
		_, err = database.Exec(`INSERT INTO file_blobs (version_id, hash_encrypted, size, sequence, compressed) VALUES (1, 'deadbeef00000000000000000000000000000000000000000000000000000000', 64, 0, 1)`)
	}
	database.Close()
	if err != nil {
		t.Fatalf("seed backup.db: %v", err)
	}

	// 1. Intact verify -> exit code 0 (even if an extra local file is present!).
	if err := os.WriteFile(filepath.Join(srcDir, "extra.txt"), []byte("untracked"), 0644); err != nil {
		t.Fatalf("write extra.txt: %v", err)
	}
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "verify", srcDir); code != 0 {
		t.Fatalf("expected verify exit code 0 on intact files (+ extra), got %d:\n%s", code, out)
	}

	// 2. Corrupted local file -> verify MUST exit 1!
	if err := os.WriteFile(helloPath, []byte("corrupted!"), 0644); err != nil {
		t.Fatalf("corrupt hello.txt: %v", err)
	}
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "verify", srcDir); code != 1 {
		t.Fatalf("expected verify exit code 1 on changed file, got %d:\n%s", code, out)
	}

	// 3. History on existing file -> exit code 0; history on non-existent file -> exit code 1!
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "history", helloPath); code != 0 {
		t.Fatalf("expected history exit code 0 on existing file, got %d:\n%s", code, out)
	}
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "history", filepath.Join(srcDir, "no_such_file.txt")); code != 1 {
		t.Fatalf("expected history exit code 1 on missing file, got %d:\n%s", code, out)
	}

	// 4. Failed restore (fake-upload MockRPCClient returns missing chunks) -> exit code 1!
	restoreOut := filepath.Join(tmp, "restored")
	out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "-fake-upload", "restore", srcDir, restoreOut)
	if code != 1 || !strings.Contains(out, "Restore failed") {
		t.Fatalf("expected failed restore exit code 1, got %d:\n%s", code, out)
	}
}

type specialBundleCaptureRPC struct {
	client.MockRPCClient
	mu       sync.Mutex
	specials []rpc.Metadata
	blobs    map[string][]byte
}

func newSpecialBundleCaptureRPC() *specialBundleCaptureRPC {
	return &specialBundleCaptureRPC{blobs: make(map[string][]byte)}
}

func (s *specialBundleCaptureRPC) OfferItems(ctx context.Context, items []rpc.Metadata) (rpc.UploadPlan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var plan rpc.UploadPlan
	for i, it := range items {
		if _, exists := s.blobs[it.Hash]; !exists {
			plan.NeededIndices = append(plan.NeededIndices, int32(i))
			if it.IsSpecial {
				s.specials = append(s.specials, it)
			}
		}
	}
	return plan, nil
}

func (s *specialBundleCaptureRPC) UploadItemsStreamed(ctx context.Context, items []rpc.StreamItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, it := range items {
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(it.Data); err != nil {
			return err
		}
		s.blobs[hex.EncodeToString(it.Header.Hash[:])] = buf.Bytes()
	}
	return nil
}

func (s *specialBundleCaptureRPC) ListSpecialItems(ctx context.Context) ([]rpc.Metadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]rpc.Metadata, len(s.specials))
	copy(out, s.specials)
	return out, nil
}

func (s *specialBundleCaptureRPC) DownloadItems(ctx context.Context, hashes []string) ([]rpc.ItemData, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []rpc.ItemData
	var missing []string
	for _, h := range hashes {
		if data, ok := s.blobs[h]; ok {
			found = append(found, rpc.ItemData{
				Meta: rpc.Metadata{Hash: h, Size: int64(len(data)), IsSpecial: true},
				Data: data,
			})
		} else {
			missing = append(missing, h)
		}
	}
	return found, missing, nil
}

func TestUploadMetadataRequiresIntactDatabaseAndAllowsMissingOptionalConfig(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	key := crypto.Hash([]byte("metadata-bundle-completeness-key"))
	mockRPC := newSpecialBundleCaptureRPC()

	dbPath := filepath.Join(tmp, "backup.db")
	database, err := db.InitClientDB(dbPath)
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO backups (id, start_time, end_time, status) VALUES (1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'completed')`); err != nil {
		t.Fatalf("seed backup.db: %v", err)
	}
	_, _ = database.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	database.Close()

	cfgPath := filepath.Join(tmp, "client.yaml")
	if err := os.WriteFile(cfgPath, []byte("server_addr: /ip4/127.0.0.1/udp/4001/quic-v1\n"), 0600); err != nil {
		t.Fatalf("write client.yaml: %v", err)
	}

	// 1. Valid backup.db + client.yaml uploads special bundle #1 cleanly.
	if err := uploadMetadata(ctx, []string{dbPath, cfgPath}, key, mockRPC, false); err != nil {
		t.Fatalf("uploadMetadata valid bundle: %v", err)
	}
	if len(mockRPC.specials) != 1 {
		t.Fatalf("expected 1 uploaded special bundle, got %d", len(mockRPC.specials))
	}

	// 2. Missing backup.db with valid client.yaml MUST fail and NEVER upload a partial client.yaml-only bundle.
	missingDB := filepath.Join(tmp, "missing.db")
	if err := uploadMetadata(ctx, []string{missingDB, cfgPath}, key, mockRPC, false); err == nil {
		t.Fatalf("expected uploadMetadata to fail when backup.db is missing")
	}

	// 3. Empty (0-byte) backup.db MUST fail and NEVER upload.
	emptyDB := filepath.Join(tmp, "empty.db")
	if err := os.WriteFile(emptyDB, nil, 0600); err != nil {
		t.Fatalf("write empty.db: %v", err)
	}
	if err := uploadMetadata(ctx, []string{emptyDB, cfgPath}, key, mockRPC, false); err == nil {
		t.Fatalf("expected uploadMetadata to fail when backup.db is empty")
	}

	// 4. Directory path passed as backup.db or unreadable secondary config (directory instead of regular file) MUST fail.
	dirAsFile := filepath.Join(tmp, "not_a_file_dir")
	if err := os.MkdirAll(dirAsFile, 0755); err != nil {
		t.Fatalf("mkdir dirAsFile: %v", err)
	}
	if err := uploadMetadata(ctx, []string{dirAsFile, cfgPath}, key, mockRPC, false); err == nil {
		t.Fatalf("expected uploadMetadata to fail when db path is a directory")
	}
	if err := uploadMetadata(ctx, []string{dbPath, dirAsFile}, key, mockRPC, false); err == nil {
		t.Fatalf("expected uploadMetadata to fail when secondary config path exists as a non-regular file")
	}

	// Ensure none of the 4 error cases uploaded a broken special blob that could shadow version #1!
	if len(mockRPC.specials) != 1 {
		t.Fatalf("expected strictly 1 special bundle on server after rejected partial uploads, got %d", len(mockRPC.specials))
	}
	recoverDir1 := filepath.Join(tmp, "recover1")
	recDB, recCfg, recovered, err := client.RecoverClientBundle(ctx, mockRPC, key, recoverDir1, false)
	if err != nil || !recovered || recDB == "" || recCfg == "" {
		t.Fatalf("expected intact version #1 recovery of both backup.db and client.yaml, got db=%q cfg=%q recovered=%v err=%v",
			recDB, recCfg, recovered, err)
	}

	// 5. Valid backup.db + non-existent optional client.yaml (CLI-flag-only run) MUST still succeed!
	nonExistentCfg := filepath.Join(tmp, "does_not_exist_client.yaml")
	if err := uploadMetadata(ctx, []string{dbPath, nonExistentCfg}, key, mockRPC, false); err != nil {
		t.Fatalf("expected uploadMetadata with valid backup.db and non-existent optional client.yaml to succeed, got: %v", err)
	}
	if len(mockRPC.specials) != 2 {
		t.Fatalf("expected 2 special bundles after valid DB-only upload, got %d", len(mockRPC.specials))
	}
	recoverDir2 := filepath.Join(tmp, "recover2")
	recDB2, recCfg2, recovered2, err := client.RecoverClientBundle(ctx, mockRPC, key, recoverDir2, false)
	if err != nil || !recovered2 || recDB2 == "" || recCfg2 != "" {
		t.Fatalf("expected version #1 DB-only recovery to extract backup.db cleanly, got db=%q cfg=%q recovered=%v err=%v",
			recDB2, recCfg2, recovered2, err)
	}
}

func TestMountCLIFlagsAndValidation(t *testing.T) {
	out, code := runCLISubprocess(t, "help", "mount")
	if code != 0 {
		t.Fatalf("client help mount exited %d:\n%s", code, out)
	}
	if !strings.Contains(out, "--cache-mb") || !strings.Contains(out, "--allow-other") || !strings.Contains(out, "by-id/") {
		t.Fatalf("unexpected client help mount output:\n%s", out)
	}

	out, code = runCLISubprocess(t, "mount", "--help")
	if code != 0 || !strings.Contains(out, "Usage: client [global options] mount") {
		t.Fatalf("client mount --help failed (code=%d):\n%s", code, out)
	}

	// Missing mountpoint argument must fail before dialing server.
	out, code = runCLISubprocess(t, "mount")
	if code == 0 || !strings.Contains(out, "Usage: client mount") {
		t.Fatalf("expected usage error for missing mountpoint (code=%d):\n%s", code, out)
	}

	// Negative --cache-mb must fail cleanly.
	tmpDir := t.TempDir()
	out, code = runCLISubprocess(t, "mount", "--cache-mb", "-1", tmpDir)
	if code == 0 || !strings.Contains(out, "Invalid --cache-mb") {
		t.Fatalf("expected invalid --cache-mb error (code=%d):\n%s", code, out)
	}

	// Non-existent mountpoint must fail with mkdir hint before dialing server.
	missingDir := filepath.Join(tmpDir, "does_not_exist")
	out, code = runCLISubprocess(t, "mount", missingDir)
	if code == 0 || !strings.Contains(out, "does not exist") {
		t.Fatalf("expected missing mountpoint error (code=%d):\n%s", code, out)
	}
}

func TestBackupHooksCLIE2E(t *testing.T) {
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "data")
	if err := os.MkdirAll(srcDir, 0755); err != nil {
		t.Fatalf("mkdir srcDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "existing.txt"), []byte("hello"), 0644); err != nil {
		t.Fatalf("write existing.txt: %v", err)
	}

	mnemonic, err := crypto.GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic: %v", err)
	}

	preGenerated := filepath.Join(srcDir, "generated_by_pre_hook.txt")
	postMarker := filepath.Join(tmp, "post.txt")
	errMarker := filepath.Join(tmp, "err.txt")
	finMarker := filepath.Join(tmp, "fin.txt")

	cfgPath := filepath.Join(tmp, "client.yaml")
	dbPath := filepath.Join(tmp, "backup.db")
	cfgYAML := "mnemonic: \"" + mnemonic + "\"\n" +
		"host_name: \"hook-host\"\n" +
		"hooks:\n" +
		"  timeout: \"30s\"\n" +
		"  pre_backup:\n" +
		"    - 'printf \"from-pre-hook\" > \"" + preGenerated + "\"'\n" +
		"  post_backup:\n" +
		"    - 'printf \"%s:%s:%s\" \"$TBR_BACKUP_ID\" \"$TBR_BACKUP_STATUS\" \"$TBR_FILES_CHANGED\" > \"" + postMarker + "\"'\n" +
		"  on_error:\n" +
		"    - 'printf \"%s\" \"$TBR_HOOK_ERROR\" > \"" + errMarker + "\"'\n" +
		"  finally:\n" +
		"    - 'rm -f \"" + preGenerated + "\" && printf \"cleaned:%s\" \"$TBR_BACKUP_STATUS\" > \"" + finMarker + "\"'\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0600); err != nil {
		t.Fatalf("write client.yaml: %v", err)
	}

	// 1. Happy path: pre_backup creates file before crawl, post_backup records metrics, finally removes temp file.
	out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "-fake-upload", "backup", srcDir)
	if code != 0 {
		t.Fatalf("backup with hooks failed (code=%d):\n%s", code, out)
	}
	if _, err := os.Stat(preGenerated); !os.IsNotExist(err) {
		t.Fatalf("expected finally hook to remove %s", preGenerated)
	}
	postBytes, err := os.ReadFile(postMarker)
	if err != nil {
		t.Fatalf("expected post_backup marker: %v", err)
	}
	if got := string(postBytes); got != "1:completed:2" {
		t.Fatalf("post_backup marker = %q, want %q", got, "1:completed:2")
	}
	if _, err := os.Stat(errMarker); !os.IsNotExist(err) {
		t.Fatalf("on_error should not have run on clean backup")
	}
	finBytes, err := os.ReadFile(finMarker)
	if err != nil || string(finBytes) != "cleaned:completed" {
		t.Fatalf("finally marker = %q, err=%v", string(finBytes), err)
	}

	// Confirm the file created by pre_backup was actually backed up into backup.db!
	lsOut, lsCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "ls")
	if lsCode != 0 || !strings.Contains(lsOut, "generated_by_pre_hook.txt") {
		t.Fatalf("expected backup.db to contain pre-hook generated file (code=%d):\n%s", lsCode, lsOut)
	}

	// 2. --dry-run and --no-hooks must skip all hooks.
	_ = os.Remove(postMarker)
	_ = os.Remove(finMarker)
	dryOut, dryCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "-fake-upload", "backup", "--dry-run", srcDir)
	if dryCode != 0 || !strings.Contains(dryOut, "Dry-run: skipping") {
		t.Fatalf("expected --dry-run to skip hooks (code=%d):\n%s", dryCode, dryOut)
	}
	if _, err := os.Stat(postMarker); !os.IsNotExist(err) {
		t.Fatalf("post_backup should not run during --dry-run")
	}

	noHookOut, noHookCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "-fake-upload", "backup", "--no-hooks", srcDir)
	if noHookCode != 0 {
		t.Fatalf("--no-hooks backup failed (code=%d):\n%s", noHookCode, noHookOut)
	}
	if _, err := os.Stat(postMarker); !os.IsNotExist(err) {
		t.Fatalf("post_backup should not run when --no-hooks is passed")
	}

	// 3. Failing --pre-hook aborts backup before creating a backup row, runs on_error & finally, skips post_backup.
	db2Path := filepath.Join(tmp, "backup_fail.db")
	failPost := filepath.Join(tmp, "fail_post.txt")
	failErr := filepath.Join(tmp, "fail_err.txt")
	failFin := filepath.Join(tmp, "fail_fin.txt")
	cleanCfg := filepath.Join(tmp, "clean.yaml")
	if err := os.WriteFile(cleanCfg, []byte("mnemonic: \""+mnemonic+"\"\n"), 0600); err != nil {
		t.Fatalf("write clean.yaml: %v", err)
	}
	failOut, failCode := runCLISubprocess(t,
		"-config", cleanCfg, "-db", db2Path, "-fake-upload", "backup",
		"--pre-hook", "exit 7",
		"--post-hook", "echo nope > "+failPost,
		"--on-error-hook", "printf err:%s \"$TBR_BACKUP_STATUS\" > "+failErr,
		"--finally-hook", "printf fin:%s \"$TBR_BACKUP_STATUS\" > "+failFin,
		srcDir,
	)
	if failCode == 0 {
		t.Fatalf("expected failing --pre-hook to exit non-zero:\n%s", failOut)
	}
	if _, err := os.Stat(failPost); !os.IsNotExist(err) {
		t.Fatalf("post_backup should not run when pre_backup fails")
	}
	if b, err := os.ReadFile(failErr); err != nil || string(b) != "err:failed" {
		t.Fatalf("on_error marker = %q, err=%v", string(b), err)
	}
	if b, err := os.ReadFile(failFin); err != nil || string(b) != "fin:failed" {
		t.Fatalf("finally marker = %q, err=%v", string(b), err)
	}
	// Verify zero backups were recorded in db2Path.
	db2, err := db.InitClientDB(db2Path)
	if err != nil {
		t.Fatalf("open db2: %v", err)
	}
	defer db2.Close()
	var backupCount int
	if err := db2.QueryRow("SELECT COUNT(*) FROM backups").Scan(&backupCount); err != nil {
		t.Fatalf("count backups: %v", err)
	}
	if backupCount != 0 {
		t.Fatalf("expected 0 backup rows after aborted pre-hook, got %d", backupCount)
	}
}

func runCLISubprocessWithStdin(t *testing.T, stdinData []byte, cliArgs ...string) (string, int) {
	t.Helper()
	cmdArgs := append([]string{"-test.run=^TestCLIHelperProcess$", "--"}, cliArgs...)
	cmd := exec.Command(os.Args[0], cmdArgs...)
	cmd.Env = append(os.Environ(), "TBR_CLI_HELPER_PROCESS=1")
	if stdinData != nil {
		cmd.Stdin = bytes.NewReader(stdinData)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return string(out), exitErr.ExitCode()
		}
		t.Fatalf("failed to run CLI subprocess: %v", err)
	}
	return string(out), 0
}

func TestBackupStdinAndRestoreStdoutCLI(t *testing.T) {
	tmp := t.TempDir()
	mnemonic, err := crypto.GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic: %v", err)
	}
	cfgPath := filepath.Join(tmp, "client.yaml")
	dbPath := filepath.Join(tmp, "backup.db")
	if err := os.WriteFile(cfgPath, []byte("mnemonic: \""+mnemonic+"\"\n"), 0600); err != nil {
		t.Fatalf("write client.yaml: %v", err)
	}

	// 1. Validation errors.
	if out, code := runCLISubprocessWithStdin(t, nil, "-config", cfgPath, "-db", dbPath, "backup", "--stdin-filename", "db.sql"); code == 0 || !strings.Contains(out, "--stdin-filename requires --stdin") {
		t.Fatalf("expected error for --stdin-filename without --stdin (code=%d):\n%s", code, out)
	}
	if out, code := runCLISubprocessWithStdin(t, nil, "-config", cfgPath, "-db", dbPath, "backup", "--stdin", tmp); code == 0 || !strings.Contains(out, "cannot be combined with directory arguments") {
		t.Fatalf("expected error for --stdin with dir arg (code=%d):\n%s", code, out)
	}
	if out, code := runCLISubprocessWithStdin(t, nil, "-config", cfgPath, "-db", dbPath, "-fake-upload", "restore", "--stdout", "/stdin/db.sql", tmp); code == 0 || !strings.Contains(out, "cannot specify a destination directory with --stdout") {
		t.Fatalf("expected error for restore --stdout with dest dir (code=%d):\n%s", code, out)
	}

	// 2. Pipe real payload into `client backup --stdin --stdin-filename postgres/mydb.sql`.
	payload := []byte("-- SQL dump header\nCREATE TABLE items (id INT);\nINSERT INTO items VALUES (1), (2), (3);\n")
	out, code := runCLISubprocessWithStdin(t, payload, "-config", cfgPath, "-db", dbPath, "-fake-upload", "backup", "--stdin", "--stdin-filename", "postgres/mydb.sql")
	if code != 0 {
		t.Fatalf("backup --stdin failed (code=%d):\n%s", code, out)
	}
	if !strings.Contains(out, "/stdin/postgres/mydb.sql") {
		t.Fatalf("expected backup --stdin summary to report /stdin/postgres/mydb.sql:\n%s", out)
	}

	// 3. Verify `client ls` and `client history postgres/mydb.sql` (shorthand fallback!) find it.
	lsOut, lsCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "ls")
	if lsCode != 0 || !strings.Contains(lsOut, "/stdin/postgres/mydb.sql") {
		t.Fatalf("expected client ls to show /stdin/postgres/mydb.sql (code=%d):\n%s", lsCode, lsOut)
	}
	histOut, histCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "history", "postgres/mydb.sql")
	if histCode != 0 || !strings.Contains(histOut, "Version History for mydb.sql") || !strings.Contains(histOut, "88") {
		t.Fatalf("expected client history shorthand 'postgres/mydb.sql' to resolve /stdin/postgres/mydb.sql (code=%d):\n%s", histCode, histOut)
	}
}

func TestBandwidthLimitPrecedenceAndCLIValidation(t *testing.T) {
	cfg := &config.ClientConfig{}
	cfg.Server.MaxUploadKBPS = 500
	cfg.Server.MaxDownloadKBPS = 1000

	// 1. Inherits from client.yaml when CLI flags omitted.
	up, down, err := resolveEffectiveBandwidthLimits(cfg, "", "", "", "")
	if err != nil || up != 500*1024 || down != 1000*1024 {
		t.Fatalf("config defaults = (%d, %d, %v), want (%d, %d, nil)", up, down, err, 500*1024, 1000*1024)
	}

	// 2. Global CLI overrides client.yaml; subcommand CLI overrides global (including "0" = unlimited).
	up, down, err = resolveEffectiveBandwidthLimits(cfg, "5M", "10Mbps", "0", "2M")
	if err != nil || up != 0 || down != 2*1024*1024 {
		t.Fatalf("precedence override = (%d, %d, %v), want (0, %d, nil)", up, down, err, 2*1024*1024)
	}

	// 3. Invalid units fail fast via CLI (both global and subcommand positions).
	tmp := t.TempDir()
	out, code := runCLISubprocess(t, "--limit-upload", "badunit", "backup", tmp)
	if code == 0 || !strings.Contains(out, "Invalid bandwidth limit") {
		t.Fatalf("expected invalid global --limit-upload error (code=%d):\n%s", code, out)
	}
	out, code = runCLISubprocess(t, "backup", "--limit-download", "-5M", tmp)
	if code == 0 || !strings.Contains(out, "Invalid bandwidth limit") {
		t.Fatalf("expected invalid subcommand --limit-download error (code=%d):\n%s", code, out)
	}
}

func TestPinUnpinListLsPinnedAndStatusOfflineCLI(t *testing.T) {
	tmp := t.TempDir()
	mnemonic, err := crypto.GenerateMnemonic()
	if err != nil {
		t.Fatalf("GenerateMnemonic: %v", err)
	}
	cfgPath := filepath.Join(tmp, "client.yaml")
	dbPath := filepath.Join(tmp, "backup.db")
	srcDir := filepath.Join(tmp, "src")
	archiveDir := filepath.Join(srcDir, "old-project")
	if err := os.MkdirAll(archiveDir, 0755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "keep.txt"), []byte("live file"), 0644); err != nil {
		t.Fatalf("write keep.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(archiveDir, "report.txt"), []byte("archived report payload for pin test"), 0644); err != nil {
		t.Fatalf("write report.txt: %v", err)
	}
	if err := os.WriteFile(cfgPath, []byte("mnemonic: \""+mnemonic+"\"\n"), 0600); err != nil {
		t.Fatalf("write client.yaml: %v", err)
	}

	// 1. Run backup #1 with -fake-upload.
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "-fake-upload", "backup", srcDir); code != 0 {
		t.Fatalf("backup #1 failed (code=%d):\n%s", code, out)
	}

	// 2. Delete old-project locally and run backup #2 so it's marked deleted.
	if err := os.RemoveAll(archiveDir); err != nil {
		t.Fatalf("RemoveAll archiveDir: %v", err)
	}
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "-fake-upload", "backup", srcDir); code != 0 {
		t.Fatalf("backup #2 failed (code=%d):\n%s", code, out)
	}

	// 3. Pinning a non-existent path fails cleanly.
	if out, code := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "pin", filepath.Join(srcDir, "does-not-exist")); code == 0 || !strings.Contains(out, "not found in backup database") {
		t.Fatalf("expected non-existent path pin error (code=%d):\n%s", code, out)
	}

	// 4. Pin deleted old-project with --all-versions.
	pinOut, pinCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "pin", "--all-versions", archiveDir)
	if pinCode != 0 || !strings.Contains(pinOut, "Pinned "+archiveDir) || !strings.Contains(pinOut, "mode: all-versions") || !strings.Contains(pinOut, "state: deleted") {
		t.Fatalf("pin --all-versions failed (code=%d):\n%s", pinCode, pinOut)
	}

	// 5. `client pin --list` lists the pinned path and deduplicated Total Pinned footer.
	listOut, listCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "pin", "--list")
	if listCode != 0 || !strings.Contains(listOut, archiveDir) || !strings.Contains(listOut, "all-versions") || !strings.Contains(listOut, "Total Pinned: 1 path(s)") {
		t.Fatalf("pin --list failed (code=%d):\n%s", listCode, listOut)
	}

	// 6. `client ls --pinned` shows the deleted pinned file with del,pinned status.
	lsOut, lsCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "ls", "--pinned")
	if lsCode != 0 || !strings.Contains(lsOut, "del,pinned") || !strings.Contains(lsOut, filepath.Join(archiveDir, "report.txt")) || strings.Contains(lsOut, "keep.txt") {
		t.Fatalf("ls --pinned unexpected output (code=%d):\n%s", lsCode, lsOut)
	}

	// 7. `client status --offline` shows local totals including Pinned Storage.
	stOut, stCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "status", "--offline")
	if stCode != 0 ||
		!strings.Contains(stOut, "=== Client Backup & Storage Summary ===") ||
		!strings.Contains(stOut, "Completed Backups:") ||
		!strings.Contains(stOut, "Total Retained Storage:") ||
		!strings.Contains(stOut, "Pinned Storage:") ||
		!strings.Contains(stOut, "1 pinned path(s)") {
		t.Fatalf("status --offline unexpected output (code=%d):\n%s", stCode, stOut)
	}

	// 8. Unpinning a nested child reports covering parent and exits non-zero.
	childOut, childCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "unpin", filepath.Join(archiveDir, "report.txt"))
	if childCode == 0 || !strings.Contains(childOut, "covered by pinned parent "+archiveDir) {
		t.Fatalf("expected covering parent message for nested unpin (code=%d):\n%s", childCode, childOut)
	}

	// 9. Unpinning archiveDir succeeds and warns about deleted files; status --offline now shows 0 pinned paths.
	unpinOut, unpinCode := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "unpin", archiveDir)
	if unpinCode != 0 || !strings.Contains(unpinOut, "Unpinned "+archiveDir) || !strings.Contains(unpinOut, "keep_deleted_days") {
		t.Fatalf("unpin failed (code=%d):\n%s", unpinCode, unpinOut)
	}
	stOut2, stCode2 := runCLISubprocess(t, "-config", cfgPath, "-db", dbPath, "status", "--offline")
	if stCode2 != 0 || !strings.Contains(stOut2, "Pinned Storage:") || !strings.Contains(stOut2, "0 pinned paths") {
		t.Fatalf("expected 0 pinned paths after unpin (code=%d):\n%s", stCode2, stOut2)
	}
}
