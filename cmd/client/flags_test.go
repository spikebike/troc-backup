package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"lukechampine.com/blake3"
	"p2p-backup/internal/client"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/db"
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
