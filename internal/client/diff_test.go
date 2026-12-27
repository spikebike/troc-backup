package client

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientdb "p2p-backup/internal/db"
)

func TestDiffSnapshotsAddedRemovedModifiedMetadataAndFilters(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDir := filepath.Join(tmp, "src")

	docsDir := filepath.Join(srcDir, "docs")
	docsOtherDir := filepath.Join(srcDir, "docs_other")
	ephemeralEmptyDir := filepath.Join(srcDir, "ephemeral_empty")
	for _, d := range []string{docsDir, docsOtherDir, ephemeralEmptyDir} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	writeWithTime := func(path string, content string, perm os.FileMode, sec int64) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatalf("mkdir parent %s: %v", path, err)
		}
		if err := os.WriteFile(path, []byte(content), perm); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		if err := os.Chmod(path, perm); err != nil {
			t.Fatalf("chmod %s: %v", path, err)
		}
		tm := time.Unix(sec, 0)
		if err := os.Chtimes(path, tm, tm); err != nil {
			t.Fatalf("chtimes %s: %v", path, err)
		}
	}

	unchangedFile := filepath.Join(docsDir, "unchanged.txt")
	resizedFile := filepath.Join(docsDir, "resized.txt")
	sameLenEdited := filepath.Join(docsDir, "same_len.txt")
	removedInB2 := filepath.Join(docsDir, "removed_in_b2.txt")
	chmodOnlyFile := filepath.Join(docsDir, "chmod_only.txt")
	fileToLink := filepath.Join(docsOtherDir, "morph.txt")

	writeWithTime(unchangedFile, "stay-identical", 0644, 1700100001)
	writeWithTime(resizedFile, "short-v1", 0644, 1700100002)
	writeWithTime(sameLenEdited, "AAAA-1111", 0644, 1700100003)
	writeWithTime(removedInB2, "gone-in-b2-payload", 0644, 1700100004)
	writeWithTime(chmodOnlyFile, "same-bytes-chmod-only", 0644, 1700100005)
	writeWithTime(fileToLink, "was-regular-file", 0644, 1700100006)

	database, err := clientdb.InitClientDB(filepath.Join(tmp, "backup.db"))
	if err != nil {
		t.Fatalf("InitClientDB: %v", err)
	}
	defer database.Close()

	key := bytes.Repeat([]byte{0x42}, 32)
	rpc := newMemBlobRPC()

	// Single-backup DB must return a clear error when DiffSnapshots(0, 0) is called.
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 1, true)
	if _, err := DiffSnapshots(ctx, database, DiffOptions{}); err == nil || !strings.Contains(err.Error(), "at least 2 backups") {
		t.Fatalf("expected <2 backups error for auto diff, got: %v", err)
	}

	// Mutate for Backup #2:
	// - Resize resized.txt (8 -> 24 bytes)
	// - Same-size content edit on same_len.txt (9 -> 9 bytes, new mtime)
	// - Delete removed_in_b2.txt and rmdir ephemeral_empty
	// - Add docs/added_in_b2.txt + empty dir src/added_empty_b2
	// - Chmod-only change on chmod_only.txt (0644 -> 0600, same mtime & content!)
	// - Replace docs_other/morph.txt regular file with a symlink!
	addedInB2 := filepath.Join(docsDir, "added_in_b2.txt")
	addedEmptyDir := filepath.Join(srcDir, "added_empty_b2")
	writeWithTime(resizedFile, "much-longer-version-2!!!", 0644, 1700200002)
	writeWithTime(sameLenEdited, "BBBB-2222", 0644, 1700200003)
	if err := os.Remove(removedInB2); err != nil {
		t.Fatalf("remove removedInB2: %v", err)
	}
	if err := os.Remove(ephemeralEmptyDir); err != nil {
		t.Fatalf("rmdir ephemeralEmptyDir: %v", err)
	}
	writeWithTime(addedInB2, "brand-new-file-b2", 0644, 1700200010)
	if err := os.MkdirAll(addedEmptyDir, 0700); err != nil {
		t.Fatalf("mkdir addedEmptyDir: %v", err)
	}
	if err := os.Chmod(chmodOnlyFile, 0600); err != nil {
		t.Fatalf("chmod chmodOnlyFile: %v", err)
	}
	if err := os.Remove(fileToLink); err != nil {
		t.Fatalf("remove fileToLink: %v", err)
	}
	if err := os.Symlink("../docs/unchanged.txt", fileToLink); err != nil {
		t.Fatalf("symlink fileToLink: %v", err)
	}

	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 2, true)

	// 1. Default auto-diff (0 -> 0 resolves to #1 -> #2), IncludeMetadata=false.
	repDefault, err := DiffSnapshots(ctx, database, DiffOptions{})
	if err != nil {
		t.Fatalf("DiffSnapshots default: %v", err)
	}
	if repDefault.OldBackupID != 1 || repDefault.NewBackupID != 2 {
		t.Fatalf("expected auto backup IDs 1 -> 2, got %d -> %d", repDefault.OldBackupID, repDefault.NewBackupID)
	}
	if repDefault.AddedFiles != 1 || repDefault.RemovedFiles != 1 || repDefault.ModifiedFiles != 3 ||
		repDefault.MetadataFiles != 1 || repDefault.UnchangedFiles != 1 {
		t.Fatalf("unexpected file counts in #1->#2 diff: %+v", repDefault)
	}
	if repDefault.AddedDirs != 1 || repDefault.RemovedDirs != 1 {
		t.Fatalf("expected +1 added dir and -1 removed dir, got +%d / -%d", repDefault.AddedDirs, repDefault.RemovedDirs)
	}
	for _, e := range repDefault.Entries {
		if e.Kind == DiffMetadata {
			t.Fatalf("expected DiffMetadata entries omitted when IncludeMetadata=false, found %+v", e)
		}
	}

	// 2. IncludeMetadata=true lists chmod_only.txt with "mode 0644 -> 0600".
	repMeta, err := DiffSnapshots(ctx, database, DiffOptions{
		OldBackupID:     1,
		NewBackupID:     2,
		IncludeMetadata: true,
	})
	if err != nil {
		t.Fatalf("DiffSnapshots metadata: %v", err)
	}
	foundChmod := false
	for _, e := range repMeta.Entries {
		if e.Path == chmodOnlyFile && e.Kind == DiffMetadata && strings.Contains(e.Detail, "mode 0644 -> 0600") {
			foundChmod = true
		}
	}
	if !foundChmod {
		t.Fatalf("expected chmod_only.txt metadata diff 'mode 0644 -> 0600', entries=%+v", repMeta.Entries)
	}

	// Verify rendered output contains +, -, M, U markers and summary.
	var rendered bytes.Buffer
	FormatDiffReport(&rendered, repMeta, false, true)
	outStr := rendered.String()
	for _, needle := range []string{
		"Snapshot Diff: Backup #1 -> Backup #2",
		"+ " + addedInB2,
		"- " + removedInB2,
		"M " + resizedFile,
		"M " + sameLenEdited,
		"M " + fileToLink,
		"U " + chmodOnlyFile,
	} {
		if !strings.Contains(outStr, needle) {
			t.Fatalf("expected rendered diff output to contain %q, got:\n%s", needle, outStr)
		}
	}

	// 3. PathFilter on docsDir must strictly exclude sibling docs_other/morph.txt!
	repFiltered, err := DiffSnapshots(ctx, database, DiffOptions{
		OldBackupID: 1,
		NewBackupID: 2,
		PathFilter:  docsDir,
	})
	if err != nil {
		t.Fatalf("DiffSnapshots filtered: %v", err)
	}
	if repFiltered.ModifiedFiles != 2 {
		t.Fatalf("expected 2 modified files under docsDir (excluding docs_other/morph.txt), got %+v", repFiltered)
	}
	for _, e := range repFiltered.Entries {
		if strings.Contains(e.Path, "docs_other") {
			t.Fatalf("sibling prefix collision: docsDir filter matched %s", e.Path)
		}
	}

	// 4. Backup #3 with one new file -> verify (1, 0) diffs #1 -> #3, while (0, 0) diffs #2 -> #3.
	addedInB3 := filepath.Join(docsDir, "added_in_b3.txt")
	writeWithTime(addedInB3, "b3-only", 0644, 1700300001)
	runTestBackupCycle(t, database, rpc, key, srcDir, 64*1024, 3, true)

	repAuto23, err := DiffSnapshots(ctx, database, DiffOptions{})
	if err != nil {
		t.Fatalf("DiffSnapshots auto #2->#3: %v", err)
	}
	if repAuto23.OldBackupID != 2 || repAuto23.NewBackupID != 3 || repAuto23.AddedFiles != 1 || repAuto23.RemovedFiles != 0 || repAuto23.ModifiedFiles != 0 {
		t.Fatalf("unexpected auto #2->#3 report: %+v", repAuto23)
	}

	rep1ToLatest, err := DiffSnapshots(ctx, database, DiffOptions{OldBackupID: 1})
	if err != nil {
		t.Fatalf("DiffSnapshots #1->latest: %v", err)
	}
	if rep1ToLatest.OldBackupID != 1 || rep1ToLatest.NewBackupID != 3 || rep1ToLatest.AddedFiles != 2 {
		t.Fatalf("expected #1->#3 with 2 added files, got %+v", rep1ToLatest)
	}
}
