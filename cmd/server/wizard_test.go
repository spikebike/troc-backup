package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"p2p-backup/internal/config"
	"p2p-backup/internal/wizard"
)

func TestGuidedServerWizardPairedLocalClient(t *testing.T) {
	dir := t.TempDir()
	srvCfgPath := filepath.Join(dir, "server.yaml")
	cliCfgPath := filepath.Join(dir, "client.yaml")

	// Answers walk through every step of runGuidedServerWizard + paired client:
	answers := strings.Join([]string{
		"",                  // Step 1: blank -> generate new server mnemonic
		"skip",              // server mnemonic 2-word check -> skip
		"0.0.0.0:9095",      // Step 2: listen address
		"my_blobs",          // blob_store_dir
		"250",               // max_storage_gb
		"y",                 // Step 3: auto-adopt DHT peers
		"y",                 // Step 4: keep_local_copy
		"y",                 // enable status web UI
		"y",                 // Step 5: create paired client.yaml
		cliCfgPath,          // client.yaml path
		"1",                 // client mode: Group (cross-host dedup)
		"workstation-1",     // host name
		"",                  // blank -> generate new group mnemonic
		"skip",              // client mnemonic 2-word check -> skip
		"~/docs, ~/code",    // backup directories
		"y",                 // enable automatic cache exclusions
		"~/models, *.iso",   // extra excludes
		"y",                 // enable zstd compression
		"2",                 // retention: GFS + auto-prune
	}, "\n") + "\n"

	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader(answers), &out)

	res, err := runGuidedServerWizard(p, serverWizardInput{
		ConfigPath: srvCfgPath,
		PickWords:  func(n int) (int, int) { return 0, 1 },
	})
	if err != nil {
		t.Fatalf("runGuidedServerWizard failed: %v\noutput:\n%s", err, out.String())
	}
	if res.RecoverMnemonic != "" {
		t.Fatalf("expected fresh setup, got RecoverMnemonic")
	}
	if res.ServerResult == nil || res.ClientResult == nil {
		t.Fatalf("expected both ServerResult and ClientResult, got %+v", res)
	}

	// Verify 0600 permissions on both files.
	for _, path := range []string{srvCfgPath, cliCfgPath} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("%s perm = %o, want 0600", path, st.Mode().Perm())
		}
	}

	srvCfg, err := config.LoadServerConfig(srvCfgPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	cliCfg, err := config.LoadClientConfig(cliCfgPath)
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}

	// Cross-wiring verification: admin keys in server.yaml match client identity,
	// and server keys in client.yaml match server identity.
	if srvCfg.AdminPublicKey != res.ClientResult.ClientIdentity.PubKeyHex {
		t.Fatalf("admin_public_key mismatch: %q vs %q", srvCfg.AdminPublicKey, res.ClientResult.ClientIdentity.PubKeyHex)
	}
	if srvCfg.AdminPQPublicKey != res.ClientResult.ClientIdentity.PQKeyFingerprint {
		t.Fatalf("admin_pq_public_key mismatch")
	}
	if cliCfg.Server.Address != "127.0.0.1:9095" {
		t.Fatalf("expected paired client server.address 127.0.0.1:9095, got %q", cliCfg.Server.Address)
	}
	if cliCfg.Server.ExpectedServerKey != res.ServerResult.Identity.PubKeyHex {
		t.Fatalf("expected_server_key mismatch")
	}
	if cliCfg.Server.ExpectedServerPQKey != res.ServerResult.Identity.PQKeyFingerprint {
		t.Fatalf("expected_server_pq_key mismatch")
	}

	// Verify server choices persisted cleanly.
	if srvCfg.Storage.BlobStoreDir != "my_blobs" || srvCfg.Storage.MaxStorageGB != 250 || !srvCfg.Storage.KeepLocalCopy {
		t.Fatalf("unexpected server storage config: %+v", srvCfg.Storage)
	}
	if !srvCfg.Discovery.Enabled || !srvCfg.Adoption.Enabled || !srvCfg.StatusWeb.Enabled {
		t.Fatalf("expected discovery/adoption/status_web enabled: disc=%v adopt=%v web=%v",
			srvCfg.Discovery.Enabled, srvCfg.Adoption.Enabled, srvCfg.StatusWeb.Enabled)
	}

	// Verify client choices persisted cleanly (group mode keeps mnemonic off-disk!).
	if cliCfg.Mnemonic != "" {
		t.Fatalf("group mode client.yaml must NOT persist 24-word mnemonic on disk")
	}
	if cliCfg.HostName != "workstation-1" || cliCfg.HostKey == "" || cliCfg.Crypto.SharedKey == "" {
		t.Fatalf("expected derived host_key + shared_key in group mode, got host=%q key=%q shared=%q",
			cliCfg.HostName, cliCfg.HostKey, cliCfg.Crypto.SharedKey)
	}
	if len(cliCfg.BackupDirectories) != 2 || cliCfg.BackupDirectories[0].Path != "~/docs" || cliCfg.BackupDirectories[1].Path != "~/code" {
		t.Fatalf("unexpected backup_directories: %+v", cliCfg.BackupDirectories)
	}
	if !cliCfg.EffectiveExcludeCaches() || !cliCfg.Retention.AutoPrune {
		t.Fatalf("expected exclude_caches=true and auto_prune=true")
	}
	foundCustom := false
	for _, ex := range cliCfg.Excludes {
		if ex == "~/models" {
			foundCustom = true
		}
	}
	if !foundCustom {
		t.Fatalf("expected ~/models in global excludes, got %v", cliCfg.Excludes)
	}
}

func TestGuidedServerWizardManualPeersNoClient(t *testing.T) {
	dir := t.TempDir()
	srvCfgPath := filepath.Join(dir, "server.yaml")

	answers := strings.Join([]string{
		"",     // generate new server mnemonic
		"skip", // word check
		"",     // default listen address
		"",     // default blob dir
		"0",    // uncapped storage
		"n",    // manual peers only (no auto-adopt)
		"n",    // keep_local_copy = false
		"n",    // disable web dashboard
		"n",    // skip paired client
	}, "\n") + "\n"

	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader(answers), &out)

	res, err := runGuidedServerWizard(p, serverWizardInput{ConfigPath: srvCfgPath})
	if err != nil {
		t.Fatalf("runGuidedServerWizard failed: %v", err)
	}
	if res.ClientResult != nil {
		t.Fatalf("expected no paired client when user answered 'n'")
	}

	srvCfg, err := config.LoadServerConfig(srvCfgPath)
	if err != nil {
		t.Fatalf("LoadServerConfig: %v", err)
	}
	if srvCfg.Adoption.Enabled || srvCfg.Discovery.Enabled || srvCfg.Storage.KeepLocalCopy || srvCfg.StatusWeb.Enabled {
		t.Fatalf("expected manual/off-site-only/no-web flags to be false, got adopt=%v disc=%v local=%v web=%v",
			srvCfg.Adoption.Enabled, srvCfg.Discovery.Enabled, srvCfg.Storage.KeepLocalCopy, srvCfg.StatusWeb.Enabled)
	}
}

func TestGuidedServerWizardExistingConfigPromptsUpFront(t *testing.T) {
	dir := t.TempDir()
	srvCfgPath := filepath.Join(dir, "server.yaml")
	original := []byte("# existing server config\n")
	if err := os.WriteFile(srvCfgPath, original, 0600); err != nil {
		t.Fatalf("seed server.yaml: %v", err)
	}

	// 1. Declining overwrite must abort immediately BEFORE Step 1 and leave server.yaml untouched.
	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader("n\n"), &out)
	if _, err := runGuidedServerWizard(p, serverWizardInput{ConfigPath: srvCfgPath}); err == nil {
		t.Fatalf("expected error when declining overwrite of existing server.yaml")
	}
	if strings.Contains(out.String(), "Step 1:") {
		t.Fatalf("wizard should fail before Step 1 when overwrite is declined; output:\n%s", out.String())
	}
	gotBytes, err := os.ReadFile(srvCfgPath)
	if err != nil || !bytes.Equal(gotBytes, original) {
		t.Fatalf("existing server.yaml was modified after declining overwrite")
	}

	// 2. Confirming overwrite proceeds and replaces server.yaml cleanly.
	answers := strings.Join([]string{
		"y",    // Confirm overwrite of existing server.yaml
		"",     // Generate new server mnemonic
		"skip", // Word check
		"",     // Default listen
		"",     // Default blob dir
		"0",    // Uncapped storage
		"n",    // Manual peers
		"n",    // Off-site only
		"n",    // No status web
		"n",    // No paired client
	}, "\n") + "\n"
	out.Reset()
	p = wizard.NewPrompter(strings.NewReader(answers), &out)
	res, err := runGuidedServerWizard(p, serverWizardInput{ConfigPath: srvCfgPath})
	if err != nil {
		t.Fatalf("expected confirmed overwrite to succeed, got: %v", err)
	}
	if !res.OverwriteConfirmed {
		t.Fatalf("expected OverwriteConfirmed=true")
	}
	updated, err := config.LoadServerConfig(srvCfgPath)
	if err != nil || updated.Mnemonic == "" {
		t.Fatalf("expected newly generated server.yaml after confirmed overwrite, err=%v", err)
	}
}

func TestGuidedServerWizardExistingPairedClientAbortsBeforeClientPrompts(t *testing.T) {
	dir := t.TempDir()
	srvCfgPath := filepath.Join(dir, "server.yaml")
	cliCfgPath := filepath.Join(dir, "client.yaml")
	originalClient := []byte("# existing client config\n")
	if err := os.WriteFile(cliCfgPath, originalClient, 0600); err != nil {
		t.Fatalf("seed client.yaml: %v", err)
	}

	answers := strings.Join([]string{
		"",         // Generate new server mnemonic
		"skip",     // Word check
		"",         // Listen
		"",         // Blob dir
		"100",      // Max storage
		"n",        // Manual peers
		"y",        // Keep local copy
		"n",        // No status web
		"y",        // Create paired client
		cliCfgPath, // Points to existing client.yaml
		"n",        // Decline overwriting existing client.yaml
	}, "\n") + "\n"

	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader(answers), &out)
	if _, err := runGuidedServerWizard(p, serverWizardInput{ConfigPath: srvCfgPath}); err == nil {
		t.Fatalf("expected error when declining overwrite of existing client.yaml")
	}
	if strings.Contains(out.String(), "Client Identity & Cross-Host Deduplication") {
		t.Fatalf("wizard should abort before paired-client identity prompts; output:\n%s", out.String())
	}
	gotCli, err := os.ReadFile(cliCfgPath)
	if err != nil || !bytes.Equal(gotCli, originalClient) {
		t.Fatalf("existing client.yaml was modified after declining overwrite")
	}
	if _, err := os.Stat(srvCfgPath); !os.IsNotExist(err) {
		t.Fatalf("server.yaml should not have been written when paired client overwrite was declined")
	}
}
