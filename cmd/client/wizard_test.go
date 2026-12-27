package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"p2p-backup/internal/client"
	"p2p-backup/internal/wizard"
)

func TestGuidedClientWizardStandalone(t *testing.T) {
	answers := strings.Join([]string{
		"backup.lan:8080", // Server address (Step 1)
		"2",               // Standalone mode
		"",                // Generate new mnemonic
		"skip",            // Word check
		"~",               // Backup dir
		"y",               // Enable automatic cache exclusions
		"~/models",        // Extra exclude
		"n",               // Disable compression
		"3",               // Keep all versions forever
	}, "\n") + "\n"

	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader(answers), &out)

	got, err := runGuidedClientWizard(p, clientWizardInput{
		PickWords: func(n int) (int, int) { return 0, 1 },
	})
	if err != nil {
		t.Fatalf("runGuidedClientWizard failed: %v", err)
	}
	if !got.GeneratedMnemonic || got.Mnemonic == "" {
		t.Fatalf("expected newly generated mnemonic")
	}
	if got.HostName != "" {
		t.Fatalf("standalone mode must leave HostName empty, got %q", got.HostName)
	}
	if got.ServerTarget != "backup.lan:8080" {
		t.Fatalf("ServerTarget = %q, want backup.lan:8080", got.ServerTarget)
	}
	if got.EnableCompression == nil || *got.EnableCompression != false {
		t.Fatalf("expected EnableCompression=false")
	}
	if got.ExcludeCaches == nil || !*got.ExcludeCaches {
		t.Fatalf("expected ExcludeCaches=true")
	}
	if !got.KeepAll || got.AutoPrune {
		t.Fatalf("expected KeepAll=true, AutoPrune=false")
	}
	if len(got.BackupDirectories) != 1 || got.BackupDirectories[0].Path != "~" {
		t.Fatalf("unexpected BackupDirectories: %+v", got.BackupDirectories)
	}
}

func TestGuidedClientWizardGroupDefaults(t *testing.T) {
	// Accept every default by pressing Enter (with 'skip' for the word check).
	answers := strings.Join([]string{
		"",      // Default server 127.0.0.1:8080
		"",      // Group mode (default 1)
		"mybox", // Host name
		"",      // Generate new group mnemonic
		"skip",  // Word check
		"",      // Default backup dir ~
		"",      // Default cache exclusions (Yes)
		"",      // No extra excludes
		"",      // Default compression (Yes)
		"",      // Default retention (Standard GFS)
	}, "\n") + "\n"

	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader(answers), &out)

	got, err := runGuidedClientWizard(p, clientWizardInput{})
	if err != nil {
		t.Fatalf("runGuidedClientWizard failed: %v", err)
	}
	if got.HostName != "mybox" {
		t.Fatalf("HostName = %q, want mybox", got.HostName)
	}
	if got.ServerTarget != "127.0.0.1:8080" {
		t.Fatalf("ServerTarget = %q, want 127.0.0.1:8080", got.ServerTarget)
	}
	if got.EnableCompression == nil || !*got.EnableCompression {
		t.Fatalf("expected default EnableCompression=true")
	}
	if !got.GlobalExcludesSet || len(got.GlobalExcludes) == 0 {
		t.Fatalf("expected starter desktop cache excludes by default")
	}
}

func TestGuidedClientWizardExistingConfigPromptsUpFront(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(cfgPath, []byte("# existing\n"), 0600); err != nil {
		t.Fatalf("seed client.yaml: %v", err)
	}

	// 1. Declining overwrite aborts before Server Connection / identity / mnemonic prompts.
	var out bytes.Buffer
	p := wizard.NewPrompter(strings.NewReader("n\n"), &out)
	if _, err := runGuidedClientWizard(p, clientWizardInput{ConfigPath: cfgPath}); err == nil {
		t.Fatalf("expected error when declining overwrite of existing client.yaml")
	}
	if strings.Contains(out.String(), "Server Connection") {
		t.Fatalf("wizard should abort before Step 1; output:\n%s", out.String())
	}

	// 2. Confirming overwrite proceeds normally.
	answers := strings.Join([]string{
		"y",    // Confirm overwrite
		"",     // Default server
		"",     // Group mode
		"box1", // Host name
		"",     // New mnemonic
		"skip", // Word check
		"",     // Default dir
		"",     // Cache excludes
		"",     // Extra excludes
		"",     // Compression
		"",     // Retention
	}, "\n") + "\n"
	out.Reset()
	p = wizard.NewPrompter(strings.NewReader(answers), &out)
	got, err := runGuidedClientWizard(p, clientWizardInput{ConfigPath: cfgPath})
	if err != nil {
		t.Fatalf("expected confirmed overwrite to proceed, got: %v", err)
	}
	if got.HostName != "box1" {
		t.Fatalf("HostName = %q, want box1", got.HostName)
	}
}

func TestGuidedClientWizardProbesServerBeforeMnemonic(t *testing.T) {
	fakeProbe := &client.ServerProbeResult{
		DialAddress:      "/ip4/127.0.0.1/tcp/8080/p2p/QmTestServer",
		PubKeyHex:        "deadbeef01",
		PQKeyFingerprint: "cafebabe02",
	}

	// 1. Unreachable server + user declines retry -> aborts BEFORE generating any mnemonic.
	{
		var out bytes.Buffer
		p := wizard.NewPrompter(strings.NewReader("127.0.0.1:9999\nn\n"), &out)
		got, err := runGuidedClientWizard(p, clientWizardInput{
			ProbeServer: func(target string) (*client.ServerProbeResult, error) {
				return nil, errors.New("connection refused")
			},
		})
		if err == nil {
			t.Fatalf("expected error when server unreachable and retry declined")
		}
		if got.GeneratedMnemonic || strings.Contains(out.String(), "Recovery Phrase") {
			t.Fatalf("must not generate mnemonic before server probe succeeds; output:\n%s", out.String())
		}
	}

	// 2. Reachable server + user rejects trust -> aborts BEFORE generating any mnemonic.
	{
		var out bytes.Buffer
		p := wizard.NewPrompter(strings.NewReader("127.0.0.1:8080\nn\n"), &out)
		got, err := runGuidedClientWizard(p, clientWizardInput{
			ProbeServer: func(target string) (*client.ServerProbeResult, error) {
				return fakeProbe, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "not trusted") {
			t.Fatalf("expected trust rejection error, got: %v", err)
		}
		if got.GeneratedMnemonic || strings.Contains(out.String(), "Recovery Phrase") {
			t.Fatalf("must not generate mnemonic when server trust is rejected; output:\n%s", out.String())
		}
	}

	// 3. First address fails -> user retries with working address -> trusts keys -> completes wizard with VerifiedProbe.
	{
		answers := strings.Join([]string{
			"127.0.0.1:9999", // First attempt fails
			"y",              // Retry
			"127.0.0.1:8080", // Corrected address succeeds
			"y",              // Trust and pin server keys
			"",               // Group mode
			"laptop",         // Host name
			"",               // New mnemonic
			"skip",           // Word check
			"",               // Default dir
			"",               // Cache excludes
			"",               // Extra excludes
			"",               // Compression
			"",               // Retention
		}, "\n") + "\n"
		var out bytes.Buffer
		p := wizard.NewPrompter(strings.NewReader(answers), &out)
		attempts := 0
		got, err := runGuidedClientWizard(p, clientWizardInput{
			ProbeServer: func(target string) (*client.ServerProbeResult, error) {
				attempts++
				if target == "127.0.0.1:9999" {
					return nil, errors.New("connection refused")
				}
				return fakeProbe, nil
			},
		})
		if err != nil {
			t.Fatalf("expected retry to succeed, got: %v", err)
		}
		if attempts != 2 {
			t.Fatalf("expected 2 probe attempts, got %d", attempts)
		}
		if got.VerifiedProbe != fakeProbe || got.ServerTarget != "127.0.0.1:8080" || !got.GeneratedMnemonic {
			t.Fatalf("unexpected wizard output after retry: %+v", got)
		}
	}
}
