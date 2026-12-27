package main

import (
	"fmt"
	"os"
	"strings"

	"p2p-backup/internal/client"
	"p2p-backup/internal/config"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/wizard"
)

type clientWizardInput struct {
	ConfigPath    string
	Overwrite     bool
	Mnemonic      string
	HostName      string
	HostExplicit  bool
	Standalone    bool
	StandaloneSet bool
	HostKey       string
	ServerTarget  string
	ExpectedPQKey string
	// ProbeServer optionally verifies server reachability and identity up front
	// (before generating/confirming a recovery phrase).
	ProbeServer func(target string) (*client.ServerProbeResult, error)
	PickWords   func(n int) (int, int) // optional deterministic word-check picker for tests
}

type clientWizardOutput struct {
	Mnemonic          string
	GeneratedMnemonic bool
	HostName          string
	ServerTarget      string
	VerifiedProbe     *client.ServerProbeResult
	BackupDirectories []config.BackupSource
	ExcludeCaches     *bool
	GlobalExcludes    []string
	GlobalExcludesSet bool
	EnableCompression *bool
	AutoPrune         bool
	KeepAll           bool
}

func runGuidedClientWizard(p *wizard.Prompter, in clientWizardInput) (clientWizardOutput, error) {
	p.PrintBanner("TBR Client Guided Setup")
	p.Println("Welcome! This wizard configures a zero-knowledge TBR backup client.")
	p.Println("All encryption happens locally before data leaves this machine.")
	p.Println("Press Enter to accept any [default].")

	cfgPath := strings.TrimSpace(in.ConfigPath)
	if !in.Overwrite && cfgPath != "" {
		if _, err := os.Stat(cfgPath); err == nil {
			if !p.AskYesNo(fmt.Sprintf("Config file %q already exists. Overwrite it?", cfgPath), false) {
				return clientWizardOutput{}, fmt.Errorf("client config %q already exists (pass -force to overwrite)", cfgPath)
			}
		}
	}

	out := clientWizardOutput{
		Mnemonic:     strings.TrimSpace(in.Mnemonic),
		HostName:     strings.TrimSpace(in.HostName),
		ServerTarget: strings.TrimSpace(in.ServerTarget),
	}

	// Step 1: Server connection & identity verification (before generating or
	// confirming a 24-word recovery phrase, so a stopped server or mistyped
	// address never discards a newly written-down mnemonic).
	p.PrintSection("Server Connection")
	defaultTarget := out.ServerTarget
	if defaultTarget == "" {
		defaultTarget = "127.0.0.1:8080"
	}
	if out.ServerTarget == "" {
		out.ServerTarget = p.AskString("Server address (host:port, libp2p multiaddr, or PeerID)", defaultTarget)
	}
	if in.ProbeServer != nil {
		for {
			p.Printf("Connecting to %s...\n", out.ServerTarget)
			probe, err := in.ProbeServer(out.ServerTarget)
			if err != nil {
				p.Printf("Could not reach server at %s: %v\n", out.ServerTarget, err)
				p.Println("Tip: make sure the TBR server is running, or check the host:port / multiaddr.")
				if !p.AskYesNo("Retry or enter a different server address?", true) {
					return out, fmt.Errorf("server connection failed: %w", err)
				}
				out.ServerTarget = p.AskString("Server address (host:port, libp2p multiaddr, or PeerID)", out.ServerTarget)
				continue
			}

			if expPQ := strings.ToLower(strings.TrimSpace(in.ExpectedPQKey)); expPQ != "" {
				if !strings.EqualFold(probe.PQKeyFingerprint, expPQ) {
					return out, fmt.Errorf("server ML-DSA-87 fingerprint mismatch: expected %s, got %s", expPQ, probe.PQKeyFingerprint)
				}
			} else {
				targetCfg := cfgPath
				if targetCfg == "" {
					targetCfg = "client.yaml"
				}
				p.Println("\n=== Server Identity Discovered ===")
				p.Printf("  Address:               %s\n", probe.DialAddress)
				p.Printf("  Server Peer ID:        %s\n", probe.PeerID.String())
				p.Printf("  Server P-384 Key:      %s\n", probe.PubKeyHex)
				p.Printf("  Server ML-DSA-87 Key:  %s\n", probe.PQKeyFingerprint)
				p.Println("==================================")
				p.Println("Tip: verify these keys by running 'server identity' on the server.")
				if !p.AskYesNo(fmt.Sprintf("Trust and pin this server in %s?", targetCfg), false) {
					return out, fmt.Errorf("server identity not trusted by user; initialization aborted")
				}
			}
			out.VerifiedProbe = probe
			break
		}
	}

	if strings.TrimSpace(in.HostKey) == "" {
		// Step 2: Identity & Cross-Host Deduplication mode
		if in.Standalone {
			out.HostName = ""
		} else if !in.HostExplicit && !in.StandaloneSet && out.HostName == "" {
			_, out.HostName = wizard.AskClientIdentityMode(p, "")
		}

		// Step 3: Recovery phrase (existing for recovery/group join, or generate new)
		if out.Mnemonic == "" {
			p.PrintSection("Recovery Phrase")
			if out.HostName != "" {
				p.Printf("Enter your 24-word Group recovery phrase to recover %q or join an existing group.\n", out.HostName)
				p.Println("Press Enter to generate a brand-new 24-word Group recovery phrase.")
			} else {
				p.Println("Enter your 24-word recovery phrase to recover an existing backup, or press Enter for a NEW one.")
			}
			out.Mnemonic = p.AskOptionalMnemonic("24-word recovery phrase (Enter for new)")
			if out.Mnemonic == "" {
				m, err := crypto.GenerateMnemonic()
				if err != nil {
					return out, fmt.Errorf("generate mnemonic: %w", err)
				}
				out.Mnemonic = m
				out.GeneratedMnemonic = true
				title := "NEW 24-WORD CLIENT RECOVERY PHRASE"
				if out.HostName != "" {
					title = "NEW 24-WORD GROUP/FLEET RECOVERY PHRASE"
				}
				p.DisplayAndConfirmMnemonic(title, out.Mnemonic, in.PickWords)
				if out.HostName != "" {
					p.Printf("Note: Also record Host Name %q alongside your phrase (the phrase is NOT written to client.yaml).\n", out.HostName)
				}
			}
		}
	}

	// Step 4: Backup directories, cache exclusions, compression, retention.
	// Skip prompts only if recovering an existing host and user prefers recovered settings.
	configurePrefs := out.GeneratedMnemonic
	if !configurePrefs {
		configurePrefs = p.AskYesNo("Configure backup directories, cache exclusions, and retention now? (Choose 'n' if recovering an existing host)", true)
	}
	if configurePrefs {
		prefs := wizard.AskClientBackupPrefs(p)
		exc := prefs.ExcludeCaches
		comp := prefs.EnableCompression
		out.BackupDirectories = prefs.BackupDirectories
		out.ExcludeCaches = &exc
		out.GlobalExcludes = prefs.GlobalExcludes
		out.GlobalExcludesSet = true
		out.EnableCompression = &comp
		out.AutoPrune = prefs.AutoPrune
		out.KeepAll = prefs.KeepAll
	}

	return out, nil
}
