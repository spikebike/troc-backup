package main

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"p2p-backup/internal/client"
	"p2p-backup/internal/crypto"
	"p2p-backup/internal/server"
	"p2p-backup/internal/wizard"
)

type serverWizardInput struct {
	ConfigPath        string
	ListenAddress     string
	ListenExplicit    bool
	Mnemonic          string
	NoDHT             bool
	BootstrapPeers    []string
	DHTProtocolPrefix string
	Fresh             bool
	Overwrite         bool
	PickWords         func(n int) (int, int) // optional deterministic word-check picker for tests
}

type serverWizardOutput struct {
	RecoverMnemonic    string // non-empty if user chose to recover an existing server instead of fresh init
	OverwriteConfirmed bool   // true if user confirmed overwriting an existing server.yaml (or -force was set)
	ServerResult       *server.NewServerInitResult
	ClientResult       *client.PairedClientResult
	StatusWebURL       string
}

func localDialAddrFromListen(listenAddr string) string {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "127.0.0.1:8080"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func runGuidedServerWizard(p *wizard.Prompter, in serverWizardInput) (*serverWizardOutput, error) {
	p.PrintBanner("TBR Server Guided Setup")
	p.Println("Welcome! This wizard sets up a zero-knowledge TBR backup server (and optionally")
	p.Println("a paired admin client on this machine). Press Enter to accept any [default].")

	configPath := strings.TrimSpace(in.ConfigPath)
	if configPath == "" {
		configPath = "server.yaml"
	}
	overwriteServer := in.Overwrite
	if !overwriteServer {
		if _, err := os.Stat(configPath); err == nil {
			if !p.AskYesNo(fmt.Sprintf("Config file %q already exists. Overwrite it?", configPath), false) {
				return nil, fmt.Errorf("config file %q already exists (pass -force to overwrite)", configPath)
			}
			overwriteServer = true
		}
	}

	mnemonic := strings.TrimSpace(in.Mnemonic)
	if mnemonic == "" {
		p.PrintSection("Step 1: Server Identity & Recovery Phrase")
		p.Println("A server's 24-word recovery phrase derives its cryptographic identity and lets you")
		p.Println("rebuild server_state.db from surviving peers if this hardware ever dies.")
		mnemonic = p.AskOptionalMnemonic("Paste an existing 24-word server phrase to recover, or press Enter for a NEW server")
		if mnemonic != "" && !in.Fresh {
			return &serverWizardOutput{
				RecoverMnemonic:    mnemonic,
				OverwriteConfirmed: overwriteServer,
			}, nil
		}
	}

	generatedServerMnemonic := false
	if mnemonic == "" {
		var err error
		mnemonic, err = crypto.GenerateMnemonic()
		if err != nil {
			return nil, fmt.Errorf("generate server mnemonic: %w", err)
		}
		generatedServerMnemonic = true
	}

	serverID, err := crypto.DeriveIdentity(mnemonic, true)
	if err != nil {
		return nil, fmt.Errorf("derive server identity: %w", err)
	}

	if generatedServerMnemonic {
		p.DisplayAndConfirmMnemonic("NEW 24-WORD SERVER RECOVERY PHRASE", mnemonic, in.PickWords)
	}

	p.PrintSection("Step 2: Network & Storage")
	listenAddr := strings.TrimSpace(in.ListenAddress)
	if listenAddr == "" {
		listenAddr = "0.0.0.0:8080"
	}
	if !in.ListenExplicit {
		listenAddr = p.AskString("Listen address for clients and peers (host:port)", listenAddr)
	}
	blobDir := p.AskString("Directory to store encrypted shards/blobs", "server_blobs")
	p.Println("Tip: Setting max_storage_gb caps how much disk TBR uses and advertises available")
	p.Println("     headroom to peers so you only swap up to what you can spare (0 = uncapped).")
	maxStorageGB := p.AskInt("Maximum storage cap in GB (0 = uncapped)", 100, 0)

	p.PrintSection("Step 3: Peer Discovery & Auto-Adoption (Pros & Cons)")
	p.Println("  - Auto-adopt via DHT (Yes): Automatically discovers off-site peers and negotiates")
	p.Println("    tit-for-tat storage contracts. Pros: hands-free off-site redundancy; peers only")
	p.Println("    see encrypted Reed-Solomon pieces. Cons: you trade disk/bandwidth with strangers")
	p.Println("    (protected by RTT/subnet diversity and continuous Proof-of-Storage challenges).")
	p.Println("  - Manual / Friends only (No): Only swaps storage with peers you explicitly add via")
	p.Println("    'client addpeer'. Pros: full control over who holds pieces. Cons: requires")
	p.Println("    coordinating with friends or your own remote servers.")
	defaultAutoAdopt := !in.NoDHT
	autoAdopt := p.AskYesNo("Enable automatic DHT peer discovery & adoption?", defaultAutoAdopt)
	discoveryEnabled := autoAdopt

	p.PrintSection("Step 4: Local Safety Copy & Status Dashboard")
	p.Println("  - Keep local copy (Yes, recommended initially): Keeps full encrypted shards locally")
	p.Println("    alongside off-site peer copies. Pros: instant restores and zero risk while you")
	p.Println("    ramp up to enough trusted peers. Cons: uses additional local disk space.")
	p.Println("  - Off-site only (No): Deletes local shards once replicated to peers to save disk.")
	keepLocalCopy := p.AskYesNo("Keep a local copy of shards while building up peers?", true)

	statusWebEnabled := p.AskYesNo("Enable read-only web status dashboard on http://127.0.0.1:8081?", true)
	statusWebListen := "127.0.0.1:8081"

	var adminPubKey, adminPQKey string
	var pairedClientRes *client.PairedClientResult

	p.PrintSection("Step 5: Paired Local Client (Optional)")
	p.Println("Setting up a paired client now automatically pins the server's P-384 + ML-DSA-87")
	p.Println("keys in client.yaml and authorizes it as server admin — no hex-key copy/pasting.")
	if p.AskYesNo("Also create a paired client.yaml on this machine?", true) {
		defaultClientCfg := "client.yaml"
		if dir := filepath.Dir(in.ConfigPath); dir != "" && dir != "." {
			defaultClientCfg = filepath.Join(dir, "client.yaml")
		}
		clientCfgPath := p.AskString("Path for client.yaml", defaultClientCfg)
		if strings.TrimSpace(clientCfgPath) == "" {
			clientCfgPath = "client.yaml"
		}
		overwriteClient := in.Overwrite
		if !overwriteClient {
			if _, err := os.Stat(clientCfgPath); err == nil {
				if !p.AskYesNo(fmt.Sprintf("Client config %q already exists. Overwrite it?", clientCfgPath), false) {
					return nil, fmt.Errorf("client config %q already exists (pass -force to overwrite)", clientCfgPath)
				}
				overwriteClient = true
			}
		}
		clientDBPath := "backup.db"
		if dir := filepath.Dir(clientCfgPath); dir != "" && dir != "." {
			clientDBPath = filepath.Join(dir, "backup.db")
		}

		useGroup, hostName := wizard.AskClientIdentityMode(p, "")
		clientMnemonic := p.AskOptionalMnemonic("Paste an existing 24-word client/group phrase (or press Enter to generate a NEW one)")
		generatedClientMnemonic := false
		if clientMnemonic == "" {
			clientMnemonic, err = crypto.GenerateMnemonic()
			if err != nil {
				return nil, fmt.Errorf("generate client mnemonic: %w", err)
			}
			generatedClientMnemonic = true
		}
		if generatedClientMnemonic {
			label := "NEW 24-WORD CLIENT RECOVERY PHRASE"
			if useGroup {
				label = "NEW 24-WORD GROUP/FLEET RECOVERY PHRASE"
			}
			p.DisplayAndConfirmMnemonic(label, clientMnemonic, in.PickWords)
		}

		prefs := wizard.AskClientBackupPrefs(p)
		exc := prefs.ExcludeCaches
		comp := prefs.EnableCompression
		pairedClientRes, err = client.InitPairedClient(client.PairedClientOptions{
			Mnemonic:            clientMnemonic,
			HostName:            hostName,
			ServerAddress:       localDialAddrFromListen(listenAddr),
			ExpectedServerKey:   serverID.PubKeyHex,
			ExpectedServerPQKey: serverID.PQKeyFingerprint,
			ConfigPath:          clientCfgPath,
			DBPath:              clientDBPath,
			BackupDirectories:   prefs.BackupDirectories,
			ExcludeCaches:       &exc,
			GlobalExcludes:      prefs.GlobalExcludes,
			GlobalExcludesSet:   true,
			EnableCompression:   &comp,
			AutoPrune:           prefs.AutoPrune,
			KeepAll:             prefs.KeepAll,
			Overwrite:           overwriteClient,
		})
		if err != nil {
			return nil, fmt.Errorf("create paired client config: %w", err)
		}
		pairedClientRes.GeneratedMnemonic = generatedClientMnemonic
		adminPubKey = pairedClientRes.ClientIdentity.PubKeyHex
		adminPQKey = pairedClientRes.ClientIdentity.PQKeyFingerprint
	}

	srvRes, err := server.InitNewServer(server.NewServerInitOptions{
		Mnemonic:          mnemonic,
		ConfigPath:        configPath,
		ListenAddress:     listenAddr,
		AdminPublicKey:    adminPubKey,
		AdminPQPublicKey:  adminPQKey,
		BlobStoreDir:      blobDir,
		MaxStorageGB:      maxStorageGB,
		KeepLocalCopy:     keepLocalCopy,
		EnableUPnP:        true,
		DiscoveryEnabled:  discoveryEnabled,
		BootstrapPeers:    in.BootstrapPeers,
		DHTProtocolPrefix: in.DHTProtocolPrefix,
		AdoptionEnabled:   autoAdopt,
		StatusWebEnabled:  statusWebEnabled,
		StatusWebListen:   statusWebListen,
		Overwrite:         overwriteServer,
	})
	if err != nil {
		return nil, err
	}
	srvRes.GeneratedMnemonic = generatedServerMnemonic

	out := &serverWizardOutput{
		OverwriteConfirmed: overwriteServer,
		ServerResult:       srvRes,
		ClientResult:       pairedClientRes,
	}
	if statusWebEnabled {
		out.StatusWebURL = "http://" + statusWebListen
	}
	return out, nil
}
