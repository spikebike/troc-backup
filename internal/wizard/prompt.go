package wizard

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"

	"github.com/tyler-smith/go-bip39"
	"p2p-backup/internal/config"
)

// Prompter drives interactive CLI onboarding wizards over injectable I/O streams
// so interactive flows are easy to test deterministically.
type Prompter struct {
	In  *bufio.Reader
	Out io.Writer
}

// NewPrompter creates a Prompter reading from r and writing to w.
func NewPrompter(r io.Reader, w io.Writer) *Prompter {
	if r == nil {
		r = os.Stdin
	}
	if w == nil {
		w = os.Stdout
	}
	br, ok := r.(*bufio.Reader)
	if !ok {
		br = bufio.NewReader(r)
	}
	return &Prompter{In: br, Out: w}
}

// Println writes a line to Out.
func (p *Prompter) Println(a ...any) {
	fmt.Fprintln(p.Out, a...)
}

// Printf writes formatted text to Out.
func (p *Prompter) Printf(format string, a ...any) {
	fmt.Fprintf(p.Out, format, a...)
}

// PrintBanner prints a top-level welcome banner.
func (p *Prompter) PrintBanner(title string) {
	bar := strings.Repeat("=", len(title)+8)
	p.Printf("\n%s\n=== %s ===\n%s\n", bar, title, bar)
}

// PrintSection prints a clean step header.
func (p *Prompter) PrintSection(title string) {
	p.Printf("\n--- %s ---\n", title)
}

// ReadLine prints prompt and reads one trimmed line. Returns ("", false) on EOF with no input.
func (p *Prompter) ReadLine(prompt string) (string, bool) {
	p.Printf("%s", prompt)
	line, err := p.In.ReadString('\n')
	if err != nil && len(line) == 0 {
		return "", false
	}
	return strings.TrimSpace(line), true
}

// AskString prompts for a string value, returning defaultVal on empty input or EOF.
func (p *Prompter) AskString(label, defaultVal string) string {
	var prompt string
	if defaultVal != "" {
		prompt = fmt.Sprintf("%s [%s]: ", label, defaultVal)
	} else {
		prompt = fmt.Sprintf("%s: ", label)
	}
	ans, ok := p.ReadLine(prompt)
	if !ok || ans == "" {
		return defaultVal
	}
	return ans
}

// AskOptionalMnemonic prompts for an existing BIP-39 recovery phrase, or blank
// (Enter) to generate a new one. Non-empty input is whitespace-normalized,
// lowercased, and validated immediately against BIP-39 so typos or truncated
// pastes are caught on the spot.
func (p *Prompter) AskOptionalMnemonic(label string) string {
	for {
		ans, ok := p.ReadLine(fmt.Sprintf("%s: ", label))
		if !ok || ans == "" {
			return ""
		}
		words := strings.Fields(strings.ToLower(ans))
		normalized := strings.Join(words, " ")
		if bip39.IsMnemonicValid(normalized) {
			return normalized
		}
		p.Printf("Invalid BIP-39 recovery phrase (%d word(s) entered; check for typos or missing words). Try again, or press Enter for a new one.\n", len(words))
	}
}

// AskYesNo prompts for a yes/no answer with a default shown as [Y/n] or [y/N].
func (p *Prompter) AskYesNo(label string, defaultYes bool) bool {
	hint := "[y/N]"
	if defaultYes {
		hint = "[Y/n]"
	}
	for {
		ans, ok := p.ReadLine(fmt.Sprintf("%s %s: ", label, hint))
		if !ok || ans == "" {
			return defaultYes
		}
		switch strings.ToLower(ans) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		default:
			p.Println("Please answer 'y' or 'n' (or press Enter for the default).")
		}
	}
}

// AskInt prompts for an integer >= minVal, returning defaultVal on blank input or EOF.
func (p *Prompter) AskInt(label string, defaultVal, minVal int) int {
	for {
		ans, ok := p.ReadLine(fmt.Sprintf("%s [%d]: ", label, defaultVal))
		if !ok || ans == "" {
			return defaultVal
		}
		v, err := strconv.Atoi(ans)
		if err != nil || v < minVal {
			p.Printf("Please enter a whole number >= %d.\n", minVal)
			continue
		}
		return v
	}
}

// AskChoice presents numbered 1..N choices and returns the 1-based selection.
func (p *Prompter) AskChoice(label string, choices []string, defaultChoice int) int {
	for i, c := range choices {
		p.Printf("  %d) %s\n", i+1, c)
	}
	for {
		ans, ok := p.ReadLine(fmt.Sprintf("%s [%d]: ", label, defaultChoice))
		if !ok || ans == "" {
			return defaultChoice
		}
		v, err := strconv.Atoi(ans)
		if err != nil || v < 1 || v > len(choices) {
			p.Printf("Please enter a number between 1 and %d.\n", len(choices))
			continue
		}
		return v
	}
}

// DisplayAndConfirmMnemonic prints a newly generated 24-word recovery phrase in
// a numbered grid alongside a clear zero-knowledge key-loss warning, then asks
// the user to confirm two words (or type 'skip' for quick testing).
// pickIndices is optional; when nil, two distinct random 0-based indices are chosen.
func (p *Prompter) DisplayAndConfirmMnemonic(title, mnemonic string, pickIndices func(n int) (int, int)) {
	words := strings.Fields(mnemonic)
	p.Printf("\n=== %s ===\n", title)
	for i := 0; i < len(words); i += 4 {
		end := i + 4
		if end > len(words) {
			end = len(words)
		}
		for j := i; j < end; j++ {
			p.Printf("  %2d. %-14s", j+1, words[j])
		}
		p.Println()
	}
	p.Printf("Full phrase:\n  %s\n", mnemonic)
	p.Println(strings.Repeat("=", len(title)+8))
	p.Println("CRITICAL: TBR is strictly zero-knowledge. Nobody (not peers, not your server)")
	p.Println("          can reset or recover your keys. If you lose this 24-word phrase,")
	p.Println("          your backups can NEVER be decrypted. Store it offline (paper/vault).")

	if len(words) < 2 {
		return
	}

	idxA, idxB := 0, 1
	if pickIndices != nil {
		idxA, idxB = pickIndices(len(words))
	} else {
		idxA, idxB = randomDistinctPair(len(words))
	}
	if idxA > idxB {
		idxA, idxB = idxB, idxA
	}

	p.Printf("\nQuick backup check (or type 'skip' for throwaway testing):\n")
	for attempt := 0; attempt < 3; attempt++ {
		ans, ok := p.ReadLine(fmt.Sprintf("Type word #%d and word #%d separated by a space: ", idxA+1, idxB+1))
		if !ok {
			return
		}
		if strings.EqualFold(ans, "skip") {
			p.Println("Skipped word check — remember to save your recovery phrase before storing real data!")
			return
		}
		parts := strings.Fields(ans)
		if len(parts) == 2 && strings.EqualFold(parts[0], words[idxA]) && strings.EqualFold(parts[1], words[idxB]) {
			p.Println("Confirmed! Phrase check passed.")
			return
		}
		p.Printf("That didn't match word #%d and word #%d. Check your copy and try again (or type 'skip').\n", idxA+1, idxB+1)
	}
	p.Println("Continuing — please double-check your saved recovery phrase before relying on backups.")
}

func randomDistinctPair(n int) (int, int) {
	if n < 2 {
		return 0, 0
	}
	a := cryptoRandInt(n)
	b := cryptoRandInt(n - 1)
	if b >= a {
		b++
	}
	return a, b
}

func cryptoRandInt(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

// AskClientIdentityMode explains cross-host deduplication vs strict standalone
// isolation and returns whether to use hierarchical group derivation plus the
// chosen hostName (empty for standalone).
func AskClientIdentityMode(p *Prompter, defaultHost string) (useGroup bool, hostName string) {
	p.PrintSection("Client Identity & Cross-Host Deduplication")
	p.Println("Choose how encryption keys are structured:")
	p.Println("  - Group mode (recommended): One 24-word Group phrase in your vault derives a")
	p.Println("    unique host_key per machine + a shared dedup key. Pros: identical files across")
	p.Println("    your machines deduplicate (saves space & bandwidth), and the 24-word phrase")
	p.Println("    never lives on the client disk. Cons: convergent encryption reveals within")
	p.Println("    your own group when two of your hosts hold an identical chunk.")
	p.Println("  - Standalone mode: Strictly isolated per-machine keys. Pros: zero cross-host")
	p.Println("    chunk correlation. Cons: no cross-machine deduplication; mnemonic stored on disk.")

	choice := p.AskChoice("Select client mode", []string{
		"Group / Multi-machine (recommended — cross-host dedup, mnemonic kept off-host)",
		"Standalone single-machine (strict per-host isolation, no cross-host dedup)",
	}, 1)

	if choice == 2 {
		return false, ""
	}
	if strings.TrimSpace(defaultHost) == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			defaultHost = strings.TrimSpace(h)
		} else {
			defaultHost = "host-1"
		}
	}
	name := p.AskString("Host name for this machine (used to derive its unique key)", defaultHost)
	return true, name
}

// ClientBackupPrefs captures guided onboarding selections for client.yaml.
type ClientBackupPrefs struct {
	BackupDirectories []config.BackupSource
	ExcludeCaches     bool
	GlobalExcludes    []string
	EnableCompression bool
	AutoPrune         bool
	KeepAll           bool
}

// AskClientBackupPrefs walks a new user through directories to back up, cache
// exclusions, compression, and version retention.
func AskClientBackupPrefs(p *Prompter) ClientBackupPrefs {
	p.PrintSection("Directories & Cache Exclusions")
	p.Println("Tip: Browser and app caches (Chrome CacheStorage/Code Cache, Firefox site caches,")
	p.Println("     ~/.cache) churn thousands of tiny files daily and trigger heavy server GC.")
	p.Println("     You can always inspect churn later with 'client backup --dry-run' or 'client churn'.")

	dirsRaw := p.AskString("Directories to back up by default (comma-separated, or 'none' to pass on CLI)", "~")
	var dirs []string
	if !strings.EqualFold(dirsRaw, "none") {
		for _, part := range strings.Split(dirsRaw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				dirs = append(dirs, trimmed)
			}
		}
	}

	excludeCaches := p.AskYesNo("Automatically skip cache directories (CACHEDIR.TAG, .nobackup, and desktop browser caches)?", true)
	var globalExcludes []string
	if excludeCaches {
		globalExcludes = append(globalExcludes, config.DefaultDesktopCacheExcludes()...)
	}

	extraRaw := p.AskString("Any extra folders or glob patterns to exclude? (comma-separated, e.g. ~/models,*.iso; Enter for none)", "")
	for _, part := range strings.Split(extraRaw, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			globalExcludes = append(globalExcludes, trimmed)
		}
	}

	var sources []config.BackupSource
	for _, d := range dirs {
		sources = append(sources, config.BackupSource{Path: d})
	}

	p.PrintSection("Compression & Version Retention")
	p.Println("Zstandard compression shrinks documents, code, and databases before encryption")
	p.Println("with very low CPU cost. Disable only if you back up solely pre-compressed media.")
	enableComp := p.AskYesNo("Enable Zstandard compression before encryption?", true)

	p.Println("\nDefault GFS version retention (applied by 'client prune'):")
	p.Println("  keep 1 latest, 7 daily, 4 weekly, 12 monthly, 3 yearly, and 30 days of deleted files.")
	keepAll := false
	autoPrune := false
	retChoice := p.AskChoice("Retention mode", []string{
		"Standard GFS (manual 'client prune' when you want to reclaim space)",
		"Standard GFS + auto-prune after every clean backup",
		"Keep all versions forever (never expire old versions)",
	}, 1)
	switch retChoice {
	case 2:
		autoPrune = true
	case 3:
		keepAll = true
	}

	return ClientBackupPrefs{
		BackupDirectories: sources,
		ExcludeCaches:     excludeCaches,
		GlobalExcludes:    globalExcludes,
		EnableCompression: enableComp,
		AutoPrune:         autoPrune,
		KeepAll:           keepAll,
	}
}
