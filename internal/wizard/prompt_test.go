package wizard

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tyler-smith/go-bip39"
)

func TestPrompterHelpers(t *testing.T) {
	input := strings.Join([]string{
		"",          // AskString default
		"custom",    // AskString explicit
		"maybe",     // AskYesNo invalid -> retry
		"n",         // AskYesNo false
		"",          // AskYesNo default true
		"-5",        // AskInt invalid -> retry
		"250",       // AskInt valid
		"9",         // AskChoice invalid -> retry
		"2",         // AskChoice valid
	}, "\n") + "\n"

	var out bytes.Buffer
	p := NewPrompter(strings.NewReader(input), &out)

	if got := p.AskString("Dir", "server_blobs"); got != "server_blobs" {
		t.Fatalf("AskString default = %q, want server_blobs", got)
	}
	if got := p.AskString("Dir", "server_blobs"); got != "custom" {
		t.Fatalf("AskString explicit = %q, want custom", got)
	}
	if got := p.AskYesNo("Enable", true); got != false {
		t.Fatalf("AskYesNo = %v, want false", got)
	}
	if got := p.AskYesNo("Enable", true); got != true {
		t.Fatalf("AskYesNo default = %v, want true", got)
	}
	if got := p.AskInt("Cap", 100, 0); got != 250 {
		t.Fatalf("AskInt = %d, want 250", got)
	}
	if got := p.AskChoice("Mode", []string{"A", "B"}, 1); got != 2 {
		t.Fatalf("AskChoice = %d, want 2", got)
	}
}

func TestDisplayAndConfirmMnemonic(t *testing.T) {
	phrase := "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango uniform victor whiskey xray"

	t.Run("retry then match", func(t *testing.T) {
		var out bytes.Buffer
		p := NewPrompter(strings.NewReader("wrong guess\nbravo echo\n"), &out)
		p.DisplayAndConfirmMnemonic("TEST PHRASE", phrase, func(n int) (int, int) { return 1, 4 })
		text := out.String()
		if !strings.Contains(text, "CRITICAL: TBR is strictly zero-knowledge") {
			t.Fatalf("expected zero-knowledge warning in output:\n%s", text)
		}
		if !strings.Contains(text, "Confirmed! Phrase check passed.") {
			t.Fatalf("expected confirmation message after retry:\n%s", text)
		}
	})

	t.Run("skip allowed", func(t *testing.T) {
		var out bytes.Buffer
		p := NewPrompter(strings.NewReader("skip\n"), &out)
		p.DisplayAndConfirmMnemonic("TEST PHRASE", phrase, func(n int) (int, int) { return 0, 2 })
		if !strings.Contains(out.String(), "Skipped word check") {
			t.Fatalf("expected skip confirmation:\n%s", out.String())
		}
	})
}

func TestAskOptionalMnemonicValidatesImmediately(t *testing.T) {
	entropy, err := bip39.NewEntropy(256)
	if err != nil {
		t.Fatalf("NewEntropy: %v", err)
	}
	valid, err := bip39.NewMnemonic(entropy)
	if err != nil {
		t.Fatalf("NewMnemonic: %v", err)
	}
	messyValid := "  " + strings.ToUpper(strings.ReplaceAll(valid, " ", "   ")) + "  "

	t.Run("rejects typo then accepts normalized valid phrase", func(t *testing.T) {
		input := strings.Join([]string{
			"not a valid phrase at all",
			messyValid,
		}, "\n") + "\n"
		var out bytes.Buffer
		p := NewPrompter(strings.NewReader(input), &out)
		got := p.AskOptionalMnemonic("Phrase")
		if got != valid {
			t.Fatalf("got %q, want canonical %q", got, valid)
		}
		if !strings.Contains(out.String(), "Invalid BIP-39 recovery phrase (6 word(s) entered") {
			t.Fatalf("expected immediate validation error in output:\n%s", out.String())
		}
	})

	t.Run("blank returns empty for new generation", func(t *testing.T) {
		var out bytes.Buffer
		p := NewPrompter(strings.NewReader("bad words\n\n"), &out)
		if got := p.AskOptionalMnemonic("Phrase"); got != "" {
			t.Fatalf("expected empty string on Enter after invalid attempt, got %q", got)
		}
	})
}
