package lexer_test

import (
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/lexer"
)

func TestTokenizeMT940TrailerAndTag86EdgeCases(t *testing.T) {
	raw := strings.Join([]string{
		// Statement 1 ended with standalone "$" terminator.
		"{1:F01TEST}{4:",
		":20:S1",
		":25:A1",
		":60F:C261208EUR10,00",
		":62F:C261208EUR10,00",
		"$",
		// Statement 2 with standalone {5:...} then "-}$" followed immediately by next :20:.
		"{1:F01TEST}{4:",
		":20:S2",
		":25:A2",
		":60F:C261208EUR20,00",
		":62F:C261208EUR20,00",
		"{5:{CHK:111111111111}}",
		"-}$:20:S3",
		":25:A3",
		":60F:C261208EUR30,00",
		":62F:C261208EUR30,00",
		"{5:{CHK:222222222222}}",
		// "-}{5:...}" following a previous {5:...} trailer line (hits curStmtTrailer.Len() > 0).
		"-}{5:{CHK:333333333333}}$",
		"{1:F01TEST}{4:",
		":20:S4",
		":25:A4",
		":60F:C261208EUR40,00",
		":61:2612081208C10,00NTRFR1",
		":86:NARRATIVE LINE",
		":99Z:NOTATAG",
		":62F:C261208EUR50,00",
		"{5:{CHK:444444444444}}",
		// "-}{1:..." following a previous {5:...} trailer line.
		"-}{1:F01TEST}{4:",
		":20:S5",
		":25:A5",
		":60F:C261208EUR50,00",
		":62F:C261208EUR50,00",
		"-}",
	}, "\n")

	st, err := lexer.TokenizeMT940(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("TokenizeMT940: %v", err)
	}
	if len(st.Statements) != 5 {
		t.Fatalf("expected 5 statements, got %d", len(st.Statements))
	}
	if !strings.Contains(st.Statements[2].Trailer, "333333333333") {
		t.Fatalf("expected statement 3 trailer to keep {5:...} block, got %q", st.Statements[2].Trailer)
	}
	if !strings.Contains(st.Statements[3].Trailer, "444444444444") {
		t.Fatalf("expected statement 4 trailer to keep {5:...} block, got %q", st.Statements[3].Trailer)
	}
	// Verify ":99Z:NOTATAG" stayed inside :86: narrative.
	found86 := false
	for _, tg := range st.Statements[3].Tags {
		if tg.Tag == "86" {
			found86 = true
			if !strings.Contains(tg.Value, ":99Z:NOTATAG") {
				t.Fatalf("expected :99Z:NOTATAG kept inside :86:, got %q", tg.Value)
			}
		}
	}
	if !found86 {
		t.Fatalf("missing :86: tag in statement 4")
	}
}
