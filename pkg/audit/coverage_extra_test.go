package audit_test

import (
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

func TestAuditMT940ExtraCoverage(t *testing.T) {
	// ParseMT940Block2MessageType invalid direction (neither I nor O).
	if got := audit.ParseMT940Block2MessageType("{2:X940TEST}"); got != "" {
		t.Fatalf("expected empty msg type for invalid direction, got %q", got)
	}

	// ParseMT940Tag28C integer overflow without slash.
	if _, _, _, ok := audit.ParseMT940Tag28C("999999999999999999999999999"); ok {
		t.Fatalf("expected ParseMT940Tag28C to reject integer overflow")
	}

	// AuditMT940Bytes propagates lexer error (>1 MiB single line).
	huge := ":86:" + strings.Repeat("A", 1024*1024+16) + "\n"
	if _, err := audit.AuditMT940Bytes([]byte(huge)); err == nil {
		t.Fatalf("expected lexer error from AuditMT940Bytes on >1 MiB line")
	}

	// Duplicate singleton tags (:20:, :21:, :25:, :28C:, :64:), duplicate trailer :86:, aux tags, unknown tag.
	dupStmt := strings.Join([]string{
		":20:REF1",
		":20:REF2",
		":21:REL1",
		":21:REL2",
		":25:ACCT1",
		":25:ACCT2",
		":28C:1/1",
		":28C:1/2",
		":13D:2612081000+0000",
		":34F:EUR0,00",
		":90D:0EUR0,00",
		":90C:0EUR0,00",
		":99:UNKNOWN",
		":60F:C261208EUR100,00",
		":62F:C261208EUR100,00",
		":86:TRAILER1",
		":64:C261208EUR100,00",
		":64:C261208EUR100,00",
		":86:TRAILER2",
	}, "\n")
	rep, err := audit.AuditMT940(strings.NewReader(dupStmt))
	if err != nil {
		t.Fatalf("AuditMT940 dupStmt: %v", err)
	}
	if rep.Valid || rep.Reconciled {
		t.Fatalf("expected invalid report for duplicate/unknown tags")
	}
	wantCodes := map[string]bool{
		"MT940_DUPLICATE_TAG": false,
		"MT940_DUPLICATE_86":  false,
		"MT940_UNKNOWN_TAG":   false,
	}
	for _, e := range rep.Errors {
		if _, ok := wantCodes[e.Code]; ok {
			wantCodes[e.Code] = true
		}
	}
	for code, seen := range wantCodes {
		if !seen {
			t.Fatalf("expected error code %s in %+v", code, rep.Errors)
		}
	}

	// Unclosed :62M: chain followed by a new :60F: on the same account,
	// plus two distinct unclosed :62M: account chains to trigger deterministic sort comparator.
	multiUnclosed := strings.Join([]string{
		":20:M1",
		":25:ACCT-A",
		":28C:1/1",
		":60F:C261208EUR10,00",
		":62M:C261208EUR10,00",
		":20:M2",
		":25:ACCT-A",
		":28C:2/1",
		":60F:C261208EUR20,00",
		":62M:C261208EUR20,00",
		":20:M3",
		":25:ACCT-B",
		":28C:1/1",
		":60F:C261208EUR30,00",
		":62M:C261208EUR30,00",
	}, "\n")
	repMulti, err := audit.AuditMT940(strings.NewReader(multiUnclosed))
	if err != nil {
		t.Fatalf("AuditMT940 multiUnclosed: %v", err)
	}
	unclosedCount := 0
	for _, e := range repMulti.Errors {
		if e.Code == "MT940_UNCLOSED_MULTIPAGE_CHAIN" {
			unclosedCount++
		}
	}
	if unclosedCount < 3 {
		t.Fatalf("expected at least 3 MT940_UNCLOSED_MULTIPAGE_CHAIN errors, got %d: %+v", unclosedCount, repMulti.Errors)
	}

	// Int64 overflow when computing expectedClosing (openBal + txNet) and diff (expectedClosing - closeBal).
	// Use a 3-decimal currency (BHD): 14 digits before comma => ~10^17 minor units, maxInt64 ~ 9.22*10^18.
	// Wait: BHD decimals=3, 14 integer digits + "," = 15 chars -> 99999999999999, -> 9.99*10^16.
	// Wait: to overflow int64 (~9.22*10^18), sum > 9.22*10^18 with BHD (decs=3) needs ~93 transactions of 99999999999999, each.
	// Let's use 95 transactions of 99999999999999, (sum ~ 9.5e18 > MaxInt64)!
	var ovfSB strings.Builder
	ovfSB.WriteString(":20:OVF1\n:25:A1\n:28C:1/1\n:60F:C261208BHD99999999999999,\n")
	for i := 0; i < 92; i++ {
		ovfSB.WriteString(":61:261208C99999999999999,NTRFR1\n")
	}
	ovfSB.WriteString(":62F:C261208BHD0,\n")
	repOvf, err := audit.AuditMT940(strings.NewReader(ovfSB.String()))
	if err != nil {
		t.Fatalf("AuditMT940 ovf1: %v", err)
	}
	foundOvf := false
	for _, e := range repOvf.Errors {
		if e.Code == "MT940_INT64_OVERFLOW" {
			foundOvf = true
		}
	}
	if !foundOvf {
		t.Fatalf("expected MT940_INT64_OVERFLOW for expectedClosing overflow, got %+v", repOvf.Errors)
	}

	// Overflow in diff = expectedClosing - closeBal: openBal negative near -9.1e18 (91 txns of D), closeBal positive.
	var ovfDiff strings.Builder
	ovfDiff.WriteString(":20:OVF2\n:25:A2\n:28C:1/1\n:60F:D261208BHD99999999999999,\n")
	for i := 0; i < 91; i++ {
		ovfDiff.WriteString(":61:261208D99999999999999,NTRFR1\n")
	}
	ovfDiff.WriteString(":62F:C261208BHD99999999999999,\n")
	repOvfDiff, err := audit.AuditMT940(strings.NewReader(ovfDiff.String()))
	if err != nil {
		t.Fatalf("AuditMT940 ovfDiff: %v", err)
	}
	foundDiffOvf := false
	for _, e := range repOvfDiff.Errors {
		if e.Code == "MT940_INT64_OVERFLOW" {
			foundDiffOvf = true
		}
	}
	if !foundDiffOvf {
		t.Fatalf("expected MT940_INT64_OVERFLOW for diff overflow, got %+v", repOvfDiff.Errors)
	}

	// ParseMT940Balance with ParseDecimalMinorUnits error (non-zero fractional digit beyond currency precision).
	if _, err := audit.ParseMT940Balance("60F", "C261208USD100,001"); err == nil {
		t.Fatalf("expected error on non-zero 3rd fractional digit for USD")
	}
}
