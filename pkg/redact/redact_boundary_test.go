package redact

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

func TestPAIN001HelpersBoundary(t *testing.T) {
	// isNineDigits boundaries (ASCII '0'-1 == '/' and '9'+1 == ':').
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"000000000", true},
		{"999999999", true},
		{"021000021", true},
		{"02100002", false},
		{"0210000210", false},
		{"/21000021", false},
		{":21000021", false},
		{"02100002/", false},
		{"02100002:", false},
		{"0210a0021", false},
	} {
		if got := isNineDigits(tc.in); got != tc.want {
			t.Fatalf("isNineDigits(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// syntheticMod10ABA: length 9, district 01..12, valid Fed mod-10 checksum.
	for i, orig := range []string{"021000021", "111000025", "071000013", "121000248", "091000019"} {
		got := syntheticMod10ABA(orig, "seed-"+string(rune('A'+i)))
		if !isNineDigits(got) {
			t.Fatalf("syntheticMod10ABA(%q) = %q not 9 digits", orig, got)
		}
		dist := int(got[0]-'0')*10 + int(got[1]-'0')
		if dist < 1 || dist > 12 {
			t.Fatalf("syntheticMod10ABA(%q) = %q invalid district %02d", orig, got, dist)
		}
		d := make([]int, 9)
		for j := 0; j < 9; j++ {
			d[j] = int(got[j] - '0')
		}
		weighted := 3*(d[0]+d[3]+d[6]) + 7*(d[1]+d[4]+d[7]) + (d[2] + d[5] + d[8])
		if weighted%10 != 0 {
			t.Fatalf("syntheticMod10ABA(%q) = %q failed mod-10 checksum (sum=%d)", orig, got, weighted)
		}
	}

	// syntheticPhoneNumber: prefix + 7 digits, deterministic.
	ph := syntheticPhoneNumber("+1-415-555-1234", "seed")
	if !strings.HasPrefix(ph, "+1-555-") || len(ph) != len("+1-555-1234567") {
		t.Fatalf("unexpected syntheticPhoneNumber: %q", ph)
	}
	for _, ch := range ph[len("+1-555-"):] {
		if ch < '0' || ch > '9' {
			t.Fatalf("non-digit in syntheticPhoneNumber: %q", ph)
		}
	}
	if ph != syntheticPhoneNumber("+1-415-555-1234", "seed") {
		t.Fatalf("syntheticPhoneNumber not deterministic")
	}

	// painInAncestor checks index 0 and excludes the leaf itself.
	if !painInAncestor([]string{"RmtInf", "Ref"}, "RmtInf") {
		t.Fatalf("expected painInAncestor to find ancestor at index 0")
	}
	if painInAncestor([]string{"Document", "RmtInf"}, "RmtInf") {
		t.Fatalf("painInAncestor must not match leaf itself")
	}
	if painInAncestor([]string{"RmtInf"}, "RmtInf") {
		t.Fatalf("painInAncestor must not match single-element leaf")
	}

	// maskPAIN001CharData edge branches.
	if out, ok := maskPAIN001CharData([]string{"MmbId"}, "021000021", "s", true); !ok || !isNineDigits(out) {
		t.Fatalf("single-elem MmbId 9 digits got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"FinInstnId", "MmbId"}, "ABC123", "s", true); !ok || !strings.HasPrefix(out, "CLR_") {
		t.Fatalf("non-9-digit MmbId got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"FinInstnId", "MmbId"}, "02100002", "s", true); !ok || !strings.HasPrefix(out, "CLR_") {
		t.Fatalf("8-digit MmbId got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"CtctDtls", "Nm"}, "Alice", "s", false); !ok || !strings.HasPrefix(out, "PARTY_") {
		t.Fatalf("CtctDtls/Nm must be masked even when redactRouting=false, got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"Dbtr", "CtctDtls", "Othr", "Nm"}, "Bob", "s", false); !ok || !strings.HasPrefix(out, "PARTY_") {
		t.Fatalf("ancestor CtctDtls/Nm must be masked, got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"FinInstnId", "Nm"}, "Chase", "s", false); !ok || out != "Chase" {
		t.Fatalf("FinInstnId/Nm with redactRouting=false should pass through, got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"AdrTp", "Prtry", "Id"}, "ADDR1", "s", false); !ok || len(out) != 4 {
		t.Fatalf("AdrTp/Prtry/Id should be 4-char token, got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"Prxy", "Id"}, "alice@ex.com", "s", false); !ok || !strings.HasPrefix(out, "PRXY_") {
		t.Fatalf("Prxy/Id got (%q, %v)", out, ok)
	}
	for _, parent := range []string{"Othr", "PrvtId", "OrgId"} {
		if out, ok := maskPAIN001CharData([]string{parent, "Id"}, "12345", "s", false); !ok || !strings.HasPrefix(out, "ACCT_") {
			t.Fatalf("%s/Id got (%q, %v)", parent, out, ok)
		}
	}
	if out, ok := maskPAIN001CharData([]string{"RmtInf", "Strd", "Ref"}, "INV-1", "s", false); !ok || !strings.HasPrefix(out, "RMT_") {
		t.Fatalf("RmtInf ancestor Ref got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"CdtrRefInf", "Ref"}, "INV-2", "s", false); !ok || !strings.HasPrefix(out, "RMT_") {
		t.Fatalf("CdtrRefInf/Ref got (%q, %v)", out, ok)
	}
	if out, ok := maskPAIN001CharData([]string{"Other", "Ref"}, "REF-1", "s", false); !ok || !strings.HasPrefix(out, "REF_") {
		t.Fatalf("Other/Ref got (%q, %v)", out, ok)
	}
	for _, stk := range [][]string{{"Prtry", "Tp"}, {"RgltryRptg", "X", "Tp"}, {"Tax", "X", "Tp"}} {
		if out, ok := maskPAIN001CharData(stk, "VAL", "s", false); !ok || !strings.HasPrefix(out, "TP_") {
			t.Fatalf("%v got (%q, %v)", stk, out, ok)
		}
	}
}

func TestRedactPAIN001StructuralBoundary(t *testing.T) {
	// Wrong root element name or wrong namespace rejected with ErrUnsupportedFormat.
	for name, xmlStr := range map[string]string{
		"wrong_local": `<Foo xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03"/>`,
		"wrong_ns":    `<Document xmlns="urn:other"/>`,
	} {
		var out bytes.Buffer
		err := RedactPAIN001(strings.NewReader(xmlStr), &out, Options{Seed: "s"})
		if !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("%s: err = %v, want ErrUnsupportedFormat", name, err)
		}
	}

	// Nesting depth > 64 rejected with audit.ErrXMLSecurity.
	deep := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03"><CstmrCdtTrfInitn>` +
		strings.Repeat("<A>", 63) + strings.Repeat("</A>", 63) +
		`</CstmrCdtTrfInitn></Document>`
	var out bytes.Buffer
	if err := RedactPAIN001(strings.NewReader(deep), &out, Options{Seed: "s", UnknownMode: "mask"}); !errors.Is(err, audit.ErrXMLSecurity) {
		t.Fatalf("depth 65 err = %v, want ErrXMLSecurity", err)
	}

	// Exactly depth 64 succeeds (with mask mode).
	exact := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03"><CstmrCdtTrfInitn>` +
		strings.Repeat("<A>", 62) + strings.Repeat("</A>", 62) +
		`</CstmrCdtTrfInitn></Document>`
	out.Reset()
	if err := RedactPAIN001(strings.NewReader(exact), &out, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("depth 64 failed: %v", err)
	}

	// xsi:nil preserved for both full URI and literal "xsi" prefix; empty Seed works.
	xsiXML := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><CstmrCdtTrfInitn><GrpHdr><MsgId xsi:nil="true"/></GrpHdr></CstmrCdtTrfInitn></Document>`
	out.Reset()
	if err := RedactPAIN001(strings.NewReader(xsiXML), &out, Options{}); err != nil {
		t.Fatalf("xsi:nil failed: %v", err)
	}
	if !strings.Contains(out.String(), `xsi:nil="true"`) {
		t.Fatalf("xsi:nil attribute missing: %s", out.String())
	}
}

func TestSniffFormatBoundary(t *testing.T) {
	// Single-byte slice (len < 2) must not panic and returns FormatUnknown.
	if got := SniffFormat([]byte{0xFF}); got != FormatUnknown {
		t.Fatalf("single 0xFF byte got %v, want unknown", got)
	}
	// UTF-16 LE prefix longer than 4096 bytes still detected.
	pad := strings.Repeat(" ", 4200)
	u16 := []byte{0xFF, 0xFE}
	for _, b := range []byte("01,A,B/" + pad) {
		u16 = append(u16, b, 0x00)
	}
	if got := SniffFormat(u16); got != FormatBAI2 {
		t.Fatalf("UTF-16 LE >4096 BAI2 got %v, want BAI2", got)
	}
	// Direct MT940 SWIFT headers.
	for _, hdr := range []string{"{1:F01BANK}", "{2:I940BANK}", "{3:{108:X}}", "{4:\n:20:REF}"} {
		if got := SniffFormat([]byte(hdr)); got != FormatMT940 {
			t.Fatalf("SniffFormat(%q) = %v, want MT940", hdr, got)
		}
	}
	// Secondary header scan at 2048-byte boundary.
	before := strings.Repeat("X", 2000) + "\n:20:REF\n"
	if got := SniffFormat([]byte(before)); got != FormatMT940 {
		t.Fatalf("MT940 header inside 2048 bytes got %v", got)
	}
	after := strings.Repeat("X", 2060) + "\n:20:REF\n"
	if got := SniffFormat([]byte(after)); got != FormatUnknown {
		t.Fatalf("MT940 header past 2048 bytes should be unknown, got %v", got)
	}
	if got := SniffFormat([]byte("preamble\n:60F:C260101EUR0,00")); got != FormatMT940 {
		t.Fatalf("secondary :60F: got %v", got)
	}
	if got := SniffFormat([]byte("preamble\r01,A,B/")); got != FormatBAI2 {
		t.Fatalf("secondary \\r01, got %v", got)
	}
}
