package audit

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/lexer"
)

func TestBAI2AuditHelpersAndBoundaries(t *testing.T) {
	// EffectiveMaxStreamBytes exact decision table.
	origMax, origLex := MaxStreamBytes, lexer.MaxStreamBytes
	defer func() { MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex }()

	MaxStreamBytes = 0
	lexer.MaxStreamBytes = 100
	if got := EffectiveMaxStreamBytes(); got != 100 {
		t.Fatalf("Max=0 lex=100: got %d, want 100", got)
	}
	MaxStreamBytes = 50
	lexer.MaxStreamBytes = 100
	if got := EffectiveMaxStreamBytes(); got != 50 {
		t.Fatalf("Max=50 lex=100: got %d, want 50", got)
	}
	MaxStreamBytes = 150
	lexer.MaxStreamBytes = 100
	if got := EffectiveMaxStreamBytes(); got != 100 {
		t.Fatalf("Max=150 lex=100: got %d, want 100", got)
	}
	MaxStreamBytes = 100
	lexer.MaxStreamBytes = 100
	if got := EffectiveMaxStreamBytes(); got != 100 {
		t.Fatalf("Max=100 lex=100: got %d, want 100", got)
	}
	MaxStreamBytes = 75
	lexer.MaxStreamBytes = 0
	if got := EffectiveMaxStreamBytes(); got != 75 {
		t.Fatalf("Max=75 lex=0: got %d, want 75", got)
	}
	MaxStreamBytes = 0
	lexer.MaxStreamBytes = 0
	if got := EffectiveMaxStreamBytes(); got != 0 {
		t.Fatalf("Max=0 lex=0: got %d, want 0", got)
	}

	// Stream size exact limit vs limit+1.
	MaxStreamBytes = 40
	lexer.MaxStreamBytes = 40
	exact := strings.Repeat("a", 40)
	over := strings.Repeat("a", 41)
	if rep, _ := AuditBAI2(strings.NewReader(exact)); rep == nil {
		t.Fatal("nil report on exact")
	}
	if _, err := AuditBAI2(strings.NewReader(over)); err == nil {
		t.Fatal("over-limit BAI2 should fail")
	}
	if _, err := AuditBAI2Bytes([]byte(over)); err == nil {
		t.Fatal("over-limit AuditBAI2Bytes should fail")
	}
	MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex

	// isThreeUpperAlpha boundaries.
	for _, ok := range []string{"AAA", "AZZ", "ZAA", "ZZZ"} {
		if !isThreeUpperAlpha(ok) {
			t.Fatalf("isThreeUpperAlpha(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "AA", "AAAA", "@AA", "[AA", "A@A", "A[A", "AA@", "AA["} {
		if isThreeUpperAlpha(bad) {
			t.Fatalf("isThreeUpperAlpha(%q) = true", bad)
		}
	}

	// isThreeASCIIUint, safeTypeOrRecCode, safeTypeCode.
	for _, ok := range []string{"000", "099", "999"} {
		if !isThreeASCIIUint(ok) {
			t.Fatalf("isThreeASCIIUint(%q) = false", ok)
		}
		if safeTypeCode(" "+ok+" ") != ok {
			t.Fatalf("safeTypeCode(%q) != %q", ok, ok)
		}
	}
	for _, bad := range []string{"", "00", "0000", "/00", ":00", "0/0", "0:0", "00/", "00:"} {
		if isThreeASCIIUint(bad) {
			t.Fatalf("isThreeASCIIUint(%q) = true", bad)
		}
		if safeTypeCode(bad) != "?" {
			t.Fatalf("safeTypeCode(%q) != '?'", bad)
		}
	}
	for _, ok := range []string{"00", "09", "90", "99"} {
		if safeTypeOrRecCode(" "+ok+" ") != ok {
			t.Fatalf("safeTypeOrRecCode(%q) != %q", ok, ok)
		}
	}
	for _, bad := range []string{"", "0", "000", "/0", ":0", "0/", "0:"} {
		if safeTypeOrRecCode(bad) != "?" {
			t.Fatalf("safeTypeOrRecCode(%q) != '?'", bad)
		}
	}

	// isValidBAI2Clock exact boundaries.
	for _, ok := range []string{"0000", "1234", "2359", "2400", "9999"} {
		if !isValidBAI2Clock(ok) {
			t.Fatalf("isValidBAI2Clock(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "123", "12345", "12a4", "2401", "2360", "9998"} {
		if isValidBAI2Clock(bad) {
			t.Fatalf("isValidBAI2Clock(%q) = true", bad)
		}
	}

	// End-to-end BAI2 audit checks: short 01, bad date/clock, short 02, bad ccy, unknown summary code,
	// short 16, mismatched 49/98/99.
	bai2 := strings.Join([]string{
		"01,S,R,bad,2500/",
		"02,R,O,1,bad,2500,EU1,2/",
		"03,A1,USD,999,100,,,/",
		"16,195/",
		"49,0,99/",
		"98,0,99,99/",
		"99,0,99,99/",
	}, "\n") + "\n"
	rep, err := AuditBAI2Bytes([]byte(bai2))
	if err != nil {
		t.Fatalf("AuditBAI2Bytes bai2 err: %v", err)
	}
	if rep.Valid || rep.Reconciled {
		t.Fatalf("expected invalid/unreconciled BAI2: %+v", rep)
	}
	if len(rep.Errors) < 5 {
		t.Fatalf("expected >=5 audit errors, got %+v", rep.Errors)
	}
	// Multi-currency 99 check vs single currency vs zero currencies.
	bai2Multi := strings.Join([]string{
		"01,S,R,261225,1200,1,80,1,2/",
		"02,R,O,1,261225,1200,USD,2/",
		"03,A1,USD,010,100,,,/",
		"49,100,2/",
		"98,100,1,4/",
		"02,R,O,1,261225,1200,EUR,2/",
		"03,A2,EUR,010,200,,,/",
		"49,200,2/",
		"98,200,1,4/",
		"99,300,2,10/",
	}, "\n") + "\n"
	repM, err := AuditBAI2Bytes([]byte(bai2Multi))
	if err != nil {
		t.Fatalf("AuditBAI2Bytes multi err: %v", err)
	}
	foundFile := false
	for _, c := range repM.Checks {
		if c.Scope == "file" {
			foundFile = true
			if c.Currency != "" || c.Expected != "300" || !c.Matched {
				t.Fatalf("expected multi-currency file check Currency=\"\", Expected=\"300\", Matched=true; got %+v", c)
			}
		}
	}
	if !foundFile {
		t.Fatalf("expected file check in %+v", repM.Checks)
	}

	// Single currency exact check.
	bai2Single := strings.Join([]string{
		"01,S,R,261225,1200,1,80,1,2/",
		"02,R,O,1,261225,1200,EUR,2/",
		"03,A1,EUR,010,100,,,/",
		"49,100,2/",
		"98,100,1,4/",
		"99,100,1,6/",
	}, "\n") + "\n"
	repS, err := AuditBAI2Bytes([]byte(bai2Single))
	if err != nil {
		t.Fatalf("AuditBAI2Bytes single err: %v", err)
	}
	if !repS.Valid || !repS.Reconciled {
		t.Fatalf("single currency BAI2 should pass: %+v", repS)
	}
	for _, c := range repS.Checks {
		if c.Scope == "file" && c.Currency != "EUR" {
			t.Fatalf("expected single file currency EUR, got %q", c.Currency)
		}
	}
}

func TestMT940AuditHelpersAndBoundaries(t *testing.T) {
	// parseMT940StmtSeq (tag 28/28C).
	for _, tc := range []struct {
		in         string
		sn, pn     int
		hasSeq, ok bool
	}{
		{"", 0, 0, false, false},
		{"00001", 1, 1, false, true},
		{"0", 0, 1, false, true},
		{"abc", 0, 0, false, false},
		{"1/2", 1, 2, true, true},
		{"0/1", 0, 1, true, true},
		{"1/0", 0, 0, false, false},
		{"1/2/3", 0, 0, false, false},
		{"/2", 0, 0, false, false},
		{"1/", 0, 0, false, false},
		{"1/a", 0, 0, false, false},
		{"a/1", 0, 0, false, false},
	} {
		sn, pn, hasSeq, ok := ParseMT940Tag28C(tc.in)
		if sn != tc.sn || pn != tc.pn || hasSeq != tc.hasSeq || ok != tc.ok {
			t.Fatalf("parseMT940Seq(%q) = (%d,%d,%v,%v), want (%d,%d,%v,%v)",
				tc.in, sn, pn, hasSeq, ok, tc.sn, tc.pn, tc.hasSeq, tc.ok)
		}
	}

	// ResolveMT940StatementCurrency priority: 60F/60M, 62F/62M, 34F, none.
	s60 := lexer.MT940Statement{Tags: []lexer.MT940Tag{{Tag: "60M", Value: "C260101GBP10,00"}}}
	if c, d, ok := ResolveMT940StatementCurrency(s60); !ok || c != "GBP" || d != 2 {
		t.Fatalf("60M resolve: (%q,%d,%v)", c, d, ok)
	}
	s62 := lexer.MT940Statement{Tags: []lexer.MT940Tag{{Tag: "62M", Value: "C260101JPY100,"}}}
	if c, d, ok := ResolveMT940StatementCurrency(s62); !ok || c != "JPY" || d != 0 {
		t.Fatalf("62M resolve: (%q,%d,%v)", c, d, ok)
	}
	s34 := lexer.MT940Statement{Tags: []lexer.MT940Tag{{Tag: "34F", Value: "chf0,00"}}}
	if c, d, ok := ResolveMT940StatementCurrency(s34); !ok || c != "CHF" || d != 2 {
		t.Fatalf("34F resolve: (%q,%d,%v)", c, d, ok)
	}
	if c, d, ok := ResolveMT940StatementCurrency(lexer.MT940Statement{}); ok || c != "" || d != 0 {
		t.Fatalf("empty resolve: (%q,%d,%v)", c, d, ok)
	}

	// isValidMT940EntryDate exact boundaries (yy=69 vs 70, diff=6 vs 7, leap Feb 29, day 1/dim).
	for _, tc := range []struct {
		vd, em string
		want   bool
	}{
		{"260105", "1231", true},
		{"260105", "0715", true},
		{"260105", "0815", true},
		{"261228", "0102", true},
		{"261228", "0615", true},
		{"261228", "0515", true},
		{"240301", "0229", true},  // 2024 leap
		{"260301", "0229", false}, // 2026 non-leap
		{"690301", "0229", false}, // 2069 non-leap
		{"700301", "0228", true},  // 1970
		{"260301", "0332", false},
		{"26030", "0301", false},
		{"260301", "030", false},
		{"260105", "0001", false},
	} {
		if got := isValidMT940EntryDate(tc.vd, tc.em); got != tc.want {
			t.Fatalf("isValidMT940EntryDate(%q,%q) = %v, want %v", tc.vd, tc.em, got, tc.want)
		}
	}

	// Stream size exact limit vs limit+1.
	origMax, origLex := MaxStreamBytes, lexer.MaxStreamBytes
	defer func() { MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex }()
	MaxStreamBytes = 20
	lexer.MaxStreamBytes = 20
	if _, err := AuditMT940(strings.NewReader(strings.Repeat("x", 21))); err == nil {
		t.Fatal("over-limit AuditMT940 should fail")
	}
	if _, err := AuditMT940Bytes([]byte(strings.Repeat("x", 21))); err == nil {
		t.Fatal("over-limit AuditMT940Bytes should fail")
	}
	MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex

	// isAllDigits / isAllUpperLetters / isAllAlphaNum.
	if isAllDigits("") || isAllDigits("1/2") || isAllDigits("1:2") || !isAllDigits("09") {
		t.Fatal("unexpected isAllDigits")
	}
	if isAllUpperLetters("") || isAllUpperLetters("@A") || isAllUpperLetters("[A") || !isAllUpperLetters("AZ") {
		t.Fatal("unexpected isAllUpperLetters")
	}

	// Out-of-order :61: before :60F:, :61: after :62F:, :60F: after :62F:, and missing :60F:/:62F:.
	badOrder := strings.Join([]string{
		":20:M1",
		":25P:DE89",
		":61:2601020102C10,00NTRFNONREF",
		":62F:C260102EUR10,00",
		":60F:C260101EUR0,00",
		":61:2601030103C5,00NTRFNONREF",
		":64:C260103EUR15,00",
		":86:STMT TRAILER",
	}, "\n") + "\n"
	repBO, err := AuditMT940Bytes([]byte(badOrder))
	if err != nil {
		t.Fatalf("AuditMT940Bytes badOrder err: %v", err)
	}
	if repBO.Valid {
		t.Fatalf("badOrder MT940 should be invalid: %+v", repBO)
	}
}

type auditChunkReader struct {
	chunks [][]byte
	idx    int
}

func (c *auditChunkReader) Read(p []byte) (int, error) {
	if c.idx >= len(c.chunks) {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[c.idx])
	c.chunks[c.idx] = c.chunks[c.idx][n:]
	if len(c.chunks[c.idx]) == 0 {
		c.idx++
	}
	return n, nil
}

func TestPAIN001AuditHelpersAndBoundaries(t *testing.T) {
	// scaleTo10k exact overflow boundary.
	if v, err := scaleTo10k(math.MaxInt64/100, 2); err != nil || v != (math.MaxInt64/100)*100 {
		t.Fatalf("exact max scaleTo10k failed: (%d,%v)", v, err)
	}
	if _, err := scaleTo10k(math.MaxInt64/100+1, 2); err == nil {
		t.Fatal("expected overflow from scaleTo10k")
	}
	if got := downscaleFrom10k(123456, 2); got != 1234 {
		t.Fatalf("downscaleFrom10k = %d, want 1234", got)
	}

	// parseScaled10k >4 fractional digits: trailing zeros ok, nonzero rejected.
	if v, d, err := parseScaled10k("10.50000"); err != nil || v != 105000 || d != 4 {
		t.Fatalf("trailing zeros >4 frac: (%d,%d,%v)", v, d, err)
	}
	if _, _, err := parseScaled10k("10.50001"); err == nil {
		t.Fatal("nonzero >4 frac should fail")
	}

	// formatScaled10k.
	if got := formatScaled10k(120000, 0); got != "12" {
		t.Fatalf("formatScaled10k(120000,0) = %q", got)
	}
	if got := formatScaled10k(123400, 2); got != "12.34" {
		t.Fatalf("formatScaled10k(123400,2) = %q", got)
	}
	if got := formatScaled10k(123456, 4); got != "12.3456" {
		t.Fatalf("formatScaled10k(123456,4) = %q", got)
	}

	// parseStrictUint & isStrictUnsignedXMLDecimal (18 digits ok, 19 rejected).
	if v, err := parseStrictUint("0"); err != nil || v != 0 {
		t.Fatalf("parseStrictUint(0) = (%d,%v)", v, err)
	}
	if _, err := parseStrictUint(""); err == nil {
		t.Fatal("empty uint should fail")
	}
	if _, err := parseStrictUint("99999999999999999999999999"); err == nil {
		t.Fatal("overflow uint should fail")
	}
	if !isStrictUnsignedXMLDecimal(strings.Repeat("9", 18)) {
		t.Fatal("18 digits should pass")
	}
	if isStrictUnsignedXMLDecimal(strings.Repeat("9", 19)) {
		t.Fatal("19 digits should fail")
	}
	for _, bad := range []string{"", ".", ".5", "5.", "1.2.3", "-1", "1a"} {
		if isStrictUnsignedXMLDecimal(bad) {
			t.Fatalf("expected invalid decimal %q", bad)
		}
	}

	// isStrictISODate boundaries.
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"1969-12-31", false},
		{"1970-01-01", true},
		{"2199-12-31", true},
		{"2200-01-01", false},
		{"2024-02-29", true},
		{"2026-02-29", false},
		{"2026-00-01", false},
		{"2026-13-01", false},
		{"2026-01-00", false},
		{"2026-01-32", false},
		{"2026/01/01", false},
		{"202a-01-01", false},
	} {
		if got := isStrictISODate(tc.in); got != tc.want {
			t.Fatalf("isStrictISODate(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// isStrictISODateTime boundaries.
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"2026-12-25T23:59:59", true},
		{"2026-12-25T23:59:59Z", true},
		{"2026-12-25T23:59:59.123Z", true},
		{"2026-12-25T23:59:59+05:30", true},
		{"2026-12-25T23:59:59-05:00", true},
		{"2026-12-25T23:59:5", false},  // len 18
		{"2026-12-25 23:59:59", false}, // no T
		{"2026-12-25T23-59:59", false}, // bad :
		{"2026-12-25T24:00:00", false},
		{"2026-12-25T23:60:00", false},
		{"2026-12-25T23:59:60", false},
		{"2026-12-25T23:59:59.", false},
		{"2026-12-25T23:59:59+24:00", false},
	} {
		if got := isStrictISODateTime(tc.in); got != tc.want {
			t.Fatalf("isStrictISODateTime(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// UTF-16 split surrogate & CP-1252 reader & BOM stripping & painLimitedReader.
	var p1, p2 [2]byte
	binary.LittleEndian.PutUint16(p1[:], 0xD800)
	binary.LittleEndian.PutUint16(p2[:], 0xDC00)
	ur := &painUTF16Reader{src: &auditChunkReader{chunks: [][]byte{p1[:], p2[:]}}, little: true}
	uOut, err := io.ReadAll(ur)
	if err != nil || len(string(uOut)) != 4 {
		t.Fatalf("painUTF16Reader split surrogate: len=%d err=%v", len(uOut), err)
	}
	br := &painLatin1Reader{src: bytes.NewReader([]byte{0x7F, 0x80, 0x9F, 0xA0}), cp1252: true}
	bOut, err := io.ReadAll(br)
	if err != nil || string(bOut) != "\x7f€Ÿ\u00a0" {
		t.Fatalf("painLatin1Reader cp1252: %q err=%v", string(bOut), err)
	}
	var limErr error
	lr := &painLimitReader{r: bytes.NewReader([]byte("abcde")), remaining: 4, limitErr: &limErr}
	buf := make([]byte, 10)
	n, err := lr.Read(buf)
	if n != 4 || err != nil || limErr != nil {
		t.Fatalf("painLimitReader exact: n=%d err=%v limErr=%v", n, err, limErr)
	}
	_, _ = lr.Read(buf)
	if limErr == nil {
		t.Fatal("painLimitReader overflow should set limErr")
	}

	// BOM stripping helpers.
	rLE, is16, _ := newPAINXMLReader(bytes.NewReader([]byte{0xFF, 0xFE, '<', 0x00, 'a', 0x00, '>', 0x00}))
	if d, _ := io.ReadAll(rLE); !is16 || string(d) != "<a>" {
		t.Fatalf("PAIN LE BOM: is16=%v d=%q", is16, string(d))
	}
	rBE, is16, _ := newPAINXMLReader(bytes.NewReader([]byte{0xFE, 0xFF, 0x00, '<', 0x00, 'a', 0x00, '>'}))
	if d, _ := io.ReadAll(rBE); !is16 || string(d) != "<a>" {
		t.Fatalf("PAIN BE BOM: is16=%v d=%q", is16, string(d))
	}
	rU8, is16, _ := newPAINXMLReader(bytes.NewReader([]byte{0xEF, 0xBB, 0xBF, '<', 'a', '>'}))
	if d, _ := io.ReadAll(rU8); is16 || string(d) != "<a>" {
		t.Fatalf("PAIN UTF8 BOM: is16=%v d=%q", is16, string(d))
	}
}
