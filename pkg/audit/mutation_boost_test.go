package audit

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/lexer"
)

func TestMutationBoostBAI2(t *testing.T) {
	// EffectiveMaxStreamBytes boundaries.
	origMax, origLex := MaxStreamBytes, lexer.MaxStreamBytes
	defer func() { MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex }()

	MaxStreamBytes = 100
	lexer.MaxStreamBytes = 200
	if got := EffectiveMaxStreamBytes(); got != 100 {
		t.Fatalf("expected 100, got %d", got)
	}
	MaxStreamBytes = 200
	lexer.MaxStreamBytes = 100
	if got := EffectiveMaxStreamBytes(); got != 100 {
		t.Fatalf("expected 100, got %d", got)
	}
	MaxStreamBytes = 0
	lexer.MaxStreamBytes = 0
	if got := EffectiveMaxStreamBytes(); got != 0 {
		t.Fatalf("expected 0 when both unlimited, got %d", got)
	}
	MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex

	// isValidBAI2Clock boundaries and digit checks.
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"0000", true},
		{"2359", true},
		{"2400", true},
		{"9999", true},
		{"2401", false},
		{"1260", false},
		{"12a4", false},
		{"123", false},
		{"12345", false},
	} {
		if got := isValidBAI2Clock(tc.in); got != tc.want {
			t.Errorf("isValidBAI2Clock(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// Extract03Summaries boundaries: len==2 (error), len==3 (empty ok), empty type code, negative/non-int item count, funds error.
	if _, errs, _ := Extract03Summaries(lexer.BAI2Record{Code: "03", Fields: []string{"03", "123"}}); len(errs) == 0 {
		t.Fatal("expected error for len(fields)==2")
	}
	if items, errs, _ := Extract03Summaries(lexer.BAI2Record{Code: "03", Fields: []string{"03", "123", "USD"}}); len(errs) != 0 || len(items) != 0 {
		t.Fatalf("expected empty ok for len(fields)==3, got items=%d errs=%v", len(items), errs)
	}
	if _, errs, _ := Extract03Summaries(lexer.BAI2Record{
		Code:   "03",
		Fields: []string{"03", "123", "USD", "", "100", "1", "0", "010", "200", "x", "0"},
	}); len(errs) < 2 {
		t.Fatalf("expected empty type code + non-int count errors, got %v", errs)
	}
	if _, errs, _ := Extract03Summaries(lexer.BAI2Record{
		Code:   "03",
		Fields: []string{"03", "123", "USD", "010", "100", "-1", "0"},
	}); len(errs) == 0 {
		t.Fatal("expected error for negative item count")
	}
	// Item count slot at exact end of slice (idx+2 == len(fields)).
	if items, errs, _ := Extract03Summaries(lexer.BAI2Record{
		Code:   "03",
		Fields: []string{"03", "123", "USD", "010", "100"},
	}); len(errs) != 0 || len(items) != 1 || items[0].ItemCount != 0 {
		t.Fatalf("unexpected 2-field summary: items=%+v errs=%v", items, errs)
	}

	// Merge03Fields: trailing comma + ZBA empty funds slot preserved when continuation starts with 3-digit code.
	m03 := Merge03Fields(lexer.BAI2Record{
		Code:   "03",
		Body:   "03,123,USD,010,100,,",
		Fields: []string{"03", "123", "USD", "010", "100", "", ""},
		Continuations: []lexer.BAI2Line{
			{Code: "88", Body: "88,015,200,0,0"},
		},
	})
	if len(m03) != 11 || m03[7] != "015" {
		t.Fatalf("expected ZBA empty funds slot preserved, got %q", m03)
	}
	// Merge03Fields: empty continuation payload (no contFields) + non-trailing comma.
	m03Empty := Merge03Fields(lexer.BAI2Record{
		Code:   "03",
		Body:   "03,123,USD,010,100",
		Fields: []string{"03", "123", "USD", "010", "100"},
		Continuations: []lexer.BAI2Line{
			{Code: "88", Body: "88,"},
		},
	})
	if len(m03Empty) != 5 {
		t.Fatalf("expected unchanged len 5 for empty 88, got %q", m03Empty)
	}

	// MergeRecordFields: trailing comma stripped + empty 88 ignored.
	mHdr := MergeRecordFields(lexer.BAI2Record{
		Code:   "01",
		Body:   "01,S,R,260101,1200,",
		Fields: []string{"01", "S", "R", "260101", "1200", ""},
		Continuations: []lexer.BAI2Line{
			{Code: "88", Body: "88,1,80,80,2"},
			{Code: "88", Body: "88,"},
		},
	})
	if len(mHdr) != 9 || mHdr[5] != "1" {
		t.Fatalf("unexpected MergeRecordFields result: %q", mHdr)
	}

	// Extract16Detail: V funds with wrapped continuation, bank/cust refs, detail text.
	d16 := Extract16Detail(lexer.BAI2Record{
		Code:   "16",
		Body:   "16,195,100,V,",
		Fields: []string{"16", "195", "100", "V", ""},
		Continuations: []lexer.BAI2Line{
			{Code: "88", Body: "88,260102,0930,BANKREF,CUSTREF,DETAIL,PART2"},
			{Code: "88", Body: "88,EXTRA TEXT"},
		},
	})
	if d16.FundsType != "V" || d16.FundsErr != "" || d16.ValueDate != "260102" || d16.ValueTime != "0930" {
		t.Fatalf("unexpected V Extract16Detail: %+v", d16)
	}
	if d16.BankRef != "BANKREF" || d16.CustRef != "CUSTREF" || d16.DetailText != "DETAIL,PART2" {
		t.Fatalf("unexpected refs/text: %+v", d16)
	}
	if len(d16.ContPayloads) != 1 || d16.ContPayloads[0] != "EXTRA TEXT" {
		t.Fatalf("unexpected ContPayloads: %+v", d16.ContPayloads)
	}
	// Extract16Detail with exact funds boundary (no refs).
	d16Min := Extract16Detail(lexer.BAI2Record{
		Code:   "16",
		Body:   "16,195,100,0",
		Fields: []string{"16", "195", "100", "0"},
	})
	if d16Min.BankRef != "" || d16Min.CustRef != "" || d16Min.DetailText != "" {
		t.Fatalf("expected empty refs for minimal 16, got %+v", d16Min)
	}

	// AuditBAI2Stream: empty/invalid dates, invalid currency, group status, modifier, custom/unknown code, out-of-order 01.
	badBAI := strings.Join([]string{
		"01,S,R,,9999,1,80,80,2/",
		"02,R,O,2,,2500,12A,9/",
		"03,ACCT1,US1,999,100,1,0/",
		"01,S,R,260101,1200,1,80,80,2/",
		"49,100,2/",
		"98,100,1,3/",
		"99,100,1,6/",
	}, "\n") + "\n"
	rep, err := AuditBAI2Bytes([]byte(badBAI))
	if err != nil {
		t.Fatalf("AuditBAI2Bytes: %v", err)
	}
	codes := map[string]bool{}
	for _, f := range rep.Errors {
		codes[f.Code] = true
	}
	for _, f := range rep.Warnings {
		codes[f.Code] = true
	}
	for _, want := range []string{"BAI2_INVALID_DATE", "BAI2_GROUP_STATUS_NON_UPDATE", "BAI2_INVALID_CURRENCY", "BAI2_INVALID_AS_OF_MODIFIER", "BAI2_OUT_OF_ORDER_01", "BAI2_INVALID_TIME"} {
		if !codes[want] {
			t.Errorf("expected finding %s, got errs=%+v warns=%+v", want, rep.Errors, rep.Warnings)
		}
	}
	// Duplicate 01 while inGroup is false and inAccount is false.
	// Single-currency header inference vs zero currencies.
	emptyBAI := "01,S,R,260101,1200,1,80,80,2/\n99,0,0,2/\n"
	repEmpty, err := AuditBAI2Bytes([]byte(emptyBAI))
	if err != nil {
		t.Fatalf("AuditBAI2Bytes(empty): %v", err)
	}
	if repEmpty.AccountCount != 0 {
		t.Fatalf("expected 0 accounts, got %d", repEmpty.AccountCount)
	}
}

func TestMutationBoostMT940(t *testing.T) {
	// ParseMT940Tag28C boundaries.
	if _, _, _, ok := ParseMT940Tag28C("0/0"); ok {
		t.Fatal("expected 0/0 invalid (pn < 1)")
	}
	if _, _, _, ok := ParseMT940Tag28C("1/2/3"); ok {
		t.Fatal("expected 1/2/3 invalid")
	}
	if _, _, _, ok := ParseMT940Tag28C("1/"); ok {
		t.Fatal("expected 1/ invalid")
	}
	if _, _, _, ok := ParseMT940Tag28C("/1"); ok {
		t.Fatal("expected /1 invalid")
	}
	if _, _, _, ok := ParseMT940Tag28C("abc"); ok {
		t.Fatal("expected abc invalid")
	}
	if sn, pn, hasSeq, ok := ParseMT940Tag28C("0/1"); !ok || !hasSeq || sn != 0 || pn != 1 {
		t.Fatalf("expected 0/1 valid, got (%d,%d,%v,%v)", sn, pn, hasSeq, ok)
	}
	if sn, pn, hasSeq, ok := ParseMT940Tag28C("5"); !ok || hasSeq || sn != 5 || pn != 1 {
		t.Fatalf("expected 5 valid, got (%d,%d,%v,%v)", sn, pn, hasSeq, ok)
	}

	// ResolveMT940StatementCurrency fallback to 62M.
	ccy, decs, ok := ResolveMT940StatementCurrency(lexer.MT940Statement{
		Tags: []lexer.MT940Tag{{Tag: "62M", Value: "C260101EUR100,00"}},
	})
	if !ok || ccy != "EUR" || decs != 2 {
		t.Fatalf("expected EUR/2 from 62M, got (%s,%d,%v)", ccy, decs, ok)
	}
	ccy, _, ok = ResolveMT940StatementCurrency(lexer.MT940Statement{
		Tags: []lexer.MT940Tag{{Tag: "60M", Value: "C260101GBP10,00"}},
	})
	if !ok || ccy != "GBP" {
		t.Fatalf("expected GBP from 60M, got (%s,%v)", ccy, ok)
	}

	// ParseMT940Balance length boundary (10 invalid, 11 valid? Wait C+6+3+1,0 >=12 for 15d).
	if _, err := ParseMT940Balance("60F", "C260101USD"); err == nil {
		t.Fatal("expected error for len 10 balance")
	}
	if _, err := ParseMT940Balance("60F", "C260101USD1"); err == nil {
		t.Fatal("expected error for len 11 balance without comma")
	}

	// ParseMT940Tx61: lowercase funds code, boundary entry dates, supplementary details.
	tx, err := ParseMT940Tx61(10, "2601020102Ds10,50NTRFref1\nline2\n\nline3", 2)
	if err != nil {
		t.Fatalf("ParseMT940Tx61: %v", err)
	}
	if tx.FundsCode != "S" || tx.AmountMinor != -1050 || tx.SupplementaryDetails != "line2\nline3" {
		t.Fatalf("unexpected tx: %+v", tx)
	}
	if _, err := ParseMT940Tx61(11, "260102C1,0NTRF", 2); err != nil {
		t.Fatalf("expected valid 14-char :61:, got %v", err)
	}
	if _, err := ParseMT940Tx61(11, "260102C1,0N", 2); err == nil {
		t.Fatal("expected error for len 11 short :61:")
	}
	// Exact length 12.
	if _, err := ParseMT940Tx61(11, "260102C1,NTR", 2); err == nil {
		t.Fatal("expected error for 3-char tx type at len 12")
	}

	// isMT940Decimal15d: bad leading char, double comma, len 1, len 16.
	if isMT940Decimal15d("1") || isMT940Decimal15d(",1") || isMT940Decimal15d("1,2,3") || isMT940Decimal15d("12345678901234,5") {
		t.Fatal("expected invalid decimal15d cases to return false")
	}

	// isValidMT940EntryDate: yy==70 (1970) vs yy==69 (2069), month wrap >6 and ==6.
	if !isValidMT940EntryDate("700105", "1231") {
		t.Fatal("expected 1970-01-05 / 1231 valid")
	}
	if !isValidMT940EntryDate("690105", "0105") {
		t.Fatal("expected 2069-01-05 / 0105 valid")
	}
	if !isValidMT940EntryDate("261201", "0101") {
		t.Fatal("expected 2026-12-01 / 0101 valid")
	}
	if !isValidMT940EntryDate("260101", "0701") { // diff == 6 (not > 6)
		t.Fatal("expected 2026-01-01 / 0701 valid")
	}
	if isValidMT940EntryDate("260101", "0230") {
		t.Fatal("expected Feb 30 invalid")
	}
	// Check leap-year wrap: valDate 200101 (2020 leap), entryDate 1231 (2019); valDate 210101 (2021), entryDate 0229 (2021 non-leap) -> invalid.
	if isValidMT940EntryDate("210101", "0229") {
		t.Fatal("expected 2021-02-29 invalid")
	}
	if isValidMT940EntryDate("710101", "0229") {
		t.Fatal("expected 1971-02-29 invalid")
	}
	// yy==70 with entryMonth=02, valMonth=12 -> entryYear = 1971 (non-leap) vs 1970.
	if !isValidMT940EntryDate("200105", "0229") { // 2020 IS leap
		t.Fatal("expected 2020-02-29 valid")
	}
	// Wrap forward: valDate 2024-12-10, entry 0229 -> entryYear=2024? Wait valMonth(12)-entryMonth(2)=10 > 6 => 2025 (non-leap) -> invalid!
	if isValidMT940EntryDate("241210", "0229") {
		t.Fatal("expected entryYear 2025-02-29 invalid")
	}
	// Wrap backward: valDate 2025-01-10, entry 0829 -> entryMonth(8)-valMonth(1)=7 > 6 => 2024.
	if !isValidMT940EntryDate("250110", "0829") {
		t.Fatal("expected 2024-08-29 valid")
	}

	// isValidMT940TxType boundary chars 'A', 'Z', '0', '9', '@', '['.
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"NAZ0", true},
		{"S09Z", true},
		{"F123", true},
		{"N@00", false},
		{"N[00", false},
		{"N/00", false},
		{"N:00", false},
		{"NTRF1", false},
	} {
		if got := isValidMT940TxType(tc.in); got != tc.want {
			t.Errorf("isValidMT940TxType(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	// AuditMT940Bytes exact MaxStreamBytes boundary (== lim succeeds, > lim fails).
	origMax, origLex := MaxStreamBytes, lexer.MaxStreamBytes
	defer func() { MaxStreamBytes, lexer.MaxStreamBytes = origMax, origLex }()
	sample := ":20:REF1\n:25:ACC1\n:28C:1/1\n:60F:C260101USD10,00\n:62F:C260101USD10,00\n-\n"
	MaxStreamBytes = int64(len(sample))
	lexer.MaxStreamBytes = int64(len(sample))
	if _, err := AuditMT940Bytes([]byte(sample)); err != nil {
		t.Fatalf("expected exact limit bytes to succeed, got %v", err)
	}
	if _, err := AuditMT940(strings.NewReader(sample)); err != nil {
		t.Fatalf("expected exact limit reader to succeed, got %v", err)
	}
	MaxStreamBytes = int64(len(sample) - 1)
	lexer.MaxStreamBytes = int64(len(sample) - 1)
	if _, err := AuditMT940Bytes([]byte(sample)); err == nil {
		t.Fatal("expected over-limit bytes to fail")
	}
	if _, err := AuditMT940(strings.NewReader(sample)); err == nil {
		t.Fatal("expected over-limit reader to fail")
	}
}

type errAfterReader struct {
	data []byte
	sent bool
	err  error
}

func (r *errAfterReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.data)
		return n, r.err
	}
	return 0, io.EOF
}

func TestMutationBoostPAIN001(t *testing.T) {
	// isStrictUnsignedXMLDecimal boundaries (0 digits, 18 digits, 19 digits).
	if isStrictUnsignedXMLDecimal("") {
		t.Fatal("empty decimal must be false")
	}
	if !isStrictUnsignedXMLDecimal("123456789012345678") {
		t.Fatal("18-digit decimal must be true")
	}
	if isStrictUnsignedXMLDecimal("1234567890123456789") {
		t.Fatal("19-digit decimal must be false")
	}

	// isStrictISODate and isStrictISODateTime boundaries.
	if isStrictISODate("2026/01-01") || isStrictISODate("2026-01/01") || isStrictISODate("202a-01-01") || isStrictISODate("2026-0a-01") || isStrictISODate("2026-01-0a") {
		t.Fatal("expected malformed ISO dates to return false")
	}
	if isStrictISODate("2026-00-01") || isStrictISODate("2026-01-00") || isStrictISODate("2026-02-29") {
		t.Fatal("expected invalid calendar dates to return false")
	}
	if isStrictISODateTime("2026-01-01T12:00:00+0a:00") || isStrictISODateTime("2026-01-01T12:00:00-05:0a") || isStrictISODateTime("2026-01-01T12:00:00+05/00") {
		t.Fatal("expected malformed timezone offsets to return false")
	}
	if !isStrictISODateTime("2026-01-01T12:00:00+05:30") || !isStrictISODateTime("2026-01-01T12:00:00-05:30") {
		t.Fatal("expected valid timezone offsets to return true")
	}
	if isStrictISODateTime("2026-01-01T1a:00:00Z") || isStrictISODateTime("2026-01-01T12:0a:00Z") || isStrictISODateTime("2026-01-01T12:00:0aZ") {
		t.Fatal("expected non-digit time fields to return false")
	}

	// parseStrictUint.
	if _, err := parseStrictUint(""); err == nil {
		t.Fatal("expected empty uint error")
	}
	if _, err := parseStrictUint("12a"); err == nil {
		t.Fatal("expected non-digit uint error")
	}

	// scaleTo10k overflow boundary.
	if got, err := scaleTo10k(9223372036854775807/100, 2); err != nil || got != (9223372036854775807/100)*100 {
		t.Fatalf("expected exact boundary valid, got (%d, %v)", got, err)
	}
	if _, err := scaleTo10k(9223372036854775807/100+1, 2); err == nil {
		t.Fatal("expected overflow error at boundary+1")
	}

	// parseScaled10k decimal scale > 4.
	if _, _, err := parseScaled10k("1.12345"); err == nil {
		t.Fatal("expected >4 decimals error")
	}
	if s, d, err := parseScaled10k("1.1234"); err != nil || s != 11234 || d != 4 {
		t.Fatalf("expected (11234,4,nil), got (%d,%d,%v)", s, d, err)
	}

	// painLimitReader exact remaining boundary.
	var limitErr error
	lr := &painLimitReader{r: strings.NewReader("abcde"), remaining: 3, limitErr: &limitErr}
	buf := make([]byte, 3)
	n, err := lr.Read(buf)
	if n != 3 || err != nil || string(buf) != "abc" {
		t.Fatalf("exact remaining read: n=%d err=%v buf=%q", n, err, buf)
	}

	// painLatin1Reader: CP1252 byte 0x80 -> Euro sign, EOF behavior, error propagation.
	l1 := &painLatin1Reader{src: bytes.NewReader([]byte{0x80, 'A'}), cp1252: true}
	out, err := io.ReadAll(l1)
	if err != nil || string(out) != "€A" {
		t.Fatalf("painLatin1Reader cp1252: got %q err=%v", string(out), err)
	}
	if n, err := l1.Read(make([]byte, 4)); n != 0 || err != io.EOF {
		t.Fatalf("expected EOF on second read, got (%d, %v)", n, err)
	}
	boom := errors.New("src boom")
	lErr := &painLatin1Reader{src: &errAfterReader{data: nil, err: boom}}
	if _, err := lErr.Read(make([]byte, 4)); !errors.Is(err, boom) {
		t.Fatalf("expected boom error, got %v", err)
	}

	// painUTF16Reader: high surrogate split across boundary (0xD800).
	var u16 bytes.Buffer
	_ = binary.Write(&u16, binary.LittleEndian, uint16(0xD83D))
	_ = binary.Write(&u16, binary.LittleEndian, uint16(0xDE00))
	ur := &painUTF16Reader{src: bytes.NewReader(u16.Bytes()), little: true}
	uOut, err := io.ReadAll(ur)
	if err != nil || string(uOut) != "😀" {
		t.Fatalf("painUTF16Reader surrogate: got %q err=%v", string(uOut), err)
	}

	// newPAINXMLReader BOM detection (single byte 0xFF must NOT match UTF-16).
	if _, isU16, _ := newPAINXMLReader(bytes.NewReader([]byte{0xFF})); isU16 {
		t.Fatal("1-byte 0xFF must not be detected as UTF-16")
	}
	if _, isU16, _ := newPAINXMLReader(bytes.NewReader([]byte{0xFF, 0xFE})); !isU16 {
		t.Fatal("2-byte FF FE must be detected as UTF-16")
	}

	// painXMLGuard depth > 0 on EndElement and depth==2 CstmrCdtTrfInitn.
	guard := newPAINXMLGuard(strings.NewReader(`<Document><CstmrCdtTrfInitn/></Document>`), false)
	for {
		_, err := guard.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("guard.Token: %v", err)
		}
	}
	if !guard.sawCstmrCdtTrfInitn || guard.depth != 0 {
		t.Fatalf("expected sawCstmrCdtTrfInitn=true depth=0, got %v %d", guard.sawCstmrCdtTrfInitn, guard.depth)
	}
}
