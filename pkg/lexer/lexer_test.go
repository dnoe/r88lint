package lexer_test

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/lexer"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) {
	return 0, errors.New("boom read error")
}

func TestTokenizeBAI2(t *testing.T) {
	if _, err := lexer.TokenizeBAI2(errReader{}); err == nil {
		t.Fatalf("expected error from failing reader")
	}

	// Empty input -> BAI2_EMPTY_INPUT error.
	emptyStream, err := lexer.TokenizeBAI2(strings.NewReader("   \n\r\n"))
	if err != nil {
		t.Fatalf("TokenizeBAI2 empty: %v", err)
	}
	if len(emptyStream.Errors) == 0 || emptyStream.Errors[0].Code != "BAI2_EMPTY_INPUT" {
		t.Fatalf("expected BAI2_EMPTY_INPUT error, got %+v", emptyStream.Errors)
	}

	// UTF-8 BOM, CRLF, missing '/', unknown code, orphan 88.
	input := "\xEF\xBB\xBF" +
		"88,ORPHAN/\r\n" +
		"01,SND,RCV,261208,0800,1,,,2/\r\n" +
		"\r\n" +
		"99,0,0,2\r\n" +
		"77,UNKNOWN/\r\n" +
		"16,165,100,Z,B1,C1,TXT/\r\n" +
		"88,CONT1/\r\n"

	st, err := lexer.TokenizeBAI2(strings.NewReader(input))
	if err != nil {
		t.Fatalf("TokenizeBAI2: %v", err)
	}
	if st.LineEnd != "\r\n" {
		t.Fatalf("expected CRLF, got %q", st.LineEnd)
	}
	if len(st.Warnings) != 1 || st.Warnings[0].Code != "BAI2_MISSING_TERMINATOR" {
		t.Fatalf("expected missing terminator warning, got %+v", st.Warnings)
	}
	if len(st.Errors) != 2 {
		t.Fatalf("expected orphan 88 + unknown code errors, got %+v", st.Errors)
	}
	// Comma-less "01GARBAGE/" must NOT silently parse as record code "01".
	garbageSt, err := lexer.TokenizeBAI2(strings.NewReader("01GARBAGE/\n"))
	if err != nil {
		t.Fatalf("TokenizeBAI2 comma-less: %v", err)
	}
	if len(garbageSt.Errors) == 0 || garbageSt.Errors[0].Code != "BAI2_UNKNOWN_RECORD_CODE" || garbageSt.Records[0].Code != "01GARBAGE" {
		t.Fatalf("expected BAI2_UNKNOWN_RECORD_CODE for 01GARBAGE/, got errs=%+v rec=%+v", garbageSt.Errors, garbageSt.Records)
	}
	// Last record (16) should have 1 continuation.
	last := st.Records[len(st.Records)-1]
	if last.Code != "16" || len(last.Continuations) != 1 {
		t.Fatalf("unexpected last record: %+v", last)
	}
}

func TestBAI2HelpersAndConsumeFundsFields(t *testing.T) {
	if got := lexer.SplitRecordFields(""); got != nil {
		t.Fatalf("expected nil for empty body, got %v", got)
	}
	if got := lexer.ContinuationPayload("88,abc,def"); got != "abc,def" {
		t.Fatalf("ContinuationPayload 88,: %q", got)
	}
	if got := lexer.ContinuationPayload("88"); got != "" {
		t.Fatalf("ContinuationPayload 88: %q", got)
	}
	if got := lexer.ContinuationPayload("16,foo"); got != "16,foo" {
		t.Fatalf("ContinuationPayload non-88: %q", got)
	}

	cases := []struct {
		name     string
		fields   []string
		idx      int
		wantFT   string
		wantNext int
		wantWarn bool
	}{
		{"oob", []string{"16"}, 1, "", 1, false},
		{"Z", []string{"16", "165", "100", "Z", "BR"}, 3, "Z", 4, false},
		{"empty", []string{"16", "165", "100", "", "BR"}, 3, "", 4, false},
		{"V_ok", []string{"V", "261208", "0900", "BR"}, 0, "V", 3, false},
		{"V_ok_2400", []string{"V", "261208", "2400", "BR"}, 0, "V", 3, false},
		{"V_ok_9999", []string{"V", "261208", "9999", "BR"}, 0, "V", 3, false},
		{"V_empty_date", []string{"V", "", "0900", "BR"}, 0, "V", 3, true},
		{"V_invalid_cal_date", []string{"V", "260230", "0900", "BR"}, 0, "V", 3, true},
		{"V_bad_time", []string{"V", "261208", "2561", "BR"}, 0, "V", 3, true},
		{"V_trunc", []string{"V", "261208"}, 0, "V", 2, true},
		{"S_ok", []string{"S", "10", "20", "30", "BR"}, 0, "S", 4, false},
		{"S_trunc", []string{"S", "10"}, 0, "S", 2, true},
		{"D_ok", []string{"D", "2", "10", "1", "20", "2", "BR"}, 0, "D", 6, false},
		{"D_missing_cnt", []string{"D"}, 0, "D", 1, true},
		{"D_bad_cnt", []string{"D", "abc", "10"}, 0, "D", 2, true},
		{"D_trunc", []string{"D", "2", "10", "1"}, 0, "D", 4, true},
		{"V_bad_date", []string{"V", "BADDATE", "0900"}, 0, "V", 3, true},
		{"S_bad_amt", []string{"S", "10", "BAD", "30"}, 0, "S", 4, true},
		{"D_bad_pair", []string{"D", "1", "1", "BADAMT"}, 0, "D", 4, true},
		{"unknown", []string{"X", "BR"}, 0, "X", 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ft, next, warn := lexer.ConsumeFundsFields(tc.fields, tc.idx)
			if ft != tc.wantFT || next != tc.wantNext || (warn != "") != tc.wantWarn {
				t.Fatalf("got (%q,%d,%q), want (%q,%d,warn=%t)", ft, next, warn, tc.wantFT, tc.wantNext, tc.wantWarn)
			}
		})
	}

	if got := lexer.ContinuationPayload("   88,015,100,,Z"); got != "015,100,,Z" {
		t.Fatalf("ContinuationPayload leading space got %q", got)
	}
	origMax := lexer.MaxStreamBytes
	lexer.MaxStreamBytes = 16
	defer func() { lexer.MaxStreamBytes = origMax }()
	if _, err := lexer.TokenizeBAI2(strings.NewReader(strings.Repeat("A", 32))); err == nil {
		t.Fatalf("expected MaxStreamBytes error from TokenizeBAI2")
	}
	if _, err := lexer.TokenizeMT940(strings.NewReader(strings.Repeat("A", 32))); err == nil {
		t.Fatalf("expected MaxStreamBytes error from TokenizeMT940")
	}
}

func TestTokenizeMT940(t *testing.T) {
	if _, err := lexer.TokenizeMT940(errReader{}); err == nil {
		t.Fatalf("expected error from failing reader")
	}

	emptySt, err := lexer.TokenizeMT940(strings.NewReader("\n   \n"))
	if err != nil {
		t.Fatalf("TokenizeMT940 empty: %v", err)
	}
	if len(emptySt.Errors) == 0 || emptySt.Errors[0].Code != "MT940_NO_STATEMENTS" {
		t.Fatalf("expected MT940_NO_STATEMENTS, got %+v", emptySt.Errors)
	}

	// Single-line {4::20:... header, orphan line, multi-line :61: and :86:, and second bare statement.
	raw := "\xEF\xBB\xBF" +
		"PREAMBLE ORPHAN LINE\r\n" +
		"{1:F01TEST}{2:O940TEST}{3:{108:1}}{4::20:STMT1\r\n" +
		":25:ACCT1\r\n" +
		":28C:1/1\r\n" +
		":60F:C261208EUR100,00\r\n" +
		":61:2612081208C50,00NTRFNONREF\r\n" +
		"//EXTRA61\r\n" +
		":86:LINE1\r\n" +
		"LINE2\r\n" +
		":62F:C261208EUR150,00\r\n" +
		"-}\r\n" +
		":20:STMT2\r\n" +
		":25:ACCT2\r\n" +
		":60M:C261208USD10,00\r\n" +
		":62M:C261208USD10,00\r\n" +
		"-}{5:{CHK:123}}\r\n"

	st, err := lexer.TokenizeMT940(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("TokenizeMT940: %v", err)
	}
	if st.LineEnd != "\r\n" {
		t.Fatalf("expected CRLF, got %q", st.LineEnd)
	}
	if len(st.Warnings) != 1 || st.Warnings[0].Code != "MT940_ORPHAN_LINE" {
		t.Fatalf("expected MT940_ORPHAN_LINE warning, got %+v", st.Warnings)
	}
	if len(st.Statements) != 2 {
		t.Fatalf("expected 2 statements, got %d", len(st.Statements))
	}
	if !strings.Contains(st.Statements[0].Tags[4].Value, "//EXTRA61") {
		t.Fatalf("expected multi-line :61: joined, got %q", st.Statements[0].Tags[4].Value)
	}
	if !strings.Contains(st.Statements[0].Tags[5].Value, "LINE2") {
		t.Fatalf("expected multi-line :86: joined, got %q", st.Statements[0].Tags[5].Value)
	}
}

func TestLexerReviewEdgeCasesAndBOM(t *testing.T) {
	// BAI2: UTF-8 BOM, empty '/' line, 1-char line, non-alnum code, comma-less 2-char line, PII comma-less line, >1MiB line error.
	bomBAI := "\xEF\xBB\xBF01,S,R,261208,0800,1,,,2/\n/\nX/\nA$,1/\n01/\nJOHN DOE ACCT 123456/\n"
	st, err := lexer.TokenizeBAI2(strings.NewReader(bomBAI))
	if err != nil {
		t.Fatalf("TokenizeBAI2 BOM: %v", err)
	}
	if st.Records[0].Code != "01" {
		t.Fatalf("expected UTF-8 BOM stripped on 01, got %q", st.Records[0].Code)
	}
	for _, e := range st.Errors {
		if strings.Contains(e.Message, "JOHN") || strings.Contains(e.Message, "123456") || strings.Contains(e.Record, "JOHN") {
			t.Fatalf("lexer leaked raw line content into error: %+v", e)
		}
	}
	hugeLine := "16," + strings.Repeat("A", 1024*1024+16) + "/\n"
	if _, err := lexer.TokenizeBAI2(strings.NewReader(hugeLine)); err == nil {
		t.Fatalf("expected scanner error on >1MiB BAI2 line")
	}

	// MT940: UTF-8 BOM, unclosed {1: before second {1:, bare :20: split, empty first-line tag, malformed tags, >1MiB line.
	bomMT := "\xEF\xBB\xBF{1:F01AAA}{4:\n:20:S1\n:86:\nCONT_LINE\n{1:F01BBB}{4:\n:20:S2\n:AB:NOTTAG\n:20a:BAD\n:2012:BAD\n:20\n:20:S3\n:25:A3\n"
	mt, err := lexer.TokenizeMT940(strings.NewReader(bomMT))
	if err != nil {
		t.Fatalf("TokenizeMT940 BOM: %v", err)
	}
	if len(mt.Statements) != 3 {
		t.Fatalf("expected 3 statements split across {1: and bare :20:, got %d", len(mt.Statements))
	}
	if mt.Statements[0].Tags[1].Value != "CONT_LINE" {
		t.Fatalf("expected empty-first-line continuation value 'CONT_LINE', got %q", mt.Statements[0].Tags[1].Value)
	}
	hugeMT := ":86:" + strings.Repeat("B", 1024*1024+16) + "\n"
	if _, err := lexer.TokenizeMT940(strings.NewReader(hugeMT)); err == nil {
		t.Fatalf("expected scanner error on >1MiB MT940 line")
	}

	// Wave C FIN framing (NIT-456): concatenated -}{1:...{4::20:MSG2, standalone {5:{CHK:...}}, indented '-', and ':15:30' inside :86:.
	finConcat := strings.Join([]string{
		"{1:F01TEST}{2:I940TEST}{4:",
		":20:MSG1",
		":25:ACCT1",
		":60F:C261208EUR100,00",
		":61:261208C10,00NTRFREF1",
		":86:WRAPPED TIME",
		"   -",
		":15:30 PM",
		":62F:C261208EUR110,00",
		"-}{1:F01TEST}{2:I940TEST}{4::20:MSG2",
		":25:ACCT2",
		":60F:C261208EUR50,00",
		":62F:C261208EUR50,00",
		"-}",
		"{5:{CHK:ABCDEF123456}}",
	}, "\n")
	mtFIN, err := lexer.TokenizeMT940(strings.NewReader(finConcat))
	if err != nil {
		t.Fatalf("TokenizeMT940 FIN concat: %v", err)
	}
	if len(mtFIN.Warnings) != 0 || len(mtFIN.Statements) != 2 {
		t.Fatalf("expected 2 clean FIN statements with 0 warnings, got stmts=%d warns=%+v", len(mtFIN.Statements), mtFIN.Warnings)
	}
	if mtFIN.Statements[1].Tags[0].Tag != "20" || mtFIN.Statements[1].Tags[0].Value != "MSG2" {
		t.Fatalf("expected second statement :20:MSG2 preserved, got %+v", mtFIN.Statements[1].Tags[0])
	}
	if mtFIN.Statements[1].Trailer != "-}\n{5:{CHK:ABCDEF123456}}" {
		t.Fatalf("expected second statement trailer preserved across lines, got %q", mtFIN.Statements[1].Trailer)
	}
	if !strings.Contains(mtFIN.Statements[0].Tags[4].Value, ":15:30 PM") || !strings.Contains(mtFIN.Statements[0].Tags[4].Value, "   -") {
		t.Fatalf("expected indented '-' and ':15:30 PM' kept inside :86:, got %q", mtFIN.Statements[0].Tags[4].Value)
	}

	// Same-line `-}{5:{CHK:...}}` MUST NOT drop `{5:...}` trailer.
	sameLine5 := "{1:F01TEST}{4:\n:20:S5\n:25:A5\n:60F:C261208EUR10,00\n:62F:C261208EUR10,00\n-}{5:{CHK:DEAD1234BEEF}}\n"
	st5, err := lexer.TokenizeMT940(strings.NewReader(sameLine5))
	if err != nil || len(st5.Statements) != 1 || st5.Statements[0].Trailer != "-}{5:{CHK:DEAD1234BEEF}}" {
		t.Fatalf("same-line -}{5:...} trailer lost: err=%v trailer=%q", err, st5.Statements[0].Trailer)
	}

	// 64 KiB continuation narrative + repeated standalone {5:...} MUST allocate < 50 MiB (O(L), not O(L^2)).
	line64 := strings.Repeat("A", 63) + "\n"
	trail5 := strings.Repeat("{5:{CHK:0123456789AB}}\n", 512)
	mt64 := ":20:BIG\n:25:DE89\n:60F:C261208EUR10,00\n:61:2612081208C10,00NTRFR1\n:86:" + strings.Repeat(line64, 1024) + ":62F:C261208EUR20,00\n" + trail5
	var mBefore, mAfter runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&mBefore)
	stBig, err := lexer.TokenizeMT940(strings.NewReader(mt64))
	runtime.ReadMemStats(&mAfter)
	if err != nil || len(stBig.Statements) != 1 {
		t.Fatalf("64 KiB MT940 failed: err=%v", err)
	}
	if allocBytes := mAfter.TotalAlloc - mBefore.TotalAlloc; allocBytes > 50*1024*1024 {
		t.Fatalf("64 KiB MT940 continuation allocated too much memory: %d bytes (>50 MiB)", allocBytes)
	}

	// Direct {5:{CHK:...}} before {1:...} and :25P: / :61A: vs invalid tag :99Z:.
	finTrailerNext := "{5:{CHK:123}}{1:F01TEST}{4:\n:20:S1\n:25P:DE89\n:60F:C261208EUR10,00\n:62F:C261208EUR10,00\n{5:{CHK:456}}\n-\n:20:S2\n:99Z:IGNORED\n:25:A2\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-"
	if _, err := lexer.TokenizeMT940(strings.NewReader(finTrailerNext)); err != nil {
		t.Fatalf("finTrailerNext failed: %v", err)
	}
}

func TestTokenizeBytesParityAndLimit(t *testing.T) {
	baiInput := []byte("\xEF\xBB\xBF01,S,R,261208,0800,1,,,2/\r\n02,R,O,1,261208,2359,USD,2/\r\n03,ACT,USD,010,100,,Z/\r\n49,100,2/\r\n98,100,1,4/\r\n99,100,1,6/\r\n")
	baiR, err := lexer.TokenizeBAI2(bytes.NewReader(baiInput))
	if err != nil {
		t.Fatalf("TokenizeBAI2: %v", err)
	}
	baiB, err := lexer.TokenizeBAI2Bytes(baiInput)
	if err != nil {
		t.Fatalf("TokenizeBAI2Bytes: %v", err)
	}
	if len(baiR.Records) != len(baiB.Records) || baiR.LineEnd != baiB.LineEnd || len(baiB.Errors) != 0 {
		t.Fatalf("TokenizeBAI2Bytes mismatch: reader=%+v bytes=%+v", baiR, baiB)
	}

	mtInput := []byte("\xEF\xBB\xBF{1:F01TEST}{4:\r\n:20:REF\r\n:25:ACT\r\n:60F:C261208EUR10,00\r\n:62F:C261208EUR10,00\r\n-}\r\n")
	mtR, err := lexer.TokenizeMT940(bytes.NewReader(mtInput))
	if err != nil {
		t.Fatalf("TokenizeMT940: %v", err)
	}
	mtB, err := lexer.TokenizeMT940Bytes(mtInput)
	if err != nil {
		t.Fatalf("TokenizeMT940Bytes: %v", err)
	}
	if len(mtR.Statements) != len(mtB.Statements) || mtR.LineEnd != mtB.LineEnd || len(mtB.Errors) != 0 {
		t.Fatalf("TokenizeMT940Bytes mismatch: reader=%+v bytes=%+v", mtR, mtB)
	}

	origMax := lexer.MaxStreamBytes
	lexer.MaxStreamBytes = 16
	defer func() { lexer.MaxStreamBytes = origMax }()
	if _, err := lexer.TokenizeBAI2Bytes(make([]byte, 32)); err == nil {
		t.Fatalf("expected MaxStreamBytes error from TokenizeBAI2Bytes")
	}
	if _, err := lexer.TokenizeMT940Bytes(make([]byte, 32)); err == nil {
		t.Fatalf("expected MaxStreamBytes error from TokenizeMT940Bytes")
	}
}

func FuzzTokenizeBAI2(f *testing.F) {
	f.Add([]byte("01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,,Z/\n16,165,100,Z,B,C,T/\n49,200,2/\n98,200,1,4/\n99,200,1,6/\n"))
	f.Add([]byte("88,orphan/\nX\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = lexer.TokenizeBAI2(strings.NewReader(string(data)))
	})
}

func FuzzTokenizeMT940(f *testing.F) {
	f.Add([]byte("{1:F01TEST}{4:\n:20:REF\n:25:ACT\n:60F:C261208EUR100,00\n:61:2612081208C10,00NTRFREF\n:86:DESC\n:62F:C261208EUR110,00\n-}"))
	f.Add([]byte(":AB:bad\n:86:\nline2\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = lexer.TokenizeMT940(strings.NewReader(string(data)))
	})
}
