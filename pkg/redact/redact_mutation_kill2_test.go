package redact

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

func withMaxStreamBytes(t *testing.T, n int64) {
	t.Helper()
	prev := audit.MaxStreamBytes
	audit.MaxStreamBytes = n
	t.Cleanup(func() { audit.MaxStreamBytes = prev })
}

func TestRedactKill2StreamLimitsAndSeeds(t *testing.T) {
	// PAIN001 exact lim vs lim+1 and empty seed fallback.
	painDoc := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId></GrpHdr></CstmrCdtTrfInitn></Document>`
	withMaxStreamBytes(t, int64(len(painDoc)))
	var buf1, buf2 bytes.Buffer
	if err := RedactPAIN001(strings.NewReader(painDoc), &buf1, Options{}); err != nil {
		t.Fatalf("RedactPAIN001 at exact lim failed: %v", err)
	}
	if err := RedactPAIN001Bytes([]byte(painDoc), &buf2, Options{Seed: defaultSeed}); err != nil {
		t.Fatalf("RedactPAIN001Bytes with defaultSeed failed: %v", err)
	}
	if buf1.String() != buf2.String() {
		t.Fatalf("empty seed != defaultSeed:\n%s\n---\n%s", buf1.String(), buf2.String())
	}
	if err := RedactPAIN001(strings.NewReader(painDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected pain.001 lim+1 error, got %v", err)
	}
	if err := RedactPAIN001Bytes([]byte(painDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected pain.001 bytes lim+1 error, got %v", err)
	}

	// BAI2 exact lim vs lim+1.
	baiDoc := "01,SENDER,RECV,250101,1200,1,80,1,2/\n99,0,1,2/\n"
	withMaxStreamBytes(t, int64(len(baiDoc)))
	if err := RedactBAI2(strings.NewReader(baiDoc), &bytes.Buffer{}, Options{}); err != nil {
		t.Fatalf("RedactBAI2 at exact lim failed: %v", err)
	}
	if err := RedactBAI2Bytes([]byte(baiDoc), &bytes.Buffer{}, Options{}); err != nil {
		t.Fatalf("RedactBAI2Bytes at exact lim failed: %v", err)
	}
	if err := RedactBAI2(strings.NewReader(baiDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected bai2 lim+1 error, got %v", err)
	}
	if err := RedactBAI2Bytes([]byte(baiDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected bai2 bytes lim+1 error, got %v", err)
	}
	if _, err := RedactAuto(strings.NewReader(baiDoc), &bytes.Buffer{}, Options{}); err != nil {
		t.Fatalf("RedactAuto bai2 at exact lim failed: %v", err)
	}
	if _, err := RedactAuto(strings.NewReader(baiDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected RedactAuto lim+1 error, got %v", err)
	}

	// MT940 exact lim vs lim+1.
	mtDoc := ":20:REF1\n:25:DE89370400440532013000\n"
	withMaxStreamBytes(t, int64(len(mtDoc)))
	if err := RedactMT940(strings.NewReader(mtDoc), &bytes.Buffer{}, Options{}); err != nil {
		t.Fatalf("RedactMT940 at exact lim failed: %v", err)
	}
	if err := RedactMT940Bytes([]byte(mtDoc), &bytes.Buffer{}, Options{}); err != nil {
		t.Fatalf("RedactMT940Bytes at exact lim failed: %v", err)
	}
	if err := RedactMT940(strings.NewReader(mtDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected mt940 lim+1 error, got %v", err)
	}
	if err := RedactMT940Bytes([]byte(mtDoc+" "), &bytes.Buffer{}, Options{}); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected mt940 bytes lim+1 error, got %v", err)
	}
}

func TestRedactKill2PAIN001EdgeCases(t *testing.T) {
	// Root local != "Document" with valid pain.001 namespace -> ErrUnsupportedFormat.
	badRoot := `<Wrong xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03"><CstmrCdtTrfInitn/></Wrong>`
	if err := RedactPAIN001Bytes([]byte(badRoot), &bytes.Buffer{}, Options{}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("bad root local expected ErrUnsupportedFormat, got %v", err)
	}
	// Root local == "Document" with wrong namespace -> ErrUnsupportedFormat.
	badNS := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.02"><CstmrCdtTrfInitn/></Document>`
	if err := RedactPAIN001Bytes([]byte(badNS), &bytes.Buffer{}, Options{}); !errors.Is(err, ErrUnsupportedFormat) {
		t.Fatalf("bad root ns expected ErrUnsupportedFormat, got %v", err)
	}

	// xsi literal prefix on attribute (Space == "xsi").
	xsiDoc := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03"><CstmrCdtTrfInitn><GrpHdr><MsgId xsi:nil="true">M1</MsgId></GrpHdr></CstmrCdtTrfInitn></Document>`
	var out bytes.Buffer
	if err := RedactPAIN001Bytes([]byte(xsiDoc), &out, Options{Seed: "s"}); err != nil {
		t.Fatalf("xsi literal prefix failed: %v", err)
	}
	if !strings.Contains(out.String(), `xsi:nil="true"`) || !strings.Contains(out.String(), `xmlns:xsi=`) {
		t.Fatalf("expected xsi:nil preserved, got %s", out.String())
	}

	// Direct maskPAIN001CharData checks.
	if got, ok := maskPAIN001CharData([]string{"Document", "ClrSysMmbId", "MmbId"}, "12345678A", "s", true); !ok || !strings.HasPrefix(got, "CLR_") {
		t.Fatalf("9-char non-digit MmbId = %q, %v", got, ok)
	}
	if got, ok := maskPAIN001CharData([]string{"Document", "ClrSysMmbId", "MmbId"}, "021000021", "s", true); !ok || len(got) != 9 || !isNineDigits(got) {
		t.Fatalf("9-digit MmbId = %q, %v", got, ok)
	}
	// Nm under CtctDtls (parent and ancestor) must be masked even when RedactRouting is false.
	if got, ok := maskPAIN001CharData([]string{"Document", "DbtrAgt", "CtctDtls", "Nm"}, "Alice", "s", false); !ok || !strings.HasPrefix(got, "PARTY_") {
		t.Fatalf("CtctDtls parent Nm = %q, %v", got, ok)
	}
	if got, ok := maskPAIN001CharData([]string{"Document", "CtctDtls", "Othr", "Nm"}, "Bob", "s", false); !ok || !strings.HasPrefix(got, "PARTY_") {
		t.Fatalf("CtctDtls ancestor Nm = %q, %v", got, ok)
	}
	// Nm under each agent / FinInstnId with RedactRouting=false must be preserved.
	for _, st := range [][]string{
		{"Document", "FinInstnId", "Nm"},
		{"Document", "DbtrAgt", "Sub", "Nm"},
		{"Document", "CdtrAgt", "Sub", "Nm"},
		{"Document", "IntrmyAgt1", "Sub", "Nm"},
		{"Document", "IntrmyAgt2", "Sub", "Nm"},
		{"Document", "IntrmyAgt3", "Sub", "Nm"},
	} {
		if got, ok := maskPAIN001CharData(st, "Big Bank", "s", false); !ok || got != "Big Bank" {
			t.Fatalf("agent Nm %v = %q, %v", st, got, ok)
		}
	}
	// Id under Prtry inside AdrTp vs outside AdrTp.
	if got, ok := maskPAIN001CharData([]string{"Document", "AdrTp", "Prtry", "Id"}, "ADDR1", "s", false); !ok || len(got) != 4 || strings.HasPrefix(got, "ID_") {
		t.Fatalf("AdrTp/Prtry/Id = %q, %v", got, ok)
	}
	if got, ok := maskPAIN001CharData([]string{"Document", "Other", "Prtry", "Id"}, "ADDR1", "s", false); !ok || !strings.HasPrefix(got, "ID_") {
		t.Fatalf("non-AdrTp Prtry/Id = %q, %v", got, ok)
	}
	if got, ok := maskPAIN001CharData([]string{"Document", "AdrTp", "Other", "Id"}, "ADDR1", "s", false); !ok || !strings.HasPrefix(got, "ID_") {
		t.Fatalf("AdrTp/Other/Id = %q, %v", got, ok)
	}
}

func TestRedactKill2SniffAndUTF16(t *testing.T) {
	// sniffUTF16PrefixToUTF8 len 0, 1, and big-endian vs non-LE (first byte 0xFF, second byte 0x00).
	if got := sniffUTF16PrefixToUTF8(nil); len(got) != 0 {
		t.Fatalf("nil = %v", got)
	}
	if got := sniffUTF16PrefixToUTF8([]byte{0xFF}); len(got) != 1 || got[0] != 0xFF {
		t.Fatalf("len 1 = %v", got)
	}
	// 0xFF 0x00 is NOT little-endian (requires both 0xFF and 0xFE), so decodes '0' as BE (0x0030).
	if got := string(sniffUTF16PrefixToUTF8([]byte{0xFF, 0x00, 0x00, '0'})); got != "0" {
		t.Fatalf("0xFF,0x00 BE decode = %q", got)
	}
	// UTF-16BE BOM valid BAI2 sniff.
	be := []byte{0xFE, 0xFF, 0x00, '0', 0x00, '1', 0x00, ','}
	if got := SniffFormat(be); got != FormatBAI2 {
		t.Fatalf("UTF-16BE BAI2 = %q", got)
	}
	// UTF-16LE BOM with >4096 bytes and marker AFTER byte 4096 must return FormatUnknown.
	le := make([]byte, 0, 4120)
	le = append(le, 0xFF, 0xFE)
	for i := 0; i < 2048; i++ {
		le = append(le, ' ', 0x00)
	}
	le = append(le, '0', 0x00, '1', 0x00, ',', 0x00)
	if got := SniffFormat(le); got != FormatUnknown {
		t.Fatalf("UTF-16LE marker past 4096 = %q", got)
	}
	// UTF-16LE BOM with exact 4096 bytes ending with "01,".
	le4096 := make([]byte, 0, 4096)
	le4096 = append(le4096, 0xFF, 0xFE)
	for i := 0; i < 2044; i++ {
		le4096 = append(le4096, ' ', 0x00)
	}
	le4096 = append(le4096, '0', 0x00, '1', 0x00, ',', 0x00)
	if len(le4096) != 4096 {
		t.Fatalf("expected 4096, got %d", len(le4096))
	}
	if got := SniffFormat(le4096); got != FormatBAI2 {
		t.Fatalf("UTF-16LE exact 4096 = %q", got)
	}
	// 1-byte 0xFF and 0xFF 0x00 are FormatUnknown.
	if got := SniffFormat([]byte{0xFF}); got != FormatUnknown {
		t.Fatalf("single 0xFF = %q", got)
	}
	if got := SniffFormat([]byte{0xFF, 0x00, 0x00, 'A'}); got != FormatUnknown {
		t.Fatalf("0xFF 0x00 = %q", got)
	}

	// {4: prefix -> FormatMT940.
	if got := SniffFormat([]byte("{4:\n")); got != FormatMT940 {
		t.Fatalf("{4: = %q", got)
	}
	// \n:60M: inside secondary scan -> FormatMT940.
	if got := SniffFormat([]byte("HEADER\n:60M:C250101USD0,00")); got != FormatMT940 {
		t.Fatalf("\\n:60M: = %q", got)
	}
	// head boundary: 2048 vs 2049.
	h2048 := strings.Repeat("x", 2042) + "\n:60M:" // len 2048
	if len(h2048) != 2048 || SniffFormat([]byte(h2048)) != FormatMT940 {
		t.Fatalf("2048 boundary failed (len=%d)", len(h2048))
	}
	h2049 := strings.Repeat("x", 2043) + "\n:60M:" // len 2049
	if len(h2049) != 2049 || SniffFormat([]byte(h2049)) != FormatUnknown {
		t.Fatalf("2049 boundary failed (len=%d)", len(h2049))
	}

	// hasXMLNamespace end == 0 (empty quoted value) must not match tail after closing quote.
	if hasXMLNamespace(`XMLNS=""PAIN.001`, "PAIN.001") {
		t.Fatal(`XMLNS=""PAIN.001 must not match`)
	}
	// isPAIN001XMLHeader: CSTMRPMTSTS alone -> false; PAIN.002 alone -> false.
	if isPAIN001XMLHeader(`<CSTMRPMTSTS><CSTMRCDTTRFINITN>`) {
		t.Fatal("CSTMRPMTSTS must reject pain.001")
	}
	if isPAIN001XMLHeader(`<DOC XMLNS="URN:PAIN.002.001.03"><CSTMRCDTTRFINITN>`) {
		t.Fatal("PAIN.002 must reject pain.001")
	}
}

func TestRedactKill2BAI2TrailersAndHeaders(t *testing.T) {
	// Trailer 49 with empty middle field and signed amount in mask mode.
	var buf bytes.Buffer
	if err := RedactBAI2Bytes([]byte("49,+100,/\n"), &buf, Options{Seed: "s", UnknownMode: "fail"}); err != nil {
		t.Fatalf("valid 49 signed amt failed: %v", err)
	}
	if buf.String() != "49,+100,/\n" {
		t.Fatalf("valid 49 changed: %q", buf.String())
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("49,,2/\n"), &buf, Options{Seed: "s", UnknownMode: "fail"}); err != nil {
		t.Fatalf("valid 49 empty field 1 failed: %v", err)
	}
	if buf.String() != "49,,2/\n" {
		t.Fatalf("valid 49 empty field 1 changed: %q", buf.String())
	}
	// Trailer 98 with valid fields + extra field in mask mode preserves valid fields and masks extra.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("98,-500,2,3,EXTRA/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("98 mask mode failed: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "98,-500,2,3,TRL_") {
		t.Fatalf("98 mask mode got %q", buf.String())
	}
	// Trailer 99 with bad field 1 and valid field 2/3 in mask mode.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("99,BAD,2,3/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("99 mask mode failed: %v", err)
	}
	if !strings.Contains(buf.String(), "99,TRL_") || !strings.Contains(buf.String(), ",2,3/") {
		t.Fatalf("99 mask mode got %q", buf.String())
	}
	// Trailer 49 with non-digit field 2 in mask mode.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("49,100,XX/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("49 bad field 2 mask failed: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "49,100,TRL_") {
		t.Fatalf("49 bad field 2 got %q", buf.String())
	}
	// Trailer 98 with valid count==expectedFields and empty continuation.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("98,100,1,2/\n88,/\n"), &buf, Options{Seed: "s", UnknownMode: "fail"}); err != nil {
		t.Fatalf("98 valid with empty cont failed: %v", err)
	}

	// Record 02 keeps 3-letter currency at index 6, while 01 masks 3-letter word at index 6.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("02,RECV,ORIG,1,250101,1200,USD,2/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("02 USD failed: %v", err)
	}
	if !strings.Contains(buf.String(), ",USD,2/") {
		t.Fatalf("02 must keep USD at index 6: %q", buf.String())
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("01,SND,RCV,250101,1200,1,ABC,1,2/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("01 ABC failed: %v", err)
	}
	if strings.Contains(buf.String(), ",ABC,") || !strings.Contains(buf.String(), ",HDR_") {
		t.Fatalf("01 must mask ABC at index 6: %q", buf.String())
	}

	// Record 01 line 0 col-80 exact boundary: origLen 80 -> fitted <= 80; origLen 81 -> not shrunk to 80.
	pad := strings.Repeat("9", 57)
	rec80 := "01,A,B,250101,1200," + pad + ",XY/\n" // body 79 + '/' = 80
	if len(strings.TrimSuffix(rec80, "\n")) != 80 {
		t.Fatalf("expected len 80, got %d", len(strings.TrimSuffix(rec80, "\n")))
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(rec80), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("01 len 80 failed: %v", err)
	}
	if got := len(strings.TrimSuffix(buf.String(), "\n")); got > 80 {
		t.Fatalf("01 orig 80 exceeded 80: got %d (%q)", got, buf.String())
	}
	rec81 := "01,A,B,250101,1200," + pad + "9,XY/\n" // len 81
	if len(strings.TrimSuffix(rec81, "\n")) != 81 {
		t.Fatalf("expected len 81, got %d", len(strings.TrimSuffix(rec81, "\n")))
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(rec81), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("01 len 81 failed: %v", err)
	}
	if got := len(strings.TrimSuffix(buf.String(), "\n")); got <= 81 {
		t.Fatalf("01 orig 81 should expand past 81 without fitting: got %d (%q)", got, buf.String())
	}

	// Record 01 continuation col-80 exact boundary (80 vs 81) and deferred trailing comma.
	contPad := strings.Repeat("9", 68)
	cont80 := "01,/\n88,A,B," + contPad + ",XY/\n"
	cLine := strings.Split(cont80, "\n")[1]
	if d := 80 - len(cLine); d != 0 {
		contPad = strings.Repeat("9", 68+d)
		cont80 = "01,/\n88,A,B," + contPad + ",XY/\n"
	}
	if gotLen := len(strings.Split(cont80, "\n")[1]); gotLen != 80 {
		t.Fatalf("expected cont80 len 80, got %d", gotLen)
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(cont80), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("01 cont 80 failed: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines[1]) > 80 {
		t.Fatalf("01 cont orig 80 exceeded 80: %d (%q)", len(lines[1]), lines[1])
	}
	cont81 := "01,/\n88,A,B," + contPad + "9,XY/\n"
	if gotLen := len(strings.Split(cont81, "\n")[1]); gotLen != 81 {
		t.Fatalf("expected cont81 len 81, got %d", gotLen)
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(cont81), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("01 cont 81 failed: %v", err)
	}
	lines = strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines[1]) <= 81 {
		t.Fatalf("01 cont orig 81 should not fit: %d (%q)", len(lines[1]), lines[1])
	}

	// redactPairAndFit direct boundary tests.
	f1 := []string{"01", "A", "B", strings.Repeat("9", 71)}
	// joined with "/" = 2+1+1+1+1+1+71+1 = 79 <= 80; after token(8) len is 2+1+12+1+12+1+71+1 = 101 > 80
	redactPairAndFit(f1, 1, "SND", 2, "RCV", "s", "/", 80)
	if joinedLen(f1, "/") > 80 {
		t.Fatalf("redactPairAndFit origLen 80 exceeded 80: %d", joinedLen(f1, "/"))
	}
	f2 := []string{"01", "A", "B", strings.Repeat("9", 71)}
	redactPairAndFit(f2, 1, "SND", 2, "RCV", "s", "/", 81)
	if joinedLen(f2, "/") <= 80 {
		t.Fatalf("redactPairAndFit origLen 81 should not fit: %d", joinedLen(f2, "/"))
	}
	f3 := []string{"01", ""}
	redactPairAndFit(f3, 1, "SND", 2, "RCV", "s", "/", 10)
	if f3[1] != "" {
		t.Fatalf("empty field should stay empty: %q", f3[1])
	}
	f4 := []string{"01", "A", ""}
	redactPairAndFit(f4, 1, "SND", 2, "RCV", "s", "/", 10)
	if !strings.HasPrefix(f4[1], "SND_") || f4[2] != "" {
		t.Fatalf("unexpected pair result: %v", f4)
	}
}

func TestRedactKill2BAI2Record03And16(t *testing.T) {
	// Record 03 with deferred whitespace account `03, /` and continuation.
	var buf bytes.Buffer
	if err := RedactBAI2Bytes([]byte("03, /\n88,12345678,USD,010,+500,2,Z/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("03 deferred acct failed: %v", err)
	}
	if !strings.Contains(buf.String(), "88,ACT_") || !strings.Contains(buf.String(), ",USD,010,+500,2,Z/") {
		t.Fatalf("03 deferred got %q", buf.String())
	}
	// ACT token has 10 hex chars (ACT_ + 10 = 14).
	if parts := strings.Split(strings.Split(buf.String(), "\n")[1], ","); len(parts[1]) != 14 {
		t.Fatalf("expected ACT_ + 10 hex, got %q", parts[1])
	}

	// Record 03 with empty trailing comma continuation.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("03,12345,/\n88,USD,010,100,1,Z/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("03 trailing comma cont failed: %v", err)
	}
	if !strings.Contains(buf.String(), "88,USD,010,100,1,Z/") {
		t.Fatalf("03 trailing comma got %q", buf.String())
	}

	// Record 03 with empty currency, empty summary trailing field, and idx+3 == len(merged).
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("03,12345,,010,100,1/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("03 short tuple failed: %v", err)
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("03,12345,USD,/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("03 trailing empty tc failed: %v", err)
	}
	// Record 03 invalid currency in mask mode keeps valid acct masked with ACT_ and ccy with F03_.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("03,12345,usd,010,100,1,Z/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("03 bad ccy mask failed: %v", err)
	}
	if !strings.Contains(buf.String(), "F03_") {
		t.Fatalf("03 bad ccy mask got %q", buf.String())
	}
	// Record 03 bad summary type code (non-digit length 3) -> fail and mask.
	if err := RedactBAI2Bytes([]byte("03,12345,USD,ABC,100,1,Z/\n"), &bytes.Buffer{}, Options{Seed: "s", UnknownMode: "fail"}); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("03 bad tc fail expected ErrUnknownRecord, got %v", err)
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("03,12345,USD,010,BADAMT,1,Z/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("03 bad amt mask failed: %v", err)
	}
	if !strings.Contains(buf.String(), "F03_") || !strings.Contains(buf.String(), ",1,Z/") {
		t.Fatalf("03 bad amt mask got %q", buf.String())
	}
	// Record 03 col-80 exact boundary (80 vs 81).
	pad03 := strings.Repeat("0", 60)
	r03_80 := "03,A,USD,010," + pad03 + ",1,Z/\n"
	if d := 80 - len(strings.TrimSuffix(r03_80, "\n")); d != 0 {
		pad03 = strings.Repeat("0", 60+d)
		r03_80 = "03,A,USD,010," + pad03 + ",1,Z/\n"
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(r03_80), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("03 len 80 failed: %v", err)
	}
	if got := len(strings.TrimSuffix(buf.String(), "\n")); got > 80 {
		t.Fatalf("03 orig 80 exceeded 80: %d (%q)", got, buf.String())
	}
	r03_81 := "03,A,USD,010," + pad03 + "0,1,Z/\n"
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(r03_81), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("03 len 81 failed: %v", err)
	}
	if got := len(strings.TrimSuffix(buf.String(), "\n")); got <= 81 {
		t.Fatalf("03 orig 81 should expand past 81: %d (%q)", got, buf.String())
	}

	// Record 16 with truncated funds type V continued on 88 line.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("16,195,100,V,/\n88,250101,1200,BANKREF,CUSTREF,HELLO/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("16 V cont failed: %v", err)
	}
	if !strings.Contains(buf.String(), "BRF_") || !strings.Contains(buf.String(), "CRF_") || !strings.Contains(buf.String(), "C01_") {
		t.Fatalf("16 V cont got %q", buf.String())
	}
	// Record 16 with invalid type_code (len != 3) and valid amount in mask mode.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("16,12,100,Z,BR,CR/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("16 bad type code mask failed: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "16,F16_") || !strings.Contains(buf.String(), ",100,F16_") {
		t.Fatalf("16 bad type code mask got %q", buf.String())
	}
	// Record 16 with valid type_code and bad amount in mask mode.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("16,195,XYZ,Z,BR,CR/\n"), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("16 bad amt mask failed: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "16,195,F16_") {
		t.Fatalf("16 bad amt mask got %q", buf.String())
	}
	// Record 16 with extra 88 continuation beyond funds parsing -> C01/C02 and col-80 truncation.
	c80 := "16,195,100,Z,BR,CR,T/\n88," + strings.Repeat("X", 75) + "/\n"
	c80Line := strings.Split(c80, "\n")[1]
	if d := 80 - len(c80Line); d != 0 {
		c80 = "16,195,100,Z,BR,CR,T/\n88," + strings.Repeat("X", 75+d) + "/\n"
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(c80), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("16 cont80 failed: %v", err)
	}
	if got := strings.Split(buf.String(), "\n")[1]; !strings.HasPrefix(got, "88,C01_") || len(got) > 80 {
		t.Fatalf("16 cont80 got %q", got)
	}
	// Record 16 line 0 with excess >= len(txt) falling back to ref fitting.
	p16 := "16,195," + strings.Repeat("1", 56) + ",Z,BANKREF,CUSTREF,X/\n"
	if d := 80 - len(strings.TrimSuffix(p16, "\n")); d != 0 {
		p16 = "16,195," + strings.Repeat("1", 56+d) + ",Z,BANKREF,CUSTREF,X/\n"
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(p16), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("16 col80 excess>=txt failed: %v", err)
	}
	if got := len(strings.TrimSuffix(buf.String(), "\n")); got > 80 {
		t.Fatalf("16 orig 80 exceeded 80: %d (%q)", got, buf.String())
	}
	// Record 16 with only 3 fields (len(merged) == 3).
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("16,195,100/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("16 len 3 failed: %v", err)
	}
	// Record 16 with empty BRF and CRF.
	buf.Reset()
	if err := RedactBAI2Bytes([]byte("16,195,100,Z,,,TEXT/\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("16 empty refs failed: %v", err)
	}
	if !strings.Contains(buf.String(), ",Z,,,TXT_") {
		t.Fatalf("16 empty refs got %q", buf.String())
	}
	// Record 16 with badHeader on line 0 where origLen == 80 -> fitted <= 80.
	bh80 := "16,AB," + strings.Repeat("1", 69) + ",Z/\n"
	if d := 80 - len(strings.TrimSuffix(bh80, "\n")); d != 0 {
		bh80 = "16,AB," + strings.Repeat("1", 69+d) + ",Z/\n"
	}
	buf.Reset()
	if err := RedactBAI2Bytes([]byte(bh80), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("16 badHeader 80 failed: %v", err)
	}
	if got := len(strings.TrimSuffix(buf.String(), "\n")); got > 80 {
		t.Fatalf("16 badHeader 80 exceeded 80: %d (%q)", got, buf.String())
	}
}

func TestRedactKill2MT940AndHelpers(t *testing.T) {
	// {4: at index 0 in header and mid-line.
	var buf bytes.Buffer
	mtHdr := "{1:F01DEUTDEFFAXXX0000000000}{4:EXTRA\n:20:R1\n:25:DE89\n-\n"
	if err := RedactMT940Bytes([]byte(mtHdr), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("MT940 mid {4: failed: %v", err)
	}
	if !strings.Contains(buf.String(), "{4:\n") || strings.Contains(buf.String(), "EXTRA") {
		t.Fatalf("MT940 mid {4: got %q", buf.String())
	}
	buf.Reset()
	if err := RedactMT940Bytes([]byte("{4:EXTRA\n:20:R1\n-\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("MT940 index-0 {4: failed: %v", err)
	}
	if !strings.HasPrefix(buf.String(), "{4:\n") || strings.Contains(buf.String(), "EXTRA") {
		t.Fatalf("MT940 index-0 {4: got %q", buf.String())
	}

	// :25P: single line and second line whitespace only.
	buf.Reset()
	if err := RedactMT940Bytes([]byte(":20:R1\n:25P:DE89370400440532013000\n   \n-\n"), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("MT940 :25P: blank line 2 failed: %v", err)
	}
	if strings.Count(buf.String(), "\n") > 4 {
		t.Fatalf("MT940 :25P: blank line 2 got %q", buf.String())
	}

	// Multi-line valid :60F:, :13D:, :34F: must fail in fail mode and mask in mask mode.
	for _, tc := range []struct {
		name string
		tag  string
	}{
		{"60F", ":60F:C250101USD100,00\nEXTRA"},
		{"13D", ":13D:2501011200+0100\nEXTRA"},
		{"34F", ":34F:USD100,00\nEXTRA"},
	} {
		in := ":20:R1\n" + tc.tag + "\n-\n"
		if err := RedactMT940Bytes([]byte(in), &bytes.Buffer{}, Options{Seed: "s", UnknownMode: "fail"}); !errors.Is(err, ErrUnknownRecord) {
			t.Fatalf("MT940 multiline %s expected ErrUnknownRecord, got %v", tc.name, err)
		}
		buf.Reset()
		if err := RedactMT940Bytes([]byte(in), &buf, Options{Seed: "s", UnknownMode: "mask"}); err != nil {
			t.Fatalf("MT940 multiline %s mask failed: %v", tc.name, err)
		}
		if !strings.Contains(buf.String(), "TAG_") {
			t.Fatalf("MT940 multiline %s mask got %q", tc.name, buf.String())
		}
	}

	// Multi-statement separator: stmt 0 has header & no trailer -> writes "-", stmt 1 has header & no trailer -> no extra "-".
	twoStmts := "{4:\n:20:R1\n{4:\n:20:R2\n"
	buf.Reset()
	if err := RedactMT940Bytes([]byte(twoStmts), &buf, Options{Seed: "s"}); err != nil {
		t.Fatalf("twoStmts failed: %v", err)
	}
	if !strings.Contains(buf.String(), "-\n{4:") || strings.HasSuffix(buf.String(), "-\n") {
		t.Fatalf("twoStmts separator got %q", buf.String())
	}

	// redactMT940Line61 exact boundaries.
	// len 11 -> RAW61; len 12 -> parsed.
	if got := redactMT940Line61("250101C1,00", "s"); !strings.HasPrefix(got, "RAW61_") {
		t.Fatalf("line61 len 11 got %q", got)
	}
	if got := redactMT940Line61("250101C10,00", "s"); got != "250101C10,00" {
		t.Fatalf("line61 len 12 got %q", got)
	}
	// Entry date (4 digits) + lowercase funds code 'a'/'z' + decimal point '.' + multiline empty vs non-empty ref.
	if got := redactMT940Line61("2501010102Da12.34NTRFREF1\nMORE", "s"); !strings.HasPrefix(got, "2501010102Da12.34NTRFR_") {
		t.Fatalf("line61 lowercase+dot+multiline got %q", got)
	}
	if got := redactMT940Line61("2501010102Cz12,34NMSC", "s"); got != "2501010102Cz12,34NMSC" {
		t.Fatalf("line61 z+comma no ref got %q", got)
	}
	if got := redactMT940Line61("250101C@12,34NTRF", "s"); !strings.Contains(got, "R_") {
		t.Fatalf("line61 '@' is not funds code, should be masked as ref: %q", got)
	}
	if got := redactMT940Line61("250101C[12,34NTRF", "s"); !strings.Contains(got, "R_") {
		t.Fatalf("line61 '[' is not funds code: %q", got)
	}
	if got := redactMT940Line61("250101C`12,34NTRF", "s"); !strings.Contains(got, "R_") {
		t.Fatalf("line61 '`' is not funds code: %q", got)
	}
	if got := redactMT940Line61("250101C{12,34NTRF", "s"); !strings.Contains(got, "R_") {
		t.Fatalf("line61 '{' is not funds code: %q", got)
	}
	if got := redactMT940Line61("250101CA12,34NTRF", "s"); got != "250101CA12,34NTRF" {
		t.Fatalf("line61 'A' funds code got %q", got)
	}
	if got := redactMT940Line61("250101CZ12,34NTRF", "s"); got != "250101CZ12,34NTRF" {
		t.Fatalf("line61 'Z' funds code got %q", got)
	}
	if got := redactMT940Line61("250101C12,34\nTAIL", "s"); !strings.HasPrefix(got, "250101C12,34R_") {
		t.Fatalf("line61 multiline tail got %q", got)
	}

	// Block 3 and Block 5 malformed edge cases.
	if _, err := redactMT940Block3("{3:", "s", "fail"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block3 len 3 expected ErrUnknownRecord, got %v", err)
	}
	if got, err := redactMT940Block3("{3:", "s", "mask"); err != nil || !strings.HasPrefix(got, "B3_") {
		t.Fatalf("block3 len 3 mask got %q, %v", got, err)
	}
	if _, err := redactMT940Block3("{3:{:VAL}}", "s", "fail"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block3 colon==1 expected ErrUnknownRecord, got %v", err)
	}
	if got, err := redactMT940Block3("{3:{:VAL}}", "s", "mask"); err != nil || !strings.Contains(got, "B3_") {
		t.Fatalf("block3 colon==1 mask got %q, %v", got, err)
	}
	if _, err := redactMT940Block3("{3:{108:ABC}", "s", "fail"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block3 unbalanced expected ErrUnknownRecord, got %v", err)
	}
	if got, err := redactMT940Block3("{3:{108:ABC}", "s", "mask"); err != nil || !strings.Contains(got, "B3_") {
		t.Fatalf("block3 unbalanced mask got %q, %v", got, err)
	}
	if _, err := redactMT940Block5("{5:{:VAL}}", "s", "fail"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block5 colon==1 expected ErrUnknownRecord, got %v", err)
	}
	if got, err := redactMT940Block5("{5:{:VAL}}", "s", "mask"); err != nil || !strings.Contains(got, "B5_") {
		t.Fatalf("block5 colon==1 mask got %q, %v", got, err)
	}
	if _, err := redactMT940Block5("{5:{CHK:0123456789AB}", "s", "fail"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block5 unbalanced expected ErrUnknownRecord, got %v", err)
	}
	if got, err := redactMT940Block5("{5:{CHK:0123456789AB}", "s", "mask"); err != nil || !strings.Contains(got, "B5_") {
		t.Fatalf("block5 unbalanced mask got %q, %v", got, err)
	}

	// Helpers: isValidMT940TxType, isValidMT940Tag90, fitToken.
	if !isValidMT940TxType("NAZ0") || !isValidMT940TxType("S09Z") || isValidMT940TxType("N@00") {
		t.Fatal("isValidMT940TxType boundary failed")
	}
	if isValidMT940Tag90("12USD") || !isValidMT940Tag90("9USD1,00") {
		t.Fatal("isValidMT940Tag90 boundary failed")
	}
	if got := fitToken("PREFIX", "input", "s", 1); len(got) != 1 {
		t.Fatalf("fitToken maxLen 1 = %q", got)
	}
	if got := fitToken("PREFIX", "input", "s", 2); len(got) != 2 || got[0] != 'P' {
		t.Fatalf("fitToken maxLen 2 = %q", got)
	}
}
