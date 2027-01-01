package audit

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/lexer"
)

func mustMT940Stmt(tag, val string) lexer.MT940Statement {
	return lexer.MT940Statement{Tags: []lexer.MT940Tag{{Tag: tag, Value: val}}}
}

func TestBAI2AuditKill2Boundaries(t *testing.T) {
	// 01 with 6 fields (exact len==6), 01 with 8 fields (exact len==8), 02 with 5 fields (exact len==5),
	// 02 with 7 fields (exact len==7, valid currency), 03 with empty group currency defaulting to USD,
	// 49/98/99 exact matched==false on single-field mismatches.
	hasCode := func(rep *Report, code string) bool {
		for _, e := range rep.Errors {
			if e.Code == code {
				return true
			}
		}
		for _, w := range rep.Warnings {
			if w.Code == code {
				return true
			}
		}
		return false
	}

	// Exact valid 01 (6 fields), 02 (5 fields), 03 (empty group currency -> defaults USD).
	okMin := strings.Join([]string{
		"01,S,R,261225,1200,1/",
		"02,R,O,1,261225/",
		"03,A1,,010,100,,,/",
		"16,195,100,Z,BR,CR,DET/",
		"49,200,3/",
		"98,200,1,5/",
		"99,200,1,7/",
	}, "\n") + "\n"
	rep, err := AuditBAI2Bytes([]byte(okMin))
	if err != nil {
		t.Fatalf("okMin err: %v", err)
	}
	if !rep.Valid || !rep.Reconciled {
		t.Fatalf("okMin should be valid+reconciled: %+v", rep)
	}
	for _, c := range rep.Checks {
		if c.Matched != true {
			t.Fatalf("expected all checks matched: %+v", c)
		}
	}

	// 49 single-field count mismatch (tot matches, count wrong) -> Matched MUST be false!
	bad49Cnt := strings.Replace(okMin, "49,200,3/", "49,200,4/", 1)
	r49, _ := AuditBAI2Bytes([]byte(bad49Cnt))
	for _, c := range r49.Checks {
		if c.Scope == "account" && c.Matched {
			t.Fatalf("49 count mismatch must set Matched=false: %+v", c)
		}
	}
	// 98 single-field acct count mismatch (tot & recs match) -> Matched MUST be false!
	bad98Acct := strings.Replace(okMin, "98,200,1,5/", "98,200,2,5/", 1)
	r98, _ := AuditBAI2Bytes([]byte(bad98Acct))
	for _, c := range r98.Checks {
		if c.Scope == "group" && c.Matched {
			t.Fatalf("98 acct mismatch must set Matched=false: %+v", c)
		}
	}
	// 99 single-field group count mismatch (tot & recs match) -> Matched MUST be false!
	bad99Grp := strings.Replace(okMin, "99,200,1,7/", "99,200,2,7/", 1)
	r99, _ := AuditBAI2Bytes([]byte(bad99Grp))
	for _, c := range r99.Checks {
		if c.Scope == "file" && c.Matched {
			t.Fatalf("99 group mismatch must set Matched=false: %+v", c)
		}
	}

	// 01 with 9 fields (>8) + bad clock + empty date; 02 with 7 fields & lowercase "eur"; 03 with bad ccy "ZZZ".
	rich := strings.Join([]string{
		"01,S,R,,2500,1,80,1,2/",
		"02,R,O,1,,2500,eur,2/",
		"03,A1,ZZZ,010,100,,,/",
		"16,195,100,V,261225,1200,BR,CR,DETAILS/",
		"49,200,2/",
		"98,200,1,4/",
		"99,200,1,6/",
	}, "\n") + "\n"
	repR, _ := AuditBAI2Bytes([]byte(rich))
	for _, wantCode := range []string{"BAI2_INVALID_DATE", "BAI2_INVALID_TIME", "BAI2_INVALID_CURRENCY"} {
		if !hasCode(repR, wantCode) {
			t.Fatalf("expected %s in rich BAI2 errors, got %+v", wantCode, repR.Errors)
		}
	}
	if len(repR.Errors) < 3 {
		t.Fatalf("expected >=3 errors in rich BAI2, got %+v", repR.Errors)
	}
	// 02 with 7 fields & blank currency (field[6] == "") defaults safely to USD.
	blankCcy02 := strings.Join([]string{
		"01,S,R,261225,1200,1,80,1/",
		"02,R,O,1,261225,1200,,2/",
		"03,A1,,010,100,,,/",
		"49,100,2/",
		"98,100,1,4/",
		"99,100,1,6/",
	}, "\n") + "\n"
	repBC, _ := AuditBAI2Bytes([]byte(blankCcy02))
	if !repBC.Valid {
		t.Fatalf("blank 02 currency should be valid, got %+v", repBC.Errors)
	}
}

func TestMT940AuditKill2Boundaries(t *testing.T) {
	// ParseMT940Block2MessageType (mt940_audit.go:49, 53).
	if got := ParseMT940Block2MessageType("no-block-2"); got != "" {
		t.Fatalf("missing {2: should return empty, got %q", got)
	}
	if got := ParseMT940Block2MessageType("{2:I94"); got != "" {
		t.Fatalf("short block-2 should return empty, got %q", got)
	}
	if got := ParseMT940Block2MessageType("{2:I940X}"); got != "940" {
		t.Fatalf("expected 940, got %q", got)
	}

	// ResolveMT940StatementCurrency: 34F len < 3 vs multiline rejected.
	if _, _, ok := ResolveMT940StatementCurrency(mustMT940Stmt("34F", "EU")); ok {
		t.Fatal("34F len 2 must be rejected")
	}
	if _, _, ok := ResolveMT940StatementCurrency(mustMT940Stmt("34F", "EUR\nBAD")); ok {
		t.Fatal("34F multiline must be rejected")
	}

	// ParseMT940Tag28C boundary cases: "-1", "1/-1", "1/0".
	for _, bad := range []string{"-1", "1/-1", "1/0", "1/2/3"} {
		if _, _, _, ok := ParseMT940Tag28C(bad); ok {
			t.Fatalf("ParseMT940Tag28C(%q) should fail", bad)
		}
	}

	// isValidMT940EntryDate: year 2000+yy vs 1900+yy (yy==69 vs 70 -> 2069 vs 1970, diff 6 vs 7).
	if !isValidMT940EntryDate("690101", "0101") || !isValidMT940EntryDate("700101", "0101") {
		t.Fatal("69/70 century boundary failed")
	}
	// 2000+68=2068 (leap!) vs 1968 (leap!), 2000+70=2070 (non-leap), 1972 (leap) vs 2072 (leap):
	// Dec 2069 entry 0101 -> 2070; Jan 1970 entry 1231 -> 1969; Feb 29 on 1969/1970 non-leap!
	if isValidMT940EntryDate("691225", "0229") {
		t.Fatal("2070-02-29 is not leap")
	}
	if !isValidMT940EntryDate("690105", "0228") {
		t.Fatal("2069-02-28 should be valid")
	}
	if isValidMT940EntryDate("710301", "0229") {
		t.Fatal("1971-02-29 is not leap")
	}
	if !isValidMT940EntryDate("720301", "0229") {
		t.Fatal("1972-02-29 IS leap")
	}
	// Diff == 6 stays in same year: 2024-12-01 (leap) with entry 0615 -> 2024; 2025-01-01 with entry 0715 -> 2025.
	if !isValidMT940EntryDate("240105", "0715") || !isValidMT940EntryDate("241205", "0615") {
		t.Fatal("diff==6 failed")
	}
	// 2024-07-05 with entry 0229 -> 2024 IS leap (diff=5 <= 6, stays 2024!) vs 2025-07-05 entry 0229 -> 2025 non-leap!
	if !isValidMT940EntryDate("240705", "0229") || isValidMT940EntryDate("250705", "0229") {
		t.Fatal("diff==5 leap boundary failed")
	}
	// 2023-09-05 (valMonth=9) entry 0229 -> valMonth-entryMonth = 7 > 6 -> year+1 = 2024 (IS leap!)
	// 2023-08-05 (valMonth=8) entry 0229 -> valMonth-entryMonth = 6 (NOT > 6) -> stays 2023 (NOT leap!)
	if !isValidMT940EntryDate("230905", "0229") {
		t.Fatal("230905/0229 should roll forward to 2024-02-29 (leap)")
	}
	if isValidMT940EntryDate("230805", "0229") {
		t.Fatal("230805/0229 should stay in 2023 (non-leap) and fail")
	}
	// 2025-01-05 (valMonth=1) entry 0229 -> invalid; 2024-09-05 -> 2025 non-leap.
	if isValidMT940EntryDate("240905", "0229") {
		t.Fatal("240905/0229 should roll forward to 2025-02-29 (non-leap)")
	}

	// MT940 paginated :60M:/:62M: mismatch + MT950 forbidden tags + :86: trailer directly after :64:.
	mt950 := "{2:I950BANKDEFF}\n:20:M1\n:25P:DE89\n:28C:1/1\n:60F:C260101EUR10,00\n:62F:C260101EUR10,00\n:64:C260101EUR10,00\n:86:TRAILER\n"
	rep950, _ := AuditMT940Bytes([]byte(mt950))
	if rep950.Valid {
		t.Fatalf("MT950 with :86:/:25P: should be invalid: %+v", rep950)
	}
	// Pagination chain with mismatched sequence (1/1 followed by 1/3) and closing balance != opening balance.
	mtChain := strings.Join([]string{
		":20:M1", ":25:DE89", ":28C:1/1", ":60F:C260101EUR10,00", ":62M:C260101EUR20,00",
		":20:M2", ":25:DE89", ":28C:1/3", ":60M:C260101EUR99,00", ":62F:C260101EUR99,00",
	}, "\n") + "\n"
	repCh, _ := AuditMT940Bytes([]byte(mtChain))
	if repCh.Valid {
		t.Fatalf("broken MT940 chain should fail: %+v", repCh)
	}
	// Unclosed pagination chain (62M with no following 60M/62F).
	mtOpen := ":20:M1\n:25:DE89\n:28C:1/1\n:60F:C260101EUR10,00\n:62M:C260101EUR20,00\n"
	repOp, _ := AuditMT940Bytes([]byte(mtOpen))
	if repOp.Valid {
		t.Fatalf("unclosed MT940 chain should fail: %+v", repOp)
	}
	// Statement :61: with entry date MMDD + short line + multi-line :61:.
	if _, err := ParseMT940Tx61(1, "short", 2); err == nil {
		t.Fatal("short :61: should fail")
	}
	if _, err := ParseMT940Balance("60F", "short"); err == nil {
		t.Fatal("short :60F: should fail")
	}
}

func TestPAIN001AuditKill2Boundaries(t *testing.T) {
	wrap := func(ver, body string) []byte {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.` + ver + `">
  <CstmrCdtTrfInitn>` + body + `</CstmrCdtTrfInitn>
</Document>`)
	}
	minBody := `<GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-25T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm></Nm></InitgPty></GrpHdr>
<PmtInf><PmtInfId>` + strings.Repeat("P", 36) + `</PmtInfId><PmtMtd>CHK</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt>2026-12-26</ReqdExctnDt>
  <Dbtr><Nm>CORP</Nm></Dbtr><DbtrAcct><Id><Othr><Id>` + strings.Repeat("D", 35) + `</Id></Othr></Id></DbtrAcct><DbtrAgt><FinInstnId/></DbtrAgt>
  <CdtTrfTxInf>
    <PmtId><InstrId>` + strings.Repeat("I", 36) + `</InstrId><EndToEndId>E1</EndToEndId></PmtId>
    <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
    <Cdtr><Nm>BEN</Nm></Cdtr>
  </CdtTrfTxInf>
</PmtInf>`

	// Version boundaries: 01 fail, 02 pass, 07 pass (<=7 legacy), 08 pass (>=8 choice date), 13 pass, 14 fail, 0a fail.
	for _, bad := range []string{"01", "14", "0a"} {
		if _, err := AuditPAIN001(bytes.NewReader(wrap(bad, minBody))); err == nil {
			t.Fatalf("pain.001 version %q should fail", bad)
		}
	}
	rep07, err := AuditPAIN001(bytes.NewReader(wrap("07", minBody)))
	if err != nil {
		t.Fatalf("v07 err: %v", err)
	}
	if rep07.Valid {
		t.Fatalf("expected invalid v07 (empty InitgPty.Nm, >35 PmtInfId/InstrId, >34 Othr, empty DbtrAgt): %+v", rep07)
	}

	// Batch #2 index check, mixed currency, decimal scale updates, and CtrlSum/NbOfTxs mismatch.
	multi := `<GrpHdr><MsgId>M2</MsgId><CreDtTm>2026-12-25T10:00:00Z</CreDtTm><NbOfTxs>2</NbOfTxs><CtrlSum>30.005</CtrlSum><InitgPty><Nm>CORP</Nm></InitgPty></GrpHdr>
<PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>2</NbOfTxs><CtrlSum>30.00</CtrlSum><ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>
  <Dbtr><Nm>CORP</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFF</BICFI></FinInstnId></DbtrAgt>
  <CdtTrfTxInf>
    <PmtId><EndToEndId>E1</EndToEndId></PmtId>
    <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
    <Cdtr><Nm>B1</Nm></Cdtr><CdtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></CdtrAcct>
  </CdtTrfTxInf>
  <CdtTrfTxInf>
    <PmtId><EndToEndId>E2</EndToEndId></PmtId>
    <Amt><EqvtAmt><Amt Ccy="USD">20.000</Amt><CcyOfTrf>EU1</CcyOfTrf></EqvtAmt></Amt>
    <Cdtr><Nm>B2</Nm></Cdtr><CdtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></CdtrAcct>
  </CdtTrfTxInf>
</PmtInf>`
	repM, err := AuditPAIN001(bytes.NewReader(wrap("09", multi)))
	if err != nil {
		t.Fatalf("v09 multi err: %v", err)
	}
	if repM.Valid || repM.Reconciled {
		t.Fatalf("multi mismatch pain.001 should fail: %+v", repM)
	}

	// Exact valid pain.001 v08 with fractional seconds and +02:00 offset.
	valid08 := `<GrpHdr><MsgId>M3</MsgId><CreDtTm>2026-12-25T10:00:00.123+02:00</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm>CORP</Nm></InitgPty></GrpHdr>
<PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>
  <Dbtr><Nm>CORP</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFF</BICFI></FinInstnId></DbtrAgt>
  <CdtTrfTxInf>
    <PmtId><EndToEndId>E1</EndToEndId></PmtId>
    <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
    <Cdtr><Nm>B1</Nm></Cdtr><CdtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></CdtrAcct>
  </CdtTrfTxInf>
</PmtInf>`
	rep08, err := AuditPAIN001(bytes.NewReader(wrap("08", valid08)))
	if err != nil {
		t.Fatalf("v08 valid err: %v", err)
	}
	if !rep08.Valid || !rep08.Reconciled {
		t.Fatalf("v08 should be valid+reconciled: %+v", rep08)
	}

	// isStrictISODateTime edge cases: fractional digit boundaries ('/', ':') and offset boundaries.
	if isStrictISODateTime("2026-12-25T10:00:00./Z") || isStrictISODateTime("2026-12-25T10:00:00.:Z") {
		t.Fatal("non-digit fractional seconds must fail")
	}
	if !isStrictISODateTime("2026-12-25T10:00:00.09Z") || !isStrictISODateTime("2026-12-25T10:00:00+23:59") || isStrictISODateTime("2026-12-25T10:00:00+23:60") {
		t.Fatal("offset/fraction boundary check failed")
	}
}
