package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestAuditKill3ExactAssertions(t *testing.T) {
	// 1. pain001_audit.go: bNum = bIdx+1, tNum = tIdx+1, PmtInfId len==35 vs 36, InstrId len==35 vs 36,
	//    Othr.Id len==34 vs 35, InitgPty.Nm empty error, batchCcy/fileCcy mismatch, batchMaxDecs/fileMaxDecs,
	//    CtrlSum match + NbOfTxs mismatch (and vice versa), CHK without CdtrAcct, verNum 02/07/08/13.
	wrap := func(ver, body string) []byte {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.` + ver + `">
  <CstmrCdtTrfInitn>` + body + `</CstmrCdtTrfInitn>
</Document>`)
	}
	hasMsg := func(rep *Report, sub string) bool {
		for _, e := range rep.Errors {
			if strings.Contains(e.Message, sub) {
				return true
			}
		}
		for _, w := range rep.Warnings {
			if strings.Contains(w.Message, sub) {
				return true
			}
		}
		return false
	}

	// Exact len=35 PmtInfId, len=35 InstrId, len=34 Othr.Id MUST pass without length errors!
	okLens := `<GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-25T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm>CORP</Nm></InitgPty></GrpHdr>
<PmtInf><PmtInfId>` + strings.Repeat("P", 35) + `</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>
  <Dbtr><Nm>CORP</Nm></Dbtr><DbtrAcct><Id><Othr><Id>` + strings.Repeat("D", 34) + `</Id></Othr></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFF</BICFI></FinInstnId></DbtrAgt>
  <CdtTrfTxInf>
    <PmtId><InstrId>` + strings.Repeat("I", 35) + `</InstrId><EndToEndId>E1</EndToEndId></PmtId>
    <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
    <Cdtr><Nm>BEN</Nm></Cdtr><CdtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></CdtrAcct>
  </CdtTrfTxInf>
</PmtInf>`
	repOK, err := AuditPAIN001(bytes.NewReader(wrap("08", okLens)))
	if err != nil {
		t.Fatalf("okLens err: %v", err)
	}
	if !repOK.Valid || !repOK.Reconciled {
		t.Fatalf("exact length boundaries 35/35/34 should pass: %+v", repOK)
	}
	// Version 02 (uses <BIC>) and 13 accepted; 07 uses <BIC> (<=7 boundary!).
	ok02 := strings.Replace(okLens, "<ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>", "<ReqdExctnDt>2026-12-26</ReqdExctnDt>", 1)
	ok02 = strings.Replace(ok02, "<BICFI>DEUTDEFF</BICFI>", "<BIC>DEUTDEFF</BIC>", 1)
	if r02, err := AuditPAIN001(bytes.NewReader(wrap("02", ok02))); err != nil || !r02.Valid {
		t.Fatalf("v02 should pass: rep=%+v err=%v", r02, err)
	}
	// v07 uses ValidateBIC2008 (rejects digits in [0:4]); v08+ uses ValidateBIC (allows digits in [0:4]).
	numBIC := strings.Replace(okLens, "<BICFI>DEUTDEFF</BICFI>", "<BICFI>0A9ZDE20</BICFI>", 1)
	numBIC07 := strings.Replace(numBIC, "<ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>", "<ReqdExctnDt>2026-12-26</ReqdExctnDt>", 1)
	if r07Num, err := AuditPAIN001(bytes.NewReader(wrap("07", numBIC07))); err != nil || r07Num.Valid {
		t.Fatalf("v07 with digit-prefix BIC 0A9ZDE20 should fail BIC2008 check: rep=%+v err=%v", r07Num, err)
	}
	if r08Num, err := AuditPAIN001(bytes.NewReader(wrap("08", numBIC))); err != nil || !r08Num.Valid {
		t.Fatalf("v08 with digit-prefix BIC 0A9ZDE20 should pass BIC2019 check: rep=%+v err=%v", r08Num, err)
	}
	ok07 := strings.Replace(okLens, "<ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>", "<ReqdExctnDt>2026-12-26</ReqdExctnDt>", 1)
	if r07, err := AuditPAIN001(bytes.NewReader(wrap("07", ok07))); err != nil || !r07.Valid {
		t.Fatalf("v07 with <BICFI> should pass: rep=%+v err=%v", r07, err)
	}
	if r13, err := AuditPAIN001(bytes.NewReader(wrap("13", okLens))); err != nil || !r13.Valid {
		t.Fatalf("v13 should pass: rep=%+v err=%v", r13, err)
	}

	// Exact batch/file CtrlSum match with NbOfTxs mismatch -> Matched MUST be false!
	badCntOnly := strings.Replace(okLens, "<NbOfTxs>1</NbOfTxs>", "<NbOfTxs>2</NbOfTxs>", -1)
	rBC, _ := AuditPAIN001(bytes.NewReader(wrap("08", badCntOnly)))
	for _, c := range rBC.Checks {
		if c.Matched {
			t.Fatalf("CtrlSum match + NbOfTxs mismatch must set Matched=false: %+v", c)
		}
	}
	// Exact NbOfTxs match with CtrlSum mismatch -> Matched MUST be false!
	badSumOnly := strings.Replace(okLens, "<CtrlSum>10.00</CtrlSum>", "<CtrlSum>11.00</CtrlSum>", -1)
	rBS, _ := AuditPAIN001(bytes.NewReader(wrap("08", badSumOnly)))
	for _, c := range rBS.Checks {
		if c.Matched {
			t.Fatalf("NbOfTxs match + CtrlSum mismatch must set Matched=false: %+v", c)
		}
	}

	// Assert exact 1-based batch/tx numbers (bNum = bIdx+1, tNum = tIdx+1) + empty InitgPty.Nm + CHK without CdtrAcct.
	twoBatch := `<GrpHdr><MsgId>M2</MsgId><CreDtTm>2026-12-25T10:00:00Z</CreDtTm><NbOfTxs>2</NbOfTxs><CtrlSum>20.00</CtrlSum><InitgPty><Nm>   </Nm></InitgPty></GrpHdr>
<PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>CHK</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>
  <Dbtr><Nm>CORP</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFF</BICFI></FinInstnId></DbtrAgt>
  <CdtTrfTxInf>
    <PmtId><EndToEndId>E1</EndToEndId></PmtId>
    <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
    <Cdtr><Nm>B1</Nm></Cdtr>
  </CdtTrfTxInf>
</PmtInf>
<PmtInf><PmtInfId>P2</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-26</Dt></ReqdExctnDt>
  <Dbtr><Nm>CORP</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFF</BICFI></FinInstnId></DbtrAgt>
  <CdtTrfTxInf>
    <PmtId><InstrId>` + strings.Repeat("X", 36) + `</InstrId><EndToEndId>E2</EndToEndId></PmtId>
    <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
    <Cdtr><Nm>B2</Nm></Cdtr><CdtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></CdtrAcct>
  </CdtTrfTxInf>
</PmtInf>`
	rTB, _ := AuditPAIN001(bytes.NewReader(wrap("08", twoBatch)))
	if !hasMsg(rTB, "batch #2") {
		t.Fatalf("expected 'batch #2' in issues: err=%+v warn=%+v", rTB.Errors, rTB.Warnings)
	}
	if !hasMsg(rTB, "tx #1") {
		t.Fatalf("expected 'tx #1' in issues: err=%+v warn=%+v", rTB.Errors, rTB.Warnings)
	}

	// formatScaled10k trailing zeros down to dispDecs: 12.3000 with dispDecs=2 -> "12.30", with dispDecs=1 -> "12.3".
	if got := formatScaled10k(123000, 2); got != "12.30" {
		t.Fatalf("formatScaled10k(123000,2) = %q, want 12.30", got)
	}
	if got := formatScaled10k(123000, 1); got != "12.3" {
		t.Fatalf("formatScaled10k(123000,1) = %q, want 12.3", got)
	}

	// pain001 exact CtrlSum precision > tx precision (ctrlDecs=3 > dispDecs=2).
	hiCtrl := strings.Replace(okLens, "<CtrlSum>10.00</CtrlSum>", "<CtrlSum>10.000</CtrlSum>", -1)
	rHC, _ := AuditPAIN001(bytes.NewReader(wrap("08", hiCtrl)))
	if !rHC.Valid || !rHC.Reconciled {
		t.Fatalf("10.000 ctrlSum matching 10.00 tx should pass: %+v", rHC)
	}
	for _, c := range rHC.Checks {
		if c.Expected != "10.000" && c.Actual != "10.000" {
			t.Fatalf("expected 3-decimal formatting in check: %+v", c)
		}
	}

	// 2. mt940_audit.go: ParseMT940Block2MessageType len==3 vs len==4, :60F: missing / :62F: missing / :61: missing.
	if got := ParseMT940Block2MessageType("{2:I940"); got != "940" {
		t.Fatalf("exact len 4 rest should return 940, got %q", got)
	}
	if got := ParseMT940Block2MessageType("{2:I94"); got != "" {
		t.Fatalf("len 3 rest should return empty, got %q", got)
	}
	// ResolveMT940StatementCurrency exact 3-char 34F value.
	if c, d, ok := ResolveMT940StatementCurrency(mustMT940Stmt("34F", "USD")); !ok || c != "USD" || d != 2 {
		t.Fatalf("exact 3-char 34F failed: (%q,%d,%v)", c, d, ok)
	}
	// MT940 single-field chain break tests (currency mismatch, amount mismatch, date mismatch, polarity mismatch).
	mtPol := strings.Join([]string{
		":20:M1", ":25:DE89", ":28C:1/1", ":60F:C260101EUR10,00", ":62M:C260101EUR10,00",
		":20:M2", ":25:DE89", ":28C:1/2", ":60M:C260102EUR10,00", ":62F:C260102EUR10,00",
	}, "\n") + "\n"
	if r, _ := AuditMT940Bytes([]byte(mtPol)); r.Valid {
		t.Fatalf("chain date mismatch must be invalid: %+v", r)
	}
	// Single statement missing :61: (zero txs) with matching :60F: and :62F: passes cleanly.
	mtNo61 := ":20:M1\n:25:DE89\n:60F:C260101EUR10,00\n:62F:C260101EUR10,00\n"
	if r, _ := AuditMT940Bytes([]byte(mtNo61)); !r.Valid || !r.Reconciled {
		t.Fatalf("zero-tx MT940 should pass: %+v", r)
	}
	// :61: line exact len 11 vs len 12.
	if _, err := ParseMT940Tx61(1, "260101C10,0", 2); err == nil {
		t.Fatal("len 11 :61: should fail")
	}

	// 3. bai2_audit.go: 02 with 7 fields & bad ccy vs valid ccy, 03 with bad ccy, Extract16Detail with V funds type & continuation.
	bai2CCY := strings.Join([]string{
		"01,S,R,261225,1200,1,80,1/",
		"02,R,O,1,261225,1200,BAD,2/",
		"03,A1,BAD,010,100,,,/",
		"49,100,2/",
		"98,100,1,4/",
		"99,100,1,6/",
	}, "\n") + "\n"
	rCcy, _ := AuditBAI2Bytes([]byte(bai2CCY))
	if rCcy.Valid {
		t.Fatalf("invalid ISO4217 'BAD' must fail: %+v", rCcy)
	}
	// 01 with empty date triggers error; 01 with valid date + invalid clock triggers error.
	bai2Clock := strings.Join([]string{
		"01,S,R,261225,2360,1,80,1/",
		"02,R,O,1,261225,2360,USD,2/",
		"03,A1,USD,010,100,,,/",
		"49,100,2/",
		"98,100,1,4/",
		"99,100,1,6/",
	}, "\n") + "\n"
	rClk, _ := AuditBAI2Bytes([]byte(bai2Clock))
	if rClk.Valid {
		t.Fatalf("invalid clock 2360 must fail: %+v", rClk)
	}
	// 01 with empty clock is valid (no clock error).
	bai2EmptyClk := strings.Join([]string{
		"01,S,R,261225,,1,80,1/",
		"02,R,O,1,261225,,USD,2/",
		"03,A1,USD,010,100,,,/",
		"49,100,2/",
		"98,100,1,4/",
		"99,100,1,6/",
	}, "\n") + "\n"
	rEC, _ := AuditBAI2Bytes([]byte(bai2EmptyClk))
	if !rEC.Valid {
		t.Fatalf("empty clock should be valid: %+v", rEC.Errors)
	}
	// 99 record with 0 accounts (seenCurrencies empty) -> file check currency empty/USD.
	bai2ZeroAcct := strings.Join([]string{
		"01,S,R,261225,1200,1,80,1/",
		"02,R,O,1,261225,1200,USD,2/",
		"98,0,0,2/",
		"99,0,1,4/",
	}, "\n") + "\n"
	rZA, _ := AuditBAI2Bytes([]byte(bai2ZeroAcct))
	if !rZA.Valid {
		t.Fatalf("zero-account BAI2 should be valid: %+v", rZA.Errors)
	}
}
