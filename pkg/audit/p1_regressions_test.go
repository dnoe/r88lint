package audit_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/iban"
	"github.com/dnoe/r88lint/pkg/lexer"
)

func TestP1MT940Trailer86Legacy28MT950AndCrossYearDates(t *testing.T) {
	// 1. Valid MT940 with legacy :28:, statement-level trailer :86:, and cross-year leap day 271231->2028-02-29.
	mt940 := strings.Join([]string{
		"{1:F01TESTBANKXXXX0000000001}{2:I940TESTBANKXXXXN}{4:",
		":20:STMT2027",
		":25:DE89370400440532013000",
		":28:00001/001",
		":60F:C271230EUR1000,00",
		":61:2712310229C1000,00NTRFADJ1",
		":86:YEAR-END ADJUSTMENT",
		":62F:C271231EUR2000,00",
		":86:STATEMENT LEVEL INFORMATION TO ACCOUNT OWNER",
		"-}$",
		"$",
		"{1:F01TESTBANKXXXX0000000002}{2:I940TESTBANKXXXXN}{4:",
		":20:STMT2027USD",
		":25:DE89370400440532013000",
		":28C:00001/001",
		":60F:C271230USD500,00",
		":62F:C271231USD500,00",
		"-}",
	}, "\n")
	rep, err := audit.AuditMT940(strings.NewReader(mt940))
	if err != nil {
		t.Fatalf("AuditMT940 error: %v", err)
	}
	if !rep.Valid || !rep.Reconciled || rep.AccountCount != 2 {
		t.Fatalf("expected valid MT940 with trailer :86:, :28:, leap-day :61:, and $ batch sep, got errs=%+v warns=%+v", rep.Errors, rep.Warnings)
	}

	// 2. MT950 with :86: must fail.
	mt950Bad := strings.Join([]string{
		"{1:F01TESTBANKXXXX0000000001}{2:I950TESTBANKXXXXN}{4:",
		":20:STMT950",
		":25:DE89370400440532013000",
		":28C:00001/001",
		":60F:C261207EUR1000,00",
		":61:261208C100,00NTRFREF1",
		":86:FORBIDDEN IN MT950",
		":62F:C261208EUR1100,00",
		"-}",
	}, "\n")
	rep950, err := audit.AuditMT940(strings.NewReader(mt950Bad))
	if err != nil {
		t.Fatalf("AuditMT940 MT950 error: %v", err)
	}
	if rep950.Valid || !hasErrCode(rep950, "MT950_FORBIDDEN_TAG") {
		t.Fatalf("expected MT950_FORBIDDEN_TAG, got %+v", rep950.Errors)
	}
}

func TestP1BAI2Merge03MidTupleLinearTimeAndExtract16(t *testing.T) {
	// 1. Mid-tuple comma-wrapped 03 record must audit with exact summary total.
	midTuple := strings.Join([]string{
		"01,021000021,ACME,261208,0800,1,,,2/",
		"02,ACME,021000021,1,261208,2359,USD,2/",
		"03,000012345678,USD,100,/",
		"88,50000,1,Z/",
		"16,165,250000,Z,BANKREF01/",
		"88,ORIG CO NAME=ACME CORP,IND ID=991002/",
		"49,300000,5/",
		"98,300000,1,7/",
		"99,300000,1,9/",
	}, "\n")
	rep, err := audit.AuditBAI2(strings.NewReader(midTuple))
	if err != nil {
		t.Fatalf("AuditBAI2 error: %v", err)
	}
	if !rep.Valid || !rep.Reconciled {
		t.Fatalf("expected mid-tuple 03 to reconcile, got errs=%+v", rep.Errors)
	}

	// Verify Extract16Detail does NOT shift narrative 88 into CustomerReference when 16 lacks trailing comma.
	stream, err := lexer.TokenizeBAI2(strings.NewReader(midTuple))
	if err != nil {
		t.Fatalf("TokenizeBAI2: %v", err)
	}
	for _, r := range stream.Records {
		if r.Code == "16" {
			det := audit.Extract16Detail(r)
			if det.BankRef != "BANKREF01" || det.CustRef != "" || len(det.ContPayloads) != 1 {
				t.Fatalf("Extract16Detail shifted narrative into CustRef: %+v", det)
			}
		}
	}

	// 2. O(K) linear time check on 50,000 88 continuations.
	conts := make([]lexer.BAI2Line, 50000)
	for i := range conts {
		conts[i] = lexer.BAI2Line{LineNum: i + 2, Code: "88", Body: "88,010,100,,Z,"}
	}
	rec03 := lexer.BAI2Record{
		Code:          "03",
		Body:          "03,ACCT,USD,010,100,,Z,",
		Fields:        []string{"03", "ACCT", "USD", "010", "100", "", "Z", ""},
		Continuations: conts,
	}
	start := time.Now()
	merged := audit.Merge03Fields(rec03)
	elapsed := time.Since(start)
	if len(merged) < 200000 {
		t.Fatalf("unexpected merged len %d", len(merged))
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("Merge03Fields took %v on 50k lines (expected linear O(K))", elapsed)
	}

	// 3. Unclosed account before 02 must emit BAI2_UNCLOSED_ACCOUNT.
	unclosedBefore02 := strings.Join([]string{
		"01,021000021,ACME,261208,0800,1,,,2/",
		"02,ACME,021000021,1,261208,2359,USD,2/",
		"03,ACCT1,USD,010,100,,Z/",
		"02,ACME,021000021,1,261208,2359,USD,2/",
		"03,ACCT2,USD,010,200,,Z/",
		"49,200,2/",
		"98,200,1,4/",
		"99,200,1,9/",
	}, "\n")
	repU, _ := audit.AuditBAI2(strings.NewReader(unclosedBefore02))
	if !hasErrCode(repU, "BAI2_UNCLOSED_ACCOUNT") {
		t.Fatalf("expected BAI2_UNCLOSED_ACCOUNT before 02, got %+v", repU.Errors)
	}
}

func TestP1PAIN001LEIBICIBANAndStructuralChecks(t *testing.T) {
	// BIC tightening: unassigned country ZZ, reserved location 0/O, and 2008 numeric prefix.
	for _, bad := range []string{"DEUTZZFF", "ABNANL0OXXX", "ABNANL1AXXX", "ABNANLAOXXX"} {
		if err := iban.ValidateBIC(bad); err == nil {
			t.Fatalf("expected ValidateBIC(%q) to fail", bad)
		}
	}
	if err := iban.ValidateBIC2008("1234DEFFXXX"); err == nil {
		t.Fatalf("expected ValidateBIC2008 to reject numeric institution prefix")
	}
	if err := iban.ValidateBIC("1234DEFFXXX"); err != nil {
		t.Fatalf("expected ISO 9362:2019 ValidateBIC to allow alphanumeric institution prefix, got %v", err)
	}

	// Invalid LEI and .03 numeric BIC rejected by AuditPAIN001.
	badPAIN03 := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>M1</MsgId>
      <CreDtTm>NOT-A-DATE</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>10.00</CtrlSum>
      <InitgPty><Nm>ACME</Nm><Id><OrgId><LEI>5493001KJTIIGC8Y1R00</LEI></OrgId></Id></InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>P1</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <BtchBookg>MAYBE</BtchBookg>
      <ReqdExctnDt>2026-12-10GARBAGE</ReqdExctnDt>
      <Dbtr><Nm>ACME</Nm></Dbtr>
      <DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN><Othr><Id>EXTRA</Id></Othr></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BIC>1234DEFFXXX</BIC></FinInstnId></DbtrAgt>
      <ChrgBr>BOGUS</ChrgBr>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E1</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="EUR">10.00</InstdAmt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt>
        <Cdtr><Nm>VENDOR</Nm></Cdtr>
        <CdtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`)
	rep, err := audit.AuditPAIN001(strings.NewReader(badPAIN03))
	if err != nil {
		t.Fatalf("AuditPAIN001 error: %v", err)
	}
	for _, code := range []string{
		"PAIN001_INVALID_CREDTTM",
		"PAIN001_INVALID_LEI",
		"PAIN001_INVALID_BTCHBOOKG",
		"PAIN001_INVALID_EXECUTION_DATE",
		"PAIN001_AMBIGUOUS_ACCOUNT_ID",
		"PAIN001_INVALID_BIC",
		"PAIN001_INVALID_CHRGBR",
		"PAIN001_DUPLICATE_AMOUNT",
	} {
		if !hasErrCode(rep, code) {
			t.Errorf("expected %s in %+v", code, rep.Errors)
		}
	}
}
