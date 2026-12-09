package redact_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/redact"
)

func TestRedactPAIN001PreservesMod97AndReconciles(t *testing.T) {
	doc := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>SECRET-MSG-9901</MsgId>
      <CreDtTm>2026-12-09T14:30:00Z</CreDtTm>
      <NbOfTxs>2</NbOfTxs>
      <CtrlSum>1525.75</CtrlSum>
      <InitgPty>
        <Nm>ACME SECRET HOLDINGS GMBH</Nm>
        <Id><OrgId><LEI>5493001KJTIIGC8Y1R12</LEI><Othr><Id>TAX-99887766</Id></Othr></OrgId></Id>
      </InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>SECRET-BATCH-01</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <BtchBookg>true</BtchBookg>
      <NbOfTxs>2</NbOfTxs>
      <CtrlSum>1525.75</CtrlSum>
      <ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt>
      <Dbtr>
        <Nm>ACME SECRET HOLDINGS GMBH</Nm>
        <PstlAdr><StrtNm>MAXIMILIANSTRASSE</StrtNm><BldgNb>42</BldgNb><PstCd>80539</PstCd><TwnNm>MUNICH</TwnNm><Ctry>DE</Ctry></PstlAdr>
      </Dbtr>
      <DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId>
          <InstrId>SECRET-INSTR-1</InstrId>
          <EndToEndId>SECRET-INV-2026-01</EndToEndId>
          <UETR>550e8400-e29b-41d4-a716-446655440000</UETR>
        </PmtId>
        <Amt><InstdAmt Ccy="EUR">1500.50</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><BICFI>ESSESESSXXX</BICFI><Nm>SEB BANK</Nm></FinInstnId></CdtrAgt>
        <Cdtr>
          <Nm>ALICE SECRET SUPPLIER AB</Nm>
          <CtctDtls><EmailAdr>alice@secret-supplier.example</EmailAdr></CtctDtls>
        </Cdtr>
        <CdtrAcct><Id><IBAN>SE4550000000058398257466</IBAN></Id></CdtrAcct>
        <RmtInf><Ustrd>CONFIDENTIAL CONSULTING CONTRACT 8812</Ustrd></RmtInf>
      </CdtTrfTxInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>NOTPROVIDED</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="EUR">25.25</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><ClrSysMmbId><MmbId>021000021</MmbId></ClrSysMmbId></FinInstnId></CdtrAgt>
        <Cdtr><Nm>BOB VENDOR LLC</Nm></Cdtr>
        <CdtrAcct><Id><Othr><Id>US-ACCT-987654321</Id></Othr></Id></CdtrAcct>
        <RmtInf><Strd><CdtrRefInf><Ref>RF18539007547034</Ref></CdtrRefInf></Strd></RmtInf>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`

	if got := redact.SniffFormat([]byte(doc)); got != redact.FormatPAIN001 {
		t.Fatalf("SniffFormat got %q, want pain.001", got)
	}

	for _, maskRouting := range []bool{false, true} {
		var out bytes.Buffer
		fmtGot, err := redact.RedactAuto(strings.NewReader(doc), &out, redact.Options{
			Seed:          "s-pain",
			RedactRouting: maskRouting,
		})
		if err != nil || fmtGot != redact.FormatPAIN001 {
			t.Fatalf("RedactAuto(maskRouting=%t) failed: fmt=%s err=%v", maskRouting, fmtGot, err)
		}
		red := out.String()
		for _, canary := range []string{
			"SECRET-MSG-9901", "ACME SECRET HOLDINGS", "5493001KJTIIGC8Y1R12", "TAX-99887766",
			"SECRET-BATCH-01", "MAXIMILIANSTRASSE", "MUNICH", "DE89370400440532013000",
			"SECRET-INSTR-1", "SECRET-INV-2026-01", "550e8400-e29b-41d4-a716-446655440000",
			"ALICE SECRET SUPPLIER", "alice@secret-supplier.example", "SE4550000000058398257466",
			"CONFIDENTIAL CONSULTING", "BOB VENDOR LLC", "US-ACCT-987654321", "RF18539007547034",
		} {
			if strings.Contains(red, canary) {
				t.Fatalf("redacted pain.001 leaked canary %q:\n%s", canary, red)
			}
		}
		if !strings.Contains(red, "<EndToEndId>NOTPROVIDED</EndToEndId>") {
			t.Fatalf("expected NOTPROVIDED sentinel preserved")
		}
		if !maskRouting && !strings.Contains(red, "COBADEFFXXX") {
			t.Fatalf("expected BIC preserved when RedactRouting=false")
		}
		if maskRouting && (strings.Contains(red, "COBADEFFXXX") || strings.Contains(red, "021000021") || strings.Contains(red, "SEB BANK")) {
			t.Fatalf("expected BIC/ABA/agent name masked when RedactRouting=true")
		}

		// Re-audit redacted XML: MUST pass IBAN Mod-97, BIC syntax, UETR syntax, NbOfTxs, and CtrlSum!
		rep, err := audit.AuditPAIN001(bytes.NewReader(out.Bytes()))
		if err != nil || !rep.Valid || !rep.Reconciled {
			t.Fatalf("re-audit redacted pain.001 (maskRouting=%t) failed: err=%v rep=%+v", maskRouting, err, rep)
		}
	}

	// Security & error cases
	bomb := `<?xml version="1.0"?><!DOCTYPE lolz><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn/></Document>`
	if err := redact.RedactPAIN001(strings.NewReader(bomb), &bytes.Buffer{}, redact.Options{}); !errors.Is(err, audit.ErrXMLSecurity) {
		t.Fatalf("expected ErrXMLSecurity, got %v", err)
	}
	wrongNS := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt/></Document>`
	if err := redact.RedactPAIN001(strings.NewReader(wrongNS), &bytes.Buffer{}, redact.Options{}); !errors.Is(err, redact.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat, got %v", err)
	}
	if err := redact.RedactPAIN001(strings.NewReader(doc), &bytes.Buffer{}, redact.Options{UnknownMode: "invalid"}); err == nil {
		t.Fatalf("expected error on invalid UnknownMode")
	}
	deep := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">` + strings.Repeat("<a>", 66) + strings.Repeat("</a>", 66) + `</Document>`
	if err := redact.RedactPAIN001(strings.NewReader(deep), &bytes.Buffer{}, redact.Options{}); !errors.Is(err, audit.ErrXMLSecurity) {
		t.Fatalf("expected ErrXMLSecurity on deep XML, got %v", err)
	}
	if err := redact.RedactPAIN001(painFailReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected reader error")
	}
	// Non-9-digit / non-digit 9-char clearing MmbId with RedactRouting=true
	bad9Mmb := strings.Replace(doc, "<MmbId>021000021</MmbId>", "<MmbId>02100002A</MmbId>", 1)
	if err := redact.RedactPAIN001(strings.NewReader(bad9Mmb), &bytes.Buffer{}, redact.Options{RedactRouting: true}); err != nil {
		t.Fatalf("unexpected error on 9-char alpha MmbId: %v", err)
	}
	if err := redact.RedactPAIN001(strings.NewReader("<Document><Unclosed"), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected XML syntax error")
	}
	missingInitn := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><Other/></Document>`
	if err := redact.RedactPAIN001(strings.NewReader(missingInitn), &bytes.Buffer{}, redact.Options{}); !errors.Is(err, redact.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat on missing CstmrCdtTrfInitn, got %v", err)
	}
	// Non-9-digit clearing MmbId with RedactRouting=true
	non9Mmb := strings.Replace(doc, "<MmbId>021000021</MmbId>", "<MmbId>SORT123456</MmbId>", 1)
	var outMmb bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(non9Mmb), &outMmb, redact.Options{RedactRouting: true}); err != nil || strings.Contains(outMmb.String(), "SORT123456") {
		t.Fatalf("expected non-9-digit MmbId masked, err=%v", err)
	}
}

type painFailReader struct{}

func (painFailReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
