package redact_test

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/iban"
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
	prefixedPain001 := `<?xml version="1.0"?><p:Document xmlns:p = 'urn:iso:std:iso:20022:tech:xsd:pain.001.001.09'><p:CstmrCdtTrfInitn/></p:Document>`
	if got := redact.SniffFormat([]byte(prefixedPain001)); got != redact.FormatPAIN001 {
		t.Fatalf("SniffFormat prefixed pain.001 got %q, want pain.001", got)
	}
	unterminatedNS := `<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09`
	if got := redact.SniffFormat([]byte(unterminatedNS)); got != redact.FormatPAIN001 {
		t.Fatalf("SniffFormat unterminated pain.001 xmlns got %q, want pain.001", got)
	}
	pain002WithOrgnlPain001 := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.002.001.10">
  <CstmrPmtStsRpt>
    <GrpHdr><MsgId>PSR-01</MsgId></GrpHdr>
    <OrgnlGrpInfAndSts>
      <OrgnlMsgId>PAIN001-ORIG-99</OrgnlMsgId>
      <OrgnlMsgNmId>pain.001.001.09</OrgnlMsgNmId>
    </OrgnlGrpInfAndSts>
  </CstmrPmtStsRpt>
</Document>`
	if got := redact.SniffFormat([]byte(pain002WithOrgnlPain001)); got != redact.FormatUnknown {
		t.Fatalf("SniffFormat on pain.002 with OrgnlMsgNmId=pain.001.001.09 got %q, want unknown", got)
	}
	pain002NSOnly := `<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.002.001.03"><!-- pain.001.001.03 --></Document>`
	if got := redact.SniffFormat([]byte(pain002NSOnly)); got != redact.FormatUnknown {
		t.Fatalf("SniffFormat on pain.002 xmlns-only got %q, want unknown", got)
	}
	camtMentioningPain001 := `<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt><AddtlStmtInf>pain.001.001.09</AddtlStmtInf></BkToCstmrStmt></Document>`
	if got := redact.SniffFormat([]byte(camtMentioningPain001)); got != redact.FormatUnknown {
		t.Fatalf("SniffFormat on camt.053 mentioning pain.001.001.09 got %q, want unknown", got)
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

	// Extended PII fields: TaxId, RegnId, BirthDt, PrvcOfBirth, CityOfBirth, CtryOfBirth, BBAN, MobNb, PhneNb, FaxNb, and non-xmlns/xsi/Ccy attrs.
	ext := strings.Replace(doc, `<Othr><Id>TAX-99887766</Id></Othr>`, `<TaxId>TAX-EXT-11</TaxId><RegnId>REG-EXT-22</RegnId><Othr><Id>TAX-99887766</Id></Othr>`, 1)
	ext = strings.Replace(ext, `<EmailAdr>alice@secret-supplier.example</EmailAdr>`, `<EmailAdr>alice@secret-supplier.example</EmailAdr><PhneNb>+1-555-0199</PhneNb><MobNb>+1-555-0198</MobNb><FaxNb>+1-555-0197</FaxNb>`, 1)
	ext = strings.Replace(ext, `<Nm>BOB VENDOR LLC</Nm>`, `<Nm pii="ATTR_CANARY">BOB VENDOR LLC</Nm><Id><PrvtId><DtAndPlcOfBirth><BirthDt>1990-01-02</BirthDt><PrvcOfBirth>ONTARIO</PrvcOfBirth><CityOfBirth>TORONTO</CityOfBirth><CtryOfBirth>CA</CtryOfBirth></DtAndPlcOfBirth></PrvtId></Id>`, 1)
	ext = strings.Replace(ext, `<Othr><Id>US-ACCT-987654321</Id></Othr>`, `<BBAN>BBAN-SECRET-777</BBAN>`, 1)
	ext = strings.Replace(ext, `<InstdAmt Ccy="EUR">1500.50</InstdAmt>`, `<InstdAmt Ccy="EUR" leak="AMT_ATTR_CANARY">1500.50</InstdAmt>`, 1)
	var outExt bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(ext), &outExt, redact.Options{Seed: "ext-pain"}); err != nil {
		t.Fatalf("RedactPAIN001 extended failed: %v", err)
	}
	redExt := outExt.String()
	for _, canary := range []string{
		"TAX-EXT-11", "REG-EXT-22", "+1-555-0199", "+1-555-0198", "+1-555-0197",
		"ATTR_CANARY", "1990-01-02", "ONTARIO", "TORONTO", ">CA<", "BBAN-SECRET-777", "AMT_ATTR_CANARY",
	} {
		if strings.Contains(redExt, canary) {
			t.Fatalf("RedactPAIN001 leaked canary %q:\n%s", canary, redExt)
		}
	}
	if !strings.Contains(redExt, `Ccy="EUR"`) {
		t.Fatalf("expected Ccy attribute preserved")
	}

	// XSD-valid LEI, BirthDt (1970-01-01), CtryOfBirth (XX), plus UTF-16LE BOM & ISO-8859-1 round-trips.
	var birthDtVal, ctryBirthVal, leiVal string
	decExt := xml.NewDecoder(strings.NewReader(redExt))
	for {
		tok, err := decExt.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok {
			switch se.Name.Local {
			case "LEI":
				_ = decExt.DecodeElement(&leiVal, &se)
			case "BirthDt":
				_ = decExt.DecodeElement(&birthDtVal, &se)
			case "CtryOfBirth":
				_ = decExt.DecodeElement(&ctryBirthVal, &se)
			}
		}
	}
	if err := iban.ValidateLEI(leiVal); err != nil {
		t.Fatalf("redacted pain.001 LEI %q invalid: %v", leiVal, err)
	}
	if birthDtVal != "1970-01-01" || ctryBirthVal != "XX" {
		t.Fatalf("expected XSD BirthDt=1970-01-01 & CtryOfBirth=XX, got (%q, %q)", birthDtVal, ctryBirthVal)
	}

	// UTF-16LE BOM encoding
	utf16Src := strings.Replace(doc, `encoding="UTF-8"`, `encoding="UTF-16"`, 1)
	u16 := utf16.Encode([]rune(utf16Src))
	var utf16Buf bytes.Buffer
	utf16Buf.Write([]byte{0xFF, 0xFE})
	for _, code := range u16 {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], code)
		utf16Buf.Write(b[:])
	}
	var outUTF16 bytes.Buffer
	if fmtU16, err := redact.RedactAuto(bytes.NewReader(utf16Buf.Bytes()), &outUTF16, redact.Options{Seed: "u16"}); err != nil || fmtU16 != redact.FormatPAIN001 {
		t.Fatalf("RedactAuto UTF-16LE pain.001 failed: fmt=%s err=%v", fmtU16, err)
	}
	var outPAINBytes bytes.Buffer
	if err := redact.RedactPAIN001Bytes([]byte(ext), &outPAINBytes, redact.Options{Seed: "ext-pain"}); err != nil {
		t.Fatalf("RedactPAIN001Bytes failed: %v", err)
	}
	if outPAINBytes.String() != redExt {
		t.Fatalf("RedactPAIN001Bytes mismatch vs RedactPAIN001")
	}
	if repU16, err := audit.AuditPAIN001(bytes.NewReader(outUTF16.Bytes())); err != nil || !repU16.Valid || !repU16.Reconciled {
		t.Fatalf("UTF-16LE redacted pain.001 failed re-audit: err=%v rep=%+v", err, repU16)
	}

	// ISO-8859-1 encoding with Latin-1 byte (ü = 0xFC)
	isoSrc := strings.Replace(doc, `encoding="UTF-8"`, `encoding="ISO-8859-1"`, 1)
	isoSrc = strings.Replace(isoSrc, "MAXIMILIANSTRASSE", "M\xFCLLERSTRASSE", 1)
	var outISO bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(isoSrc), &outISO, redact.Options{Seed: "iso"}); err != nil {
		t.Fatalf("RedactPAIN001 ISO-8859-1 failed: %v", err)
	}
	if strings.Contains(outISO.String(), "LLERSTRASSE") {
		t.Fatalf("ISO-8859-1 pain.001 leaked street name")
	}

	// Stream size bound via audit.MaxStreamBytes
	origMax := audit.MaxStreamBytes
	audit.MaxStreamBytes = 64
	defer func() { audit.MaxStreamBytes = origMax }()
	if _, err := redact.RedactAuto(strings.NewReader(doc), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected MaxStreamBytes error on RedactAuto")
	}
	if err := redact.RedactPAIN001(strings.NewReader(doc), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected MaxStreamBytes error on RedactPAIN001")
	}
	if err := redact.RedactPAIN001Bytes([]byte(doc), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected MaxStreamBytes error on RedactPAIN001Bytes")
	}
}

type painFailReader struct{}

func (painFailReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestRedactPAIN001AllowlistProxyNarrativeAndSplmtryData(t *testing.T) {
	rich := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>M-ALLOW-1</MsgId>
      <CreDtTm>2026-12-17T10:00:00Z</CreDtTm>
      <Authstn><Prtry>SECRET-AUTH-PASSWORD</Prtry></Authstn>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>100.00</CtrlSum>
      <InitgPty><Nm>ACME</Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>P-ALLOW-1</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <PmtTpInf><SvcLvl><Prtry>SEPA-INST</Prtry></SvcLvl></PmtTpInf>
      <ReqdExctnDt><Dt>2026-12-18</Dt></ReqdExctnDt>
      <Dbtr>
        <Nm>ACME CORP</Nm>
        <Id><OrgId><Othr><Id>ORG-1</Id><Issr>TAX-AUTHORITY-SECRET</Issr></Othr></OrgId></Id>
        <PstlAdr><TwnNm>BERLIN</TwnNm><TwnLctnNm>CHARLOTTENBURG-SECRET</TwnLctnNm><DstrctNm>MITTE-SECRET</DstrctNm><Ctry>DE</Ctry></PstlAdr>
      </Dbtr>
      <DbtrAcct>
        <Id><IBAN>DE89370400440532013000</IBAN></Id>
        <Prxy><Tp><Cd>EMAL</Cd></Tp><Id>treasury@acme-secret.example</Id></Prxy>
      </DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E2E-1</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="EUR">100.00</InstdAmt></Amt>
        <ChqInstr><ChqNb>CHK-SECRET-9901</ChqNb><MemoFld>MEMO-SECRET-FIELD</MemoFld></ChqInstr>
        <Cdtr><Nm>SUPPLIER</Nm></Cdtr>
        <CdtrAcct>
          <Id><IBAN>FR1420041010050500013M02606</IBAN></Id>
          <Prxy><Id>+33612345678</Id></Prxy>
        </CdtrAcct>
        <InstrForCdtrAgt><Cd>CHQB</Cd><InstrInf>CALL TREASURER AT EXT 7788</InstrInf></InstrForCdtrAgt>
        <InstrForNxtAgt><InstrInf>NEXT AGENT WIRE INSTRUCTION SECRET</InstrInf></InstrForNxtAgt>
        <RgltryRptg><DbtCdtrRptgInd>BOTH</DbtCdtrRptgInd><Dtls><Tp>BOP</Tp><Cd>101</Cd><Inf>REGULATORY-SECRET-NOTE</Inf></Dtls></RgltryRptg>
        <Tax><RefNb>TAX-REF-SECRET-77</RefNb></Tax>
        <RmtInf>
          <Strd>
            <RfrdDocInf><Nb>INV-SECRET-2026-88</Nb><RltdDt>2026-12-01</RltdDt><LineDtls><Id><Nb>LINE-DOC-SECRET-42</Nb></Id><Desc>CONFIDENTIAL LINE ITEM DESCRIPTION</Desc></LineDtls></RfrdDocInf>
          </Strd>
        </RmtInf>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`

	var out bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(rich), &out, redact.Options{Seed: "s-allow"}); err != nil {
		t.Fatalf("RedactPAIN001 rich XSD leaves failed: %v", err)
	}
	red := out.String()
	for _, canary := range []string{
		"SECRET-AUTH-PASSWORD", "CHARLOTTENBURG-SECRET", "MITTE-SECRET",
		"treasury@acme-secret.example", "CHK-SECRET-9901", "MEMO-SECRET-FIELD",
		"+33612345678", "CALL TREASURER AT EXT 7788", "NEXT AGENT WIRE INSTRUCTION SECRET",
		"REGULATORY-SECRET-NOTE", "TAX-REF-SECRET-77", "INV-SECRET-2026-88",
		"LINE-DOC-SECRET-42", "CONFIDENTIAL LINE ITEM DESCRIPTION",
	} {
		if strings.Contains(red, canary) {
			t.Fatalf("RedactPAIN001 leaked XSD PII canary %q:\n%s", canary, red)
		}
	}
	if !strings.Contains(red, "<Cd>CHQB</Cd>") || !strings.Contains(red, "<DbtCdtrRptgInd>BOTH</DbtCdtrRptgInd>") || strings.Contains(red, "SEPA-INST") || !strings.Contains(red, "<Prtry>PRTRY_") || strings.Contains(red, "TAX-AUTHORITY-SECRET") {
		t.Fatalf("expected structural ISO codes preserved and SvcLvl/Prtry + Issr masked:\n%s", red)
	}

	// Multi-xmlns JAXB root, non-xsi schemaLocation leak, comment-interleaved IBAN/UETR, PhneNb XSD pattern, BICOrBEI, AdrTp/Prtry/Id.
	jaxb := `<?xml version="1.0" encoding="UTF-8"?>
<p:Document xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:s="http://www.w3.org/2001/XMLSchema-instance" xmlns:p="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09" s:schemaLocation="file:///etc/secret.xsd">
  <p:CstmrCdtTrfInitn>
    <p:GrpHdr><p:MsgId>M1</p:MsgId><p:CreDtTm>2026-12-17T10:00:00Z</p:CreDtTm><p:NbOfTxs>1</p:NbOfTxs><p:CtrlSum>10.00</p:CtrlSum><p:InitgPty><p:Nm>ACME</p:Nm><p:CtctDtls><p:Nm>JANE DOE</p:Nm><p:PhneNb>+1-212-555-0199</p:PhneNb></p:CtctDtls></p:InitgPty></p:GrpHdr>
    <p:PmtInf>
      <p:PmtInfId>P1</p:PmtInfId><p:PmtMtd>TRF</p:PmtMtd><p:ReqdExctnDt><p:Dt>2026-12-18</p:Dt></p:ReqdExctnDt>
      <p:Dbtr><p:Nm>ACME</p:Nm><p:PstlAdr><p:AdrTp><p:Prtry><p:Id>HOME</p:Id></p:Prtry></p:AdrTp><p:Ctry>DE</p:Ctry></p:PstlAdr></p:Dbtr>
      <p:DbtrAcct><p:Id><p:IBAN>DE893704<!--split-->00440532013000</p:IBAN></p:Id></p:DbtrAcct>
      <p:DbtrAgt><p:FinInstnId><p:BICFI>COBADEFFXXX</p:BICFI></p:FinInstnId></p:DbtrAgt>
      <p:CdtTrfTxInf>
        <p:PmtId><p:EndToEndId>E1</p:EndToEndId><p:UETR>97ed4827-7b6f<!--split-->-4491-a06f-b548d5a7512d</p:UETR></p:PmtId>
        <p:Amt><p:InstdAmt Ccy="EUR">10.00</p:InstdAmt></p:Amt>
        <p:Cdtr><p:Nm>VENDOR</p:Nm></p:Cdtr>
        <p:CdtrAcct><p:Id><p:IBAN>FR1420041010050500013M02606</p:IBAN></p:Id></p:CdtrAcct>
      </p:CdtTrfTxInf>
    </p:PmtInf>
  </p:CstmrCdtTrfInitn>
</p:Document>`
	var outJaxb bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(jaxb), &outJaxb, redact.Options{Seed: "jaxb"}); err != nil {
		t.Fatalf("RedactPAIN001 JAXB failed: %v", err)
	}
	redJaxb := outJaxb.String()
	if !strings.Contains(redJaxb, `xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"`) || strings.Contains(redJaxb, "schemaLocation") || strings.Contains(redJaxb, "JANE DOE") {
		t.Fatalf("unexpected JAXB redaction output:\n%s", redJaxb)
	}
	if !strings.Contains(redJaxb, "<PhneNb>+1-555-") {
		t.Fatalf("expected XSD-valid +1-555-... phone number:\n%s", redJaxb)
	}
	repJaxb, err := audit.AuditPAIN001(bytes.NewReader(outJaxb.Bytes()))
	if err != nil || !repJaxb.Valid || !repJaxb.Reconciled {
		t.Fatalf("re-audit JAXB redacted pain.001 failed: err=%v rep=%+v\n%s", err, repJaxb, redJaxb)
	}
	badPrtryParent := strings.Replace(rich, "<PmtMtd>TRF</PmtMtd>", "<PmtMtd>TRF</PmtMtd><CustomParent><Prtry>BAD-PRTRY-LEAK</Prtry></CustomParent>", 1)
	if err := redact.RedactPAIN001(strings.NewReader(badPrtryParent), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on non-allowlisted Prtry parent, got %v", err)
	}

	// <SplmtryData><Envlp> must fail closed in "fail" mode and deterministically tokenize in "mask" mode.
	withSplmtry := strings.Replace(rich, "</CstmrCdtTrfInitn>", "<SplmtryData><PlcAndNm>/Document/CstmrCdtTrfInitn</PlcAndNm><Envlp><BankCustom><Cd>VENDOR-SECRET-PAYLOAD</Cd></BankCustom></Envlp></SplmtryData></CstmrCdtTrfInitn>", 1)
	if err := redact.RedactPAIN001(strings.NewReader(withSplmtry), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on SplmtryData in fail mode, got %v", err)
	}
	var outSplmtry bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(withSplmtry), &outSplmtry, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("RedactPAIN001 SplmtryData mask mode failed: %v", err)
	}
	if strings.Contains(outSplmtry.String(), "VENDOR-SECRET-PAYLOAD") || strings.Contains(outSplmtry.String(), "/Document/CstmrCdtTrfInitn") {
		t.Fatalf("SplmtryData leaked in mask mode:\n%s", outSplmtry.String())
	}

	// Unrecognized XML text leaf outside SplmtryData fails closed in "fail" mode and masks in "mask" mode.
	withUnknownTag := strings.Replace(rich, "<PmtMtd>TRF</PmtMtd>", "<PmtMtd>TRF</PmtMtd><VendorProprietaryNote>PROPRIETARY-LEAK-99</VendorProprietaryNote>", 1)
	if err := redact.RedactPAIN001(strings.NewReader(withUnknownTag), &bytes.Buffer{}, redact.Options{}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on unrecognized XML tag in default fail mode, got %v", err)
	}
	var outUnk bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(withUnknownTag), &outUnk, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("RedactPAIN001 unknown tag mask mode failed: %v", err)
	}
	if strings.Contains(outUnk.String(), "PROPRIETARY-LEAK-99") {
		t.Fatalf("unrecognized XML tag leaked in mask mode:\n%s", outUnk.String())
	}
}

func FuzzRedactPAIN001(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm>A</Nm></InitgPty></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		var out bytes.Buffer
		_ = redact.RedactPAIN001Bytes(data, &out, redact.Options{Seed: "fuzz", UnknownMode: "mask"})
	})
}
