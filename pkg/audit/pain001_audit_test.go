package audit_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/lexer"
)

func TestAuditPAIN001ValidAndMixedCurrency(t *testing.T) {
	// 1. Valid pain.001.001.09 SEPA + CBPR+ mixed currency (EUR + JPY + KWD) proving 10^4-scaled int64 CtrlSum.
	// 100.25 EUR + 500 JPY + 1.005 KWD = 601.255
	valid09 := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>MSG-20261209-01</MsgId>
      <CreDtTm>2026-12-09T14:00:00Z</CreDtTm>
      <NbOfTxs>3</NbOfTxs>
      <CtrlSum>601.255</CtrlSum>
      <InitgPty><Nm>ACME TREASURY GMBH</Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>PMT-1</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <BtchBookg>true</BtchBookg>
      <NbOfTxs>2</NbOfTxs>
      <CtrlSum>600.25</CtrlSum>
      <ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt>
      <Dbtr><Nm>ACME TREASURY GMBH</Nm></Dbtr>
      <DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId>
          <InstrId>INSTR-1</InstrId>
          <EndToEndId>E2E-EUR-1</EndToEndId>
          <UETR>550e8400-e29b-41d4-a716-446655440000</UETR>
        </PmtId>
        <Amt><InstdAmt Ccy="EUR">100.25</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><BICFI>ESSESESSXXX</BICFI></FinInstnId></CdtrAgt>
        <Cdtr><Nm>NORDIC LABS AB</Nm></Cdtr>
        <CdtrAcct><Id><IBAN>SE4550000000058398257466</IBAN></Id></CdtrAcct>
      </CdtTrfTxInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E2E-JPY-2</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="JPY">500</InstdAmt></Amt>
        <Cdtr><Nm>TOKYO SUPPLIER KK</Nm></Cdtr>
        <CdtrAcct><Id><Othr><Id>0011223344</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
    <PmtInf>
      <PmtInfId>PMT-2</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>1.00500</CtrlSum>
      <ReqdExctnDt><DtTm>2026-12-10T09:00:00Z</DtTm></ReqdExctnDt>
      <Dbtr><Nm>ACME GULF</Nm></Dbtr>
      <DbtrAcct><Id><Othr><Id>KW-ACCT-1</Id></Othr></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><ClrSysMmbId><MmbId>021000021</MmbId></ClrSysMmbId></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E2E-KWD-3</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="KWD">1.005</InstdAmt></Amt>
        <Cdtr><Nm>KUWAIT PARTNER</Nm></Cdtr>
        <CdtrAcct><Id><Othr><Id>KW-9900</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`

	rep, err := audit.AuditPAIN001(strings.NewReader(valid09))
	if err != nil {
		t.Fatalf("AuditPAIN001 .09: %v", err)
	}
	if !rep.Valid || !rep.Reconciled || rep.TransactionCount != 3 || rep.GroupCount != 2 || len(rep.Checks) != 3 {
		t.Fatalf("unexpected .09 report: %+v", rep)
	}

	// 2. Valid pain.001.001.03 (uses <BIC> and direct <ReqdExctnDt>YYYY-MM-DD</ReqdExctnDt>) + ISO-8859-1 & UTF-16 LE BOM.
	valid03 := `<?xml version="1.0" encoding="ISO-8859-1"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03">
  <CstmrCdtTrfInitn>
    <GrpHdr><MsgId>M03</MsgId><CreDtTm>2026-12-09T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>42.50</CtrlSum><InitgPty><Nm>M` + string([]byte{0xFC}) + `ller</Nm></InitgPty></GrpHdr>
    <PmtInf>
      <PmtInfId>P03</PmtInfId><PmtMtd>TRF</PmtMtd><ReqdExctnDt>2026-12-10</ReqdExctnDt>
      <Dbtr><Nm>ACME</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BIC>COBADEFF</BIC></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E2E-03</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="EUR">42.50</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><BIC>DEUTDEFFXXX</BIC></FinInstnId></CdtrAgt>
        <Cdtr><Nm>SUPPLIER</Nm></Cdtr><CdtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`
	rep03, err := audit.AuditPAIN001(strings.NewReader(valid03))
	if err != nil || !rep03.Valid || !rep03.Reconciled {
		t.Fatalf("AuditPAIN001 .03 ISO-8859-1 failed: err=%v rep=%+v", err, rep03)
	}

	// UTF-16 LE BOM & UTF-16 BE BOM
	u16Doc := strings.Replace(valid03, `encoding="ISO-8859-1"`, `encoding="UTF-16"`, 1)
	u16Doc = strings.Replace(u16Doc, string([]byte{0xFC}), "u", 1)
	units := utf16.Encode([]rune(u16Doc))
	leBuf := []byte{0xFF, 0xFE}
	beBuf := []byte{0xFE, 0xFF}
	for _, u := range units {
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], u)
		leBuf = append(leBuf, p[:]...)
		binary.BigEndian.PutUint16(p[:], u)
		beBuf = append(beBuf, p[:]...)
	}
	for _, b := range [][]byte{leBuf, beBuf} {
		r16, err := audit.AuditPAIN001(bytes.NewReader(b))
		if err != nil || !r16.Valid || !r16.Reconciled {
			t.Fatalf("UTF-16 pain.001 failed: err=%v rep=%+v", err, r16)
		}
	}
}

func TestAuditPAIN001FailureAndSecurityGuards(t *testing.T) {
	// DTD bomb & deep nesting -> ErrXMLSecurity
	bomb := `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn/></Document>`
	if _, err := audit.AuditPAIN001(strings.NewReader(bomb)); !errors.Is(err, audit.ErrXMLSecurity) {
		t.Fatalf("expected ErrXMLSecurity on DTD, got %v", err)
	}
	deep := strings.Repeat("<a>", 70) + strings.Repeat("</a>", 70)
	if _, err := audit.AuditPAIN001(strings.NewReader(deep)); !errors.Is(err, audit.ErrXMLSecurity) {
		t.Fatalf("expected ErrXMLSecurity on deep nesting, got %v", err)
	}
	// Wrong namespace
	if _, err := audit.AuditPAIN001(strings.NewReader(`<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt/></Document>`)); err == nil {
		t.Fatalf("expected error on camt.053 namespace")
	}
	// Un-BOM'd UTF-16 declaration & unknown charset
	if _, err := audit.AuditPAIN001(strings.NewReader(`<?xml version="1.0" encoding="UTF-16"?><Document/>`)); err == nil {
		t.Fatalf("expected error on un-BOM'd UTF-16")
	}
	if _, err := audit.AuditPAIN001(strings.NewReader(`<?xml version="1.0" encoding="SHIFT_JIS"?><Document/>`)); err == nil {
		t.Fatalf("expected error on unsupported charset")
	}
	// Stream byte limit
	origMax := lexer.MaxStreamBytes
	lexer.MaxStreamBytes = 32
	if _, err := audit.AuditPAIN001(strings.NewReader(strings.Repeat(" ", 64))); err == nil {
		lexer.MaxStreamBytes = origMax
		t.Fatalf("expected MaxStreamBytes error")
	}
	lexer.MaxStreamBytes = origMax

	// Comprehensive structural, checksum, IBAN, BIC, UETR, amount, and version errors (with zero-PII check).
	corrupt := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId></MsgId>
      <CreDtTm></CreDtTm>
      <NbOfTxs>99</NbOfTxs>
      <CtrlSum>999.99</CtrlSum>
      <InitgPty><Nm></Nm></InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId></PmtInfId>
      <PmtMtd>BAD</PmtMtd>
      <NbOfTxs>5</NbOfTxs>
      <CtrlSum>10.00</CtrlSum>
      <ReqdExctnDt>2026-02-30</ReqdExctnDt>
      <Dbtr><Nm></Nm></Dbtr>
      <DbtrAcct><Id><IBAN>DE00370400440532013000</IBAN></Id><Ccy>EURO</Ccy></DbtrAcct>
      <DbtrAgt><FinInstnId><BIC>COBADEFF</BIC></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId>
          <InstrId>123456789012345678901234567890123456</InstrId>
          <EndToEndId></EndToEndId>
          <UETR>not-a-uuid-at-all</UETR>
        </PmtId>
        <Amt><InstdAmt Ccy="EUR">0.00</InstdAmt></Amt>
        <CdtrAgt><FinInstnId><BICFI>BAD!</BICFI></FinInstnId></CdtrAgt>
        <Cdtr><Nm></Nm></Cdtr>
        <CdtrAcct></CdtrAcct>
      </CdtTrfTxInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E2E-NEG</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="12">-10.00</InstdAmt></Amt>
        <Cdtr><Nm>SECRET CREDITOR CANARY</Nm></Cdtr>
        <CdtrAcct><Id><Othr><Id>SECRET_ACCT_CANARY</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`
	repC, err := audit.AuditPAIN001(strings.NewReader(corrupt))
	if err != nil {
		t.Fatalf("AuditPAIN001 corrupt returned fatal error: %v", err)
	}
	if repC.Valid || repC.Reconciled {
		t.Fatalf("expected corrupt pain.001 invalid & unreconciled")
	}
	wantCodes := []string{
		"PAIN001_INVALID_MSGID", "PAIN001_MISSING_CREDTTM", "PAIN001_GRPHDR_NBOFTXS_MISMATCH",
		"PAIN001_GRPHDR_CTRLSUM_MISMATCH", "PAIN001_INVALID_PMTINFID", "PAIN001_INVALID_PMTMTD",
		"PAIN001_INVALID_EXECUTION_DATE", "PAIN001_V09_EXECUTION_DATE_CHOICE", "PAIN001_MISSING_DEBTOR_NAME",
		"PAIN001_INVALID_IBAN", "PAIN001_INVALID_ACCOUNT_CURRENCY", "PAIN001_VERSION_ELEMENT_MISMATCH",
		"PAIN001_INVALID_INSTRID", "PAIN001_INVALID_ENDTOENDID", "PAIN001_INVALID_UETR",
		"PAIN001_NONPOSITIVE_AMOUNT", "PAIN001_INVALID_BIC", "PAIN001_MISSING_CREDITOR_NAME",
		"PAIN001_MISSING_ACCOUNT_ID", "PAIN001_INVALID_CURRENCY", "PAIN001_INVALID_AMOUNT",
		"PAIN001_BATCH_NBOFTXS_MISMATCH", "PAIN001_BATCH_CTRLSUM_MISMATCH",
	}
	seen := make(map[string]bool)
	for _, iss := range repC.Errors {
		seen[iss.Code] = true
		if strings.Contains(iss.Message, "DE00370400440532013000") || strings.Contains(iss.Message, "SECRET") {
			t.Fatalf("pain.001 diagnostic leaked PII: %s", iss.Message)
		}
	}
	for _, wc := range wantCodes {
		if !seen[wc] {
			t.Errorf("missing expected error code %s in %+v", wc, repC.Errors)
		}
	}

	// Extra edge branches: UTF-8 BOM, CLF 4-decimal currency, >4 non-zero CtrlSum decimals, invalid GrpHdr/PmtInf NbOfTxs & CtrlSum,
	// empty PmtInf list, empty CdtTrfTxInf list, .03 with BICFI mismatch, UUID variants, dot-at-boundary amounts, and int64 overflow.
	bomAndCLF := "\xEF\xBB\xBF" + `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.03">
  <CstmrCdtTrfInitn>
    <GrpHdr><MsgId>M-CLF</MsgId><CreDtTm>2026-12-09T10:00:00Z</CreDtTm><NbOfTxs>BAD</NbOfTxs><CtrlSum>1.23456</CtrlSum><InitgPty><Nm>A</Nm></InitgPty></GrpHdr>
    <PmtInf>
      <PmtInfId>P-EMPTY</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>BAD</NbOfTxs><CtrlSum>.5</CtrlSum><ReqdExctnDt>1960-01-01</ReqdExctnDt>
      <Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><Othr><Id>1</Id></Othr></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI></FinInstnId></DbtrAgt>
    </PmtInf>
    <PmtInf>
      <PmtInfId>P-CLF</PmtInfId><PmtMtd>CHK</PmtMtd><ReqdExctnDt>2026-12-10</ReqdExctnDt>
      <Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><Othr><Id>1</Id></Othr></Id></DbtrAcct>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E1</EndToEndId><UETR>550e8400-e29b-91d4-a716-446655440000</UETR></PmtId>
        <Amt><InstdAmt Ccy="CLF">1.2345</InstdAmt></Amt>
        <Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E2</EndToEndId><UETR>550e8400-e29b-41d4-0716-446655440000</UETR></PmtId>
        <Amt><InstdAmt Ccy="JPY">922337203685477580</InstdAmt></Amt>
        <Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E3</EndToEndId><UETR>550e8400xe29b-41d4-a716-446655440000</UETR></PmtId>
        <Amt><InstdAmt Ccy="EUR">10.1.2</InstdAmt></Amt>
        <Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E4</EndToEndId><UETR>550e8400-e29b-41d4-a716-44665544000Z</UETR></PmtId>
        <Amt><InstdAmt Ccy="EUR">10.123</InstdAmt></Amt>
        <Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`
	if repE, err := audit.AuditPAIN001(strings.NewReader(bomAndCLF)); err != nil || repE.Valid {
		t.Fatalf("expected structured errors on bomAndCLF, got err=%v valid=%v", err, repE.Valid)
	}

	noBatches := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>0</NbOfTxs></GrpHdr></CstmrCdtTrfInitn></Document>`
	if repNB, err := audit.AuditPAIN001(strings.NewReader(noBatches)); err != nil || repNB.Valid {
		t.Fatalf("expected invalid zero-batch pain.001")
	}

	// Valid pure CLF 4-decimal check + UTF-16 surrogate pair in narrative
	validCLF := `<?xml version="1.0" encoding="UTF-16"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>12.3456</CtrlSum><InitgPty><Nm>A 𝄞</Nm></InitgPty></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><CtrlSum>12.3456</CtrlSum><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><Othr><Id>1</Id></Othr></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="CLF">12.3456</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	u16s := utf16.Encode([]rune(validCLF))
	u16b := []byte{0xFF, 0xFE}
	for _, u := range u16s {
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], u)
		u16b = append(u16b, p[:]...)
	}
	// Read through tiny 3-byte chunked reader to exercise UTF-16 surrogate boundary buffering.
	if repS, err := audit.AuditPAIN001(&tinyChunkReader{b: u16b}); err != nil || !repS.Valid || !repS.Reconciled {
		t.Fatalf("validCLF surrogate chunked failed: err=%v rep=%+v", err, repS)
	}
	if _, err := audit.AuditPAIN001(strings.NewReader("<Document><Broken")); err == nil {
		t.Fatalf("expected syntax error on broken XML")
	}
	if _, err := audit.AuditPAIN001(painErrReader{}); err == nil {
		t.Fatalf("expected reader error")
	}
	// Batch & file CtrlSum overflow + Latin1 >1024B multi-read + date/uint/empty-amt branches
	bigPad := strings.Repeat("X", 1500)
	ovfDoc := `<?xml version="1.0" encoding="ISO-8859-1"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>999999999999999999999999</NbOfTxs><CtrlSum>10.50000</CtrlSum><InitgPty><Nm>` + bigPad + `</Nm></InitgPty></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><ReqdExctnDt><Dt>2026-XX-10</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><Othr><Id>1</Id></Othr></Id></DbtrAcct><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="KWD">9223372036854775.000</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf><CdtTrfTxInf><PmtId><EndToEndId>E2</EndToEndId></PmtId><Amt><InstdAmt Ccy="KWD"></InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf></PmtInf><PmtInf><PmtInfId>P2</PmtInfId><PmtMtd>TRF</PmtMtd><ReqdExctnDt><Dt>short</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><Othr><Id>1</Id></Othr></Id></DbtrAcct><CdtTrfTxInf><PmtId><EndToEndId>E3</EndToEndId></PmtId><Amt><InstdAmt Ccy="KWD">600000000000000.000</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf><CdtTrfTxInf><PmtId><EndToEndId>E4</EndToEndId></PmtId><Amt><InstdAmt Ccy="KWD">600000000000000.000</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	if repOvf, err := audit.AuditPAIN001(&tinyChunkReader{b: []byte(ovfDoc)}); err != nil || repOvf.Valid {
		t.Fatalf("expected overflow invalid report, err=%v", err)
	}
	// UTF-16 BE chunked surrogate + failing mid-stream UTF-16 reader
	u16be := []byte{0xFE, 0xFF}
	for _, u := range u16s {
		var p [2]byte
		binary.BigEndian.PutUint16(p[:], u)
		u16be = append(u16be, p[:]...)
	}
	if repBE, err := audit.AuditPAIN001(&tinyChunkReader{b: u16be}); err != nil || !repBE.Valid {
		t.Fatalf("UTF-16 BE chunked failed: err=%v", err)
	}
	if _, err := audit.AuditPAIN001(&failAfterBytesReader{b: []byte{0xFF, 0xFE, '<', 0}}); err == nil {
		t.Fatalf("expected mid-stream UTF-16 reader error")
	}
	if _, err := audit.AuditPAIN001(&failAfterBytesReader{b: []byte(`<?xml version="1.0" encoding="ISO-8859-1"?><Doc`)}); err == nil {
		t.Fatalf("expected mid-stream Latin1 reader error")
	}
	// Trigger scaleTo10k overflow directly via JPY > 922337203685477 (922337203685478 * 10000 > MaxInt64) + date year > 2199 + trailing dot amount
	scOvf := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>2</NbOfTxs></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><CtrlSum>10.</CtrlSum><ReqdExctnDt><Dt>2250-01-01</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><Othr><Id>1</Id></Othr></Id></DbtrAcct><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="JPY">922337203685478</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf><CdtTrfTxInf><PmtId><EndToEndId>E2</EndToEndId></PmtId><Amt><InstdAmt Ccy="JPY">10.</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><Othr><Id>2</Id></Othr></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	if repSc, err := audit.AuditPAIN001(strings.NewReader(scOvf)); err != nil || repSc.Valid {
		t.Fatalf("expected invalid scaleTo10k overflow report, err=%v", err)
	}

	// pain.001.001.04..08 version differentiation, PmtMtd=CHK without CdtrAcct, EqvtAmt, UTF-8 rune lengths, and bogus version rejection.
	// UTF-8 MsgId/EndToEndId <= 35 runes (> 35 UTF-8 bytes)
	v04Doc := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.04"><CstmrCdtTrfInitn><GrpHdr><MsgId>M04-` + strings.Repeat("ä", 31) + `</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>150.00</CtrlSum></GrpHdr><PmtInf><PmtInfId>P04</PmtInfId><PmtMtd>CHK</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>150.00</CtrlSum><ReqdExctnDt>2026-12-10</ReqdExctnDt><Dbtr><Nm>Debtor</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E04-` + strings.Repeat("ü", 31) + `</EndToEndId></PmtId><Amt><EqvtAmt><Amt Ccy="EUR">150.00</Amt><CcyOfTrf>USD</CcyOfTrf></EqvtAmt></Amt><Cdtr><Nm>Paper Check Payee</Nm></Cdtr></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	if rep04, err := audit.AuditPAIN001(strings.NewReader(v04Doc)); err != nil || !rep04.Valid || !rep04.Reconciled {
		t.Fatalf("expected pain.001.001.04 + CHK + EqvtAmt + 35-rune UTF-8 valid, got err=%v valid=%t errs=%+v", err, rep04.Valid, rep04.Errors)
	}

	v06Doc := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.06"><CstmrCdtTrfInitn><GrpHdr><MsgId>M06</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>25.00</CtrlSum></GrpHdr><PmtInf><PmtInfId>P06</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>25.00</CtrlSum><ReqdExctnDt>2026-12-10</ReqdExctnDt><Dbtr><Nm>Debtor</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E06</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">25.00</InstdAmt></Amt><Cdtr><Nm>Creditor</Nm></Cdtr><CdtrAcct><Id><IBAN>SE4550000000058398257466</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	if rep06, err := audit.AuditPAIN001(strings.NewReader(v06Doc)); err != nil || !rep06.Valid || !rep06.Reconciled {
		t.Fatalf("expected pain.001.001.06 valid (<BICFI> + direct <ReqdExctnDt>), got err=%v valid=%t errs=%+v", err, rep06.Valid, rep06.Errors)
	}

	v08Doc := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.08"><CstmrCdtTrfInitn><GrpHdr><MsgId>M08</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>25.00</CtrlSum></GrpHdr><PmtInf><PmtInfId>P08</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>25.00</CtrlSum><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>Debtor</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E08</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">25.00</InstdAmt></Amt><Cdtr><Nm>Creditor</Nm></Cdtr><CdtrAcct><Id><IBAN>SE4550000000058398257466</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	if rep08, err := audit.AuditPAIN001(strings.NewReader(v08Doc)); err != nil || !rep08.Valid || !rep08.Reconciled {
		t.Fatalf("expected pain.001.001.08 valid (<BICFI> + <ReqdExctnDt><Dt>), got err=%v valid=%t errs=%+v", err, rep08.Valid, rep08.Errors)
	}

	bogusVerDoc := strings.Replace(v08Doc, "pain.001.001.08", "pain.001.001.BOGUS", 1)
	if _, err := audit.AuditPAIN001(strings.NewReader(bogusVerDoc)); err == nil {
		t.Fatalf("expected error on pain.001.001.BOGUS namespace")
	}

	// Non-v4 UETRs (v1, v3, v5) must fail PAIN001_INVALID_UETR per ISO 20022 UUIDv4Identifier.
	for _, nonV4 := range []string{
		"550e8400-e29b-11d4-a716-446655440000",
		"550e8400-e29b-31d4-a716-446655440000",
		"52d0bce4-a39a-5b62-9550-add68cf91a14",
	} {
		doc := `<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M09</MsgId><CreDtTm>2026-12-09T00:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>25.00</CtrlSum></GrpHdr><PmtInf><PmtInfId>P09</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>25.00</CtrlSum><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>Debtor</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E09</EndToEndId><UETR>` + nonV4 + `</UETR></PmtId><Amt><InstdAmt Ccy="EUR">25.00</InstdAmt></Amt><Cdtr><Nm>Creditor</Nm></Cdtr><CdtrAcct><Id><IBAN>SE4550000000058398257466</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
		repNV4, err := audit.AuditPAIN001(strings.NewReader(doc))
		if err != nil {
			t.Fatalf("AuditPAIN001 non-v4 %s returned error: %v", nonV4, err)
		}
		if repNV4.Valid {
			t.Fatalf("expected non-v4 UETR %s to fail validation", nonV4)
		}
		found := false
		for _, iss := range repNV4.Errors {
			if iss.Code == "PAIN001_INVALID_UETR" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected PAIN001_INVALID_UETR for %s, got %+v", nonV4, repNV4.Errors)
		}
	}
}

type failAfterBytesReader struct {
	b    []byte
	sent bool
}

func (r *failAfterBytesReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		n := copy(p, r.b)
		return n, nil
	}
	return 0, errors.New("mid-stream boom")
}

type painErrReader struct{}

func (painErrReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

type tinyChunkReader struct {
	b   []byte
	off int
}

func (r *tinyChunkReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := 3
	if len(p) < n {
		n = len(p)
	}
	if r.off+n > len(r.b) {
		n = len(r.b) - r.off
	}
	copy(p, r.b[r.off:r.off+n])
	r.off += n
	return n, nil
}

func FuzzAuditPAIN001(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0" encoding="UTF-8"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm>A</Nm></InitgPty></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`))
	f.Add([]byte(`<!DOCTYPE foo><Document/>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = audit.AuditPAIN001(bytes.NewReader(data))
	})
}

type twoByteChunkReader struct {
	b   []byte
	off int
}

func (r *twoByteChunkReader) Read(p []byte) (int, error) {
	if r.off >= len(r.b) {
		return 0, io.EOF
	}
	n := 2
	if len(p) < n {
		n = len(p)
	}
	if r.off+n > len(r.b) {
		n = len(r.b) - r.off
	}
	copy(p, r.b[r.off:r.off+n])
	r.off += n
	return n, nil
}

func TestAuditPAIN001UTF16SurrogateSplitAndOddEOF(t *testing.T) {
	// High + low surrogate pair (U+1F600) delivered in 2-byte chunks must never trigger (0, nil) / io.ErrNoProgress.
	doc := `<?xml version="1.0" encoding="UTF-16"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm>Acme 😀 Corp</Nm></InitgPty></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>A</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt><Cdtr><Nm>B</Nm></Cdtr><CdtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	u16 := []uint16{}
	for _, rn := range doc {
		r1, r2 := utf16.EncodeRune(rn)
		if r1 == utf8.RuneError && r2 == utf8.RuneError {
			u16 = append(u16, uint16(rn))
		} else {
			u16 = append(u16, uint16(r1), uint16(r2))
		}
	}
	le := []byte{0xFF, 0xFE}
	for _, u := range u16 {
		var p [2]byte
		binary.LittleEndian.PutUint16(p[:], u)
		le = append(le, p[:]...)
	}
	rep, err := audit.AuditPAIN001(&twoByteChunkReader{b: le})
	if err != nil || !rep.Valid || !rep.Reconciled {
		t.Fatalf("UTF-16 2-byte surrogate split failed: err=%v rep=%+v", err, rep)
	}

	// Odd trailing byte (truncated UTF-16 stream) at EOF must return an error instead of silently dropping data.
	odd := le[:len(le)-1]
	if _, err := audit.AuditPAIN001(bytes.NewReader(odd)); err == nil {
		t.Fatalf("expected error on truncated odd-length UTF-16 stream at EOF")
	}
}
