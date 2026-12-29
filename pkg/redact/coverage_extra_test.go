package redact_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/redact"
)

func TestRedactPAIN001ExtraCoverage(t *testing.T) {
	// Invalid UnknownMode on RedactPAIN001Bytes.
	if err := redact.RedactPAIN001Bytes([]byte("<Document/>"), &bytes.Buffer{}, redact.Options{UnknownMode: "bogus"}); err == nil {
		t.Fatalf("expected error for invalid UnknownMode in RedactPAIN001Bytes")
	}

	// Test valid & invalid Ccy, xsi:nil, xsi:type (including empty/long/unsafe QName), and rare leaf tags:
	// RgnlClrZone, PrtLctn, Sgntr, FrmsCd, SchmeNm/Prtry, and unknown parent/Tp.
	base := `<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <CstmrCdtTrfInitn>
    <GrpHdr>
      <MsgId>M-EXT-1</MsgId>
      <CreDtTm>2026-12-09T10:00:00Z</CreDtTm>
      <NbOfTxs>1</NbOfTxs>
      <CtrlSum>10.00</CtrlSum>
      <InitgPty>
        <Nm>ACME</Nm>
        <Id><OrgId><SchmeNm><Prtry>ALLOWED-SCHME</Prtry></SchmeNm></OrgId></Id>
      </InitgPty>
    </GrpHdr>
    <PmtInf>
      <PmtInfId>P-EXT-1</PmtInfId>
      <PmtMtd>TRF</PmtMtd>
      <ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt>
      <Dbtr><Nm xsi:nil="true">ACME</Nm><PstlAdr><Ctry>DE</Ctry></PstlAdr></Dbtr>
      <DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct>
      <DbtrAgt><FinInstnId><BICFI>COBADEFFXXX</BICFI></FinInstnId></DbtrAgt>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E1</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="bad" xsi:type="ns:ValidType_1.0">10.00</InstdAmt></Amt>
        <Cdtr><Nm>VENDOR</Nm></Cdtr>
        <CdtrAcct><Id><IBAN>FR1420041010050500013M02606</IBAN></Id></CdtrAcct>
        <RgnlClrZone>ZONE-SECRET-1</RgnlClrZone>
        <PrtLctn>LOC-SECRET-2</PrtLctn>
        <Sgntr>SIG-SECRET-3</Sgntr>
        <FrmsCd>FRM-SECRET-4</FrmsCd>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>`

	// fail mode rejects invalid Ccy attribute.
	if err := redact.RedactPAIN001(strings.NewReader(base), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on invalid Ccy in fail mode, got %v", err)
	}

	// mask mode rewrites invalid Ccy to XXX, keeps valid xsi:nil & xsi:type, masks rare leaves, preserves SchmeNm/Prtry.
	var out bytes.Buffer
	if err := redact.RedactPAIN001(strings.NewReader(base), &out, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("RedactPAIN001 mask mode failed: %v", err)
	}
	red := out.String()
	for _, canary := range []string{"ZONE-SECRET-1", "LOC-SECRET-2", "SIG-SECRET-3", "FRM-SECRET-4", `Ccy="bad"`} {
		if strings.Contains(red, canary) {
			t.Fatalf("leaked canary %q in:\n%s", canary, red)
		}
	}
	for _, want := range []string{`Ccy="XXX"`, `xsi:nil="true"`, `xsi:type="ns:ValidType_1.0"`, `<Prtry>ALLOWED-SCHME</Prtry>`} {
		if !strings.Contains(red, want) {
			t.Fatalf("expected %q in:\n%s", want, red)
		}
	}

	// Invalid xsi:type fails in fail mode (including empty and unsafe characters).
	for _, badType := range []string{"", "bad!type", strings.Repeat("A", 70)} {
		docBad := strings.Replace(base, `Ccy="bad"`, `Ccy="EUR"`, 1)
		docBad = strings.Replace(docBad, `xsi:type="ns:ValidType_1.0"`, `xsi:type="`+badType+`"`, 1)
		if err := redact.RedactPAIN001(strings.NewReader(docBad), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
			t.Fatalf("expected ErrUnknownRecord on invalid xsi:type=%q, got %v", badType, err)
		}
	}

	// Unrecognized Tp parent fails in fail mode.
	badTp := strings.Replace(base, `Ccy="bad"`, `Ccy="EUR"`, 1)
	badTp = strings.Replace(badTp, "<PmtMtd>TRF</PmtMtd>", "<PmtMtd>TRF</PmtMtd><CustomWrap><Tp>SECRET-TP</Tp></CustomWrap>", 1)
	if err := redact.RedactPAIN001(strings.NewReader(badTp), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on unknown Tp parent, got %v", err)
	}

	// Unrecognized text immediately followed by a child StartElement triggers flushCharData error inside StartElement.
	nestedUnk := strings.Replace(base, `Ccy="bad"`, `Ccy="EUR"`, 1)
	nestedUnk = strings.Replace(nestedUnk, "<PmtMtd>TRF</PmtMtd>", "<PmtMtd>TRF</PmtMtd><MixedUnk>SECRET-MIXED<Inner>1</Inner></MixedUnk>", 1)
	if err := redact.RedactPAIN001(strings.NewReader(nestedUnk), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on mixed unknown element, got %v", err)
	}
}

func TestRedactBAI2ExtraCoverage(t *testing.T) {
	// TokenizeBAI2Bytes error propagation (>1 MiB line) in RedactBAI2.
	hugeBAI := "16," + strings.Repeat("A", 1024*1024+16) + "/\n"
	if err := redact.RedactBAI2(strings.NewReader(hugeBAI), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected lexer error from RedactBAI2 on >1 MiB line")
	}

	// Trailer with unexpected fields + empty and non-empty 88 continuation in mask mode.
	badTrailer := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,ACCT,USD,010,100,,Z/",
		"49,100,2,EXTRA_SECRET/",
		"88,/",
		"88,TRAILER_CONT_SECRET/",
		"98,BADAMT,1,4/",
		"99,100,BADCNT,6/",
	}, "\n") + "\n"
	if err := redact.RedactBAI2(strings.NewReader(badTrailer), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
		t.Fatalf("expected ErrUnknownRecord on bad trailer in fail mode, got %v", err)
	}
	var outTrl bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(badTrailer), &outTrl, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("RedactBAI2 bad trailer mask mode: %v", err)
	}
	for _, canary := range []string{"EXTRA_SECRET", "TRAILER_CONT_SECRET", "BADAMT", "BADCNT"} {
		if strings.Contains(outTrl.String(), canary) {
			t.Fatalf("bad trailer leaked %q:\n%s", canary, outTrl.String())
		}
	}

	// Record 03 with whitespace-only deferred field 1 (`03, /`), empty 88 continuation,
	// invalid currency, invalid summary amount, and invalid funds field.
	bad03 := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03, /",
		"88,/",
		"88,999888777,BADCCY,010,BADAMT,1,X/",
		"16,165,100,Z,BRF,CRF,TXT/",
		"88,/",
		"49,100,2/",
		"98,100,1,4/",
		"99,100,1,6/",
	}, "\n") + "\n"
	var out03 bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(bad03), &out03, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("RedactBAI2 bad 03 mask mode: %v", err)
	}
	for _, canary := range []string{"999888777", "BADCCY", "BADAMT"} {
		if strings.Contains(out03.String(), canary) {
			t.Fatalf("bad 03 leaked %q:\n%s", canary, out03.String())
		}
	}

	// Individual fail-closed rejections on record 03: bad currency, bad amount, bad funds.
	for name, rec03 := range map[string]string{
		"bad_ccy":   "03,ACCT,123,010,100,1,Z/",
		"bad_amt":   "03,ACCT,USD,010,NOTNUM,1,Z/",
		"bad_funds": "03,ACCT,USD,010,100,1,Q/",
	} {
		doc := "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n" + rec03 + "\n49,100,2/\n98,100,1,4/\n99,100,1,6/\n"
		if err := redact.RedactBAI2(strings.NewReader(doc), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); !errors.Is(err, redact.ErrUnknownRecord) {
			t.Fatalf("case %s: expected ErrUnknownRecord, got %v", name, err)
		}
	}

	// Unknown BAI2 record with empty and non-empty 88 continuations in mask mode.
	unk := "01,S,R,261208,0800,1,,,2/\n77,SECRET_FIELD/\n88,/\n88,SECRET_CONT/\n99,0,0,2/\n"
	var outUnk bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(unk), &outUnk, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
		t.Fatalf("RedactBAI2 unknown record mask mode: %v", err)
	}
	if strings.Contains(outUnk.String(), "SECRET_FIELD") || strings.Contains(outUnk.String(), "SECRET_CONT") {
		t.Fatalf("unknown record leaked PII:\n%s", outUnk.String())
	}
}

func TestRedactMT940ExtraCoverage(t *testing.T) {
	// TokenizeMT940Bytes error propagation (>1 MiB line) in both RedactMT940 and RedactMT940Bytes.
	hugeMT := ":86:" + strings.Repeat("B", 1024*1024+16) + "\n"
	if err := redact.RedactMT940(strings.NewReader(hugeMT), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected lexer error from RedactMT940 on >1 MiB line")
	}
	if err := redact.RedactMT940Bytes([]byte(hugeMT), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected lexer error from RedactMT940Bytes on >1 MiB line")
	}

	// :25P: with RedactRouting=true, invalid BIC line, and 3rd extra line;
	// Outbound Block 2 {2:O940...} with non-XXX branch code (triggers synthLT12 branch masking).
	mt := strings.Join([]string{
		"{1:F01BANKDEFF0010000000001}{2:O9401200261208BANKUS3300100000000012612081200N}{3:{103:CAD}}{4:",
		":20:REF1",
		":25P:DE89370400440532013000",
		"BAD-BIC-LINE",
		"EXTRA-SECRET-LINE",
		":60F:C261208EUR10,00",
		":61:2612081208C5,00XXXXREF",
		":62F:C261208EUR15,00",
		"-}{5:{CHK:0123456789AB}}",
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mt), &out, redact.Options{Seed: "s", RedactRouting: true}); err != nil {
		t.Fatalf("RedactMT940 extra failed: %v", err)
	}
	red := out.String()
	for _, canary := range []string{"BAD-BIC-LINE", "EXTRA-SECRET-LINE", "BANKDEFF", "BANKUS33"} {
		if strings.Contains(red, canary) {
			t.Fatalf("RedactMT940 leaked %q:\n%s", canary, red)
		}
	}

	// :25P: with RedactRouting=false and invalid BIC line gets tokenized as BIC_.
	var outNoRoute bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mt), &outNoRoute, redact.Options{Seed: "s", RedactRouting: false}); err != nil {
		t.Fatalf("RedactMT940 no-route extra failed: %v", err)
	}
	if !strings.Contains(outNoRoute.String(), "BIC_") || strings.Contains(outNoRoute.String(), "BAD-BIC-LINE") {
		t.Fatalf("expected invalid :25P: BIC line tokenized as BIC_:\n%s", outNoRoute.String())
	}

	// Block 3, Block 5, and trailer malformed/unbalanced/junk cases in both fail and mask mode.
	badBlocks := []string{
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{3:JUNK}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{3:{108:UNBAL}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{3:{NOCOLON}}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{3:{103:bad!val}}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n{5:JUNK}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n{5:{CHK:UNBAL}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}\n{5:{NOCOLON}}\n",
		"{1:F01BANKDEFFAXXX0000000001}{2:I940BANKUS33XXXXN}{4:\n:20:R\n:25:A\n:60F:C261208EUR0,00\n:62F:C261208EUR0,00\n-}{5:{CHK:1234567890AB\n",
	}
	for i, doc := range badBlocks {
		if err := redact.RedactMT940(strings.NewReader(doc), &bytes.Buffer{}, redact.Options{UnknownMode: "fail"}); err == nil {
			t.Fatalf("badBlocks[%d]: expected fail-closed error", i)
		}
		var masked bytes.Buffer
		if err := redact.RedactMT940(strings.NewReader(doc), &masked, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
			t.Fatalf("badBlocks[%d]: expected mask mode success, got %v", i, err)
		}
		if strings.Contains(masked.String(), "JUNK") || strings.Contains(masked.String(), "bad!val") || strings.Contains(masked.String(), "UNBAL") || strings.Contains(masked.String(), "NOCOLON") {
			t.Fatalf("badBlocks[%d]: mask mode leaked raw value:\n%s", i, masked.String())
		}
	}
}
