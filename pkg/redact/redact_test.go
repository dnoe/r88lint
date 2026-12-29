package redact_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/redact"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read fail") }

func TestRedactPreservesChecksumsAndScrubsPII(t *testing.T) {
	validBAI2 := []string{
		"01_bai2_jpm_valid.bai",
		"02_bai2_bofa_wf_multi_account.bai",
		"03_bai2_missing_slash_crlf.bai",
		"08_bai2_unknown_code_negative.bai",
		"13_bai2_citi_jpy_zero_decimal.bai",
		"14_bai2_pnc_funds_v_s_d_complex.bai",
		"15_bai2_hsbc_multi_group_negative_balances.bai",
		"16_bai2_utf8_bom_tight80_col_wrap.bai",
	}
	for _, name := range validBAI2 {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var out bytes.Buffer
			fmtType, err := redact.RedactAuto(bytes.NewReader(raw), &out, redact.Options{Seed: "test-seed"})
			if err != nil {
				t.Fatalf("redact: %v", err)
			}
			if fmtType != redact.FormatBAI2 {
				t.Fatalf("expected bai2, got %s", fmtType)
			}
			rep, err := audit.AuditBAI2(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatalf("audit redacted: %v", err)
			}
			if !rep.Valid || !rep.Reconciled {
				t.Fatalf("redacted BAI2 failed audit: errors=%+v checks=%+v", rep.Errors, rep.Checks)
			}
			for _, ln := range strings.Split(strings.ReplaceAll(out.String(), "\r\n", "\n"), "\n") {
				if len(ln) > 80 {
					t.Fatalf("line exceeded column 80 (%d): %s", len(ln), ln)
				}
			}
		})
	}

	// Verify explicit PII strings are removed from JPM fixture and seed changes tokens.
	jpmRaw, _ := os.ReadFile(filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai"))
	var jpmOut, jpmDefault bytes.Buffer
	if err := redact.RedactBAI2(bytes.NewReader(jpmRaw), &jpmOut, redact.Options{Seed: "s1"}); err != nil {
		t.Fatalf("redact jpm: %v", err)
	}
	if err := redact.RedactBAI2(bytes.NewReader(jpmRaw), &jpmDefault, redact.Options{}); err != nil {
		t.Fatalf("redact jpm default seed: %v", err)
	}
	if jpmOut.String() == jpmDefault.String() {
		t.Fatalf("expected distinct seeds to produce different redaction tokens")
	}
	for _, secret := range []string{"000012345678", "ACME HOLDINGS", "NORTHSTAR CAPITAL", "PACIFIC LOGISTICS", "JPMREF001"} {
		if strings.Contains(jpmOut.String(), secret) {
			t.Fatalf("redacted output still contains PII %q", secret)
		}
	}

	// Verify MT940 redaction preserves :60F:/:61:/:62F: reconciliation and strips IBAN/names.
	for _, name := range []string{
		"09_mt940_sepa_valid.sta",
		"10_mt940_reversal_valid.sta",
		"19_mt940_deutsche_bank_multipage_60m_62m.sta",
		"20_mt940_jpy_kwd_multicurrency_batch.sta",
		"21_mt940_barclays_debit_overdraft_valid.sta",
		"22_mt940_utf8_bom_crlf_bare.sta",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			var out bytes.Buffer
			fmtType, err := redact.RedactAuto(bytes.NewReader(raw), &out, redact.Options{Seed: "mt-seed"})
			if err != nil {
				t.Fatalf("redact: %v", err)
			}
			if fmtType != redact.FormatMT940 {
				t.Fatalf("expected mt940, got %s", fmtType)
			}
			rep, err := audit.AuditMT940(bytes.NewReader(out.Bytes()))
			if err != nil {
				t.Fatalf("audit redacted mt940: %v", err)
			}
			if !rep.Valid || !rep.Reconciled {
				t.Fatalf("redacted MT940 failed audit: errors=%+v checks=%+v", rep.Errors, rep.Checks)
			}
			if strings.Contains(out.String(), "DE89370400440532013000") || strings.Contains(out.String(), "HELIOS") {
				t.Fatalf("redacted MT940 retained PII:\n%s", out.String())
			}
		})
	}
}

func TestSniffAndRedactEdgeCases(t *testing.T) {
	if redact.SniffFormat([]byte("\xEF\xBB\xBF{4:\n:20:A")) != redact.FormatMT940 {
		t.Fatalf("expected MT940 for {4: with BOM")
	}
	if redact.SniffFormat([]byte("HEADER\n:60F:C261208EUR10,00")) != redact.FormatMT940 {
		t.Fatalf("expected MT940 for \\n:60F:")
	}
	if redact.SniffFormat([]byte("random bytes")) != redact.FormatUnknown {
		t.Fatalf("expected FormatUnknown for unrecognized bytes")
	}
	if redact.SniffFormat([]byte("{2:I940CORPDEFFXXXXN}\n:20:S1\n:60M:C261208EUR10,00\n")) != redact.FormatMT940 {
		t.Fatalf("expected FormatMT940 for {2: header")
	}
	if redact.SniffFormat([]byte("   \n01,SND,RCV,261208,0800,1,,,2/\n")) != redact.FormatBAI2 {
		t.Fatalf("expected FormatBAI2 for 01,")
	}
	if redact.SniffFormat([]byte("<?xml version=\"1.0\"?><Document><BkToCstmrStmt/></Document>")) != redact.FormatUnknown {
		t.Fatalf("expected FormatUnknown for XML")
	}
	for _, nonStmt := range []string{
		"",
		"random garbage WITH SECRET_IBAN_DE89",
		"<?xml version=\"1.0\"?><Document><IBAN>SECRET_XML</IBAN></Document>",
		"101 021000021 1210002482612080900A094101DEST                   ORIG\n",
	} {
		var failBuf bytes.Buffer
		if fmtGot, err := redact.RedactAuto(strings.NewReader(nonStmt), &failBuf, redact.Options{}); !errors.Is(err, redact.ErrUnsupportedFormat) || fmtGot != redact.FormatUnknown || failBuf.Len() != 0 {
			t.Fatalf("expected fail-closed ErrUnsupportedFormat with 0 bytes written, got fmt=%q err=%v out=%q", fmtGot, err, failBuf.String())
		}
	}

	if _, err := redact.RedactAuto(errReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected RedactAuto reader error")
	}
	if err := redact.RedactBAI2(errReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected RedactBAI2 reader error")
	}
	if err := redact.RedactMT940(errReader{}, &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected RedactMT940 reader error")
	}

	// BAI2 >80 char line truncation, empty 88 continuation, and V-funds preservation.
	longBAI2 := strings.Join([]string{
		"01,SENDER,RCV,261208,0800,1,,,2/",
		"02,RCV,ORG,1,261208,2359,USD,2/",
		"03,1234567890,USD,010,1000,,Z,015,1500,,Z/",
		"16,165,500,V,261208,0900,BANKREF_LONG,CUSTREF_LONG,VERY_LONG_TEXT_0123456789_0123456789_0123456789_0123456789/",
		"88,   /",
		"49,3000,4/",
		"98,3000,1,6/",
		"99,3000,1,8/",
	}, "\n") + "\n"
	var outBAI bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(longBAI2), &outBAI, redact.Options{}); err != nil {
		t.Fatalf("RedactBAI2 long: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(outBAI.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("line > 80 chars (%d): %s", len(ln), ln)
		}
	}

	// MT940 :21:, :61: RC/RD + funds code + multi-line + no-ref tail + short :61:.
	mtEdge := strings.Join([]string{
		":20:T1",
		":21:RELREF99",
		":25:IBAN123",
		":60F:C261208EUR100,00",
		":61:2612081208RC20,00NTRFBANKREF\nEXTRA",
		":61:2612081208RDE10,00NMSC",
		":61:SHORT",
		":86:NARRATIVE SECRET",
		":62F:C261208EUR90,00",
	}, "\n") + "\n"
	var outMT bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtEdge), &outMT, redact.Options{}); err != nil {
		t.Fatalf("RedactMT940 edge: %v", err)
	}
	s := outMT.String()
	for _, secret := range []string{"RELREF99", "IBAN123", "BANKREF", "NARRATIVE SECRET"} {
		if strings.Contains(s, secret) {
			t.Fatalf("MT940 edge leaked %q:\n%s", secret, s)
		}
	}
	if !strings.Contains(s, ":21:REL_") || !strings.Contains(s, "2612081208RDE10,00NMSC") {
		t.Fatalf("unexpected redacted MT940 output:\n%s", s)
	}
	if strings.Contains(s, "SHORT") {
		t.Fatalf("short malformed :61: was not redacted:\n%s", s)
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("write fail") }

func TestRedactReviewRegressionsAndFuzzCoverage(t *testing.T) {
	// Critical regression: col-80 fit MUST NEVER truncate 03 summary monetary amounts,
	// nor chop off trailing fields on 01/02/16!
	tight80 := strings.Join([]string{
		"01,S1,R1,261208,0800,10000000000000000000000000000000000000000000000000000,,,2/", // 79 chars; short S1/R1
		"02,R1,O1,1,261208,2359,USD,2,0000000000000000000000000000000000000000000000000/", // 80 chars; short R1/O1
		"03,1234,USD,010,10000,,Z,015,25000,,Z,100,15000,1,Z,400,0,0,Z,045,25000,,Z/",     // 77 chars; short acct 1234
		"16,165,15000,D,6,1,1,2,2,3,3,4,4,5,5,6,6,BANKREF01234,CUSTREF01234,X/",           // 69 chars -> TXT partially trimmed to fit col-80
		"16,165,0,D,7,1,10000,2,20000,3,30000,4,40000,5,50000,6,60000,7,70000,B,C,X/",     // 75 chars -> TXT emptied, BRF+CRF fitted
		"49,90000,4/",
		"98,90000,1,6/",
		"99,90000,1,8/",
	}, "\n") + "\n"

	var red bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(tight80), &red, redact.Options{Seed: "s"}); err != nil {
		t.Fatalf("RedactBAI2 tight80: %v", err)
	}
	for i, ln := range strings.Split(strings.TrimSpace(red.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("line %d exceeded 80 chars (%d): %s", i+1, len(ln), ln)
		}
	}
	rep, err := audit.AuditBAI2(bytes.NewReader(red.Bytes()))
	if err != nil || !rep.Valid || !rep.Reconciled {
		t.Fatalf("tight80 checksum corrupted after redaction! valid=%v recon=%v errs=%+v\n%s",
			rep.Valid, rep.Reconciled, rep.Errors, red.String())
	}

	// Single-char field fitToken (maxLen == 1) on 03 and 01, plus already >80 03 preserves sums.
	fit1 := strings.Join([]string{
		"01,S,R,261208,0800,1000000000000000000000000000000000000000000000000000000,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,7,USD,010,10000,,Z,015,25000,,Z,100,15000,1,Z,400,0,0,Z,045,25000,,Z/",
		"16,165,15000,Z,B1,C1,SHORT/",
		"49,90000,3/",
		"98,90000,1,5/",
		"99,90000,1,7/",
	}, "\n") + "\n"
	var fit1Out bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(fit1), &fit1Out, redact.Options{}); err != nil {
		t.Fatalf("RedactBAI2 fit1: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(fit1Out.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("fit1 line > 80 chars: %s", ln)
		}
	}
	if repFit1, err := audit.AuditBAI2(bytes.NewReader(fit1Out.Bytes())); err != nil || !repFit1.Valid || !repFit1.Reconciled {
		t.Fatalf("fit1 failed audit: %+v", repFit1.Errors)
	}

	// 16 without text field but short BRF/CRF forcing BRF+CRF fit under col-80.
	fitNoTxt := "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n03,ACT,USD,010,0,,Z/\n" +
		"16,165,0,D,3,1,10,2,20,3,30,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,B,C/\n49,0,3/\n98,0,1,5/\n99,0,1,7/\n"
	var fitNoTxtOut bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(fitNoTxt), &fitNoTxtOut, redact.Options{}); err != nil {
		t.Fatalf("RedactBAI2 fitNoTxt: %v", err)
	}
	for _, ln := range strings.Split(strings.TrimSpace(fitNoTxtOut.String()), "\n") {
		if len(ln) > 80 {
			t.Fatalf("fitNoTxt line > 80: %s", ln)
		}
	}

	// SniffFormat: UTF-8 BOM & >512 bytes fallback.
	if got := redact.SniffFormat([]byte("\xEF\xBB\xBF:20:REF\n:60F:C261208EUR10,00\n")); got != redact.FormatMT940 {
		t.Fatalf("SniffFormat BOM MT940 got %q", got)
	}
	if got := redact.SniffFormat(append([]byte("   "), bytes.Repeat([]byte("A"), 600)...)); got != redact.FormatUnknown {
		t.Fatalf("SniffFormat >512 random got %q, want unknown", got)
	}
	if got := redact.SniffFormat([]byte("PREAMBLE\n01,SND,RCV,261208,0800,1,,,2/\n")); got != redact.FormatBAI2 {
		t.Fatalf("SniffFormat newline 01, got %q", got)
	}
	if got := redact.SniffFormat([]byte("PREAMBLE\r:20:S1\r\n:60M:C261208EUR10,00")); got != redact.FormatMT940 {
		t.Fatalf("SniffFormat \\r:20:/\\n:60M: got %q", got)
	}

	// :25P: preserves line-2 BIC when RedactRouting=false and synthesizes a valid ISO 9362 BIC when RedactRouting=true;
	// {1:F21...}, {2:I950...}, and {2:O950...} LT headers are also masked when RedactRouting=true.
	mt25p := "{1:F21BANKDEFFXXXX0000000000}{2:I950CORPDEFFXXXXN}\n{4:\n:20:REF99\n:25P:DE89370400440532013000\nDEUTDEFFXXX\n:60M:C261208EUR100,00\n:62M:C261208EUR100,00\n:64:C261208EUR100,00\n-}\n"
	var mt25pKeep, mt25pMask bytes.Buffer
	if fmtType, err := redact.RedactAuto(strings.NewReader(mt25p), &mt25pKeep, redact.Options{Seed: "s", RedactRouting: false}); err != nil || fmtType != redact.FormatMT940 {
		t.Fatalf("RedactAuto :25P: keep routing failed: fmt=%s err=%v", fmtType, err)
	}
	if strings.Contains(mt25pKeep.String(), "DE89370400440532013000") || !strings.Contains(mt25pKeep.String(), ":25P:IBAN_") || !strings.Contains(mt25pKeep.String(), "\nDEUTDEFFXXX\n") {
		t.Fatalf("expected :25P: line-2 BIC preserved when RedactRouting=false:\n%s", mt25pKeep.String())
	}
	if fmtType, err := redact.RedactAuto(strings.NewReader(mt25p), &mt25pMask, redact.Options{Seed: "s", RedactRouting: true}); err != nil || fmtType != redact.FormatMT940 {
		t.Fatalf("RedactAuto :25P: mask routing failed: fmt=%s err=%v", fmtType, err)
	}
	for _, bicCanary := range []string{"DE89370400440532013000", "DEUTDEFF", "BANKDEFF", "CORPDEFF", "BIC_"} {
		if strings.Contains(mt25pMask.String(), bicCanary) {
			t.Fatalf("RedactRouting=true leaked or corrupted BIC (%q):\n%s", bicCanary, mt25pMask.String())
		}
	}
	mt950Out := "{1:F21HSBCGB2LXXXX1234123456}{2:O9501200261208BARCGB22XXXX12341234562612081201N}{4:\n:20:R950\n:25P:GB29NWBK60161331926819\nNWBKGB2L\n:60F:C261208GBP10,00\n:62F:C261208GBP10,00\n-}\n"
	var mt950Buf bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mt950Out), &mt950Buf, redact.Options{Seed: "s", RedactRouting: true}); err != nil {
		t.Fatalf("RedactMT940 O950 failed: %v", err)
	}
	for _, c := range []string{"HSBCGB2L", "BARCGB22", "NWBKGB2L", "GB29NWBK60161331926819"} {
		if strings.Contains(mt950Buf.String(), c) {
			t.Fatalf("RedactMT940 O950 leaked %q:\n%s", c, mt950Buf.String())
		}
	}

	mtUnk := ":20:R1\n:25:DE89PRIVATE\n:60F:C261208EUR10,00\n:90D:SECRET_UNK_TAG\n:62F:C261208EUR10,00\n"
	var unkFail bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtUnk), &unkFail, redact.Options{}); !errors.Is(err, redact.ErrUnknownRecord) || unkFail.Len() != 0 {
		t.Fatalf("expected ErrUnknownRecord in default fail mode, got err=%v out=%q", err, unkFail.String())
	}
	var unkMask bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtUnk), &unkMask, redact.Options{UnknownMode: "mask"}); err != nil || strings.Contains(unkMask.String(), "SECRET_UNK_TAG") || !strings.Contains(unkMask.String(), ":90D:TAG_") {
		t.Fatalf("unexpected mask mode output: err=%v out=%q", err, unkMask.String())
	}
	if err := redact.RedactMT940(strings.NewReader(mtUnk), &unkMask, redact.Options{UnknownMode: "bogus"}); err == nil {
		t.Fatalf("expected invalid UnknownMode error")
	}
	if _, err := redact.RedactAuto(strings.NewReader(mtUnk), &unkMask, redact.Options{UnknownMode: "bogus"}); err == nil {
		t.Fatalf("expected invalid UnknownMode error in RedactAuto")
	}
	if err := redact.RedactMT940(strings.NewReader("no tags at all\n"), &unkMask, redact.Options{}); !errors.Is(err, redact.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat on empty MT940 statements, got %v", err)
	}

	baiUnk := "01,S,R,261208,0800,1,,,2/\n77,SECRET_CUSTOM,VAL2/\n99,0,1,3/\n"
	var baiFail, baiMask bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(baiUnk), &baiFail, redact.Options{}); !errors.Is(err, redact.ErrUnknownRecord) || baiFail.Len() != 0 {
		t.Fatalf("expected ErrUnknownRecord on BAI2 unknown record, got err=%v out=%q", err, baiFail.String())
	}
	if err := redact.RedactBAI2(strings.NewReader(baiUnk), &baiMask, redact.Options{UnknownMode: "mask"}); err != nil || strings.Contains(baiMask.String(), "SECRET_CUSTOM") || !strings.Contains(baiMask.String(), "UNK,UNK_") {
		t.Fatalf("unexpected BAI2 mask output: err=%v out=%q", err, baiMask.String())
	}
	if err := redact.RedactBAI2(strings.NewReader(baiUnk), &baiMask, redact.Options{UnknownMode: "bogus"}); err == nil {
		t.Fatalf("expected invalid UnknownMode error in RedactBAI2")
	}
	if err := redact.RedactBAI2(strings.NewReader("\n\n"), &baiMask, redact.Options{}); !errors.Is(err, redact.ErrUnsupportedFormat) {
		t.Fatalf("expected ErrUnsupportedFormat on empty BAI2 records, got %v", err)
	}

	// Preserve 02->88 currency metadata and truncated 16 Funds-Type-D 88 availability continuations.
	baiWrap := strings.Join([]string{
		"01,JPMC_SECRET,CORP_SECRET,261208,0800,1,,,2/",
		"02,CORP_SECRET,JPMC_SECRET/",
		"88,1,261207,2359,JPY,2/",
		"02,RCV2/",
		"88,ORG2_SECRET,1,261207,2359,USD,BAD_META/",
		"03,ACCT_SECRET,JPY,010,1000,,Z/",
		"16,165,500,D,2,1,250/",
		"88,2,250,BR_WRAP,CR_WRAP,TXT_WRAP/",
		"49,1500,3/",
		"98,1500,1,6/",
		"98,0,0,2/",
		"99,1500,2,10/",
	}, "\n") + "\n"
	var wrapOut bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(baiWrap), &wrapOut, redact.Options{Seed: "w"}); err != nil {
		t.Fatalf("RedactBAI2 wrap: %v", err)
	}
	ws := wrapOut.String()
	for _, leak := range []string{"JPMC_SECRET", "CORP_SECRET", "ORG2_SECRET", "BAD_META", "ACCT_SECRET", "BR_WRAP", "TXT_WRAP"} {
		if strings.Contains(ws, leak) {
			t.Fatalf("wrapped BAI2 leaked %q:\n%s", leak, ws)
		}
	}
	if !strings.Contains(ws, "88,1,261207,2359,JPY,2/") || !strings.Contains(ws, "88,2,250,BRF_") {
		t.Fatalf("expected 02->88 JPY and 16->88 numeric D funds preserved with BRF_ mask:\n%s", ws)
	}

	// MT940: standalone {1: and {4: header lines, multi-statement missing '-' trailer,
	// bad polarity :61: scrubbed, and short txType :61: (no tail ref).
	mtMulti := strings.Join([]string{
		"{1:F01TESTBANK}",
		"{4:",
		":20:STMT1",
		":25:DEUTDEFF/111111",
		":60F:C261208EUR100,00",
		":61:2612081208Z99,00SECRET_LEAK",
		":61:261208C10,00NT",
		":62F:C261208EUR110,00",
		"{1:F01TESTBANK2}{4::20:STMT2",
		":25:DEUTDEFF/222222",
		":60F:C261208EUR0,00",
		":62F:C261208EUR0,00",
		"-}",
	}, "\n") + "\n"
	var mtOut bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtMulti), &mtOut, redact.Options{}); err != nil {
		t.Fatalf("RedactMT940 multi: %v", err)
	}
	if strings.Contains(mtOut.String(), "SECRET_LEAK") || strings.Contains(mtOut.String(), "111111") {
		t.Fatalf("MT940 leaked PII:\n%s", mtOut.String())
	}
	if strings.Contains(mtOut.String(), "261208C10,00NT\n") || !strings.Contains(mtOut.String(), "261208C10,00R_") || !strings.Contains(mtOut.String(), "\n-\n") {
		t.Fatalf("expected synthetic '-' and non-SWIFT 2-char txType masked:\n%s", mtOut.String())
	}

	// Write error propagation
	if err := redact.RedactBAI2(strings.NewReader(fitNoTxt), errWriter{}, redact.Options{}); err == nil {
		t.Fatalf("expected write error from RedactBAI2")
	}
	if err := redact.RedactMT940(strings.NewReader(mtMulti), errWriter{}, redact.Options{}); err == nil {
		t.Fatalf("expected write error from RedactMT940")
	}

	// Multi-88 BAI2 Funds-Type-D (3+ 88s), numeric BankRef/CustRef/DetailText on 16->88,
	// wrapped `03/`->`88,<acct>,USD,.../` (and malformed `03,/`->`88,<acct>,...`),
	// trailing-comma `01,SND,/` and `02,RCV,/`->`88,987654321,.../`.
	multi88BAI := strings.Join([]string{
		"01,021000021,/",
		"88,987654321,261208,0800,1,,,2/",
		"02,021000021,/",
		"88,112233445,1,261208,2359,USD,2/",
		"03/",
		"88,001234567890,USD,010,1000,,Z/",
		"16,165,500,D,3,1,100/",
		"88,2,200/",
		"88,3,200,9988776655,1122334455,5566778899/",
		"49,1500,6/",
		"98,1500,1,9/",
		"99,1500,1,12/",
	}, "\n") + "\n"
	var multi88Out bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(multi88BAI), &multi88Out, redact.Options{Seed: "m88"}); err != nil {
		t.Fatalf("RedactBAI2 multi-88 failed: %v", err)
	}
	ms := multi88Out.String()
	for _, leak := range []string{"021000021", "987654321", "112233445", "001234567890", "9988776655", "1122334455", "5566778899"} {
		if strings.Contains(ms, leak) {
			t.Fatalf("RedactBAI2 multi-88 leaked %q:\n%s", leak, ms)
		}
	}
	if !strings.Contains(ms, "88,2,200/") || !strings.Contains(ms, "88,3,200,BRF_") {
		t.Fatalf("expected multi-88 Funds-Type-D availability slots preserved and numeric refs redacted:\n%s", ms)
	}
	repMulti, err := audit.AuditBAI2(bytes.NewReader(multi88Out.Bytes()))
	if err != nil || !repMulti.Valid || !repMulti.Reconciled {
		t.Fatalf("multi-88 redacted BAI2 failed audit: err=%v valid=%t recon=%t errs=%+v\n%s",
			err, repMulti.Valid, repMulti.Reconciled, repMulti.Errors, ms)
	}
	// Also verify trailing-comma `03,/` -> `88,<acct>,...` never leaks `<acct>`.
	comma03BAI := strings.Replace(multi88BAI, "03/\n", "03,/\n", 1)
	var comma03Out bytes.Buffer
	if err := redact.RedactBAI2(strings.NewReader(comma03BAI), &comma03Out, redact.Options{Seed: "m88c"}); err != nil {
		t.Fatalf("RedactBAI2 03,/ failed: %v", err)
	}
	if strings.Contains(comma03Out.String(), "001234567890") {
		t.Fatalf("RedactBAI2 03,/->88 leaked account number:\n%s", comma03Out.String())
	}

	// RedactMT940 preserves `-}{5:{CHK:...}}` trailers, scrubs `{3:{108:...}{121:...}}`,
	// and masks Block 1/2 BICs when RedactRouting is true.
	mtBlk3 := strings.Join([]string{
		"{1:F01COBADEFFXXXX0001000001}{2:I940DEUTDEFFXXXXN}{3:{103:CAD}{108:SECRET-MUR-99}{121:11111111-2222-4333-8444-555555555555}}{4:",
		":20:REF-BLK3",
		":25:DE89370400440532013000",
		":60F:C261208EUR100,00",
		":62F:C261208EUR100,00",
		"-}{5:{CHK:ABCDEF123456}}",
	}, "\n") + "\n"
	var blk3Keep, blk3Mask bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mtBlk3), &blk3Keep, redact.Options{Seed: "b3", RedactRouting: false}); err != nil {
		t.Fatalf("RedactMT940 blk3 keep: %v", err)
	}
	if err := redact.RedactMT940(strings.NewReader(mtBlk3), &blk3Mask, redact.Options{Seed: "b3", RedactRouting: true}); err != nil {
		t.Fatalf("RedactMT940 blk3 mask: %v", err)
	}
	for _, out := range []string{blk3Keep.String(), blk3Mask.String()} {
		if strings.Contains(out, "SECRET-MUR-99") || strings.Contains(out, "11111111-2222-4333-8444-555555555555") {
			t.Fatalf("MT940 block 3 leaked 108/121:\n%s", out)
		}
		if !strings.Contains(out, "{103:CAD}") || !strings.Contains(out, "-}{5:{CHK:ABCDEF123456}}") {
			t.Fatalf("MT940 lost {103:CAD} or -}{5:{CHK:...}} trailer:\n%s", out)
		}
		uuidRe := regexp.MustCompile(`\{121:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\}`)
		if !uuidRe.MatchString(out) {
			t.Fatalf("expected RFC 4122 UUIDv4 for redacted {121:...}:\n%s", out)
		}
	}
	if !strings.Contains(blk3Keep.String(), "COBADEFFXXXX") || strings.Contains(blk3Mask.String(), "COBADEFF") || strings.Contains(blk3Mask.String(), "DEUTDEFF") {
		t.Fatalf("MT940 Block 1/2 RedactRouting mismatch:\nkeep=%s\nmask=%s", blk3Keep.String(), blk3Mask.String())
	}
}

func TestRedactBytesParityAndValidation(t *testing.T) {
	bai := []byte("01,SNDSECRET,RCVSECRET,261208,0800,1,,,2/\n02,RCVSECRET,ORGSECRET,1,261208,2359,USD,2/\n03,ACTSECRET,USD,010,100,,Z/\n16,165,500,Z,BRSEC,CRSEC,DETAIL SECRET/\n49,600,3/\n98,600,1,5/\n99,600,1,7/\n")
	var baiR, baiB bytes.Buffer
	if err := redact.RedactBAI2(bytes.NewReader(bai), &baiR, redact.Options{Seed: "s"}); err != nil {
		t.Fatalf("RedactBAI2: %v", err)
	}
	if err := redact.RedactBAI2Bytes(bai, &baiB, redact.Options{Seed: "s"}); err != nil {
		t.Fatalf("RedactBAI2Bytes: %v", err)
	}
	if baiR.String() != baiB.String() {
		t.Fatalf("RedactBAI2Bytes mismatch:\nreader=%s\nbytes=%s", baiR.String(), baiB.String())
	}
	if err := redact.RedactBAI2Bytes(bai, &bytes.Buffer{}, redact.Options{UnknownMode: "bogus"}); err == nil {
		t.Fatalf("expected invalid UnknownMode error from RedactBAI2Bytes")
	}

	mt := []byte(":20:REFSEC\n:25:DE89SECRET\n:60F:C261208EUR100,00\n:61:2612081208C10,00NTRFREFSEC\n:86:NARR SECRET\n:62F:C261208EUR110,00\n")
	var mtR, mtB bytes.Buffer
	if err := redact.RedactMT940(bytes.NewReader(mt), &mtR, redact.Options{Seed: "s"}); err != nil {
		t.Fatalf("RedactMT940: %v", err)
	}
	if err := redact.RedactMT940Bytes(mt, &mtB, redact.Options{Seed: "s"}); err != nil {
		t.Fatalf("RedactMT940Bytes: %v", err)
	}
	if mtR.String() != mtB.String() {
		t.Fatalf("RedactMT940Bytes mismatch:\nreader=%s\nbytes=%s", mtR.String(), mtB.String())
	}
	if err := redact.RedactMT940Bytes(mt, &bytes.Buffer{}, redact.Options{UnknownMode: "bogus"}); err == nil {
		t.Fatalf("expected invalid UnknownMode error from RedactMT940Bytes")
	}
}

func TestRedactStrictNoCleartextLeaks(t *testing.T) {
	// 1. BAI2 Record 16 with omitted funds_type before '/', bank-specific funds code, or malformed V/S/D
	// must NEVER leak Record 16 or 88 continuations in cleartext.
	bai16Cases := []struct {
		name     string
		input    string
		canaries []string
		failErr  bool
	}{
		{
			name: "16_omitted_funds_then_88_narrative",
			input: "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n03,999888,USD,010,1000,,Z/\n" +
				"16,165,250000/\n88,ORIG CO NAME=JANE_DOE_CORP SSN=123-45-6789/\n49,251000,3/\n98,251000,1,5/\n99,251000,1,7/\n",
			canaries: []string{"JANE_DOE_CORP", "123-45-6789"},
			failErr:  false,
		},
		{
			name: "16_bank_specific_funds_code_F",
			input: "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n03,999888,USD,010,1000,,Z/\n" +
				"16,165,250000,F,JPMREF99,CUSTREF99,WIRE TO JANE_DOE/\n88,CONT_SECRET_ALICE/\n49,251000,3/\n98,251000,1,5/\n99,251000,1,7/\n",
			canaries: []string{"JPMREF99", "CUSTREF99", "JANE_DOE", "CONT_SECRET_ALICE"},
			failErr:  true,
		},
		{
			name: "16_malformed_V_funds",
			input: "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n03,999888,USD,010,1000,,Z/\n" +
				"16,195,50000,V,,,JPMREF77,CUSTREF77,WIRE TO JANE_DOE/\n88,BENEFICIARY_SECRET/\n49,51000,3/\n98,51000,1,5/\n99,51000,1,7/\n",
			canaries: []string{"JPMREF77", "CUSTREF77", "JANE_DOE", "BENEFICIARY_SECRET"},
			failErr:  true,
		},
		{
			name: "01_alphanumeric_file_id_and_empty_88_before_receiver",
			input: "01,SND,/\n88/\n88,021000021,261208,0800,ACME_FILE_SECRET,,,2/\n" +
				"01,S2,R2,261208,0800,LINE0_FILE_SECRET,,,2/\n" +
				"02,RCV,/\n88/\n88,998877665,1,261208,2359,USD,2/\n" +
				"03, /\n88,1122334455,USD,010,1000,,Z/\n" +
				"49,1000,2/\n98,1000,1,4/\n99,1000,1,6/\n",
			canaries: []string{"021000021", "ACME_FILE_SECRET", "LINE0_FILE_SECRET", "998877665", "1122334455"},
			failErr:  false,
		},
		{
			name: "03_non_integer_item_count_and_non_deferred_88_leak",
			input: "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n" +
				"03,123456,USD,010,1000,JANE_DOE_CNT,Z/\n88,FREEFORM_SECRET_03/\n" +
				"49,1000,3/\n98,1000,1,5/\n99,1000,1,7/\n",
			canaries: []string{"JANE_DOE_CNT", "FREEFORM_SECRET_03"},
			failErr:  true,
		},
		{
			name: "49_98_99_trailing_extra_fields",
			input: "01,SND,RCV,261208,0800,1,,,2/\n02,RCV,ORG,1,261208,2359,USD,2/\n03,123456,USD,010,1000,,Z/\n" +
				"49,1000,2,TRAILER_PII_49/\n98,1000,1,4,TRAILER_PII_98/\n99,1000,1,6,TRAILER_PII_99/\n",
			canaries: []string{"TRAILER_PII_49", "TRAILER_PII_98", "TRAILER_PII_99"},
			failErr:  true,
		},
	}

	for _, tc := range bai16Cases {
		t.Run("bai2_"+tc.name, func(t *testing.T) {
			var failOut bytes.Buffer
			err := redact.RedactBAI2(strings.NewReader(tc.input), &failOut, redact.Options{Seed: "s", UnknownMode: "fail"})
			if tc.failErr {
				if !errors.Is(err, redact.ErrUnknownRecord) || failOut.Len() != 0 {
					t.Fatalf("fail mode: expected ErrUnknownRecord with 0 bytes written, got err=%v out=%q", err, failOut.String())
				}
			} else {
				if err != nil {
					t.Fatalf("fail mode unexpected err: %v", err)
				}
				for _, c := range tc.canaries {
					if strings.Contains(failOut.String(), c) {
						t.Fatalf("fail mode leaked canary %q:\n%s", c, failOut.String())
					}
				}
			}

			var maskOut bytes.Buffer
			if err := redact.RedactBAI2(strings.NewReader(tc.input), &maskOut, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
				t.Fatalf("mask mode unexpected err: %v", err)
			}
			for _, c := range tc.canaries {
				if strings.Contains(maskOut.String(), c) {
					t.Fatalf("mask mode leaked canary %q:\n%s", c, maskOut.String())
				}
			}
		})
	}

	// 2. MT940 unrecognized tags (:72:, :50K:, invalid :28:) and extra lines under single-line tags
	// must fail closed in UnknownMode="fail" and mask cleanly in UnknownMode="mask".
	mtFailCases := []struct {
		name     string
		input    string
		canaries []string
	}{
		{
			name:     "unknown_tag_72_and_50K",
			input:    ":20:R1\n:25:DE89370400440532013000\n:28C:001/001\n:72:/INS/SECRET_BANK_INFO\n:50K:/123456789\nJANE_DOE_ORDERING\n:60F:C261208EUR100,00\n:62F:C261208EUR100,00\n",
			canaries: []string{"SECRET_BANK_INFO", "123456789", "JANE_DOE_ORDERING"},
		},
		{
			name:     "extra_line_under_60F_and_28C",
			input:    ":20:R1\n:25:DE89370400440532013000\n:28C:001/001\nSMUGGLED_28C_LINE\n:60F:C261208EUR100,00\nSMUGGLED_60F_LINE\n:62F:C261208EUR100,00\n",
			canaries: []string{"SMUGGLED_28C_LINE", "SMUGGLED_60F_LINE"},
		},
		{
			name:     "legacy_28_with_pii",
			input:    ":20:R1\n:25:DE89370400440532013000\n:28:SECRET_28_TAG\n:60F:C261208EUR100,00\n:62F:C261208EUR100,00\n",
			canaries: []string{"SECRET_28_TAG"},
		},
	}

	for _, tc := range mtFailCases {
		t.Run("mt940_"+tc.name, func(t *testing.T) {
			var failOut bytes.Buffer
			err := redact.RedactMT940(strings.NewReader(tc.input), &failOut, redact.Options{Seed: "s", UnknownMode: "fail"})
			if !errors.Is(err, redact.ErrUnknownRecord) || failOut.Len() != 0 {
				t.Fatalf("fail mode: expected ErrUnknownRecord with 0 bytes written, got err=%v out=%q", err, failOut.String())
			}
			var maskOut bytes.Buffer
			if err := redact.RedactMT940(strings.NewReader(tc.input), &maskOut, redact.Options{Seed: "s", UnknownMode: "mask"}); err != nil {
				t.Fatalf("mask mode unexpected err: %v", err)
			}
			for _, c := range tc.canaries {
				if strings.Contains(maskOut.String(), c) {
					t.Fatalf("mask mode leaked canary %q:\n%s", c, maskOut.String())
				}
			}
		})
	}

	// 3. Valid MT942 tags (:13D:, :34F:, :90D:, :90C:), :61: non-SWIFT txType scrubbing,
	// {2:I942}/{2:O942}, Block 3 {433:}/{434:}, and Block 5 {5:{PDE:...}{MRF:...}} scrubbing.
	mt942 := strings.Join([]string{
		"{1:F01BANKDEFFXXXX0001000001}{2:I942CORPDEFFXXXXN}{3:{108:MURSECRET}{433:SANCTION_433}{434:PAYMENT_434}}{4:",
		":20:INT942REF",
		":25:DE89370400440532013000",
		":28C:00001/001",
		":34F:EUR0,00",
		":13D:2612081200+0000",
		":61:2612081208C100,00JANE_DOE_REF",
		":86:SECRET NARRATIVE",
		":90D:0EUR0,00",
		":90C:1EUR100,00",
		"-}{5:{PDE:1200261208BANKDEFFXXXX0001000001}{MRF:2612081200261208BANKDEFFXXXX0001000001}}",
	}, "\n") + "\n"
	var out942 bytes.Buffer
	if err := redact.RedactMT940(strings.NewReader(mt942), &out942, redact.Options{Seed: "s", RedactRouting: true}); err != nil {
		t.Fatalf("RedactMT940 valid MT942 failed: %v", err)
	}
	s942 := out942.String()
	for _, c := range []string{"BANKDEFF", "CORPDEFF", "MURSECRET", "SANCTION_433", "PAYMENT_434", "JANE_DOE", "SECRET NARRATIVE", "DE89370400440532013000"} {
		if strings.Contains(s942, c) {
			t.Fatalf("MT942 redaction leaked %q:\n%s", c, s942)
		}
	}
	for _, want := range []string{":34F:EUR0,00", ":13D:2612081200+0000", ":90D:0EUR0,00", ":90C:1EUR100,00", "{433:A433_", "{434:A434_", "{PDE:B5_", "{MRF:B5_"} {
		if !strings.Contains(s942, want) {
			t.Fatalf("MT942 redaction missing %q:\n%s", want, s942)
		}
	}
}

func FuzzAuditAndRedactBAI2(f *testing.F) {
	f.Add([]byte("01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,,Z/\n16,165,100,Z,BR,CR,TXT/\n49,200,2/\n98,200,1,4/\n99,200,1,6/\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := audit.AuditBAI2(bytes.NewReader(data))
		var out bytes.Buffer
		_ = redact.RedactBAI2(bytes.NewReader(data), &out, redact.Options{Seed: "fuzz"})
		if err == nil && rep != nil && rep.Valid && rep.Reconciled {
			rep2, err2 := audit.AuditBAI2(bytes.NewReader(out.Bytes()))
			if err2 != nil || !rep2.Valid || !rep2.Reconciled {
				t.Fatalf("redaction broke valid reconciled BAI2: valid=%v recon=%v errs=%+v", rep2.Valid, rep2.Reconciled, rep2.Errors)
			}
		}
	})
}

func FuzzAuditAndRedactMT940(f *testing.F) {
	f.Add([]byte(":20:R1\n:25:A1\n:60F:C261208EUR100,00\n:61:2612081208D10,00NTRFREF\n:86:DESC\n:62F:C261208EUR90,00\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		rep, err := audit.AuditMT940(bytes.NewReader(data))
		var out bytes.Buffer
		_ = redact.RedactMT940(bytes.NewReader(data), &out, redact.Options{Seed: "fuzz"})
		if err == nil && rep != nil && rep.Valid && rep.Reconciled {
			rep2, err2 := audit.AuditMT940(bytes.NewReader(out.Bytes()))
			if err2 != nil || !rep2.Valid || !rep2.Reconciled {
				t.Fatalf("redaction broke valid reconciled MT940: valid=%v recon=%v errs=%+v", rep2.Valid, rep2.Reconciled, rep2.Errors)
			}
		}
	})
}

func TestRedactMT940Block3And5FailClosedAndMask(t *testing.T) {
	cases := []struct {
		name   string
		input  string
		secret string
	}{
		{
			name:   "unclosed_block3",
			input:  "{1:F01COBADEFFXXXX0001000001}{2:I940DEUTDEFFXXXXN}{3:{108:LEAKED_UNCLOSED_B3\n{4:\n:20:REF1\n:25:DE89PRIV\n:60F:C261208EUR10,00\n:62F:C261208EUR10,00\n-}\n",
			secret: "LEAKED_UNCLOSED_B3",
		},
		{
			name:   "unknown_block3_subtag",
			input:  "{1:F01COBADEFFXXXX0001000001}{2:I940DEUTDEFFXXXXN}{3:{103:CAD}{999:SECRET_TAG_999}}{4:\n:20:REF1\n:25:DE89PRIV\n:60F:C261208EUR10,00\n:62F:C261208EUR10,00\n-}\n",
			secret: "SECRET_TAG_999",
		},
		{
			name:   "unclosed_block5_trailer",
			input:  "{1:F01COBADEFFXXXX0001000001}{2:I940DEUTDEFFXXXXN}{4:\n:20:REF1\n:25:DE89PRIV\n:60F:C261208EUR10,00\n:62F:C261208EUR10,00\n-}{5:{DLM:LEAKED_UNCLOSED_B5\n",
			secret: "LEAKED_UNCLOSED_B5",
		},
		{
			name:   "unknown_block5_subtag",
			input:  "{1:F01COBADEFFXXXX0001000001}{2:I940DEUTDEFFXXXXN}{4:\n:20:REF1\n:25:DE89PRIV\n:60F:C261208EUR10,00\n:62F:C261208EUR10,00\n-}{5:{CHK:ABCDEF123456}{999:SECRET_B5_999}}\n",
			secret: "SECRET_B5_999",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var failOut bytes.Buffer
			err := redact.RedactMT940(strings.NewReader(tc.input), &failOut, redact.Options{
				Seed:        "test-seed",
				UnknownMode: "fail",
			})
			if !errors.Is(err, redact.ErrUnknownRecord) {
				t.Fatalf("expected ErrUnknownRecord under UnknownMode=fail, got err=%v out=%q", err, failOut.String())
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error message leaked secret %q: %v", tc.secret, err)
			}

			var maskOut bytes.Buffer
			err = redact.RedactMT940(strings.NewReader(tc.input), &maskOut, redact.Options{
				Seed:        "test-seed",
				UnknownMode: "mask",
			})
			if err != nil {
				t.Fatalf("expected nil error under UnknownMode=mask, got %v", err)
			}
			if strings.Contains(maskOut.String(), tc.secret) {
				t.Fatalf("masked output leaked secret %q:\n%s", tc.secret, maskOut.String())
			}
		})
	}
}

func TestRedactMT940ECEDPolarityAndThreeLine25P(t *testing.T) {
	for _, tc := range []struct {
		name string
		le   string
	}{
		{name: "LF", le: "\n"},
		{name: "CRLF", le: "\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := strings.Join([]string{
				":20:STMT1",
				":25P:DE89370400440532013000",
				"DEUTDEFFXXX",
				"SECRET_THIRD_LINE_PII",
				":60F:C261208EUR100,00",
				":61:2612081208EC10,00NTRFEC_SECRET_REF",
				":61:2612081208ED5,00NMSCED_SECRET_REF",
				":62F:C261208EUR105,00",
				"-",
			}, tc.le) + tc.le

			for _, rr := range []bool{false, true} {
				var out bytes.Buffer
				if err := redact.RedactMT940(strings.NewReader(in), &out, redact.Options{
					Seed:          "efy-seed",
					RedactRouting: rr,
				}); err != nil {
					t.Fatalf("RedactMT940(rr=%v): %v", rr, err)
				}
				got := out.String()
				for _, leak := range []string{"SECRET_THIRD_LINE_PII", "EC_SECRET_REF", "ED_SECRET_REF", "DE89370400440532013000"} {
					if strings.Contains(got, leak) {
						t.Fatalf("rr=%v leaked %q:\n%s", rr, leak, got)
					}
				}
				if strings.Contains(got, "RAW61") {
					t.Fatalf("EC/ED :61: lines collapsed to RAW61 (rr=%v):\n%s", rr, got)
				}
				if !strings.Contains(got, ":61:2612081208EC10,00NTRFR_") || !strings.Contains(got, ":61:2612081208ED5,00NMSCR_") {
					t.Fatalf("EC/ED :61: prefix not preserved (rr=%v):\n%s", rr, got)
				}
				if rr && strings.Contains(got, "DEUTDEFFXXX") {
					t.Fatalf("expected BIC synthesized when RedactRouting=true:\n%s", got)
				}
				if !rr && !strings.Contains(got, "DEUTDEFFXXX") {
					t.Fatalf("expected valid BIC preserved when RedactRouting=false:\n%s", got)
				}
			}
		})
	}
}
