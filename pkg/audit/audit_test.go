package audit_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/lexer"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("io error") }

func TestTortureFixturesAudit(t *testing.T) {
	tests := []struct {
		file       string
		mt940      bool
		wantValid  bool
		wantRecon  bool
		wantErrMin int
		wantWrnMin int
	}{
		{"01_bai2_jpm_valid.bai", false, true, true, 0, 0},
		{"02_bai2_bofa_wf_multi_account.bai", false, true, true, 0, 0},
		{"03_bai2_missing_slash_crlf.bai", false, true, true, 0, 2},
		{"04_bai2_corrupt_49_total.bai", false, false, false, 1, 0},
		{"05_bai2_corrupt_98_group_total.bai", false, false, false, 1, 0},
		{"06_bai2_corrupt_99_record_count.bai", false, false, false, 1, 0},
		{"07_bai2_unclosed_account.bai", false, false, false, 1, 0},
		{"08_bai2_unknown_code_negative.bai", false, true, true, 0, 1},
		{"09_mt940_sepa_valid.sta", true, true, true, 0, 0},
		{"10_mt940_reversal_valid.sta", true, true, true, 0, 0},
		{"11_mt940_corrupt_closing.sta", true, false, false, 1, 0},
		{"12_mt940_missing_60f.sta", true, false, false, 1, 0},
		{"13_bai2_citi_jpy_zero_decimal.bai", false, true, true, 0, 0},
		{"14_bai2_pnc_funds_v_s_d_complex.bai", false, true, true, 0, 0},
		{"15_bai2_hsbc_multi_group_negative_balances.bai", false, true, true, 0, 0},
		{"16_bai2_utf8_bom_tight80_col_wrap.bai", false, true, true, 0, 0},
		{"17_bai2_corrupt_98_account_count.bai", false, false, false, 1, 0},
		{"18_bai2_corrupt_16_invalid_amount.bai", false, false, false, 1, 0},
		{"19_mt940_deutsche_bank_multipage_60m_62m.sta", true, true, true, 0, 0},
		{"20_mt940_jpy_kwd_multicurrency_batch.sta", true, true, true, 0, 0},
		{"21_mt940_barclays_debit_overdraft_valid.sta", true, true, true, 0, 0},
		{"22_mt940_utf8_bom_crlf_bare.sta", true, true, true, 0, 0},
		{"23_mt940_corrupt_currency_mismatch.sta", true, false, false, 1, 0},
		{"24_mt940_corrupt_one_cent_off.sta", true, false, false, 1, 0},
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			f, err := os.Open(filepath.Join("..", "..", "testdata", tc.file))
			if err != nil {
				t.Fatalf("open fixture: %v", err)
			}
			defer f.Close()

			var rep *audit.Report
			if tc.mt940 {
				rep, err = audit.AuditMT940(f)
			} else {
				rep, err = audit.AuditBAI2(f)
			}
			if err != nil {
				t.Fatalf("audit error: %v", err)
			}
			if rep.Valid != tc.wantValid || rep.Reconciled != tc.wantRecon {
				t.Fatalf("got valid=%t reconciled=%t (errors=%+v), want valid=%t reconciled=%t",
					rep.Valid, rep.Reconciled, rep.Errors, tc.wantValid, tc.wantRecon)
			}
			if len(rep.Errors) < tc.wantErrMin {
				t.Fatalf("got %d errors, want >= %d", len(rep.Errors), tc.wantErrMin)
			}
			if len(rep.Warnings) < tc.wantWrnMin {
				t.Fatalf("got %d warnings, want >= %d", len(rep.Warnings), tc.wantWrnMin)
			}
		})
	}
}

func hasErrCode(rep *audit.Report, code string) bool {
	for _, e := range rep.Errors {
		if e.Code == code {
			return true
		}
	}
	return false
}

func hasWarnCode(rep *audit.Report, code string) bool {
	for _, w := range rep.Warnings {
		if w.Code == code {
			return true
		}
	}
	return false
}

func TestBAI2EdgeAndErrorPaths(t *testing.T) {
	if _, err := audit.AuditBAI2(errReader{}); err == nil {
		t.Fatalf("expected AuditBAI2 reader error")
	}

	// Out-of-order, duplicate 01/99, orphans, malformed trailers, 03 summary warnings/errors.
	malformed := strings.Join([]string{
		"02,R,O,1,261208,2359,USD,2/",          // 02 before 01
		"03,A0,USD,010,100,0,Z/",               // 03 outside group? No, group opened above
		"01,S,R,261208,0800,1,,,2/",            // 01 inside open group/account
		"01,S,R,261208,0800,1,,,2/",            // duplicate 01
		"02,R,O,1,261208,2359,USD,2/",          // unclosed group before second 02
		"03,A1,USD,001,100,notanint,V,261208/", // unknown code 001 + non-int count + truncated V funds
		"03,A2,USD,010,notamt/",                // unclosed account + invalid 03 summary amount
		"16,002,100,Z,B,C,UNKNOWN CODE/",       // unknown detail code 002
		"16,165/",                              // malformed 16
		"16,165,badamt,Z,B,C,BAD AMT/",         // invalid 16 amount
		"49,badtot,badcnt/",                    // invalid 49 total and count
		"49,100,1/",                            // orphan 49
		"98,badtot,badacct,badrec/",            // invalid 98 fields
		"98,100,1,1/",                          // orphan 98
		"99,badtot,badgrp,badrec/",             // invalid 99 fields
		"99,0,0,1/",                            // duplicate 99
	}, "\n")

	rep, err := audit.AuditBAI2(strings.NewReader(malformed))
	if err != nil {
		t.Fatalf("AuditBAI2 malformed: %v", err)
	}
	if rep.Valid || rep.Reconciled {
		t.Fatalf("expected invalid/unreconciled report")
	}
	for _, code := range []string{
		"BAI2_MISSING_01",
		"BAI2_OUT_OF_ORDER_01",
		"BAI2_DUPLICATE_01",
		"BAI2_UNCLOSED_GROUP",
		"BAI2_UNCLOSED_ACCOUNT",
		"BAI2_03_SUMMARY_ERROR",
		"BAI2_MALFORMED_16",
		"BAI2_INVALID_AMOUNT",
		"BAI2_INVALID_49_TOTAL",
		"BAI2_INVALID_49_COUNT",
		"BAI2_ORPHAN_49",
		"BAI2_INVALID_98_TOTAL",
		"BAI2_INVALID_98_ACCOUNTS",
		"BAI2_INVALID_98_RECORDS",
		"BAI2_ORPHAN_98",
		"BAI2_INVALID_99_TOTAL",
		"BAI2_INVALID_99_GROUPS",
		"BAI2_INVALID_99_RECORDS",
		"BAI2_DUPLICATE_99",
	} {
		if !hasErrCode(rep, code) {
			t.Errorf("expected error code %s in %+v", code, rep.Errors)
		}
	}
	for _, wcode := range []string{"BAI2_03_SUMMARY_WARN", "BAI2_UNKNOWN_TYPE_CODE"} {
		if !hasWarnCode(rep, wcode) {
			t.Errorf("expected warning code %s in %+v", wcode, rep.Warnings)
		}
	}

	// Count mismatch, 98 account mismatch, missing 01/99, short 49/98/99, detail outside account, truncated 03 triplet.
	shortTrailers := strings.Join([]string{
		"16,165,100,Z,B,C,OUTSIDE/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,A1,USD,010/", // truncated 03 triplet
		"49,100/",        // malformed 49
		"03,A2,USD,010,100,,Z/",
		"49,100,99/", // 49 count mismatch
		"98,100/",    // malformed 98 (closes group)
		"02,R,O,1,261208,2359,USD,2/",
		"03,A3,USD/",   // short 03
		"98,100,99,1/", // 98 encountered while 03 unclosed + count mismatch
		"99,100/",      // malformed 99
	}, "\n")
	rep2, err := audit.AuditBAI2(strings.NewReader(shortTrailers))
	if err != nil {
		t.Fatalf("AuditBAI2 shortTrailers: %v", err)
	}
	for _, code := range []string{
		"BAI2_DETAIL_OUTSIDE_ACCOUNT",
		"BAI2_MALFORMED_49",
		"BAI2_49_COUNT_MISMATCH",
		"BAI2_MALFORMED_98",
		"BAI2_98_ACCOUNT_COUNT_MISMATCH",
		"BAI2_98_RECORD_COUNT_MISMATCH",
		"BAI2_MALFORMED_99",
	} {
		if !hasErrCode(rep2, code) {
			t.Errorf("expected error code %s in %+v", code, rep2.Errors)
		}
	}

	// File missing 99 and leaving group/account open, plus 99 group count mismatch.
	unclosed := "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,A,USD,010,100,,Z/\n"
	rep3, _ := audit.AuditBAI2(strings.NewReader(unclosed))
	for _, code := range []string{"BAI2_UNCLOSED_ACCOUNT", "BAI2_UNCLOSED_GROUP", "BAI2_MISSING_99"} {
		if !hasErrCode(rep3, code) {
			t.Errorf("expected %s in %+v", code, rep3.Errors)
		}
	}

	// Overflow test in 16 / 03 / 49 / 98 / 99
	ovf := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,A,USD,010,9223372036854775807,,Z,015,10,,Z/",
		"16,165,9223372036854775807,Z,B,C,OVF/",
		"49,9223372036854775807,3/",
		"03,B,USD,010,100,,Z/",
		"49,100,2/",
		"98,100,2,6/",
		"99,100,9,8/", // wrong group count
	}, "\n")
	rep4, _ := audit.AuditBAI2(strings.NewReader(ovf))
	if !hasErrCode(rep4, "BAI2_INT64_OVERFLOW") || !hasErrCode(rep4, "BAI2_99_GROUP_COUNT_MISMATCH") {
		t.Fatalf("expected overflow and group count mismatch, got %+v", rep4.Errors)
	}
}

func TestMT940EdgeAndErrorPaths(t *testing.T) {
	if _, err := audit.AuditMT940(errReader{}); err == nil {
		t.Fatalf("expected AuditMT940 reader error")
	}

	// Missing :20:, missing :25:, missing :62F:, valid :60M:
	missingTags := ":60M:C261208EUR100,00\n"
	rep1, err := audit.AuditMT940(strings.NewReader(missingTags))
	if err != nil {
		t.Fatalf("AuditMT940 missingTags: %v", err)
	}
	if !hasWarnCode(rep1, "MT940_MISSING_20") || !hasErrCode(rep1, "MT940_MISSING_25") || !hasErrCode(rep1, "MT940_MISSING_62F") {
		t.Fatalf("missing expected diagnostics: warns=%+v errs=%+v", rep1.Warnings, rep1.Errors)
	}

	// Currency mismatch
	ccyMismatch := ":20:R1\n:25:A1\n:60F:C261208EUR100,00\n:62F:C261208USD100,00\n"
	rep2, _ := audit.AuditMT940(strings.NewReader(ccyMismatch))
	if !hasErrCode(rep2, "MT940_CURRENCY_MISMATCH") {
		t.Fatalf("expected MT940_CURRENCY_MISMATCH, got %+v", rep2.Errors)
	}

	// Invalid :60F:, :61:, :62F:
	badValues := strings.Join([]string{
		":20:R2",
		":25:A2",
		":60F:X261208EUR10,00",
		":61:BAD",
		":61:2612081208Z10,00NTRF",
		":61:2612081208CD10,00NTRFREF\nCONT",
		":62F:SHORT",
	}, "\n")
	rep3, _ := audit.AuditMT940(strings.NewReader(badValues))
	if !hasErrCode(rep3, "MT940_INVALID_OPENING_BAL") || !hasErrCode(rep3, "MT940_INVALID_61") || !hasErrCode(rep3, "MT940_INVALID_CLOSING_BAL") {
		t.Fatalf("expected invalid balance/61 errors, got %+v", rep3.Errors)
	}

	// Valid :61: with optional funds code + multi-line continuation
	validFunds := ":20:R3\n:25:A3\n:60F:C261208EUR100,00\n:61:2612081208CE25,50NTRFNONREF//BK1\nSUPP\n:62F:C261208EUR125,50\n"
	rep4, _ := audit.AuditMT940(strings.NewReader(validFunds))
	if !rep4.Valid || !rep4.Reconciled {
		t.Fatalf("expected validFunds reconciled, got %+v", rep4.Errors)
	}

	// Direct parser edge cases
	if _, err := audit.ParseMT940Balance("60F", "C26XX08EUR10,00"); err == nil {
		t.Fatalf("expected invalid date error")
	}
	if _, err := audit.ParseMT940Balance("60F", "C261208EUR-10,00"); err == nil {
		t.Fatalf("expected negative magnitude error")
	}
	if _, err := audit.ParseMT940Tx61(1, "26XX08C10,00NTRF", 2); err == nil {
		t.Fatalf("expected invalid :61: date error")
	}
	if _, err := audit.ParseMT940Tx61(1, "2612081208CX!", 2); err == nil {
		t.Fatalf("expected missing :61: amount error")
	}

	// Empty BAI2 & MT940 -> stream.Errors surfaced in Audit*
	if repEmptyB, _ := audit.AuditBAI2(strings.NewReader("")); repEmptyB.Valid || !hasErrCode(repEmptyB, "BAI2_EMPTY_INPUT") {
		t.Fatalf("expected BAI2_EMPTY_INPUT, got %+v", repEmptyB.Errors)
	}
	if repEmptyM, _ := audit.AuditMT940(strings.NewReader("ORPHAN\n")); repEmptyM.Valid || !hasErrCode(repEmptyM, "MT940_NO_STATEMENTS") || !hasWarnCode(repEmptyM, "MT940_ORPHAN_LINE") {
		t.Fatalf("expected MT940_NO_STATEMENTS + MT940_ORPHAN_LINE, got errs=%+v warns=%+v", repEmptyM.Errors, repEmptyM.Warnings)
	}

	// BAI2: 03 outside group (accountCurrency fallback), custom 9xx summary code in 03, Extract03Summaries <3 fields / blank typecode,
	// signed/negative diff int64 overflows in 16, 49, 98, 99, unclosed 03+02 when 99 arrives, and 99 total mismatch.
	outsideAndCustom := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"03,A,,,915,100,,Z/",
		"49,100,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,B,USD,010,100,,Z/",
		"99,999,1,7/",
	}, "\n")
	repOC, _ := audit.AuditBAI2(strings.NewReader(outsideAndCustom))
	for _, code := range []string{"BAI2_ACCOUNT_OUTSIDE_GROUP", "BAI2_UNCLOSED_ACCOUNT", "BAI2_UNCLOSED_GROUP", "BAI2_99_TOTAL_MISMATCH"} {
		if !hasErrCode(repOC, code) {
			t.Errorf("expected %s in %+v", code, repOC.Errors)
		}
	}
	if !hasWarnCode(repOC, "BAI2_CUSTOM_TYPE_CODE") {
		t.Errorf("expected BAI2_CUSTOM_TYPE_CODE on 03 summary 915, got %+v", repOC.Warnings)
	}

	// Overflow diffs across 16, 49 diff, 98 diff, and 99 diff.
	diffOvf := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,A,USD,010,-9223372036854775800,,Z/",
		"16,475,-100,Z,B,C,OVF/",
		"49,9223372036854775807,3/",
		"03,C,USD,010,-9223372036854775800,,Z/",
		"49,9223372036854775807,2/",
		"98,-9223372036854775800,2,7/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,B,USD,010,100,,Z/",
		"49,100,2/",
		"98,100,1,4/",
		"99,9223372036854775807,2,13/",
	}, "\n")
	repDiff, _ := audit.AuditBAI2(strings.NewReader(diffOvf))
	if !hasErrCode(repDiff, "BAI2_INT64_OVERFLOW") {
		t.Fatalf("expected BAI2_INT64_OVERFLOW, got %+v", repDiff.Errors)
	}

	if _, errs, _ := audit.Extract03Summaries(lexer.BAI2Record{Code: "03", Fields: []string{"03", "A"}}); len(errs) == 0 {
		t.Fatalf("expected error on 03 with <3 fields")
	}
	if items, _, _ := audit.Extract03Summaries(lexer.BAI2Record{Code: "03", Fields: []string{"03", "A", "USD", "", "165", "100", "1"}}); len(items) != 1 || items[0].AmountMinor != 100 {
		t.Fatalf("expected blank slot skipped cleanly, got %+v", items)
	}

	// MT940 overflows (txNet, open+tx, diff) + ParseMT940Balance / ParseMT940Tx61 extra edge cases.
	mtOvf1 := ":20:R1\n:25:A1\n:60F:C261208EUR92233720368547758,00\n:61:261208C100,00NTRF\n:62F:C261208EUR92233720368547758,00\n"
	if repM1, _ := audit.AuditMT940(strings.NewReader(mtOvf1)); !hasErrCode(repM1, "MT940_INT64_OVERFLOW") {
		t.Fatalf("expected expectedClosing MT940_INT64_OVERFLOW, got %+v", repM1.Errors)
	}
	mtOvf2 := ":20:R2\n:25:A2\n:60F:C261208EUR92233720368547758,00\n:61:261208C1,00NTRF\n:61:261208C92233720368547758,00NTRF\n:62F:D261208EUR92233720368547758,00\n"
	if repM2, _ := audit.AuditMT940(strings.NewReader(mtOvf2)); !hasErrCode(repM2, "MT940_INT64_OVERFLOW") {
		t.Fatalf("expected txNet MT940_INT64_OVERFLOW, got %+v", repM2.Errors)
	}
	mtOvf3 := ":20:R3\n:25:A3\n:60F:C261208EUR92233720368547758,00\n:62F:D261208EUR92233720368547758,00\n"
	if repM3, _ := audit.AuditMT940(strings.NewReader(mtOvf3)); !hasErrCode(repM3, "MT940_INT64_OVERFLOW") {
		t.Fatalf("expected closing diff MT940_INT64_OVERFLOW, got %+v", repM3.Errors)
	}
	if _, err := audit.ParseMT940Balance("60F", "C26120812310,00"); err == nil {
		t.Fatalf("expected non-alpha currency error")
	}
	if _, err := audit.ParseMT940Balance("60F", "C261208EURbad"); err == nil {
		t.Fatalf("expected bad balance decimal error")
	}
	if _, err := audit.ParseMT940Tx61(1, "2612081208C10,123NTRF", 2); err == nil {
		t.Fatalf("expected :61: bad decimal error")
	}
	if tx, err := audit.ParseMT940Tx61(1, "261208C10,00NT", 2); err != nil || tx.TxType != "NT" {
		t.Fatalf("expected short txType 'NT', got (%+v, %v)", tx, err)
	}

	// Zero-PII diagnostic safety (NIT-450): malformed raw tokens must never appear in audit errors/warnings.
	piiBAI := "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT_CANARY,USD,ABC_PII,100,,Z/\n16,JOHN_DOE_SSN_123456789,ACCT_9876543210/\n49,100,BAD49CNT/\n98,100,BAD98ACT,BAD98REC/\n99,100,BAD99GRP,BAD99REC/\n"
	repPIIB, err := audit.AuditBAI2(strings.NewReader(piiBAI))
	if err != nil {
		t.Fatalf("AuditBAI2 pii: %v", err)
	}
	for _, iss := range append(repPIIB.Errors, repPIIB.Warnings...) {
		for _, tok := range []string{"JOHN_DOE_SSN_123456789", "ACCT_9876543210", "BAD49CNT", "BAD98ACT", "BAD98REC", "BAD99GRP", "BAD99REC", "ABC_PII"} {
			if strings.Contains(iss.Message, tok) {
				t.Fatalf("BAI2 diagnostic echoed raw token %q in %q", tok, iss.Message)
			}
		}
	}
	piiMT := ":20:R1\n:25:A1\n:60F:Z999999XYZ10,00_SECRET_MT\n:61:999999C10,00NTRFREF\n:62F:C261208EUR10,00\n"
	repPIIM, err := audit.AuditMT940(strings.NewReader(piiMT))
	if err != nil {
		t.Fatalf("AuditMT940 pii: %v", err)
	}
	for _, iss := range repPIIM.Errors {
		for _, tok := range []string{"Z999999", "999999", "XYZ", "_SECRET_MT"} {
			if strings.Contains(iss.Message, tok) {
				t.Fatalf("MT940 diagnostic echoed raw token %q in %q", tok, iss.Message)
			}
		}
	}

	// Wave B regressions (NIT-452 & NIT-453):
	// 1. Post-99 injected groups and illegal 49/98/99 continuations must fail closed.
	post99 := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,A1,USD,010,10000,,Z/",
		"49,10000,2/",
		"98,10000,1,4/",
		"99,10000,1,6/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,INJ,USD,010,0,,Z/",
		"16,165,9999999,Z,BR,CR,INJECTED/",
		"49,9999999,3/",
		"98,9999999,1,5/",
	}, "\n")
	if repP99, _ := audit.AuditBAI2(strings.NewReader(post99)); repP99.Valid || repP99.Reconciled || !hasErrCode(repP99, "BAI2_TRAILING_RECORDS_AFTER_99") {
		t.Fatalf("expected post-99 failure, got %+v", repP99.Errors)
	}
	illTrailer := "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,A1,USD,010,100,,Z/\n49,100,3/\n88,ILLEGAL/\n98,100,1,5/\n99,100,1,7/\n"
	if repTr, _ := audit.AuditBAI2(strings.NewReader(illTrailer)); repTr.Valid || repTr.Reconciled || !hasErrCode(repTr, "BAI2_ILLEGAL_TRAILER_88") {
		t.Fatalf("expected illegal trailer 88 failure, got %+v", repTr.Errors)
	}

	// 2. ZBA 03->88 empty funds_type preservation (NIT-452).
	zba03 := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,1,261208,2359,USD,2/",
		"03,ZBA001,USD,010,100000,,/",
		"88,015,0,,/",
		"16,575,100000,Z,B,C,SWEEP/",
		"49,200000,4/",
		"98,200000,1,6/",
		"99,200000,1,8/",
	}, "\n")
	if repZ, _ := audit.AuditBAI2(strings.NewReader(zba03)); !repZ.Valid || !repZ.Reconciled || len(repZ.Warnings) != 0 {
		t.Fatalf("expected ZBA 03->88 to reconcile cleanly with 0 warnings, got errs=%+v warns=%+v", repZ.Errors, repZ.Warnings)
	}

	// 3. Invalid 01 version, 02 group_status/modifier/currency, 03 detail level in 03 & summary/status in 16, negative 16, bad 16 funds, bad 03 prefix.
	badMeta := strings.Join([]string{
		"01,S,R,261208,0800,1,80,1,1/",
		"02,R,O,9,261208,2359,BAD1,9/",
		"03,A1,010,165,100,,X/",
		"16,100,-50,X,B,C,WRONG LEVEL AND NEG AND BAD FUNDS/",
		"16,XY,100,Z,B,C,BAD CODE/",
		"49,50,4/",
		"98,50,1,6/",
		"99,50,1,8/",
	}, "\n")
	repBM, _ := audit.AuditBAI2(strings.NewReader(badMeta))
	for _, code := range []string{
		"BAI2_INVALID_VERSION", "BAI2_INVALID_GROUP_STATUS", "BAI2_INVALID_CURRENCY",
		"BAI2_INVALID_AS_OF_MODIFIER", "BAI2_WRONG_CODE_LEVEL", "BAI2_NEGATIVE_16_AMOUNT",
		"BAI2_INVALID_FUNDS_TYPE", "BAI2_INVALID_TYPE_CODE", "BAI2_03_SUMMARY_ERROR",
	} {
		if !hasErrCode(repBM, code) {
			t.Errorf("expected %s in %+v", code, repBM.Errors)
		}
	}

	// 4. Test group_status=4 warning & wrapped 16->88 D funds.
	gs4 := strings.Join([]string{
		"01,S,R,261208,0800,1,,,2/",
		"02,R,O,4,261208,2359,JPY,2/",
		"03,A1,JPY,010,1000,,Z/",
		"16,165,500,D,2,1,250/",
		"88,2,250,BR_WRAP,CR_WRAP,TXT/",
		"49,1500,4/",
		"98,1500,1,6/",
		"99,1500,1,8/",
	}, "\n")
	if repGS, _ := audit.AuditBAI2(strings.NewReader(gs4)); !repGS.Valid || !repGS.Reconciled || !hasWarnCode(repGS, "BAI2_GROUP_STATUS_NON_UPDATE") {
		t.Fatalf("expected valid reconciled test group with warning, got errs=%+v warns=%+v", repGS.Errors, repGS.Warnings)
	}
}
