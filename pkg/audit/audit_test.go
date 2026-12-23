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
	for _, wcode := range []string{"BAI2_UNKNOWN_TYPE_CODE"} {
		if !hasWarnCode(rep, wcode) {
			t.Errorf("expected warning code %s in %+v", wcode, rep.Warnings)
		}
	}
	if !hasErrCode(rep, "BAI2_03_SUMMARY_ERROR") {
		t.Errorf("expected BAI2_03_SUMMARY_ERROR for non-integer item count in %+v", rep.Errors)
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
		"03,A,,915,100,,Z/",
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
	if _, errs, _ := audit.Extract03Summaries(lexer.BAI2Record{Code: "03", Fields: []string{"03", "A", "USD", "", "165", "100", "1"}}); len(errs) == 0 {
		t.Fatalf("expected error on empty 03 summary type code")
	}

	// MT940 15d length enforcement (>15 chars rejected) + :61: txNet int64 overflow + ParseMT940Balance / ParseMT940Tx61 extra edge cases.
	mtOvf1 := ":20:R1\n:25:A1\n:60F:C261208EUR92233720368547758,00\n:61:261208C100,00NTRF\n:62F:C261208EUR92233720368547758,00\n"
	if repM1, _ := audit.AuditMT940(strings.NewReader(mtOvf1)); !hasErrCode(repM1, "MT940_INVALID_OPENING_BAL") {
		t.Fatalf("expected MT940_INVALID_OPENING_BAL for >15d balance, got %+v", repM1.Errors)
	}
	mtOvf2 := ":20:R2\n:25:A2\n:60F:C261208EUR1,00\n" + strings.Repeat(":61:261208C999999999999,99NTRF\n", 92235) + ":62F:D261208EUR1,00\n"
	if repM2, _ := audit.AuditMT940(strings.NewReader(mtOvf2)); !hasErrCode(repM2, "MT940_INT64_OVERFLOW") {
		t.Fatalf("expected txNet MT940_INT64_OVERFLOW, got %+v", repM2.Errors)
	}
	mtOvf3 := ":20:R3\n:25:A3\n:60F:C261208EUR92233720368547758,00\n:62F:D261208EUR92233720368547758,00\n"
	if repM3, _ := audit.AuditMT940(strings.NewReader(mtOvf3)); !hasErrCode(repM3, "MT940_INVALID_OPENING_BAL") {
		t.Fatalf("expected MT940_INVALID_OPENING_BAL for >15d balance, got %+v", repM3.Errors)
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
	if _, err := audit.ParseMT940Tx61(1, "261208C10,00NT", 2); err == nil {
		t.Fatalf("expected short 2-char txType 'NT' error under strict 1!a3!c validation")
	}
	if tx, err := audit.ParseMT940Tx61(1, "261208C10,00S103", 2); err != nil || tx.TxType != "S103" {
		t.Fatalf("expected valid 4-char txType 'S103', got (%+v, %v)", tx, err)
	}

	// Zero-PII diagnostic safety: malformed raw tokens must never appear in audit errors/warnings.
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

	// Post-99 and summary/funds regressions:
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

	// 2. ZBA 03->88 empty funds_type preservation.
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

func TestWaveCMT940AuditRegressions(t *testing.T) {
	// 1. Multi-page MT940 continuity: dropped page 2, :62M: != :60M:, unclosed :62M:, :60F: after :62M:, standalone :60M:.
	droppedPage := strings.Join([]string{
		":20:P1", ":25:DE89", ":28C:00042/001", ":60F:C261208EUR100,00", ":62M:C261208EUR100,00",
		":20:P3", ":25:DE89", ":28C:00042/003", ":60M:C261208EUR100,00", ":62F:C261208EUR100,00",
	}, "\n")
	if rep, _ := audit.AuditMT940(strings.NewReader(droppedPage)); rep.Valid || rep.Reconciled || !hasErrCode(rep, "MT940_MULTIPAGE_CONTINUITY_ERROR") {
		t.Fatalf("dropped page should fail with MT940_MULTIPAGE_CONTINUITY_ERROR, got %+v", rep.Errors)
	}

	breakAmt := strings.Join([]string{
		":20:P1", ":25:DE89", ":28C:00042/001", ":60F:C261208EUR100,00", ":62M:C261208EUR100,00",
		":20:P2", ":25:DE89", ":28C:00042/002", ":60M:C261208EUR200,00", ":62F:C261208EUR200,00",
	}, "\n")
	if rep, _ := audit.AuditMT940(strings.NewReader(breakAmt)); rep.Valid || !hasErrCode(rep, "MT940_MULTIPAGE_CONTINUITY_ERROR") {
		t.Fatalf(":62M: != :60M: should fail continuity, got %+v", rep.Errors)
	}

	unclosedEOF := ":20:P1\n:25:DE89\n:28C:42/1\n:60F:C261208EUR100,00\n:62M:C261208EUR100,00\n"
	if rep, _ := audit.AuditMT940(strings.NewReader(unclosedEOF)); rep.Valid || !hasErrCode(rep, "MT940_UNCLOSED_MULTIPAGE_CHAIN") {
		t.Fatalf("unclosed :62M: at EOF should fail, got %+v", rep.Errors)
	}

	resetBeforeClose := strings.Join([]string{
		":20:P1", ":25:DE89", ":28C:42/1", ":60F:C261208EUR100,00", ":62M:C261208EUR100,00",
		":20:P2", ":25:DE89", ":28C:43/1", ":60F:C261208EUR100,00", ":62F:C261208EUR100,00",
	}, "\n")
	if rep, _ := audit.AuditMT940(strings.NewReader(resetBeforeClose)); rep.Valid || !hasErrCode(rep, "MT940_UNCLOSED_MULTIPAGE_CHAIN") {
		t.Fatalf(":60F: opening before :62M: closed should fail, got %+v", rep.Errors)
	}

	// 2. Pre-resolved currency & tag ordering & duplicates & :25P: & :64:/:65: & Block 2 MT942 & invalid :28C:.
	outOfOrderJPY := ":20:J1\n:25P:DE89/BIC\nDEUTDEFF\n:28C:1/1\n:61:261208C50,NTRFREF\n:60F:C261208JPY1000,\n:62F:C261208JPY1050,\n:64:C261208JPY1050,\n:65:C261209JPY1050,\n"
	if rep, _ := audit.AuditMT940(strings.NewReader(outOfOrderJPY)); rep.Valid || !hasErrCode(rep, "MT940_TAG_OUT_OF_ORDER") {
		t.Fatalf("expected MT940_TAG_OUT_OF_ORDER, got %+v", rep.Errors)
	}

	valid25P6465 := ":20:J1\n:25P:DE89\nDEUTDEFF\n:28C:42\n:60F:C261208JPY1000,\n:61:261208C50,NTRFREF\n:62F:C261208JPY1050,\n:64:C261208JPY1050,\n:65:C261209JPY1050,\n"
	if rep, _ := audit.AuditMT940(strings.NewReader(valid25P6465)); !rep.Valid || !rep.Reconciled {
		t.Fatalf("valid :25P: + :64:/:65: failed: %+v", rep.Errors)
	}

	bad64AndDups := strings.Join([]string{
		"{1:F01TEST}{2:I942TEST}{4:",
		":20:B1", ":25:DE89", ":28C:BAD/SEQ/EXTRA",
		":60F:C261208EUR100,00", ":60M:C261208EUR100,00",
		":62F:C261208EUR100,00", ":62M:C261208EUR100,00",
		":64:C261208USD100,00",
		":65:BADBAL",
		"-}",
	}, "\n")
	repB, _ := audit.AuditMT940(strings.NewReader(bad64AndDups))
	for _, code := range []string{
		"MT940_UNSUPPORTED_MESSAGE_TYPE", "MT940_INVALID_28C",
		"MT940_DUPLICATE_OPENING_BALANCE", "MT940_DUPLICATE_CLOSING_BALANCE",
		"MT940_CURRENCY_MISMATCH", "MT940_INVALID_BALANCE",
	} {
		if !hasErrCode(repB, code) {
			t.Errorf("expected %s in %+v", code, repB.Errors)
		}
	}

	// 3. :61: Subfield 9 separation, strict 15d & 1!a3!c & calendar date checks.
	tx2Line, err := audit.ParseMT940Tx61(1, "2612081208C250,50NTRFNONREF//BK1\n/OCMT/USD27,00//CHGS/EUR2,00/", 2)
	if err != nil || tx2Line.RawRef != "NONREF//BK1" || tx2Line.SupplementaryDetails != "/OCMT/USD27,00//CHGS/EUR2,00/" {
		t.Fatalf("unexpected 2-line :61: parse: tx=%+v err=%v", tx2Line, err)
	}
	for _, bad61 := range []string{
		"2602301208C10,00NTRFREF",         // invalid Feb 30 value date
		"2612081332C10,00NTRFREF",         // invalid entry MMDD 1332
		"2612081208C1'000,00NTRFREF",      // apostrophe in 15d
		"2612081208C100.00NTRFREF",        // dot instead of comma in 15d
		"2612081208C9999999999999,99NTRF", // 16 chars > 15d
		"261210C,50NTRFREF",               // missing leading integer digit
		"2503010229C100,00NTRFREF",        // 2025 is not a leap year -> 0229 invalid
		"2612081208C10,00CS103",           // invalid 1!a3!c ('C')
		"2612081208C10,00N_RF",            // non-alnum in txType
	} {
		if _, err := audit.ParseMT940Tx61(1, bad61, 2); err == nil {
			t.Errorf("expected ParseMT940Tx61 error for %q", bad61)
		}
	}
	if tx, err := audit.ParseMT940Tx61(1, "2403010229C100,00NTRFREF", 2); err != nil || tx.EntryDate != "0229" {
		t.Fatalf("expected leap-year 2024 entry date 0229 valid, got (%+v, %v)", tx, err)
	}
	if repLead, _ := audit.AuditMT940(strings.NewReader(":20:R\n:25:A\n:60F:C261210EUR,50\n:62F:C261210EUR0,50\n")); repLead.Valid || !hasErrCode(repLead, "MT940_INVALID_OPENING_BAL") {
		t.Fatalf("expected :60F: ,50 failure with MT940_INVALID_OPENING_BAL, got %+v", repLead.Errors)
	}
	if rep61Lead, _ := audit.AuditMT940(strings.NewReader(":20:R\n:25:A\n:60F:C261210EUR0,00\n:61:261210C,50NTRFREF\n:62F:C261210EUR0,50\n")); rep61Lead.Valid || !hasErrCode(rep61Lead, "MT940_INVALID_61") {
		t.Fatalf("expected :61: ,50 failure with MT940_INVALID_61, got %+v", rep61Lead.Errors)
	}
	if repNonLeap, _ := audit.AuditMT940(strings.NewReader(":20:R\n:25:A\n:60F:C250301EUR0,00\n:61:2503010229C100,00NTRFREF\n:62F:C250301EUR100,00\n")); repNonLeap.Valid || !hasErrCode(repNonLeap, "MT940_INVALID_61") {
		t.Fatalf("expected :61: non-leap 0229 failure with MT940_INVALID_61, got %+v", repNonLeap.Errors)
	}
	if repMis86, _ := audit.AuditMT940(strings.NewReader(":20:R\n:25:A\n:86:BEFORE60\n:60F:C261210EUR0,00\n:62F:C261210EUR0,00\n")); repMis86.Valid || !hasErrCode(repMis86, "MT940_MISPLACED_86") {
		t.Fatalf("expected MT940_MISPLACED_86 before :60F:, got %+v", repMis86.Errors)
	}
	if repDup86, _ := audit.AuditMT940(strings.NewReader(":20:R\n:25:A\n:60F:C261210EUR0,00\n:61:261210C10,00NTRF\n:86:FIRST\n:86:SECOND\n:62F:C261210EUR10,00\n")); repDup86.Valid || !hasErrCode(repDup86, "MT940_DUPLICATE_86") || !hasWarnCode(repDup86, "MT940_MISSING_61_REFERENCE") {
		t.Fatalf("expected MT940_DUPLICATE_86 + MT940_MISSING_61_REFERENCE, got errs=%+v warns=%+v", repDup86.Errors, repDup86.Warnings)
	}
	if _, err := audit.ParseMT940Balance("60F", "C260230EUR10,00"); err == nil {
		t.Fatalf("expected invalid T50 calendar date error on :60F:")
	}
	if _, err := audit.ParseMT940Balance("60F", "C261208EUR10.00"); err == nil {
		t.Fatalf("expected dot rejection in MT940 15d balance")
	}
	if _, err := audit.ParseMT940Balance("60F", "C261208EUR10,,00"); err == nil {
		t.Fatalf("expected double-comma rejection")
	}
	if audit.ParseMT940Block2MessageType("{1:F01}{2:O950BANKN}") != "950" || audit.ParseMT940Block2MessageType("{2:X}") != "" || audit.ParseMT940Block2MessageType("{2:IABC}") != "" {
		t.Fatalf("unexpected ParseMT940Block2MessageType results")
	}
	if sn, pn, hs, ok := audit.ParseMT940Tag28C(""); ok || sn != 0 || pn != 0 || hs {
		t.Fatalf("expected empty :28C: fail")
	}
	if _, _, _, ok := audit.ParseMT940Tag28C("BAD"); ok {
		t.Fatalf("expected non-digit :28C: fail")
	}
	if _, err := audit.ParseMT940Tx61(1, "2612081208C10,00XTRF", 2); err == nil {
		t.Fatalf("expected invalid 1st char 'X' in txType")
	}

	// BAI2 MergeRecordFields + empty 03 prefix + 01/02/88 wrap edge coverage.
	if got := audit.MergeRecordFields(lexer.BAI2Record{}); len(got) != 0 {
		t.Fatalf("expected empty MergeRecordFields on empty")
	}
	baiWrap01 := "01,S,R,261208,\n88,0800,1,,,2/\n02,R,O,\n88,1,261208,2359,USD,2/\n03,A1,USD,010,100\n88,0,,Z/\n16,165,500,Z,B,C,T/\n49,10500,6/\n98,10500,1,8/\n99,10500,1,10/\n"
	if repW, _ := audit.AuditBAI2(strings.NewReader(baiWrap01)); repW.Valid || len(repW.Checks) == 0 {
		t.Fatalf("expected valid Tokenize/MergeRecordFields check")
	}
	for _, baiEdge := range []string{
		"01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,A1/\n88,USD,010,100,,Z/\n49,100,3/\n98,100,1,5/\n99,100,1,7/\nAB,1/\n",
		"01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,A1,USD,010/\n88,100,,Z/\n49,100,3/\n98,100,1,5/\n99,100,1,7/\n",
		"01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,A1,USD,,010,100,0,X/\n88,015,100,,Z/\n49,200,3/\n98,200,1,5/\n99,200,1,7/\n",
	} {
		_, _ = audit.AuditBAI2(strings.NewReader(baiEdge))
	}

	// Strict BAI2 protocol rejections: comma-less 01/02, invalid 01/02 dates, empty Funds-V date, non-3-digit 03 code, negative 03 item count.
	for name, badBAI := range map[string]struct {
		payload string
		code    string
	}{
		"comma_less_01": {
			payload: "01GARBAGE/\n02GARBAGE/\n98,0,0,2/\n99,0,1,4/\n",
			code:    "BAI2_UNKNOWN_RECORD_CODE",
		},
		"invalid_01_02_dates": {
			payload: "01,S,R,260230,2500,1,,,2/\n02,R,O,1,260230,8899,USD,2/\n03,ACT,USD,010,100,,Z/\n49,100,2/\n98,100,1,4/\n99,100,1,6/\n",
			code:    "BAI2_INVALID_DATE",
		},
		"empty_funds_v_date": {
			payload: "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,,Z/\n16,195,1000,V,,,BR/\n49,1100,3/\n98,1100,1,5/\n99,1100,1,7/\n",
			code:    "BAI2_INVALID_FUNDS_TYPE",
		},
		"non_3digit_03_code": {
			payload: "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,ABC,100,,Z/\n49,100,2/\n98,100,1,4/\n99,100,1,6/\n",
			code:    "BAI2_INVALID_TYPE_CODE",
		},
		"negative_03_item_count": {
			payload: "01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,-5,Z/\n49,100,2/\n98,100,1,4/\n99,100,1,6/\n",
			code:    "BAI2_03_SUMMARY_ERROR",
		},
	} {
		repBad, err := audit.AuditBAI2(strings.NewReader(badBAI.payload))
		if err != nil {
			t.Fatalf("%s AuditBAI2 error: %v", name, err)
		}
		if repBad.Valid || !hasErrCode(repBad, badBAI.code) {
			t.Errorf("%s expected Valid=false and %s, got valid=%t errs=%+v", name, badBAI.code, repBad.Valid, repBad.Errors)
		}
	}
}

func TestAuditBytesParityAndLimit(t *testing.T) {
	bai := []byte("01,S,R,261208,0800,1,,,2/\n02,R,O,1,261208,2359,USD,2/\n03,ACT,USD,010,100,,Z/\n16,165,500,Z,B,C,T/\n49,600,3/\n98,600,1,5/\n99,600,1,7/\n")
	repB, err := audit.AuditBAI2Bytes(bai)
	if err != nil || !repB.Valid || !repB.Reconciled || repB.TransactionCount != 1 {
		t.Fatalf("AuditBAI2Bytes failed: err=%v rep=%+v", err, repB)
	}

	mt := []byte(":20:R1\n:25:A1\n:60F:C261208EUR100,00\n:61:2612081208C10,00NTRFREF\n:62F:C261208EUR110,00\n")
	repM, err := audit.AuditMT940Bytes(mt)
	if err != nil || !repM.Valid || !repM.Reconciled || repM.TransactionCount != 1 {
		t.Fatalf("AuditMT940Bytes failed: err=%v rep=%+v", err, repM)
	}

	origMax := lexer.MaxStreamBytes
	lexer.MaxStreamBytes = 16
	defer func() { lexer.MaxStreamBytes = origMax }()
	if _, err := audit.AuditBAI2Bytes(bai); err == nil {
		t.Fatalf("expected MaxStreamBytes error from AuditBAI2Bytes")
	}
	if _, err := audit.AuditMT940Bytes(mt); err == nil {
		t.Fatalf("expected MaxStreamBytes error from AuditMT940Bytes")
	}
}
