// Package audit implements exact int64 structural and checksum verification
// for BAI2 and SWIFT MT940 bank statements.
package audit

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/lexer"
)

// IssueSeverity categorizes an audit diagnostic.
type IssueSeverity string

const (
	SeverityError   IssueSeverity = "error"
	SeverityWarning IssueSeverity = "warning"
)

// Issue describes a structural or checksum error/warning without exposing statement PII.
type Issue struct {
	Severity IssueSeverity `json:"severity"`
	Code     string        `json:"code"`
	Line     int           `json:"line,omitempty"`
	Record   string        `json:"record,omitempty"`
	Message  string        `json:"message"`
}

// ControlCheck records an individual checksum or count verification result.
type ControlCheck struct {
	Scope         string `json:"scope"` // "account", "group", "file", "statement"
	Index         int    `json:"index"`
	Line          int    `json:"line"`
	ExpectedMinor int64  `json:"expected_minor"`
	ActualMinor   int64  `json:"actual_minor"`
	DiffMinor     int64  `json:"diff_minor"`
	Expected      string `json:"expected"`
	Actual        string `json:"actual"`
	Diff          string `json:"diff"`
	Currency      string `json:"currency,omitempty"`
	ExpectedCount int    `json:"expected_count,omitempty"`
	ActualCount   int    `json:"actual_count,omitempty"`
	Matched       bool   `json:"matched"`
}

// Report is the public audit output for r88lint check / preview.
// It intentionally excludes normalized transaction lists and PII fields.
type Report struct {
	Format           string         `json:"format"`
	Valid            bool           `json:"valid"`
	Reconciled       bool           `json:"reconciled"`
	RecordCount      int            `json:"record_count"`
	GroupCount       int            `json:"group_count"`
	AccountCount     int            `json:"account_count"`
	TransactionCount int            `json:"transaction_count"`
	Errors           []Issue        `json:"errors,omitempty"`
	Warnings         []Issue        `json:"warnings,omitempty"`
	Checks           []ControlCheck `json:"checks,omitempty"`
}

// BAI2SummaryItem represents one (typeCode, amount, itemCount, fundsType) entry inside a 03 record.
type BAI2SummaryItem struct {
	TypeCode    string
	AmountMinor int64
	ItemCount   int64
	FundsType   string
}

// AuditBAI2 reads a BAI2 stream and runs full structural and 49/98/99 exact int64 verification.
func AuditBAI2(r io.Reader) (*Report, error) {
	stream, err := lexer.TokenizeBAI2(r)
	if err != nil {
		return nil, err
	}
	return AuditBAI2Stream(stream), nil
}

// AuditBAI2Stream runs structural and 49/98/99 exact int64 verification on a tokenized BAI2Stream.
func AuditBAI2Stream(stream *lexer.BAI2Stream) *Report {
	rep := &Report{
		Format:      "bai2",
		Valid:       true,
		Reconciled:  true,
		RecordCount: len(stream.Lines),
	}

	for _, w := range stream.Warnings {
		rep.Warnings = append(rep.Warnings, Issue{
			Severity: SeverityWarning,
			Code:     w.Code,
			Line:     w.Line,
			Record:   w.Record,
			Message:  w.Message,
		})
	}
	for _, e := range stream.Errors {
		rep.Errors = append(rep.Errors, Issue{
			Severity: SeverityError,
			Code:     e.Code,
			Line:     e.Line,
			Record:   e.Record,
			Message:  e.Message,
		})
	}

	var (
		has01 bool
		has99 bool

		inGroup            bool
		groupIndex         int
		groupCurrency      string
		groupControlSum    int64
		groupAccountCount  int
		groupPhysicalLines int

		inAccount            bool
		accountIndex         int
		accountCurrency      string
		accountRunningSum    int64
		accountPhysicalLines int
		accountTxCount       int

		fileControlSum    int64
		fileGroupCount    int
		filePhysicalLines int
	)

	addErr := func(code string, line int, rec, msg string) {
		rep.Errors = append(rep.Errors, Issue{
			Severity: SeverityError,
			Code:     code,
			Line:     line,
			Record:   rec,
			Message:  msg,
		})
	}
	addWarn := func(code string, line int, rec, msg string) {
		rep.Warnings = append(rep.Warnings, Issue{
			Severity: SeverityWarning,
			Code:     code,
			Line:     line,
			Record:   rec,
			Message:  msg,
		})
	}

	for _, rec := range stream.Records {
		physLines := 1 + len(rec.Continuations)
		switch rec.Code {
		case "01":
			if has01 {
				addErr("BAI2_DUPLICATE_01", rec.LineNum, "01", "duplicate file header record 01")
			}
			has01 = true
			if inGroup || inAccount {
				addErr("BAI2_OUT_OF_ORDER_01", rec.LineNum, "01", "record 01 encountered inside open group/account")
			}
			filePhysicalLines += physLines

		case "02":
			if !has01 {
				addErr("BAI2_MISSING_01", rec.LineNum, "02", "group header 02 encountered before file header 01")
			}
			if inGroup {
				addErr("BAI2_UNCLOSED_GROUP", rec.LineNum, "02", "new group 02 started before previous group closed with 98")
			}
			inGroup = true
			groupIndex++
			rep.GroupCount++
			groupControlSum = 0
			groupAccountCount = 0
			groupPhysicalLines = physLines
			groupCurrency = "USD"
			if len(rec.Fields) > 6 && strings.TrimSpace(rec.Fields[6]) != "" {
				groupCurrency = strings.ToUpper(strings.TrimSpace(rec.Fields[6]))
			}

		case "03":
			if !inGroup {
				addErr("BAI2_ACCOUNT_OUTSIDE_GROUP", rec.LineNum, "03", "account header 03 outside active 02 group")
			}
			if inAccount {
				addErr("BAI2_UNCLOSED_ACCOUNT", rec.LineNum, "03", "new account 03 started before previous account closed with 49")
			}
			inAccount = true
			accountIndex++
			rep.AccountCount++
			accountRunningSum = 0
			accountPhysicalLines = physLines
			accountTxCount = 0
			accountCurrency = groupCurrency
			if accountCurrency == "" {
				accountCurrency = "USD"
			}
			if len(rec.Fields) > 2 && strings.TrimSpace(rec.Fields[2]) != "" {
				accountCurrency = strings.ToUpper(strings.TrimSpace(rec.Fields[2]))
			}

			summaries, parseErrs, parseWarns := Extract03Summaries(rec)
			for _, msg := range parseWarns {
				addWarn("BAI2_03_SUMMARY_WARN", rec.LineNum, "03", msg)
			}
			for _, msg := range parseErrs {
				addErr("BAI2_03_SUMMARY_ERROR", rec.LineNum, "03", msg)
			}
			for _, s := range summaries {
				if _, ok := baicodes.Lookup(s.TypeCode); !ok && s.TypeCode != "" {
					addWarn("BAI2_UNKNOWN_TYPE_CODE", rec.LineNum, "03", fmt.Sprintf("unrecognized BAI2 summary code %q", safeTypeCode(s.TypeCode)))
				} else if baicodes.IsCustomCode(s.TypeCode) {
					addWarn("BAI2_CUSTOM_TYPE_CODE", rec.LineNum, "03", fmt.Sprintf("bank-defined custom BAI2 code %s", s.TypeCode))
				}
				var addOvf error
				accountRunningSum, addOvf = baicodes.SafeAddInt64(accountRunningSum, s.AmountMinor)
				if addOvf != nil {
					addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "03", "int64 overflow summing 03 summary amounts")
				}
			}

		case "16":
			if !inAccount {
				addErr("BAI2_DETAIL_OUTSIDE_ACCOUNT", rec.LineNum, "16", "detail record 16 outside active 03 account")
				filePhysicalLines += physLines
				continue
			}
			accountPhysicalLines += physLines
			accountTxCount++
			rep.TransactionCount++

			if len(rec.Fields) < 3 {
				addErr("BAI2_MALFORMED_16", rec.LineNum, "16", "record 16 missing required type code or amount")
				continue
			}
			tcode := strings.TrimSpace(rec.Fields[1])
			if _, ok := baicodes.Lookup(tcode); !ok {
				addWarn("BAI2_UNKNOWN_TYPE_CODE", rec.LineNum, "16", fmt.Sprintf("unrecognized BAI2 detail code %q", safeTypeCode(tcode)))
			} else if baicodes.IsCustomCode(tcode) {
				addWarn("BAI2_CUSTOM_TYPE_CODE", rec.LineNum, "16", fmt.Sprintf("bank-defined custom BAI2 code %s", tcode))
			}
			amt, amtErr := baicodes.ParseImpliedMinorUnits(rec.Fields[2])
			if amtErr != nil {
				addErr("BAI2_INVALID_AMOUNT", rec.LineNum, "16", fmt.Sprintf("invalid record 16 amount: %v", amtErr))
				continue
			}
			var addOvf error
			accountRunningSum, addOvf = baicodes.SafeAddInt64(accountRunningSum, amt)
			if addOvf != nil {
				addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "16", "int64 overflow summing 16 detail amounts")
			}

		case "49":
			if !inAccount {
				addErr("BAI2_ORPHAN_49", rec.LineNum, "49", "account trailer 49 without matching 03 account header")
				continue
			}
			accountPhysicalLines += physLines
			if len(rec.Fields) < 3 {
				addErr("BAI2_MALFORMED_49", rec.LineNum, "49", "record 49 missing control total or record count")
				inAccount = false
				continue
			}
			trailerTotal, totErr := baicodes.ParseImpliedMinorUnits(rec.Fields[1])
			if totErr != nil {
				addErr("BAI2_INVALID_49_TOTAL", rec.LineNum, "49", fmt.Sprintf("invalid 49 control total: %v", totErr))
			}
			trailerCount, cntErr := strconv.Atoi(strings.TrimSpace(rec.Fields[2]))
			if cntErr != nil {
				addErr("BAI2_INVALID_49_COUNT", rec.LineNum, "49", "invalid 49 record count")
			}
			diff, diffErr := baicodes.SafeSubInt64(accountRunningSum, trailerTotal)
			if diffErr != nil {
				addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "49", "int64 overflow comparing 49 control total")
			}
			decs := baicodes.CurrencyDecimals(accountCurrency)
			matched := totErr == nil && cntErr == nil && diff == 0 && accountPhysicalLines == trailerCount
			rep.Checks = append(rep.Checks, ControlCheck{
				Scope:         "account",
				Index:         accountIndex,
				Line:          rec.LineNum,
				ExpectedMinor: accountRunningSum,
				ActualMinor:   trailerTotal,
				DiffMinor:     diff,
				Expected:      baicodes.FormatMinorUnits(accountRunningSum, decs),
				Actual:        baicodes.FormatMinorUnits(trailerTotal, decs),
				Diff:          baicodes.FormatMinorUnits(diff, decs),
				Currency:      accountCurrency,
				ExpectedCount: accountPhysicalLines,
				ActualCount:   trailerCount,
				Matched:       matched,
			})
			if totErr == nil && diff != 0 {
				addErr("BAI2_49_TOTAL_MISMATCH", rec.LineNum, "49",
					fmt.Sprintf("account #%d control total mismatch: computed %s vs trailer %s (diff %s)",
						accountIndex, baicodes.FormatMinorUnits(accountRunningSum, decs), baicodes.FormatMinorUnits(trailerTotal, decs), baicodes.FormatMinorUnits(diff, decs)))
			}
			if cntErr == nil && accountPhysicalLines != trailerCount {
				addErr("BAI2_49_COUNT_MISMATCH", rec.LineNum, "49",
					fmt.Sprintf("account #%d record count mismatch: counted %d vs trailer %d", accountIndex, accountPhysicalLines, trailerCount))
			}

			var ovf error
			groupControlSum, ovf = baicodes.SafeAddInt64(groupControlSum, trailerTotal)
			if ovf != nil {
				addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "49", "int64 overflow summing group control total")
			}
			groupAccountCount++
			groupPhysicalLines += accountPhysicalLines
			inAccount = false

		case "98":
			if inAccount {
				addErr("BAI2_UNCLOSED_ACCOUNT", rec.LineNum, "98", "group trailer 98 encountered while account 03 was not closed by 49")
				inAccount = false
			}
			if !inGroup {
				addErr("BAI2_ORPHAN_98", rec.LineNum, "98", "group trailer 98 without matching 02 group header")
				continue
			}
			groupPhysicalLines += physLines
			if len(rec.Fields) < 4 {
				addErr("BAI2_MALFORMED_98", rec.LineNum, "98", "record 98 missing control total, account count, or record count")
				inGroup = false
				continue
			}
			trailerTotal, totErr := baicodes.ParseImpliedMinorUnits(rec.Fields[1])
			if totErr != nil {
				addErr("BAI2_INVALID_98_TOTAL", rec.LineNum, "98", fmt.Sprintf("invalid 98 group control total: %v", totErr))
			}
			trailerAccts, acctErr := strconv.Atoi(strings.TrimSpace(rec.Fields[2]))
			if acctErr != nil {
				addErr("BAI2_INVALID_98_ACCOUNTS", rec.LineNum, "98", "invalid 98 account count")
			}
			trailerRecs, recErr := strconv.Atoi(strings.TrimSpace(rec.Fields[3]))
			if recErr != nil {
				addErr("BAI2_INVALID_98_RECORDS", rec.LineNum, "98", "invalid 98 record count")
			}
			diff, diffErr := baicodes.SafeSubInt64(groupControlSum, trailerTotal)
			if diffErr != nil {
				addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "98", "int64 overflow comparing 98 control total")
			}
			decs := baicodes.CurrencyDecimals(groupCurrency)
			matched := totErr == nil && acctErr == nil && recErr == nil &&
				diff == 0 && groupAccountCount == trailerAccts && groupPhysicalLines == trailerRecs
			rep.Checks = append(rep.Checks, ControlCheck{
				Scope:         "group",
				Index:         groupIndex,
				Line:          rec.LineNum,
				ExpectedMinor: groupControlSum,
				ActualMinor:   trailerTotal,
				DiffMinor:     diff,
				Expected:      baicodes.FormatMinorUnits(groupControlSum, decs),
				Actual:        baicodes.FormatMinorUnits(trailerTotal, decs),
				Diff:          baicodes.FormatMinorUnits(diff, decs),
				Currency:      groupCurrency,
				ExpectedCount: groupPhysicalLines,
				ActualCount:   trailerRecs,
				Matched:       matched,
			})
			if totErr == nil && diff != 0 {
				addErr("BAI2_98_TOTAL_MISMATCH", rec.LineNum, "98",
					fmt.Sprintf("group #%d control total mismatch: computed %s vs trailer %s (diff %s)",
						groupIndex, baicodes.FormatMinorUnits(groupControlSum, decs), baicodes.FormatMinorUnits(trailerTotal, decs), baicodes.FormatMinorUnits(diff, decs)))
			}
			if acctErr == nil && groupAccountCount != trailerAccts {
				addErr("BAI2_98_ACCOUNT_COUNT_MISMATCH", rec.LineNum, "98",
					fmt.Sprintf("group #%d account count mismatch: counted %d vs trailer %d", groupIndex, groupAccountCount, trailerAccts))
			}
			if recErr == nil && groupPhysicalLines != trailerRecs {
				addErr("BAI2_98_RECORD_COUNT_MISMATCH", rec.LineNum, "98",
					fmt.Sprintf("group #%d record count mismatch: counted %d vs trailer %d", groupIndex, groupPhysicalLines, trailerRecs))
			}

			var ovf error
			fileControlSum, ovf = baicodes.SafeAddInt64(fileControlSum, trailerTotal)
			if ovf != nil {
				addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "98", "int64 overflow summing file control total")
			}
			fileGroupCount++
			filePhysicalLines += groupPhysicalLines
			inGroup = false

		case "99":
			if inAccount {
				addErr("BAI2_UNCLOSED_ACCOUNT", rec.LineNum, "99", "file trailer 99 encountered while account 03 was unclosed")
				inAccount = false
			}
			if inGroup {
				addErr("BAI2_UNCLOSED_GROUP", rec.LineNum, "99", "file trailer 99 encountered while group 02 was unclosed")
				inGroup = false
			}
			if has99 {
				addErr("BAI2_DUPLICATE_99", rec.LineNum, "99", "duplicate file trailer record 99")
			}
			has99 = true
			filePhysicalLines += physLines
			if len(rec.Fields) < 4 {
				addErr("BAI2_MALFORMED_99", rec.LineNum, "99", "record 99 missing control total, group count, or record count")
				continue
			}
			trailerTotal, totErr := baicodes.ParseImpliedMinorUnits(rec.Fields[1])
			if totErr != nil {
				addErr("BAI2_INVALID_99_TOTAL", rec.LineNum, "99", fmt.Sprintf("invalid 99 file control total: %v", totErr))
			}
			trailerGroups, grpErr := strconv.Atoi(strings.TrimSpace(rec.Fields[2]))
			if grpErr != nil {
				addErr("BAI2_INVALID_99_GROUPS", rec.LineNum, "99", "invalid 99 group count")
			}
			trailerRecs, recErr := strconv.Atoi(strings.TrimSpace(rec.Fields[3]))
			if recErr != nil {
				addErr("BAI2_INVALID_99_RECORDS", rec.LineNum, "99", "invalid 99 record count")
			}
			diff, diffErr := baicodes.SafeSubInt64(fileControlSum, trailerTotal)
			if diffErr != nil {
				addErr("BAI2_INT64_OVERFLOW", rec.LineNum, "99", "int64 overflow comparing 99 control total")
			}
			matched := totErr == nil && grpErr == nil && recErr == nil &&
				diff == 0 && fileGroupCount == trailerGroups && filePhysicalLines == trailerRecs
			rep.Checks = append(rep.Checks, ControlCheck{
				Scope:         "file",
				Index:         1,
				Line:          rec.LineNum,
				ExpectedMinor: fileControlSum,
				ActualMinor:   trailerTotal,
				DiffMinor:     diff,
				Expected:      baicodes.FormatMinorUnits(fileControlSum, 2),
				Actual:        baicodes.FormatMinorUnits(trailerTotal, 2),
				Diff:          baicodes.FormatMinorUnits(diff, 2),
				ExpectedCount: filePhysicalLines,
				ActualCount:   trailerRecs,
				Matched:       matched,
			})
			if totErr == nil && diff != 0 {
				addErr("BAI2_99_TOTAL_MISMATCH", rec.LineNum, "99",
					fmt.Sprintf("file control total mismatch: computed %s vs trailer %s (diff %s)",
						baicodes.FormatMinorUnits(fileControlSum, 2), baicodes.FormatMinorUnits(trailerTotal, 2), baicodes.FormatMinorUnits(diff, 2)))
			}
			if grpErr == nil && fileGroupCount != trailerGroups {
				addErr("BAI2_99_GROUP_COUNT_MISMATCH", rec.LineNum, "99",
					fmt.Sprintf("file group count mismatch: counted %d vs trailer %d", fileGroupCount, trailerGroups))
			}
			if recErr == nil && filePhysicalLines != trailerRecs {
				addErr("BAI2_99_RECORD_COUNT_MISMATCH", rec.LineNum, "99",
					fmt.Sprintf("file record count mismatch: counted %d vs trailer %d", filePhysicalLines, trailerRecs))
			}
		}
	}

	if !has01 {
		addErr("BAI2_MISSING_01", 1, "01", "missing file header record 01")
	}
	if inAccount {
		addErr("BAI2_UNCLOSED_ACCOUNT", rep.RecordCount, "49", "account 03 not closed by trailer 49")
	}
	if inGroup {
		addErr("BAI2_UNCLOSED_GROUP", rep.RecordCount, "98", "group 02 not closed by trailer 98")
	}
	if !has99 {
		addErr("BAI2_MISSING_99", rep.RecordCount, "99", "missing file trailer record 99")
	}

	if len(rep.Errors) > 0 {
		rep.Valid = false
		rep.Reconciled = false
	}
	for _, c := range rep.Checks {
		if !c.Matched {
			rep.Reconciled = false
		}
	}
	return rep
}

// Extract03Summaries reconstructs all (typeCode, amount, itemCount, fundsType) summary items
// across a 03 record and its attached 88 continuation lines.
func Extract03Summaries(rec lexer.BAI2Record) ([]BAI2SummaryItem, []string, []string) {
	fields := Merge03Fields(rec)
	if len(fields) < 3 {
		return nil, []string{"record 03 missing account or currency fields"}, nil
	}

	var items []BAI2SummaryItem
	var errs []string
	var warns []string

	idx := 3
	for idx < len(fields) {
		tcode := strings.TrimSpace(fields[idx])
		if tcode == "" {
			idx++
			continue
		}
		if idx+1 >= len(fields) {
			errs = append(errs, fmt.Sprintf("truncated 03 summary triplet for code %q", safeTypeCode(tcode)))
			break
		}
		amt, err := baicodes.ParseImpliedMinorUnits(fields[idx+1])
		if err != nil {
			errs = append(errs, fmt.Sprintf("invalid 03 summary amount for code %s: %v", safeTypeCode(tcode), err))
			break
		}
		var itemCnt int64
		if idx+2 < len(fields) && strings.TrimSpace(fields[idx+2]) != "" {
			itemCnt, err = strconv.ParseInt(strings.TrimSpace(fields[idx+2]), 10, 64)
			if err != nil {
				warns = append(warns, fmt.Sprintf("non-integer item count for 03 summary code %s", safeTypeCode(tcode)))
			}
		}
		nextIdx := idx + 3
		ft := ""
		if nextIdx < len(fields) {
			var fwarn string
			ft, nextIdx, fwarn = lexer.ConsumeFundsFields(fields, nextIdx)
			if fwarn != "" {
				warns = append(warns, fwarn)
			}
		}
		items = append(items, BAI2SummaryItem{
			TypeCode:    tcode,
			AmountMinor: amt,
			ItemCount:   itemCnt,
			FundsType:   ft,
		})
		idx = nextIdx
	}

	return items, errs, warns
}

// Merge03Fields combines a 03 record's fields with its attached 88 continuation lines.
func Merge03Fields(rec lexer.BAI2Record) []string {
	merged := make([]string, len(rec.Fields))
	copy(merged, rec.Fields)
	prevBody := strings.TrimRight(rec.Body, " \t")

	for _, cont := range rec.Continuations {
		if strings.HasSuffix(prevBody, ",") && len(merged) > 0 && merged[len(merged)-1] == "" {
			merged = merged[:len(merged)-1]
		}
		payload := lexer.ContinuationPayload(cont.Body)
		if payload != "" {
			merged = append(merged, lexer.SplitRecordFields(payload)...)
		}
		prevBody = strings.TrimRight(cont.Body, " \t")
	}
	return merged
}

func safeTypeCode(code string) string {
	c := strings.TrimSpace(code)
	if len(c) == 3 && c[0] >= '0' && c[0] <= '9' && c[1] >= '0' && c[1] <= '9' && c[2] >= '0' && c[2] <= '9' {
		return c
	}
	return "?"
}
