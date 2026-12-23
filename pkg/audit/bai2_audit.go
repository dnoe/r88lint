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

// MaxStreamBytes bounds streaming audit and redaction helpers (defaults to lexer.MaxStreamBytes = 64 MiB).
var MaxStreamBytes int64 = lexer.MaxStreamBytes

// EffectiveMaxStreamBytes returns the active stream byte cap, honoring dynamic
// mutations to either audit.MaxStreamBytes or lexer.MaxStreamBytes.
func EffectiveMaxStreamBytes() int64 {
	if MaxStreamBytes > 0 && (lexer.MaxStreamBytes <= 0 || MaxStreamBytes < lexer.MaxStreamBytes) {
		return MaxStreamBytes
	}
	if lexer.MaxStreamBytes > 0 {
		return lexer.MaxStreamBytes
	}
	return MaxStreamBytes
}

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
	lim := EffectiveMaxStreamBytes()
	raw, err := io.ReadAll(io.LimitReader(r, lim+1))
	if err != nil {
		return nil, fmt.Errorf("read bai2 stream: %w", err)
	}
	if int64(len(raw)) > lim {
		return nil, fmt.Errorf("bai2 stream exceeds maximum size of %d bytes", lim)
	}
	return AuditBAI2Bytes(raw)
}

// AuditBAI2Bytes runs full structural and 49/98/99 exact int64 verification on an in-memory BAI2 byte slice.
func AuditBAI2Bytes(raw []byte) (*Report, error) {
	if lim := EffectiveMaxStreamBytes(); int64(len(raw)) > lim {
		return nil, fmt.Errorf("bai2 stream exceeds maximum size of %d bytes", lim)
	}
	stream, err := lexer.TokenizeBAI2Bytes(raw)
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

		seenCurrencies   = make(map[string]struct{})
		lastFileCurrency string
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
		if has99 {
			if rec.Code == "99" {
				addErr("BAI2_DUPLICATE_99", rec.LineNum, "99", "duplicate file trailer record 99")
			} else {
				addErr("BAI2_TRAILING_RECORDS_AFTER_99", rec.LineNum, safeTypeOrRecCode(rec.Code), "record encountered after file trailer 99")
			}
			continue
		}
		if (rec.Code == "49" || rec.Code == "98" || rec.Code == "99") && len(rec.Continuations) > 0 {
			addErr("BAI2_ILLEGAL_TRAILER_88", rec.LineNum, rec.Code, fmt.Sprintf("trailer record %s cannot have 88 continuations", rec.Code))
		}
		switch rec.Code {
		case "01":
			if has01 {
				addErr("BAI2_DUPLICATE_01", rec.LineNum, "01", "duplicate file header record 01")
			}
			has01 = true
			if inGroup || inAccount {
				addErr("BAI2_OUT_OF_ORDER_01", rec.LineNum, "01", "record 01 encountered inside open group/account")
			}
			hdrFields := MergeRecordFields(rec)
			if len(hdrFields) < 6 {
				addErr("BAI2_MALFORMED_01", rec.LineNum, "01", "file header record 01 missing required fields")
			} else {
				if d := strings.TrimSpace(hdrFields[3]); d == "" || !baicodes.IsValidYYMMDD(d) {
					addErr("BAI2_INVALID_DATE", rec.LineNum, "01", "invalid file creation date in header 01")
				}
				if t := strings.TrimSpace(hdrFields[4]); t != "" && !isValidBAI2Clock(t) {
					addErr("BAI2_INVALID_TIME", rec.LineNum, "01", "invalid file creation time in header 01")
				}
			}
			if len(hdrFields) > 8 {
				if ver := strings.TrimSpace(hdrFields[8]); ver != "" && ver != "2" {
					addErr("BAI2_INVALID_VERSION", rec.LineNum, "01", fmt.Sprintf("invalid BAI2 file header version (expected 2)"))
				}
			}
			filePhysicalLines += physLines

		case "02":
			if !has01 {
				addErr("BAI2_MISSING_01", rec.LineNum, "02", "group header 02 encountered before file header 01")
			}
			if inAccount {
				addErr("BAI2_UNCLOSED_ACCOUNT", rec.LineNum, "02", "new group 02 started before previous account closed with 49")
				if inGroup {
					groupPhysicalLines += accountPhysicalLines
				} else {
					filePhysicalLines += accountPhysicalLines
				}
				inAccount = false
			}
			if inGroup {
				addErr("BAI2_UNCLOSED_GROUP", rec.LineNum, "02", "new group 02 started before previous group closed with 98")
				filePhysicalLines += groupPhysicalLines
			}
			inGroup = true
			groupIndex++
			rep.GroupCount++
			groupControlSum = 0
			groupAccountCount = 0
			groupPhysicalLines = physLines
			groupFields := MergeRecordFields(rec)
			if len(groupFields) < 5 {
				addErr("BAI2_MALFORMED_02", rec.LineNum, "02", "group header record 02 missing required fields")
			} else {
				if d := strings.TrimSpace(groupFields[4]); d == "" || !baicodes.IsValidYYMMDD(d) {
					addErr("BAI2_INVALID_DATE", rec.LineNum, "02", "invalid group as-of date in header 02")
				}
				if len(groupFields) > 5 {
					if t := strings.TrimSpace(groupFields[5]); t != "" && !isValidBAI2Clock(t) {
						addErr("BAI2_INVALID_TIME", rec.LineNum, "02", "invalid group as-of time in header 02")
					}
				}
			}
			if len(groupFields) > 3 {
				gs := strings.TrimSpace(groupFields[3])
				switch gs {
				case "", "1":
				case "2", "3", "4":
					addWarn("BAI2_GROUP_STATUS_NON_UPDATE", rec.LineNum, "02", fmt.Sprintf("group #%d has non-update group status %s", groupIndex, gs))
				default:
					addErr("BAI2_INVALID_GROUP_STATUS", rec.LineNum, "02", fmt.Sprintf("group #%d invalid group status", groupIndex))
				}
			}
			groupCurrency = "USD"
			if len(groupFields) > 6 && strings.TrimSpace(groupFields[6]) != "" {
				rawCcy := strings.TrimSpace(groupFields[6])
				if !isThreeUpperAlpha(rawCcy) || !baicodes.IsValidISO4217(rawCcy) {
					addErr("BAI2_INVALID_CURRENCY", rec.LineNum, "02", "invalid 3-letter ISO 4217 currency code in group header 02")
				} else {
					groupCurrency = rawCcy
				}
			}
			if len(groupFields) > 7 {
				if mod := strings.TrimSpace(groupFields[7]); mod != "" && mod != "1" && mod != "2" && mod != "3" && mod != "4" {
					addErr("BAI2_INVALID_AS_OF_MODIFIER", rec.LineNum, "02", "invalid as-of-date modifier in group header 02")
				}
			}

		case "03":
			if !inGroup {
				addErr("BAI2_ACCOUNT_OUTSIDE_GROUP", rec.LineNum, "03", "account header 03 outside active 02 group")
			}
			if inAccount {
				addErr("BAI2_UNCLOSED_ACCOUNT", rec.LineNum, "03", "new account 03 started before previous account closed with 49")
				groupPhysicalLines += accountPhysicalLines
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
			merged03 := Merge03Fields(rec)
			if len(merged03) > 2 && strings.TrimSpace(merged03[2]) != "" {
				rawCcy := strings.TrimSpace(merged03[2])
				if !isThreeUpperAlpha(rawCcy) || !baicodes.IsValidISO4217(rawCcy) {
					addErr("BAI2_INVALID_CURRENCY", rec.LineNum, "03", "invalid 3-letter ISO 4217 currency code in account header 03")
				} else {
					accountCurrency = rawCcy
				}
			}
			seenCurrencies[accountCurrency] = struct{}{}
			lastFileCurrency = accountCurrency

			summaries, parseErrs, parseWarns := Extract03Summaries(rec)
			for _, msg := range parseWarns {
				addWarn("BAI2_03_SUMMARY_WARN", rec.LineNum, "03", msg)
			}
			for _, msg := range parseErrs {
				addErr("BAI2_03_SUMMARY_ERROR", rec.LineNum, "03", msg)
			}
			for _, s := range summaries {
				if !isThreeASCIIUint(s.TypeCode) {
					addErr("BAI2_INVALID_TYPE_CODE", rec.LineNum, "03", "invalid BAI2 summary type code (expected 3 digits)")
				} else if info, ok := baicodes.Lookup(s.TypeCode); !ok && s.TypeCode != "" {
					addWarn("BAI2_UNKNOWN_TYPE_CODE", rec.LineNum, "03", fmt.Sprintf("unrecognized BAI2 summary code %q", safeTypeCode(s.TypeCode)))
				} else if ok && baicodes.IsCustomCode(s.TypeCode) {
					addWarn("BAI2_CUSTOM_TYPE_CODE", rec.LineNum, "03", fmt.Sprintf("bank-defined custom BAI2 code %s", s.TypeCode))
				} else if ok && info.Level == baicodes.LevelDetail {
					addErr("BAI2_WRONG_CODE_LEVEL", rec.LineNum, "03", fmt.Sprintf("detail BAI2 code %s used in 03 summary record", s.TypeCode))
				} else if ok && info.Level == baicodes.LevelSummary && s.AmountMinor < 0 {
					addErr("BAI2_NEGATIVE_SUMMARY_AMOUNT", rec.LineNum, "03", fmt.Sprintf("summary BAI2 code %s must have unsigned amount", s.TypeCode))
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
			if !isThreeASCIIUint(tcode) {
				addErr("BAI2_INVALID_TYPE_CODE", rec.LineNum, "16", "invalid BAI2 detail type code (expected 3 digits)")
			} else if info, ok := baicodes.Lookup(tcode); !ok {
				addWarn("BAI2_UNKNOWN_TYPE_CODE", rec.LineNum, "16", fmt.Sprintf("unrecognized BAI2 detail code %q", safeTypeCode(tcode)))
			} else if baicodes.IsCustomCode(tcode) {
				addWarn("BAI2_CUSTOM_TYPE_CODE", rec.LineNum, "16", fmt.Sprintf("bank-defined custom BAI2 code %s", tcode))
			} else if info.Level != baicodes.LevelDetail {
				addErr("BAI2_WRONG_CODE_LEVEL", rec.LineNum, "16", fmt.Sprintf("non-detail BAI2 code %s (%s) used in 16 detail record", tcode, info.Level))
			}
			amt, amtErr := baicodes.ParseImpliedMinorUnits(rec.Fields[2])
			if amtErr != nil {
				addErr("BAI2_INVALID_AMOUNT", rec.LineNum, "16", fmt.Sprintf("invalid record 16 amount: %v", amtErr))
				continue
			}
			if amt < 0 {
				addErr("BAI2_NEGATIVE_16_AMOUNT", rec.LineNum, "16", "record 16 detail amount must be unsigned")
			}
			det := Extract16Detail(rec)
			if det.FundsErr != "" {
				addErr("BAI2_INVALID_FUNDS_TYPE", rec.LineNum, "16", det.FundsErr)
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
				groupAccountCount++
				groupPhysicalLines += accountPhysicalLines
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
				groupPhysicalLines += accountPhysicalLines
				inAccount = false
			}
			if !inGroup {
				addErr("BAI2_ORPHAN_98", rec.LineNum, "98", "group trailer 98 without matching 02 group header")
				continue
			}
			groupPhysicalLines += physLines
			if len(rec.Fields) < 4 {
				addErr("BAI2_MALFORMED_98", rec.LineNum, "98", "record 98 missing control total, account count, or record count")
				fileGroupCount++
				filePhysicalLines += groupPhysicalLines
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
			fileDecs := 0
			fileCheckCurrency := ""
			if len(seenCurrencies) == 1 && lastFileCurrency != "" {
				fileCheckCurrency = lastFileCurrency
				fileDecs = baicodes.CurrencyDecimals(fileCheckCurrency)
			} else if len(seenCurrencies) == 0 {
				fileDecs = 2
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
				Expected:      baicodes.FormatMinorUnits(fileControlSum, fileDecs),
				Actual:        baicodes.FormatMinorUnits(trailerTotal, fileDecs),
				Diff:          baicodes.FormatMinorUnits(diff, fileDecs),
				Currency:      fileCheckCurrency,
				ExpectedCount: filePhysicalLines,
				ActualCount:   trailerRecs,
				Matched:       matched,
			})
			if totErr == nil && diff != 0 {
				addErr("BAI2_99_TOTAL_MISMATCH", rec.LineNum, "99",
					fmt.Sprintf("file control total mismatch: computed %s vs trailer %s (diff %s)",
						baicodes.FormatMinorUnits(fileControlSum, fileDecs), baicodes.FormatMinorUnits(trailerTotal, fileDecs), baicodes.FormatMinorUnits(diff, fileDecs)))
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
	} else if filePhysicalLines != len(stream.Lines) {
		addErr("BAI2_99_RECORD_COUNT_MISMATCH", rep.RecordCount, "99",
			fmt.Sprintf("file physical line count (%d) does not match accounted records (%d)", len(stream.Lines), filePhysicalLines))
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
			if idx == len(fields)-1 {
				break
			}
			// Empty type code slot inside a 4-tuple: advance past the full tuple rather than shifting by 1.
			errs = append(errs, "empty 03 summary type code")
			nextIdx := idx + 3
			if nextIdx < len(fields) {
				_, aft, _ := lexer.ConsumeFundsFields(fields, nextIdx)
				idx = aft
			} else {
				break
			}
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
				errs = append(errs, fmt.Sprintf("non-integer item count for 03 summary code %s", safeTypeCode(tcode)))
			} else if itemCnt < 0 {
				errs = append(errs, fmt.Sprintf("negative item count for 03 summary code %s", safeTypeCode(tcode)))
			}
		}
		nextIdx := idx + 3
		ft := ""
		if nextIdx < len(fields) {
			var fErr string
			ft, nextIdx, fErr = lexer.ConsumeFundsFields(fields, nextIdx)
			if fErr != "" {
				errs = append(errs, fErr)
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

// Merge03Fields combines a 03 record's fields with its attached 88 continuation lines
// in O(K) amortized time. It strips the trailing empty field produced by a continuation ",/"
// on mid-tuple wraps and after complete tuples, while preserving an explicit empty funds_type
// slot when the next 88 line begins a new 3-digit summary type code (e.g. ZBA `03,...,010,100,,/` + `88,015,...`).
func Merge03Fields(rec lexer.BAI2Record) []string {
	merged := make([]string, len(rec.Fields))
	copy(merged, rec.Fields)
	prevBody := strings.TrimRight(rec.Body, " \t")
	cursor := 3

	advanceComplete := func(limit int) {
		for cursor < limit {
			if strings.TrimSpace(merged[cursor]) == "" {
				cursor++
				continue
			}
			if cursor+3 >= limit {
				break
			}
			_, aft, fErr := lexer.ConsumeFundsFields(merged[:limit], cursor+3)
			if fErr != "" {
				break
			}
			cursor = aft
		}
	}

	for _, cont := range rec.Continuations {
		payload := lexer.ContinuationPayload(cont.Body)
		var contFields []string
		if payload != "" {
			contFields = lexer.SplitRecordFields(payload)
		}
		if strings.HasSuffix(prevBody, ",") && len(merged) > 0 && merged[len(merged)-1] == "" {
			limit := len(merged) - 1
			advanceComplete(limit)
			keepEmptyFunds := limit == cursor+3 && len(contFields) > 0 && isThreeASCIIUint(strings.TrimSpace(contFields[0]))
			if !keepEmptyFunds {
				merged = merged[:limit]
			}
		}
		if len(contFields) > 0 {
			merged = append(merged, contFields...)
		}
		prevBody = strings.TrimRight(cont.Body, " \t")
	}
	return merged
}

// MergeRecordFields combines a header record (01 or 02) with its attached 88 continuations.
func MergeRecordFields(rec lexer.BAI2Record) []string {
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

// BAI2Detail16 holds resolved Record 16 header/reference fields after merging any
// pre-text 88 continuation lines (for wrapped D/S/V funds or wrapped bank/customer refs).
type BAI2Detail16 struct {
	FundsType    string
	ValueDate    string
	ValueTime    string
	BankRef      string
	CustRef      string
	DetailText   string
	ContPayloads []string
	FundsErr     string
}

// Extract16Detail resolves a Record 16 and its attached 88 continuations cleanly.
func Extract16Detail(rec lexer.BAI2Record) BAI2Detail16 {
	merged := make([]string, len(rec.Fields))
	copy(merged, rec.Fields)
	prevBody := strings.TrimRight(rec.Body, " \t")

	ft, nextIdx, fErr := lexer.ConsumeFundsFields(merged, 3)
	contIdx := 0
	for contIdx < len(rec.Continuations) && (fErr != "" || (strings.HasSuffix(prevBody, ",") && len(merged) <= nextIdx+1)) {
		if strings.HasSuffix(prevBody, ",") && len(merged) > 0 && merged[len(merged)-1] == "" {
			merged = merged[:len(merged)-1]
		}
		cont := rec.Continuations[contIdx]
		payload := lexer.ContinuationPayload(cont.Body)
		if payload != "" {
			merged = append(merged, lexer.SplitRecordFields(payload)...)
		}
		prevBody = strings.TrimRight(cont.Body, " \t")
		contIdx++
		ft, nextIdx, fErr = lexer.ConsumeFundsFields(merged, 3)
	}

	res := BAI2Detail16{
		FundsType: ft,
		FundsErr:  fErr,
	}
	if ft == "V" && fErr == "" && nextIdx >= 6 {
		res.ValueDate = strings.TrimSpace(merged[4])
		res.ValueTime = strings.TrimSpace(merged[5])
	}
	if nextIdx < len(merged) {
		res.BankRef = strings.TrimSpace(merged[nextIdx])
	}
	if nextIdx+1 < len(merged) {
		res.CustRef = strings.TrimSpace(merged[nextIdx+1])
	}
	if nextIdx+2 < len(merged) {
		res.DetailText = strings.TrimSpace(strings.Join(merged[nextIdx+2:], ","))
	}
	for i := contIdx; i < len(rec.Continuations); i++ {
		res.ContPayloads = append(res.ContPayloads, lexer.ContinuationPayload(rec.Continuations[i].Body))
	}
	return res
}

func isThreeUpperAlpha(s string) bool {
	return len(s) == 3 &&
		s[0] >= 'A' && s[0] <= 'Z' &&
		s[1] >= 'A' && s[1] <= 'Z' &&
		s[2] >= 'A' && s[2] <= 'Z'
}

func isThreeASCIIUint(s string) bool {
	return len(s) == 3 &&
		s[0] >= '0' && s[0] <= '9' &&
		s[1] >= '0' && s[1] <= '9' &&
		s[2] >= '0' && s[2] <= '9'
}

func safeTypeOrRecCode(code string) string {
	c := strings.TrimSpace(code)
	if len(c) == 2 && c[0] >= '0' && c[0] <= '9' && c[1] >= '0' && c[1] <= '9' {
		return c
	}
	return "?"
}

func safeTypeCode(code string) string {
	c := strings.TrimSpace(code)
	if len(c) == 3 && c[0] >= '0' && c[0] <= '9' && c[1] >= '0' && c[1] <= '9' && c[2] >= '0' && c[2] <= '9' {
		return c
	}
	return "?"
}

func isValidBAI2Clock(hhmm string) bool {
	if len(hhmm) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if hhmm[i] < '0' || hhmm[i] > '9' {
			return false
		}
	}
	if hhmm == "9999" || hhmm == "2400" {
		return true
	}
	hh := int(hhmm[0]-'0')*10 + int(hhmm[1]-'0')
	mm := int(hhmm[2]-'0')*10 + int(hhmm[3]-'0')
	return hh <= 23 && mm <= 59
}
