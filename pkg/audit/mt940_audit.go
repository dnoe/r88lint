package audit

import (
	"fmt"
	"io"
	"strings"

	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/lexer"
)

// MT940Balance holds a parsed :60F:/:60M:/:62F:/:62M: balance line.
type MT940Balance struct {
	Tag         string
	Polarity    string // "C" or "D"
	Date        string // YYMMDD
	Currency    string
	AmountMinor int64 // signed minor units (D is negative)
}

// MT940Tx61 holds a parsed :61: statement line's non-PII monetary fields.
type MT940Tx61 struct {
	LineNum     int
	ValueDate   string
	EntryDate   string
	Polarity    string // "C", "D", "RC", "RD"
	FundsCode   string
	AmountMinor int64 // signed minor units (D and RC are negative)
	TxType      string
	RawRef      string
}

// AuditMT940 reads an MT940 stream and verifies :60F: + net(:61:) == :62F: in int64 minor units.
func AuditMT940(r io.Reader) (*Report, error) {
	stream, err := lexer.TokenizeMT940(r)
	if err != nil {
		return nil, err
	}
	return AuditMT940Stream(stream), nil
}

// AuditMT940Stream verifies structural tags and opening+tx==closing sums on a tokenized MT940Stream.
func AuditMT940Stream(stream *lexer.MT940Stream) *Report {
	rep := &Report{
		Format:     "mt940",
		Valid:      true,
		Reconciled: true,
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

	for _, stmt := range stream.Statements {
		rep.GroupCount++
		rep.AccountCount++
		rep.RecordCount += len(stmt.Tags)

		var (
			has20, has25   bool
			openBal        *MT940Balance
			closeBal       *MT940Balance
			txNet          int64
			stmtTxCount    int
			currency       = "EUR"
			decs           = 2
			stmtHasParseEr bool
		)

		for _, tag := range stmt.Tags {
			switch tag.Tag {
			case "20":
				has20 = true
			case "25":
				has25 = true
			case "60F", "60M":
				if openBal == nil || tag.Tag == "60F" {
					b, err := ParseMT940Balance(tag.Tag, tag.Value)
					if err != nil {
						stmtHasParseEr = true
						rep.Errors = append(rep.Errors, Issue{
							Severity: SeverityError,
							Code:     "MT940_INVALID_OPENING_BAL",
							Line:     tag.LineNum,
							Record:   tag.Tag,
							Message:  fmt.Sprintf("statement #%d invalid :%s:: %v", stmt.Index, tag.Tag, err),
						})
					} else {
						openBal = b
						currency = b.Currency
						decs = baicodes.CurrencyDecimals(currency)
					}
				}
			case "61":
				stmtTxCount++
				rep.TransactionCount++
				tx, err := ParseMT940Tx61(tag.LineNum, tag.Value, decs)
				if err != nil {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_INVALID_61",
						Line:     tag.LineNum,
						Record:   "61",
						Message:  fmt.Sprintf("statement #%d invalid :61:: %v", stmt.Index, err),
					})
					continue
				}
				var ovf error
				txNet, ovf = baicodes.SafeAddInt64(txNet, tx.AmountMinor)
				if ovf != nil {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_INT64_OVERFLOW",
						Line:     tag.LineNum,
						Record:   "61",
						Message:  "int64 overflow summing :61: entries",
					})
				}
			case "62F", "62M":
				if closeBal == nil || tag.Tag == "62F" {
					b, err := ParseMT940Balance(tag.Tag, tag.Value)
					if err != nil {
						stmtHasParseEr = true
						rep.Errors = append(rep.Errors, Issue{
							Severity: SeverityError,
							Code:     "MT940_INVALID_CLOSING_BAL",
							Line:     tag.LineNum,
							Record:   tag.Tag,
							Message:  fmt.Sprintf("statement #%d invalid :%s:: %v", stmt.Index, tag.Tag, err),
						})
					} else {
						closeBal = b
					}
				}
			}
		}

		if !has20 {
			rep.Warnings = append(rep.Warnings, Issue{
				Severity: SeverityWarning,
				Code:     "MT940_MISSING_20",
				Line:     stmt.StartRaw,
				Record:   "20",
				Message:  fmt.Sprintf("statement #%d missing :20: transaction reference", stmt.Index),
			})
		}
		if !has25 {
			rep.Errors = append(rep.Errors, Issue{
				Severity: SeverityError,
				Code:     "MT940_MISSING_25",
				Line:     stmt.StartRaw,
				Record:   "25",
				Message:  fmt.Sprintf("statement #%d missing :25: account identification", stmt.Index),
			})
		}
		if openBal == nil {
			rep.Errors = append(rep.Errors, Issue{
				Severity: SeverityError,
				Code:     "MT940_MISSING_60F",
				Line:     stmt.StartRaw,
				Record:   "60F",
				Message:  fmt.Sprintf("statement #%d missing opening balance (:60F:/:60M:)", stmt.Index),
			})
		}
		if closeBal == nil {
			rep.Errors = append(rep.Errors, Issue{
				Severity: SeverityError,
				Code:     "MT940_MISSING_62F",
				Line:     stmt.StartRaw,
				Record:   "62F",
				Message:  fmt.Sprintf("statement #%d missing closing balance (:62F:/:62M:)", stmt.Index),
			})
		}

		if openBal != nil && closeBal != nil && !stmtHasParseEr {
			if openBal.Currency != closeBal.Currency {
				rep.Errors = append(rep.Errors, Issue{
					Severity: SeverityError,
					Code:     "MT940_CURRENCY_MISMATCH",
					Line:     stmt.StartRaw,
					Record:   "62F",
					Message:  fmt.Sprintf("statement #%d currency mismatch: opening %s vs closing %s", stmt.Index, openBal.Currency, closeBal.Currency),
				})
				continue
			}
			expectedClosing, ovf := baicodes.SafeAddInt64(openBal.AmountMinor, txNet)
			if ovf != nil {
				rep.Errors = append(rep.Errors, Issue{
					Severity: SeverityError,
					Code:     "MT940_INT64_OVERFLOW",
					Line:     stmt.StartRaw,
					Record:   "62F",
					Message:  "int64 overflow computing expected closing balance",
				})
				continue
			}
			diff, diffErr := baicodes.SafeSubInt64(expectedClosing, closeBal.AmountMinor)
			if diffErr != nil {
				rep.Errors = append(rep.Errors, Issue{
					Severity: SeverityError,
					Code:     "MT940_INT64_OVERFLOW",
					Line:     stmt.StartRaw,
					Record:   "62F",
					Message:  "int64 overflow computing closing balance diff",
				})
				continue
			}
			matched := diff == 0
			rep.Checks = append(rep.Checks, ControlCheck{
				Scope:         "statement",
				Index:         stmt.Index,
				Line:          stmt.StartRaw,
				ExpectedMinor: expectedClosing,
				ActualMinor:   closeBal.AmountMinor,
				DiffMinor:     diff,
				Expected:      baicodes.FormatMinorUnits(expectedClosing, decs),
				Actual:        baicodes.FormatMinorUnits(closeBal.AmountMinor, decs),
				Diff:          baicodes.FormatMinorUnits(diff, decs),
				Currency:      currency,
				ExpectedCount: stmtTxCount,
				ActualCount:   stmtTxCount,
				Matched:       matched,
			})
			if !matched {
				rep.Errors = append(rep.Errors, Issue{
					Severity: SeverityError,
					Code:     "MT940_BALANCE_MISMATCH",
					Line:     stmt.StartRaw,
					Record:   "62F",
					Message: fmt.Sprintf("statement #%d closing balance mismatch: opening+tx=%s vs %s=%s (diff %s)",
						stmt.Index,
						baicodes.FormatMinorUnits(expectedClosing, decs),
						closeBal.Tag,
						baicodes.FormatMinorUnits(closeBal.AmountMinor, decs),
						baicodes.FormatMinorUnits(diff, decs)),
				})
			}
		}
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

// ParseMT940Balance parses :<60F|60M|62F|62M>: value `<C|D><YYMMDD><CCC><amount>`.
func ParseMT940Balance(tag, val string) (*MT940Balance, error) {
	firstLine := strings.TrimSpace(strings.SplitN(val, "\n", 2)[0])
	if len(firstLine) < 11 {
		return nil, fmt.Errorf("balance too short (len=%d)", len(firstLine))
	}
	pol := string(firstLine[0])
	if pol != "C" && pol != "D" {
		return nil, fmt.Errorf("invalid balance polarity")
	}
	dateStr := firstLine[1:7]
	if !isAllDigits(dateStr) {
		return nil, fmt.Errorf("invalid balance YYMMDD date")
	}
	ccy := strings.ToUpper(firstLine[7:10])
	if !isAllUpperLetters(ccy) {
		return nil, fmt.Errorf("invalid ISO currency code")
	}
	amtRaw := strings.TrimSpace(firstLine[10:])
	decs := baicodes.CurrencyDecimals(ccy)
	minor, err := baicodes.ParseDecimalMinorUnits(amtRaw, decs)
	if err != nil {
		return nil, err
	}
	if minor < 0 {
		return nil, fmt.Errorf("negative magnitude in MT940 balance")
	}
	// minor >= 0 is guaranteed above, so negation cannot overflow int64.
	if pol == "D" {
		minor = -minor
	}
	return &MT940Balance{
		Tag:         tag,
		Polarity:    pol,
		Date:        dateStr,
		Currency:    ccy,
		AmountMinor: minor,
	}, nil
}

// ParseMT940Tx61 parses a :61: line's value date, optional entry date, polarity (C/D/RC/RD),
// optional funds code, decimal amount, transaction type, and raw reference.
func ParseMT940Tx61(lineNum int, val string, decimals int) (*MT940Tx61, error) {
	lines := strings.Split(val, "\n")
	line := strings.TrimSpace(lines[0])
	if len(line) < 12 {
		return nil, fmt.Errorf(":61: line too short")
	}
	valDate := line[:6]
	if !isAllDigits(valDate) {
		return nil, fmt.Errorf("invalid :61: value date")
	}
	pos := 6

	entryDate := ""
	if pos+4 <= len(line) && isAllDigits(line[pos:pos+4]) {
		entryDate = line[pos : pos+4]
		pos += 4
	}

	var pol string
	switch {
	case pos+2 <= len(line) && (line[pos:pos+2] == "RC" || line[pos:pos+2] == "RD"):
		pol = line[pos : pos+2]
		pos += 2
	case pos < len(line) && (line[pos] == 'C' || line[pos] == 'D'):
		pol = line[pos : pos+1]
		pos++
	default:
		return nil, fmt.Errorf("invalid :61: polarity at pos %d", pos)
	}

	fundsCode := ""
	if pos < len(line) && ((line[pos] >= 'A' && line[pos] <= 'Z') || (line[pos] >= 'a' && line[pos] <= 'z')) {
		fundsCode = strings.ToUpper(line[pos : pos+1])
		pos++
	}

	amtStart := pos
	for pos < len(line) && ((line[pos] >= '0' && line[pos] <= '9') || line[pos] == ',' || line[pos] == '.') {
		pos++
	}
	if pos == amtStart {
		return nil, fmt.Errorf("missing amount in :61:")
	}
	amtStr := line[amtStart:pos]
	minor, err := baicodes.ParseDecimalMinorUnits(amtStr, decimals)
	if err != nil {
		return nil, err
	}
	// amtStr contains only unsigned digits/separators, so 0 <= minor <= math.MaxInt64
	// and negating for D/RC cannot overflow.
	if pol == "D" || pol == "RC" {
		minor = -minor
	}

	txType := ""
	if pos+4 <= len(line) {
		txType = line[pos : pos+4]
		pos += 4
	} else if pos < len(line) {
		txType = line[pos:]
		pos = len(line)
	}

	rawRef := strings.TrimSpace(line[pos:])
	if len(lines) > 1 {
		rawRef = strings.TrimSpace(rawRef + " " + strings.Join(lines[1:], " "))
	}

	return &MT940Tx61{
		LineNum:     lineNum,
		ValueDate:   valDate,
		EntryDate:   entryDate,
		Polarity:    pol,
		FundsCode:   fundsCode,
		AmountMinor: minor,
		TxType:      txType,
		RawRef:      rawRef,
	}, nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isAllUpperLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return len(s) > 0
}
