package audit

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/lexer"
)

// MT940Balance holds a parsed :60F:/:60M:/:62F:/:62M:/:64:/:65: balance line.
type MT940Balance struct {
	Tag         string
	Polarity    string // "C" or "D"
	Date        string // YYMMDD
	Currency    string
	AmountMinor int64 // signed minor units (D is negative)
}

// MT940Tx61 holds a parsed :61: statement line's non-PII monetary fields.
type MT940Tx61 struct {
	LineNum              int
	ValueDate            string
	EntryDate            string
	Polarity             string // "C", "D", "RC", "RD"
	FundsCode            string
	AmountMinor          int64 // signed minor units (D and RC are negative)
	TxType               string
	RawRef               string
	SupplementaryDetails string
}

type mt940OpenPage struct {
	stmtIndex int
	lineNum   int
	closeBal  *MT940Balance
	has28C    bool
	stmtNum   int
	seqNum    int
	hasSeq    bool
}

// ParseMT940Block2MessageType extracts the 3-digit SWIFT message type from Block 2 (e.g. "{2:I940...}" -> "940").
func ParseMT940Block2MessageType(header string) string {
	idx := strings.Index(header, "{2:")
	if idx < 0 {
		return ""
	}
	rest := header[idx+3:]
	if len(rest) < 4 {
		return ""
	}
	if rest[0] != 'I' && rest[0] != 'O' {
		return ""
	}
	msgType := rest[1:4]
	if !isAllDigits(msgType) {
		return ""
	}
	return msgType
}

// ParseMT940Tag28C parses `:28C:` (`statement_num/sequence_num` or `statement_num`).
// Rejects multi-line continuations so unexpected trailing lines cannot smuggle unparsed data.
func ParseMT940Tag28C(val string) (stmtNum, seqNum int, hasSeq, ok bool) {
	if strings.ContainsAny(val, "\r\n") {
		return 0, 0, false, false
	}
	s := strings.TrimSpace(val)
	if s == "" {
		return 0, 0, false, false
	}
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		p1 := strings.TrimSpace(s[:slash])
		p2 := strings.TrimSpace(s[slash+1:])
		if !isAllDigits(p1) || p1 == "" || !isAllDigits(p2) || p2 == "" || strings.Contains(p2, "/") {
			return 0, 0, false, false
		}
		sn, err1 := strconv.Atoi(p1)
		pn, err2 := strconv.Atoi(p2)
		if err1 != nil || err2 != nil || sn < 0 || pn < 1 {
			return 0, 0, false, false
		}
		return sn, pn, true, true
	}
	if !isAllDigits(s) {
		return 0, 0, false, false
	}
	sn, err := strconv.Atoi(s)
	if err != nil || sn < 0 {
		return 0, 0, false, false
	}
	return sn, 1, false, true
}

// ResolveMT940StatementCurrency pre-resolves the statement ISO currency and decimal precision
// from :60F:/:60M: (or fallback :62F:/:62M:, or MT942 :34F:) before parsing any :61: lines.
func ResolveMT940StatementCurrency(stmt lexer.MT940Statement) (currency string, decimals int, ok bool) {
	for _, tag := range stmt.Tags {
		if tag.Tag == "60F" || tag.Tag == "60M" {
			if b, err := ParseMT940Balance(tag.Tag, tag.Value); err == nil {
				return b.Currency, baicodes.CurrencyDecimals(b.Currency), true
			}
		}
	}
	for _, tag := range stmt.Tags {
		if tag.Tag == "62F" || tag.Tag == "62M" {
			if b, err := ParseMT940Balance(tag.Tag, tag.Value); err == nil {
				return b.Currency, baicodes.CurrencyDecimals(b.Currency), true
			}
		}
	}
	for _, tag := range stmt.Tags {
		if tag.Tag == "34F" {
			s := strings.TrimSpace(tag.Value)
			if len(s) >= 3 && !strings.ContainsAny(s, "\r\n") {
				ccy := strings.ToUpper(s[:3])
				if isAllUpperLetters(ccy) {
					return ccy, baicodes.CurrencyDecimals(ccy), true
				}
			}
		}
	}
	return "", 0, false
}

// AuditMT940 reads an MT940 stream and verifies :60F: + net(:61:) == :62F: in int64 minor units.
func AuditMT940(r io.Reader) (*Report, error) {
	lim := EffectiveMaxStreamBytes()
	raw, err := io.ReadAll(io.LimitReader(r, lim+1))
	if err != nil {
		return nil, fmt.Errorf("read mt940 stream: %w", err)
	}
	if int64(len(raw)) > lim {
		return nil, fmt.Errorf("mt940 stream exceeds maximum size of %d bytes", lim)
	}
	return AuditMT940Bytes(raw)
}

// AuditMT940Bytes verifies :60F: + net(:61:) == :62F: in int64 minor units on an in-memory MT940 byte slice.
func AuditMT940Bytes(raw []byte) (*Report, error) {
	if lim := EffectiveMaxStreamBytes(); int64(len(raw)) > lim {
		return nil, fmt.Errorf("mt940 stream exceeds maximum size of %d bytes", lim)
	}
	stream, err := lexer.TokenizeMT940Bytes(raw)
	if err != nil {
		return nil, err
	}
	return AuditMT940Stream(stream), nil
}

// AuditMT940Stream verifies structural tags, multi-page continuity, and opening+tx==closing sums on a tokenized MT940Stream.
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

	openChains := make(map[string]mt940OpenPage)

	for _, stmt := range stream.Statements {
		rep.GroupCount++
		rep.AccountCount++
		rep.RecordCount += len(stmt.Tags)

		// SWIFT Block 2 validation (e.g. reject {2:I942...} MT942 interim reports cleanly).
		msgType := ParseMT940Block2MessageType(stmt.Header)
		if msgType != "" && msgType != "940" && msgType != "950" {
			rep.Errors = append(rep.Errors, Issue{
				Severity: SeverityError,
				Code:     "MT940_UNSUPPORTED_MESSAGE_TYPE",
				Line:     stmt.StartRaw,
				Message:  fmt.Sprintf("statement #%d unsupported SWIFT message type MT%s (expected MT940/MT950)", stmt.Index, msgType),
			})
		}
		isMT950 := msgType == "950"

		// Pre-resolve statement currency from :60a:/:62a:/:34F: before scanning :61: lines.
		currency, decs, hasResolvedCcy := ResolveMT940StatementCurrency(stmt)

		var (
			has20, has21, has25 bool
			has64               bool
			acctID              string
			has28C              bool
			stmtNum28C          int
			seqNum28C           int
			hasSeq28C           bool
			openBal             *MT940Balance
			closeBal            *MT940Balance
			closeLine           int
			txNet               int64
			stmtTxCount         int
			stmtHasParseEr      bool
			seenStmt86          bool

			openCount  int
			closeCount int
			seen61     bool
			first60Idx = -1
			first61Idx = -1
			first62Idx = -1
			last61Idx  = -1
			lastTag    string
		)

		for idx, tag := range stmt.Tags {
			prevTag := lastTag
			lastTag = tag.Tag
			if isMT950 && (tag.Tag == "86" || tag.Tag == "65" || tag.Tag == "21" || tag.Tag == "25P") {
				stmtHasParseEr = true
				rep.Errors = append(rep.Errors, Issue{
					Severity: SeverityError,
					Code:     "MT950_FORBIDDEN_TAG",
					Line:     tag.LineNum,
					Record:   tag.Tag,
					Message:  fmt.Sprintf("statement #%d tag :%s: is forbidden in SWIFT MT950", stmt.Index, tag.Tag),
				})
				continue
			}
			switch tag.Tag {
			case "20":
				if has20 {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_TAG",
						Line:     tag.LineNum,
						Record:   "20",
						Message:  fmt.Sprintf("statement #%d duplicate singleton tag :20:", stmt.Index),
					})
				}
				has20 = true
			case "21":
				if has21 {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_TAG",
						Line:     tag.LineNum,
						Record:   "21",
						Message:  fmt.Sprintf("statement #%d duplicate singleton tag :21:", stmt.Index),
					})
				}
				has21 = true
			case "25", "25P":
				if has25 {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_TAG",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d duplicate singleton tag :%s:", stmt.Index, tag.Tag),
					})
				}
				has25 = true
				if acctID == "" {
					if tag.Tag == "25P" {
						acctID = strings.TrimSpace(strings.SplitN(tag.Value, "\n", 2)[0])
					} else {
						acctID = strings.TrimSpace(tag.Value)
					}
				}
			case "28", "28C":
				if has28C {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_TAG",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d duplicate singleton tag :%s:", stmt.Index, tag.Tag),
					})
					continue
				}
				if sn, pn, hs, ok := ParseMT940Tag28C(tag.Value); ok {
					has28C = true
					stmtNum28C = sn
					seqNum28C = pn
					hasSeq28C = hs
				} else {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_INVALID_28C",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d invalid :%s: sequence number", stmt.Index, tag.Tag),
					})
				}
			case "60F", "60M":
				openCount++
				if first60Idx < 0 {
					first60Idx = idx
				}
				if openCount > 1 {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_OPENING_BALANCE",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d duplicate opening balance tag :%s:", stmt.Index, tag.Tag),
					})
					continue
				}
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
				}
			case "61":
				seen61 = true
				if first61Idx < 0 {
					first61Idx = idx
				}
				last61Idx = idx
				stmtTxCount++
				rep.TransactionCount++
				parseDecs := decs
				if !hasResolvedCcy {
					stmtHasParseEr = true
					parseDecs = 2
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_UNRESOLVED_CURRENCY",
						Line:     tag.LineNum,
						Record:   "61",
						Message:  fmt.Sprintf("statement #%d cannot scale :61: entry without valid :60a:/:62a: balance currency", stmt.Index),
					})
				}
				tx, err := ParseMT940Tx61(tag.LineNum, tag.Value, parseDecs)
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
				if tx.RawRef == "" {
					rep.Warnings = append(rep.Warnings, Issue{
						Severity: SeverityWarning,
						Code:     "MT940_MISSING_61_REFERENCE",
						Line:     tag.LineNum,
						Record:   "61",
						Message:  fmt.Sprintf("statement #%d :61: missing mandatory Subfield 7 account owner reference", stmt.Index),
					})
				}
				if !hasResolvedCcy {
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
			case "86":
				if prevTag == "86" {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_86",
						Line:     tag.LineNum,
						Record:   "86",
						Message:  fmt.Sprintf("statement #%d duplicate consecutive :86: tag", stmt.Index),
					})
				} else if prevTag == "61" {
					// Transaction-level :86: immediately following :61:.
				} else if closeCount > 0 && !seenStmt86 && (prevTag == "62F" || prevTag == "62M" || prevTag == "64" || prevTag == "65") {
					// Official SWIFT MT940 optional statement-level trailer :86: after :62a:/:64:/:65:.
					seenStmt86 = true
				} else if seenStmt86 {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_86",
						Line:     tag.LineNum,
						Record:   "86",
						Message:  fmt.Sprintf("statement #%d duplicate statement-level trailer :86: tag", stmt.Index),
					})
				} else {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_MISPLACED_86",
						Line:     tag.LineNum,
						Record:   "86",
						Message:  fmt.Sprintf("statement #%d misplaced :86: tag without immediately preceding :61: or closing balance", stmt.Index),
					})
				}
			case "62F", "62M":
				closeCount++
				if first62Idx < 0 {
					first62Idx = idx
				}
				if closeCount > 1 {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_DUPLICATE_CLOSING_BALANCE",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d duplicate closing balance tag :%s:", stmt.Index, tag.Tag),
					})
					continue
				}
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
					closeLine = tag.LineNum
				}
			case "64", "65":
				if tag.Tag == "64" {
					if has64 {
						stmtHasParseEr = true
						rep.Errors = append(rep.Errors, Issue{
							Severity: SeverityError,
							Code:     "MT940_DUPLICATE_TAG",
							Line:     tag.LineNum,
							Record:   "64",
							Message:  fmt.Sprintf("statement #%d duplicate singleton tag :64:", stmt.Index),
						})
						continue
					}
					has64 = true
				}
				b, err := ParseMT940Balance(tag.Tag, tag.Value)
				if err != nil {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_INVALID_BALANCE",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d invalid :%s:: %v", stmt.Index, tag.Tag, err),
					})
				} else if hasResolvedCcy && b.Currency != currency {
					stmtHasParseEr = true
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_CURRENCY_MISMATCH",
						Line:     tag.LineNum,
						Record:   tag.Tag,
						Message:  fmt.Sprintf("statement #%d currency mismatch on :%s:", stmt.Index, tag.Tag),
					})
				}
			case "13D", "34F", "90D", "90C":
				// Recognized Category-9 MT940/MT942 auxiliary tags.
			default:
				stmtHasParseEr = true
				rep.Errors = append(rep.Errors, Issue{
					Severity: SeverityError,
					Code:     "MT940_UNKNOWN_TAG",
					Line:     tag.LineNum,
					Record:   tag.Tag,
					Message:  fmt.Sprintf("statement #%d unrecognized SWIFT tag :%s:", stmt.Index, tag.Tag),
				})
			}
		}

		if seen61 && ((first60Idx >= 0 && first61Idx < first60Idx) || (first62Idx >= 0 && last61Idx > first62Idx)) ||
			(first60Idx >= 0 && first62Idx >= 0 && first60Idx > first62Idx) {
			stmtHasParseEr = true
			rep.Errors = append(rep.Errors, Issue{
				Severity: SeverityError,
				Code:     "MT940_TAG_OUT_OF_ORDER",
				Line:     stmt.StartRaw,
				Message:  fmt.Sprintf("statement #%d tags out of SWIFT MT940 sequence order (:60a: -> :61: -> :62a:)", stmt.Index),
			})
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

		if !has28C {
			rep.Warnings = append(rep.Warnings, Issue{
				Severity: SeverityWarning,
				Code:     "MT940_MISSING_28C",
				Line:     stmt.StartRaw,
				Record:   "28C",
				Message:  fmt.Sprintf("statement #%d missing :28C:/:28: statement/sequence number", stmt.Index),
			})
		}

		// Multi-page continuity check (:62M: -> :60M: + :28C: sequence continuity per account+currency).
		chainCcy := currency
		if openBal != nil && openBal.Currency != "" {
			chainCcy = openBal.Currency
		} else if closeBal != nil && closeBal.Currency != "" {
			chainCcy = closeBal.Currency
		}
		chainKey := acctID
		if chainKey == "" {
			chainKey = "_anon"
		}
		if chainCcy != "" {
			chainKey += "|" + chainCcy
		}
		if openBal != nil {
			if openBal.Tag == "60M" {
				prev, hasPrev := openChains[chainKey]
				if !hasPrev {
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_MULTIPAGE_CONTINUITY_ERROR",
						Line:     stmt.StartRaw,
						Record:   "60M",
						Message:  fmt.Sprintf("statement #%d opens with :60M: without a matching prior :62M: intermediate page", stmt.Index),
					})
				} else {
					delete(openChains, chainKey)
					if prev.closeBal.Currency != openBal.Currency || prev.closeBal.AmountMinor != openBal.AmountMinor || prev.closeBal.Date != openBal.Date || prev.closeBal.Polarity != openBal.Polarity {
						rep.Errors = append(rep.Errors, Issue{
							Severity: SeverityError,
							Code:     "MT940_MULTIPAGE_CONTINUITY_ERROR",
							Line:     stmt.StartRaw,
							Record:   "60M",
							Message:  fmt.Sprintf("statement #%d :60M: does not match prior statement #%d :62M:", stmt.Index, prev.stmtIndex),
						})
					} else if (prev.hasSeq || (has28C && hasSeq28C)) && (!prev.has28C || !has28C || !prev.hasSeq || !hasSeq28C || stmtNum28C != prev.stmtNum || seqNum28C != prev.seqNum+1) {
						rep.Errors = append(rep.Errors, Issue{
							Severity: SeverityError,
							Code:     "MT940_MULTIPAGE_CONTINUITY_ERROR",
							Line:     stmt.StartRaw,
							Record:   "28C",
							Message:  fmt.Sprintf("statement #%d :28C: page sequence discontinuity following statement #%d", stmt.Index, prev.stmtIndex),
						})
					}
				}
			} else if openBal.Tag == "60F" {
				if has28C && hasSeq28C && seqNum28C > 1 {
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_MULTIPAGE_CONTINUITY_ERROR",
						Line:     stmt.StartRaw,
						Record:   "60F",
						Message:  fmt.Sprintf("statement #%d opens with :60F: but :28C: sequence number is %d (expected 1)", stmt.Index, seqNum28C),
					})
				}
				if prev, hasPrev := openChains[chainKey]; hasPrev {
					rep.Errors = append(rep.Errors, Issue{
						Severity: SeverityError,
						Code:     "MT940_UNCLOSED_MULTIPAGE_CHAIN",
						Line:     prev.lineNum,
						Record:   "62M",
						Message:  fmt.Sprintf("statement #%d ended with :62M: before new :60F: opened without closing :62F:", prev.stmtIndex),
					})
					delete(openChains, chainKey)
				}
			}
		}
		if closeBal != nil && closeBal.Tag == "62M" {
			openChains[chainKey] = mt940OpenPage{
				stmtIndex: stmt.Index,
				lineNum:   closeLine,
				closeBal:  closeBal,
				has28C:    has28C,
				stmtNum:   stmtNum28C,
				seqNum:    seqNum28C,
				hasSeq:    has28C && hasSeq28C,
			}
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

	if len(openChains) > 0 {
		unclosed := make([]mt940OpenPage, 0, len(openChains))
		for _, p := range openChains {
			unclosed = append(unclosed, p)
		}
		sort.Slice(unclosed, func(i, j int) bool {
			return unclosed[i].stmtIndex < unclosed[j].stmtIndex
		})
		for _, p := range unclosed {
			rep.Errors = append(rep.Errors, Issue{
				Severity: SeverityError,
				Code:     "MT940_UNCLOSED_MULTIPAGE_CHAIN",
				Line:     p.lineNum,
				Record:   "62M",
				Message:  fmt.Sprintf("statement #%d ends with :62M: intermediate balance without final :62F: closing statement", p.stmtIndex),
			})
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

// ParseMT940Balance parses :<60F|60M|62F|62M|64|65>: value `<C|D><YYMMDD><CCC><amount>`.
// Rejects multi-line continuations so unexpected trailing lines cannot smuggle unparsed data.
func ParseMT940Balance(tag, val string) (*MT940Balance, error) {
	if strings.ContainsAny(val, "\r\n") {
		return nil, fmt.Errorf("unexpected multi-line continuation on single-line balance tag")
	}
	firstLine := strings.TrimSpace(val)
	if len(firstLine) < 11 {
		return nil, fmt.Errorf("balance too short (len=%d)", len(firstLine))
	}
	pol := string(firstLine[0])
	if pol != "C" && pol != "D" {
		return nil, fmt.Errorf("invalid balance polarity")
	}
	dateStr := firstLine[1:7]
	if !baicodes.IsValidYYMMDD(dateStr) {
		return nil, fmt.Errorf("invalid balance YYMMDD calendar date")
	}
	ccy := strings.ToUpper(firstLine[7:10])
	if !isAllUpperLetters(ccy) {
		return nil, fmt.Errorf("invalid ISO currency code")
	}
	amtRaw := strings.TrimSpace(firstLine[10:])
	if !isMT940Decimal15d(amtRaw) {
		return nil, fmt.Errorf("invalid MT940 15d balance amount")
	}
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
// optional funds code, SWIFT 15d amount, 1!a3!c transaction type, raw reference line 1, and Subfield 9 details line 2.
func ParseMT940Tx61(lineNum int, val string, decimals int) (*MT940Tx61, error) {
	lines := strings.Split(val, "\n")
	line := strings.TrimSpace(lines[0])
	if len(line) < 12 {
		return nil, fmt.Errorf(":61: line too short")
	}
	valDate := line[:6]
	if !baicodes.IsValidYYMMDD(valDate) {
		return nil, fmt.Errorf("invalid :61: value calendar date")
	}
	pos := 6

	entryDate := ""
	if pos+4 <= len(line) && isAllDigits(line[pos:pos+4]) {
		emStr := line[pos : pos+4]
		if !isValidMT940EntryDate(valDate, emStr) {
			return nil, fmt.Errorf("invalid :61: entry MMDD date")
		}
		entryDate = emStr
		pos += 4
	}

	var pol string
	switch {
	case pos+2 <= len(line) && (line[pos:pos+2] == "RC" || line[pos:pos+2] == "RD" || line[pos:pos+2] == "EC" || line[pos:pos+2] == "ED"):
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
	for pos < len(line) && ((line[pos] >= '0' && line[pos] <= '9') || line[pos] == ',') {
		pos++
	}
	if pos == amtStart {
		return nil, fmt.Errorf("missing amount in :61:")
	}
	amtStr := line[amtStart:pos]
	if !isMT940Decimal15d(amtStr) {
		return nil, fmt.Errorf("invalid MT940 15d amount format in :61:")
	}
	minor, err := baicodes.ParseDecimalMinorUnits(amtStr, decimals)
	if err != nil {
		return nil, err
	}
	// amtStr contains only unsigned digits/comma, so 0 <= minor <= math.MaxInt64
	// and negating for D/RC/ED cannot overflow.
	if pol == "D" || pol == "RC" || pol == "ED" {
		minor = -minor
	}

	if pos+4 > len(line) {
		return nil, fmt.Errorf("missing 4-char SWIFT transaction type code in :61:")
	}
	txType := line[pos : pos+4]
	if !isValidMT940TxType(txType) {
		return nil, fmt.Errorf("invalid SWIFT 1!a3!c transaction type code in :61:")
	}
	pos += 4

	rawRef := strings.TrimSpace(line[pos:])
	suppDetails := ""
	if len(lines) > 1 {
		var suppParts []string
		for _, extra := range lines[1:] {
			if t := strings.TrimSpace(extra); t != "" {
				suppParts = append(suppParts, t)
			}
		}
		suppDetails = strings.Join(suppParts, "\n")
	}

	return &MT940Tx61{
		LineNum:              lineNum,
		ValueDate:            valDate,
		EntryDate:            entryDate,
		Polarity:             pol,
		FundsCode:            fundsCode,
		AmountMinor:          minor,
		TxType:               txType,
		RawRef:               rawRef,
		SupplementaryDetails: suppDetails,
	}, nil
}

func isMT940Decimal15d(s string) bool {
	if len(s) < 2 || len(s) > 15 {
		return false
	}
	if s[0] < '0' || s[0] > '9' {
		return false
	}
	commas := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ',' {
			commas++
			if commas > 1 {
				return false
			}
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return commas == 1
}

func isValidMT940EntryDate(valDateYYMMDD, entryMMDD string) bool {
	if len(valDateYYMMDD) != 6 || len(entryMMDD) != 4 {
		return false
	}
	yy := int(valDateYYMMDD[0]-'0')*10 + int(valDateYYMMDD[1]-'0')
	valMonth := int(valDateYYMMDD[2]-'0')*10 + int(valDateYYMMDD[3]-'0')
	valYear := 2000 + yy
	if yy >= 70 {
		valYear = 1900 + yy
	}
	entryMonth := int(entryMMDD[0]-'0')*10 + int(entryMMDD[1]-'0')
	entryDay := int(entryMMDD[2]-'0')*10 + int(entryMMDD[3]-'0')
	entryYear := valYear
	if valMonth-entryMonth > 6 {
		entryYear++
	} else if entryMonth-valMonth > 6 {
		entryYear--
	}
	dim := baicodes.DaysInMonth(entryYear, entryMonth)
	return dim > 0 && entryDay >= 1 && entryDay <= dim
}

func isValidMT940TxType(s string) bool {
	if len(s) != 4 {
		return false
	}
	if s[0] != 'S' && s[0] != 'N' && s[0] != 'F' {
		return false
	}
	for i := 1; i < 4; i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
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
