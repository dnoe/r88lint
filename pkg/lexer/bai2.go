// Package lexer provides streaming tokenizers for BAI2 and SWIFT MT940 bank statements.
package lexer

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/dnoe/r88lint/pkg/baicodes"
)

// Issue represents a non-fatal or fatal structural lexer diagnostic.
type Issue struct {
	Code    string `json:"code"`
	Line    int    `json:"line"`
	Record  string `json:"record,omitempty"`
	Message string `json:"message"`
}

// BAI2Line represents one physical line in a BAI2 file.
type BAI2Line struct {
	LineNum  int
	Code     string
	Raw      string // original line without CR/LF
	Body     string // line without trailing '/' if HasSlash is true
	HasSlash bool
	Ending   string // "\r\n", "\n", or ""
}

// BAI2Record represents a logical BAI2 record (e.g. 01, 02, 03, 16, 49, 98, 99)
// together with any immediately following 88 continuation lines.
type BAI2Record struct {
	Code          string
	LineNum       int
	Raw           string
	Body          string
	HasSlash      bool
	Fields        []string
	Continuations []BAI2Line
}

// BAI2Stream holds the tokenized BAI2 records and structural lexer warnings/errors.
type BAI2Stream struct {
	Records  []BAI2Record
	Lines    []BAI2Line
	Warnings []Issue
	Errors   []Issue
	LineEnd  string
}

// MaxStreamBytes bounds TokenizeBAI2, TokenizeBAI2Bytes, TokenizeMT940, and TokenizeMT940Bytes memory usage for direct Go callers.
var MaxStreamBytes int64 = 64 * 1024 * 1024

// TokenizeBAI2 reads a BAI2 statement from r and returns a BAI2Stream.
// It tolerates CRLF/LF endings and records missing '/' terminators as warnings.
func TokenizeBAI2(r io.Reader) (*BAI2Stream, error) {
	rawBytes, err := io.ReadAll(io.LimitReader(r, MaxStreamBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read bai2 stream: %w", err)
	}
	return TokenizeBAI2Bytes(rawBytes)
}

// TokenizeBAI2Bytes tokenizes an in-memory BAI2 byte slice directly without copying via io.ReadAll.
// It tolerates CRLF/LF endings and records missing '/' terminators as warnings.
func TokenizeBAI2Bytes(rawBytes []byte) (*BAI2Stream, error) {
	if int64(len(rawBytes)) > MaxStreamBytes {
		return nil, fmt.Errorf("bai2 stream exceeds maximum size of %d bytes", MaxStreamBytes)
	}
	stream := &BAI2Stream{
		LineEnd: "\n",
	}
	if bytes.Contains(rawBytes, []byte("\r\n")) {
		stream.LineEnd = "\r\n"
	}

	// Strip UTF-8 BOM if present.
	rawBytes = bytes.TrimPrefix(rawBytes, []byte{0xEF, 0xBB, 0xBF})

	scanner := bufio.NewScanner(bytes.NewReader(rawBytes))
	// Support lines up to 1 MiB for malformed/unwrapped inputs.
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := scanner.Text()
		raw = strings.TrimSuffix(raw, "\r")
		if strings.TrimSpace(raw) == "" {
			continue
		}

		body := raw
		hasSlash := false
		trimmedRight := strings.TrimRight(raw, " \t")
		if strings.HasSuffix(trimmedRight, "/") {
			hasSlash = true
			body = strings.TrimSuffix(trimmedRight, "/")
		}

		code := extractRecordCode(body)
		safeCode := safeRecordCodeLabel(code)
		if !isValidBAI2Code(code) {
			stream.Errors = append(stream.Errors, Issue{
				Code:    "BAI2_UNKNOWN_RECORD_CODE",
				Line:    lineNum,
				Record:  safeCode,
				Message: fmt.Sprintf("unrecognized BAI2 record code %q on line %d", safeCode, lineNum),
			})
		}

		if !hasSlash && code != "" {
			stream.Warnings = append(stream.Warnings, Issue{
				Code:    "BAI2_MISSING_TERMINATOR",
				Line:    lineNum,
				Record:  safeCode,
				Message: fmt.Sprintf("record %s on line %d missing trailing '/' terminator", safeCode, lineNum),
			})
		}

		bl := BAI2Line{
			LineNum:  lineNum,
			Code:     code,
			Raw:      raw,
			Body:     body,
			HasSlash: hasSlash,
			Ending:   stream.LineEnd,
		}
		stream.Lines = append(stream.Lines, bl)

		if code == "88" {
			if len(stream.Records) == 0 {
				stream.Errors = append(stream.Errors, Issue{
					Code:    "BAI2_ORPHAN_88",
					Line:    lineNum,
					Record:  "88",
					Message: fmt.Sprintf("record 88 on line %d has no preceding parent record", lineNum),
				})
				continue
			}
			last := &stream.Records[len(stream.Records)-1]
			last.Continuations = append(last.Continuations, bl)
			continue
		}

		rec := BAI2Record{
			Code:     code,
			LineNum:  lineNum,
			Raw:      raw,
			Body:     body,
			HasSlash: hasSlash,
			Fields:   SplitRecordFields(body),
		}
		stream.Records = append(stream.Records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan bai2 stream: %w", err)
	}
	if len(stream.Lines) == 0 {
		stream.Errors = append(stream.Errors, Issue{
			Code:    "BAI2_EMPTY_INPUT",
			Line:    1,
			Message: "empty BAI2 input",
		})
	}
	return stream, nil
}

func extractRecordCode(body string) string {
	if idx := strings.IndexByte(body, ','); idx >= 0 {
		return strings.TrimSpace(body[:idx])
	}
	return strings.TrimSpace(body)
}

func isValidBAI2Code(code string) bool {
	switch code {
	case "01", "02", "03", "16", "49", "88", "98", "99":
		return true
	default:
		return false
	}
}

func safeRecordCodeLabel(code string) string {
	if len(code) == 0 || len(code) > 3 {
		return "?"
	}
	for i := 0; i < len(code); i++ {
		c := code[i]
		isAlnum := (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		if !isAlnum {
			return "?"
		}
	}
	return code
}

// SplitRecordFields splits a slash-stripped BAI2 line on commas.
func SplitRecordFields(body string) []string {
	if body == "" {
		return nil
	}
	return strings.Split(body, ",")
}

// ContinuationPayload strips any leading whitespace and "88," (or "88") from a continuation line's body.
func ContinuationPayload(body string) string {
	b := strings.TrimLeft(body, " \t")
	if strings.HasPrefix(b, "88,") {
		return b[3:]
	}
	if strings.HasPrefix(b, "88") {
		return strings.TrimPrefix(b[2:], ",")
	}
	return b
}

func isAllASCIIUint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ConsumeFundsFields advances idx past a BAI2 Funds Type field (if present) and its variable
// availability fields ('V' -> +2, 'S' -> +3, 'D' -> +1 + 2*N). Returns the funds type string,
// the next field index, and an error string if malformed.
func ConsumeFundsFields(fields []string, idx int) (string, int, string) {
	if idx >= len(fields) {
		return "", idx, ""
	}
	ft := strings.TrimSpace(fields[idx])
	next := idx + 1
	switch ft {
	case "", "0", "1", "2", "Z":
		return ft, next, ""
	case "V":
		if next+2 > len(fields) {
			return ft, len(fields), "funds type V expects value date and time"
		}
		vDate := strings.TrimSpace(fields[next])
		vTime := strings.TrimSpace(fields[next+1])
		if vDate == "" || !baicodes.IsValidYYMMDD(vDate) {
			return ft, next + 2, "invalid funds type V value date"
		}
		if vTime != "" && !isValidBAI2Time(vTime) {
			return ft, next + 2, "invalid funds type V value time"
		}
		return ft, next + 2, ""
	case "S":
		if next+3 > len(fields) {
			return ft, len(fields), "funds type S expects 3 availability amounts"
		}
		for k := 0; k < 3; k++ {
			sub := strings.TrimSpace(fields[next+k])
			if sub != "" && !isAllASCIIUint(sub) {
				return ft, next + 3, "invalid funds type S availability amount"
			}
		}
		return ft, next + 3, ""
	case "D":
		if next >= len(fields) {
			return ft, len(fields), "funds type D expects distribution count"
		}
		cnt, err := strconv.Atoi(strings.TrimSpace(fields[next]))
		if err != nil || cnt < 0 || cnt > 100 || !isAllASCIIUint(strings.TrimSpace(fields[next])) {
			return ft, next + 1, "invalid funds type D count"
		}
		next++
		skip := cnt * 2
		if next+skip > len(fields) {
			return ft, len(fields), "funds type D availability pairs truncated"
		}
		for k := 0; k < skip; k++ {
			sub := strings.TrimSpace(fields[next+k])
			if sub != "" && !isAllASCIIUint(sub) {
				return ft, next + skip, "invalid funds type D availability value"
			}
		}
		return ft, next + skip, ""
	default:
		return ft, next, "unrecognized BAI2 funds type"
	}
}

func isValidBAI2Time(hhmm string) bool {
	if len(hhmm) != 4 || !isAllASCIIUint(hhmm) {
		return false
	}
	if hhmm == "9999" || hhmm == "2400" {
		return true
	}
	hh := int(hhmm[0]-'0')*10 + int(hhmm[1]-'0')
	mm := int(hhmm[2]-'0')*10 + int(hhmm[3]-'0')
	return hh <= 23 && mm <= 59
}
