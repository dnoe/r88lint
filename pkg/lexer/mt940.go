package lexer

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"
)

// MT940Tag represents one parsed SWIFT MT940 field tag (e.g. :20:, :61:, :86:).
type MT940Tag struct {
	Tag      string // e.g. "20", "25", "60F", "61", "86", "62F"
	LineNum  int
	EndLine  int
	Value    string   // multi-line value joined with "\n"
	RawLines []string // individual raw lines belonging to this tag (first line keeps ":XX:" prefix)
}

// MT940Statement represents a single MT940 statement block (:20: .. :62F:).
type MT940Statement struct {
	Index    int
	Header   string // optional SWIFT {1:...}{4: preamble lines
	Tags     []MT940Tag
	Trailer  string // optional -} trailer
	StartRaw int
}

// MT940Stream holds all parsed MT940 statements and any lexer warnings/errors.
type MT940Stream struct {
	Statements []MT940Statement
	Warnings   []Issue
	Errors     []Issue
	LineEnd    string
}

// TokenizeMT940 reads SWIFT MT940 data (supporting {1:...}{4:...\n-} blocks or bare :20: streams).
func TokenizeMT940(r io.Reader) (*MT940Stream, error) {
	rawBytes, err := io.ReadAll(io.LimitReader(r, MaxStreamBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read mt940 stream: %w", err)
	}
	return TokenizeMT940Bytes(rawBytes)
}

// TokenizeMT940Bytes tokenizes an in-memory SWIFT MT940 byte slice directly without copying via io.ReadAll.
func TokenizeMT940Bytes(rawBytes []byte) (*MT940Stream, error) {
	if int64(len(rawBytes)) > MaxStreamBytes {
		return nil, fmt.Errorf("mt940 stream exceeds maximum size of %d bytes", MaxStreamBytes)
	}
	stream := &MT940Stream{
		LineEnd: "\n",
	}
	if bytes.Contains(rawBytes, []byte("\r\n")) {
		stream.LineEnd = "\r\n"
	}
	rawBytes = bytes.TrimPrefix(rawBytes, []byte{0xEF, 0xBB, 0xBF})

	scanner := bufio.NewScanner(bytes.NewReader(rawBytes))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var curStmt *MT940Statement
	var curStmtTrailer strings.Builder
	var curTag *MT940Tag
	var curTagVal strings.Builder
	var pendingHeader []string
	lastTrailerIdx := -1
	var lastTrailer strings.Builder

	flushLastTrailer := func() {
		if lastTrailerIdx >= 0 && lastTrailerIdx < len(stream.Statements) && lastTrailer.Len() > 0 {
			stream.Statements[lastTrailerIdx].Trailer = lastTrailer.String()
		}
		lastTrailerIdx = -1
		lastTrailer.Reset()
	}

	flushTag := func() {
		if curTag != nil && curStmt != nil {
			curTag.Value = curTagVal.String()
			curStmt.Tags = append(curStmt.Tags, *curTag)
		}
		curTag = nil
		curTagVal.Reset()
	}
	flushStmt := func() bool {
		flushTag()
		flushed := false
		if curStmt != nil && len(curStmt.Tags) > 0 {
			if curStmtTrailer.Len() > 0 {
				curStmt.Trailer = curStmtTrailer.String()
			}
			stream.Statements = append(stream.Statements, *curStmt)
			flushed = true
		}
		curStmt = nil
		curStmtTrailer.Reset()
		return flushed
	}

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(raw)

		if trimmed == "" {
			continue
		}

		// SWIFT FIN trailers start at column 1 ("-" or "-}"). Never split on indented "   -" inside :86:.
		work := raw
		isIndented := strings.HasPrefix(work, " ") || strings.HasPrefix(work, "\t")
		if !isIndented {
			if work == "$" {
				if curStmt != nil {
					if flushStmt() {
						lastTrailerIdx = len(stream.Statements) - 1
						lastTrailer.Reset()
						lastTrailer.WriteString(stream.Statements[lastTrailerIdx].Trailer)
					}
				}
				continue
			}
			if work == "-" || work == "-}" || work == "-}$" || work == "-$" {
				trailerTok := strings.TrimSuffix(work, "$")
				if curStmt != nil {
					if curStmtTrailer.Len() > 0 {
						curStmtTrailer.WriteByte('\n')
					}
					curStmtTrailer.WriteString(trailerTok)
					if flushStmt() {
						lastTrailerIdx = len(stream.Statements) - 1
						lastTrailer.Reset()
						lastTrailer.WriteString(stream.Statements[lastTrailerIdx].Trailer)
					}
				}
				continue
			}
			if strings.HasPrefix(work, "-}$") && len(work) > 3 {
				if curStmt != nil {
					if curStmtTrailer.Len() > 0 {
						curStmtTrailer.WriteByte('\n')
					}
					curStmtTrailer.WriteString("-}")
					if flushStmt() {
						lastTrailerIdx = len(stream.Statements) - 1
						lastTrailer.Reset()
						lastTrailer.WriteString(stream.Statements[lastTrailerIdx].Trailer)
					}
				}
				work = strings.TrimSpace(work[3:])
				if work == "" {
					continue
				}
			}
			if strings.HasPrefix(work, "-}{") {
				rest := strings.TrimSpace(strings.TrimSuffix(work[2:], "$"))
				if strings.HasPrefix(rest, "{5:") {
					end := consumeBalancedFINBlock(rest)
					if end <= 0 {
						end = len(rest)
					}
					if curStmt != nil {
						if curStmtTrailer.Len() > 0 {
							curStmtTrailer.WriteByte('\n')
						}
						curStmtTrailer.WriteString("-}")
						curStmtTrailer.WriteString(rest[:end])
						if flushStmt() {
							lastTrailerIdx = len(stream.Statements) - 1
							lastTrailer.Reset()
							lastTrailer.WriteString(stream.Statements[lastTrailerIdx].Trailer)
						}
					}
					work = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest[end:]), "$"))
					if work == "" {
						continue
					}
				} else {
					if curStmt != nil {
						if curStmtTrailer.Len() > 0 {
							curStmtTrailer.WriteByte('\n')
						}
						curStmtTrailer.WriteString("-}")
						if flushStmt() {
							lastTrailerIdx = len(stream.Statements) - 1
							lastTrailer.Reset()
							lastTrailer.WriteString(stream.Statements[lastTrailerIdx].Trailer)
						}
					}
					work = rest
				}
			}
		}

		// Standalone SWIFT block 5 trailer (e.g. "{5:{CHK:...}}") without starting a new block.
		if !isIndented && strings.HasPrefix(work, "{5:") && !hasFINHeaderBlock(work) {
			trimmedB5 := strings.TrimSuffix(work, "$")
			if curStmt != nil {
				if curStmtTrailer.Len() > 0 {
					curStmtTrailer.WriteByte('\n')
				}
				curStmtTrailer.WriteString(trimmedB5)
			} else if lastTrailerIdx >= 0 {
				if lastTrailer.Len() > 0 {
					lastTrailer.WriteByte('\n')
				}
				lastTrailer.WriteString(trimmedB5)
			}
			continue
		}

		// SWIFT block header lines before :20: (e.g. "{1:...}{2:...}{4:" or "{5:...}{1:...}").
		if !isIndented && hasFINHeaderBlock(work) {
			if curStmt != nil && len(curStmt.Tags) > 0 {
				flushStmt()
			}
			flushLastTrailer()
			// Consume any leading {5:...} trailer attached before the next {1:/{2:/{3:/{4:.
			pendingHeader = append(pendingHeader, work)
			// Some feeds put {4::20:... on a single line; extract :tag: if present after "{4:".
			if idx := strings.Index(work, "{4:"); idx >= 0 {
				rest := strings.TrimSpace(work[idx+3:])
				if tag, val, ok := parseMT940TagStart(rest, false); ok {
					curStmt = &MT940Statement{
						Index:    len(stream.Statements) + 1,
						Header:   strings.Join(pendingHeader, "\n"),
						StartRaw: lineNum,
					}
					pendingHeader = nil
					curTagVal.Reset()
					curTagVal.WriteString(val)
					curTag = &MT940Tag{
						Tag:      tag,
						LineNum:  lineNum,
						EndLine:  lineNum,
						RawLines: []string{rest},
					}
				}
			}
			continue
		}

		if tag, val, ok := parseMT940TagStart(raw, curTag != nil && curTag.Tag == "86"); ok {
			flushTag()
			// A new :20: starts a new statement if the current statement already has tags.
			if curStmt == nil || (tag == "20" && len(curStmt.Tags) > 0) {
				if curStmt != nil {
					flushStmt()
				}
				flushLastTrailer()
				curStmt = &MT940Statement{
					Index:    len(stream.Statements) + 1,
					Header:   strings.Join(pendingHeader, "\n"),
					StartRaw: lineNum,
				}
				pendingHeader = nil
			}
			curTagVal.Reset()
			curTagVal.WriteString(val)
			curTag = &MT940Tag{
				Tag:      tag,
				LineNum:  lineNum,
				EndLine:  lineNum,
				RawLines: []string{raw},
			}
			continue
		}

		// Continuation line belonging to the current MT940 tag (e.g. multi-line :61: or :86:).
		if curTag != nil {
			curTag.EndLine = lineNum
			curTag.RawLines = append(curTag.RawLines, raw)
			if curTagVal.Len() > 0 {
				curTagVal.WriteByte('\n')
			}
			curTagVal.WriteString(raw)
			continue
		}

		stream.Warnings = append(stream.Warnings, Issue{
			Code:    "MT940_ORPHAN_LINE",
			Line:    lineNum,
			Message: fmt.Sprintf("line %d precedes first MT940 tag", lineNum),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan mt940 stream: %w", err)
	}
	flushStmt()
	flushLastTrailer()

	if len(stream.Statements) == 0 {
		stream.Errors = append(stream.Errors, Issue{
			Code:    "MT940_NO_STATEMENTS",
			Line:    1,
			Message: "no MT940 statement tags found",
		})
	}
	return stream, nil
}

func consumeBalancedFINBlock(s string) int {
	if len(s) == 0 || s[0] != '{' {
		return 0
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return 0
}

func hasFINHeaderBlock(s string) bool {
	return strings.HasPrefix(s, "{1:") || strings.HasPrefix(s, "{2:") || strings.HasPrefix(s, "{3:") || strings.HasPrefix(s, "{4:") ||
		(strings.HasPrefix(s, "{5:") && (strings.Contains(s, "{1:") || strings.Contains(s, "{2:") || strings.Contains(s, "{4:")))
}

var validMT940Tags = map[string]struct{}{
	"20": {}, "21": {}, "25": {}, "25P": {}, "28": {}, "28C": {}, "34F": {}, "13D": {},
	"60F": {}, "60M": {}, "61": {}, "62F": {}, "62M": {}, "64": {}, "65": {},
	"86": {}, "90D": {}, "90C": {},
}

// parseMT940TagStart parses a column-1 line starting with a syntactically valid SWIFT FIN field tag
// (:2!n: or :2!n1!a:). Inside :86: free-text narratives, only recognized MT940 tags terminate :86:
// so wrapped timestamps (e.g. ":15:30 PM") remain part of the :86: narrative; everywhere else,
// unknown :XX:/:XXA: tags are tokenized so audit and redact can reject or mask them cleanly.
func parseMT940TagStart(line string, inTag86 bool) (tag string, val string, ok bool) {
	if len(line) < 4 || line[0] != ':' {
		return "", "", false
	}
	if line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9' {
		return "", "", false
	}
	if line[3] == ':' {
		t := line[1:3]
		if inTag86 {
			if _, exists := validMT940Tags[t]; !exists {
				return "", "", false
			}
		}
		return t, line[4:], true
	}
	if len(line) >= 5 && line[3] >= 'A' && line[3] <= 'Z' && line[4] == ':' {
		t := line[1:4]
		if inTag86 {
			if _, exists := validMT940Tags[t]; !exists {
				return "", "", false
			}
		}
		return t, line[5:], true
	}
	return "", "", false
}
