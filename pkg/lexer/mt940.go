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
	var curTag *MT940Tag
	var pendingHeader []string

	flushTag := func() {
		if curTag != nil && curStmt != nil {
			curStmt.Tags = append(curStmt.Tags, *curTag)
		}
		curTag = nil
	}
	flushStmt := func() {
		flushTag()
		if curStmt != nil && len(curStmt.Tags) > 0 {
			stream.Statements = append(stream.Statements, *curStmt)
		}
		curStmt = nil
	}

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		raw := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(raw)

		if trimmed == "" {
			continue
		}

		// SWIFT block trailer "-" or "-}" or "{5:...}".
		if trimmed == "-" || trimmed == "-}" || strings.HasPrefix(trimmed, "-}{") {
			if curStmt != nil {
				curStmt.Trailer = raw
				flushStmt()
			}
			continue
		}

		// SWIFT block header lines before :20: (e.g. "{1:...}{2:...}{4:").
		if strings.HasPrefix(trimmed, "{1:") || strings.HasPrefix(trimmed, "{2:") || strings.HasPrefix(trimmed, "{3:") || strings.HasPrefix(trimmed, "{4:") {
			if curStmt != nil && len(curStmt.Tags) > 0 {
				flushStmt()
			}
			pendingHeader = append(pendingHeader, raw)
			// Some feeds put {4::20:... on a single line; extract :tag: if present after "{4:".
			if idx := strings.Index(raw, "{4:"); idx >= 0 {
				rest := strings.TrimSpace(raw[idx+3:])
				if tag, val, ok := parseMT940TagStart(rest); ok {
					curStmt = &MT940Statement{
						Index:    len(stream.Statements) + 1,
						Header:   strings.Join(pendingHeader, "\n"),
						StartRaw: lineNum,
					}
					pendingHeader = nil
					curTag = &MT940Tag{
						Tag:      tag,
						LineNum:  lineNum,
						EndLine:  lineNum,
						Value:    val,
						RawLines: []string{rest},
					}
				}
			}
			continue
		}

		if tag, val, ok := parseMT940TagStart(raw); ok {
			flushTag()
			// A new :20: starts a new statement if the current statement already has tags.
			if curStmt == nil || (tag == "20" && len(curStmt.Tags) > 0) {
				if curStmt != nil {
					flushStmt()
				}
				curStmt = &MT940Statement{
					Index:    len(stream.Statements) + 1,
					Header:   strings.Join(pendingHeader, "\n"),
					StartRaw: lineNum,
				}
				pendingHeader = nil
			}
			curTag = &MT940Tag{
				Tag:      tag,
				LineNum:  lineNum,
				EndLine:  lineNum,
				Value:    val,
				RawLines: []string{raw},
			}
			continue
		}

		// Continuation line belonging to the current MT940 tag (e.g. multi-line :61: or :86:).
		if curTag != nil {
			curTag.EndLine = lineNum
			curTag.RawLines = append(curTag.RawLines, raw)
			if curTag.Value == "" {
				curTag.Value = raw
			} else {
				curTag.Value += "\n" + raw
			}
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

	if len(stream.Statements) == 0 {
		stream.Errors = append(stream.Errors, Issue{
			Code:    "MT940_NO_STATEMENTS",
			Line:    1,
			Message: "no MT940 statement tags found",
		})
	}
	return stream, nil
}

// parseMT940TagStart parses a line starting with ":XX:" or ":XXA:" (2 digits + optional uppercase letter).
func parseMT940TagStart(line string) (tag string, val string, ok bool) {
	if len(line) < 4 || line[0] != ':' {
		return "", "", false
	}
	if line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9' {
		return "", "", false
	}
	if line[3] == ':' {
		return line[1:3], line[4:], true
	}
	if len(line) >= 5 && line[3] >= 'A' && line[3] <= 'Z' && line[4] == ':' {
		return line[1:4], line[5:], true
	}
	return "", "", false
}
