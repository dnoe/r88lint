// Package redact implements deterministic, checksum-preserving PII redaction
// for BAI2 and SWIFT MT940 bank statements.
package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/iban"
	"github.com/dnoe/r88lint/pkg/lexer"
)

const defaultSeed = "r88lint-default-redaction-salt-v1"

var (
	// ErrUnsupportedFormat is returned when input cannot be positively identified as BAI2 or MT940.
	ErrUnsupportedFormat = errors.New("unsupported statement format for redaction")
	// ErrUnknownRecord is returned when UnknownMode is "fail" (the default) and an unrecognized record/tag is encountered.
	ErrUnknownRecord = errors.New("unrecognized record or tag during strict redaction")
)

// Options configures deterministic redaction.
type Options struct {
	Seed          string
	RedactRouting bool   // when true, also masks public bank BICs and clearing routing numbers in XML formats
	UnknownMode   string // "" or "fail" (default, fail-closed) | "mask" (deterministically hash unknown records/tags)
}

// Format identifies the statement format detected for redaction.
type Format string

const (
	FormatBAI2    Format = "bai2"
	FormatMT940   Format = "mt940"
	FormatPAIN001 Format = "pain.001"
	FormatUnknown Format = "unknown"
)

func normalizeUnknownMode(mode string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" || m == "fail" {
		return "fail", nil
	}
	if m == "mask" {
		return "mask", nil
	}
	return "", fmt.Errorf("invalid unknown_tags mode %q (expected fail or mask)", mode)
}

// SniffFormat determines whether raw input is BAI2, MT940, pain.001, or FormatUnknown.
func SniffFormat(raw []byte) Format {
	trimmed := raw
	if len(trimmed) >= 2 && ((trimmed[0] == 0xFF && trimmed[1] == 0xFE) || (trimmed[0] == 0xFE && trimmed[1] == 0xFF)) {
		headRaw := trimmed
		if len(headRaw) > 4096 {
			headRaw = headRaw[:4096]
		}
		trimmed = sniffUTF16PrefixToUTF8(headRaw)
	}
	trimmed = bytes.TrimSpace(bytes.TrimPrefix(trimmed, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return FormatUnknown
	}
	if bytes.HasPrefix(trimmed, []byte("01,")) {
		return FormatBAI2
	}
	if bytes.HasPrefix(trimmed, []byte("{1:")) ||
		bytes.HasPrefix(trimmed, []byte("{2:")) ||
		bytes.HasPrefix(trimmed, []byte("{3:")) ||
		bytes.HasPrefix(trimmed, []byte("{4:")) ||
		bytes.HasPrefix(trimmed, []byte(":20:")) {
		return FormatMT940
	}
	// Secondary scan inside the first 2048 bytes for ISO 20022 pain.001, SWIFT MT940, or BAI2 headers.
	head := trimmed
	if len(head) > 2048 {
		head = head[:2048]
	}
	if bytes.HasPrefix(trimmed, []byte("<")) {
		upperHead := strings.ToUpper(string(head))
		if isPAIN001XMLHeader(upperHead) {
			return FormatPAIN001
		}
		return FormatUnknown
	}
	if bytes.Contains(head, []byte("\n:20:")) ||
		bytes.Contains(head, []byte("\r:20:")) ||
		bytes.Contains(head, []byte("\n:60F:")) ||
		bytes.Contains(head, []byte("\n:60M:")) ||
		bytes.Contains(head, []byte("\n:25P:")) {
		return FormatMT940
	}
	if !bytes.HasPrefix(trimmed, []byte("<")) &&
		(bytes.Contains(head, []byte("\n01,")) || bytes.Contains(head, []byte("\r01,"))) {
		return FormatBAI2
	}
	return FormatUnknown
}

func isPAIN001XMLHeader(upper string) bool {
	if strings.Contains(upper, "CSTMRPMTSTS") || hasXMLNamespace(upper, "PAIN.002") {
		return false
	}
	return strings.Contains(upper, "<CSTMRCDTTRFINITN") ||
		strings.Contains(upper, ":CSTMRCDTTRFINITN") ||
		hasXMLNamespace(upper, "PAIN.001.001.")
}

func hasXMLNamespace(upper, substr string) bool {
	off := 0
	for {
		idx := strings.Index(upper[off:], "XMLNS")
		if idx < 0 {
			return false
		}
		p := off + idx + len("XMLNS")
		if p < len(upper) && upper[p] == ':' {
			p++
			for p < len(upper) && ((upper[p] >= 'A' && upper[p] <= 'Z') || (upper[p] >= '0' && upper[p] <= '9') || upper[p] == '_' || upper[p] == '-' || upper[p] == '.') {
				p++
			}
		}
		for p < len(upper) && (upper[p] == ' ' || upper[p] == '\t' || upper[p] == '\r' || upper[p] == '\n') {
			p++
		}
		if p < len(upper) && upper[p] == '=' {
			p++
			for p < len(upper) && (upper[p] == ' ' || upper[p] == '\t' || upper[p] == '\r' || upper[p] == '\n') {
				p++
			}
			if p < len(upper) && (upper[p] == '"' || upper[p] == '\'') {
				q := upper[p]
				p++
				end := strings.IndexByte(upper[p:], q)
				val := upper[p:]
				if end >= 0 {
					val = upper[p : p+end]
				}
				if strings.Contains(val, substr) {
					return true
				}
			}
		}
		off += idx + len("XMLNS")
	}
}

// RedactAuto detects BAI2 or MT940 and writes the redacted statement to w.
// Unrecognized inputs fail closed with ErrUnsupportedFormat without writing to w.
func RedactAuto(r io.Reader, w io.Writer, opts Options) (Format, error) {
	raw, err := io.ReadAll(io.LimitReader(r, audit.MaxStreamBytes+1))
	if err != nil {
		return "", fmt.Errorf("read input: %w", err)
	}
	if int64(len(raw)) > audit.MaxStreamBytes {
		return "", fmt.Errorf("input stream exceeds maximum size of %d bytes", audit.MaxStreamBytes)
	}
	if _, err := normalizeUnknownMode(opts.UnknownMode); err != nil {
		return "", err
	}
	fmtType := SniffFormat(raw)
	switch fmtType {
	case FormatMT940:
		return FormatMT940, RedactMT940Bytes(raw, w, opts)
	case FormatBAI2:
		return FormatBAI2, RedactBAI2Bytes(raw, w, opts)
	case FormatPAIN001:
		return FormatPAIN001, RedactPAIN001Bytes(raw, w, opts)
	default:
		return FormatUnknown, ErrUnsupportedFormat
	}
}

// RedactBAI2 masks sender/receiver IDs, account numbers, bank/customer references,
// and Record 88 narrative continuations on 16 records while preserving column-80
// limits, record counts, and exact 49/98/99 monetary checksums.
func RedactBAI2(r io.Reader, w io.Writer, opts Options) error {
	unknownMode, err := normalizeUnknownMode(opts.UnknownMode)
	if err != nil {
		return err
	}
	stream, err := lexer.TokenizeBAI2(r)
	if err != nil {
		return err
	}
	return redactBAI2Stream(stream, w, opts.Seed, unknownMode)
}

// RedactBAI2Bytes masks an in-memory BAI2 byte slice without copying it via io.ReadAll.
func RedactBAI2Bytes(raw []byte, w io.Writer, opts Options) error {
	unknownMode, err := normalizeUnknownMode(opts.UnknownMode)
	if err != nil {
		return err
	}
	stream, err := lexer.TokenizeBAI2Bytes(raw)
	if err != nil {
		return err
	}
	return redactBAI2Stream(stream, w, opts.Seed, unknownMode)
}

func redactBAI2Stream(stream *lexer.BAI2Stream, w io.Writer, seed, unknownMode string) error {
	if len(stream.Records) == 0 {
		return ErrUnsupportedFormat
	}
	if seed == "" {
		seed = defaultSeed
	}
	le := stream.LineEnd

	var out strings.Builder
	for _, rec := range stream.Records {
		lines, recErr := redactBAI2LogicalRecord(rec, seed, unknownMode)
		if recErr != nil {
			return recErr
		}
		for _, ln := range lines {
			out.WriteString(ln)
			out.WriteString(le)
		}
	}

	_, err := io.WriteString(w, out.String())
	return err
}

func sniffUTF16PrefixToUTF8(b []byte) []byte {
	if len(b) < 2 {
		return b
	}
	little := b[0] == 0xFF && b[1] == 0xFE
	b = b[2:]
	n := len(b) &^ 1
	units := make([]uint16, n/2)
	for i := 0; i < len(units); i++ {
		if little {
			units[i] = binary.LittleEndian.Uint16(b[i*2:])
		} else {
			units[i] = binary.BigEndian.Uint16(b[i*2:])
		}
	}
	return []byte(string(utf16.Decode(units)))
}

type bai2FieldLoc struct {
	lineIdx int
	partIdx int
}

func slashSuffix(hasSlash bool) string {
	if hasSlash {
		return "/"
	}
	return ""
}

func redactBAI2LogicalRecord(rec lexer.BAI2Record, seed, unknownMode string) ([]string, error) {
	nLines := 1 + len(rec.Continuations)
	lineParts := make([][]string, nLines)
	lineSlashes := make([]string, nLines)
	lineOrigLens := make([]int, nLines)
	linePayloads := make([]string, nLines)

	lineParts[0] = make([]string, len(rec.Fields))
	copy(lineParts[0], rec.Fields)
	lineSlashes[0] = slashSuffix(rec.HasSlash)
	lineOrigLens[0] = len(rec.Body) + len(lineSlashes[0])
	for i, cont := range rec.Continuations {
		payload := lexer.ContinuationPayload(cont.Body)
		linePayloads[i+1] = payload
		lineParts[i+1] = lexer.SplitRecordFields(payload)
		lineSlashes[i+1] = slashSuffix(cont.HasSlash)
		lineOrigLens[i+1] = len(cont.Body) + len(lineSlashes[i+1])
	}

	switch rec.Code {
	case "49", "98", "99":
		out := make([]string, nLines)
		out[0] = rec.Raw
		for i, cont := range rec.Continuations {
			out[i+1] = cont.Raw
		}
		return out, nil

	case "01", "02":
		p1, p2 := "SND", "RCV"
		if rec.Code == "02" {
			p1, p2 = "RCV", "ORG"
		}
		prevBody := strings.TrimRight(rec.Body, " \t")
		prevLast := ""
		if len(lineParts[0]) > 0 {
			prevLast = lineParts[0][len(lineParts[0])-1]
		}
		logicalIdx := len(lineParts[0])
		redactPairAndFit(lineParts[0], 1, p1, 2, p2, seed, lineSlashes[0], lineOrigLens[0])

		out := make([]string, nLines)
		out[0] = strings.Join(lineParts[0], ",") + lineSlashes[0]

		for ci, cont := range rec.Continuations {
			lineIdx := ci + 1
			if strings.TrimSpace(linePayloads[lineIdx]) == "" {
				out[lineIdx] = cont.Raw
				prevBody = strings.TrimRight(cont.Body, " \t")
				prevLast = ""
				continue
			}
			if strings.HasSuffix(prevBody, ",") && prevLast == "" && logicalIdx > 0 {
				logicalIdx--
			}
			parts := lineParts[lineIdx]
			origVals := make([]string, len(parts))
			copy(origVals, parts)
			replacedIdx := make([]int, 0, len(parts))
			replacedPrefixes := make([]string, len(parts))

			for pi, p := range parts {
				fIdx := logicalIdx + pi
				trimmed := strings.TrimSpace(p)
				if trimmed == "" {
					continue
				}
				switch fIdx {
				case 1:
					parts[pi] = token(p1, trimmed, seed, 8)
					replacedIdx = append(replacedIdx, pi)
					replacedPrefixes[pi] = p1
				case 2:
					parts[pi] = token(p2, trimmed, seed, 8)
					replacedIdx = append(replacedIdx, pi)
					replacedPrefixes[pi] = p2
				default:
					if !isDigits(trimmed) && !isThreeUpperLetters(trimmed) {
						parts[pi] = token("H88", trimmed, seed, 8)
						replacedIdx = append(replacedIdx, pi)
						replacedPrefixes[pi] = "H88"
					}
				}
			}
			lineStr := "88," + strings.Join(parts, ",") + lineSlashes[lineIdx]
			if lineOrigLens[lineIdx] <= 80 && len(lineStr) > 80 {
				for _, pi := range replacedIdx {
					origTrimmed := strings.TrimSpace(origVals[pi])
					parts[pi] = fitToken(replacedPrefixes[pi], origTrimmed, seed, len(origTrimmed))
					lineStr = "88," + strings.Join(parts, ",") + lineSlashes[lineIdx]
					if len(lineStr) <= 80 {
						break
					}
				}
			}
			out[lineIdx] = lineStr
			logicalIdx += len(parts)
			if len(parts) > 0 {
				prevLast = origVals[len(origVals)-1]
			} else {
				prevLast = ""
			}
			prevBody = strings.TrimRight(cont.Body, " \t")
		}
		return out, nil

	case "03":
		out := make([]string, nLines)
		hasPrimaryAcct := len(lineParts[0]) > 1 && lineParts[0][1] != ""
		if hasPrimaryAcct {
			origAcct := lineParts[0][1]
			lineParts[0][1] = token("ACT", origAcct, seed, 10)
			if lineOrigLens[0] <= 80 && joinedLen(lineParts[0], lineSlashes[0]) > 80 {
				lineParts[0][1] = fitToken("ACT", origAcct, seed, len(origAcct))
			}
		}
		out[0] = strings.Join(lineParts[0], ",") + lineSlashes[0]

		// Determine if logical field 1 (AccountNumber) was deferred onto the first non-empty 88 continuation
		// (e.g. `03,/` or `03/` followed by `88,<account>,USD,.../`). Never alter 03 summary amounts/counts.
		acctDeferred := len(lineParts[0]) <= 1 || (len(lineParts[0]) == 2 && lineParts[0][1] == "" && strings.HasSuffix(strings.TrimRight(rec.Body, " \t"), ","))
		for ci, cont := range rec.Continuations {
			lineIdx := ci + 1
			if acctDeferred && strings.TrimSpace(linePayloads[lineIdx]) != "" && len(lineParts[lineIdx]) > 0 {
				acctDeferred = false
				if origAcct := lineParts[lineIdx][0]; origAcct != "" {
					lineParts[lineIdx][0] = token("ACT", origAcct, seed, 10)
					lineStr := "88," + strings.Join(lineParts[lineIdx], ",") + lineSlashes[lineIdx]
					if lineOrigLens[lineIdx] <= 80 && len(lineStr) > 80 {
						lineParts[lineIdx][0] = fitToken("ACT", origAcct, seed, len(origAcct))
						lineStr = "88," + strings.Join(lineParts[lineIdx], ",") + lineSlashes[lineIdx]
					}
					out[lineIdx] = lineStr
					continue
				}
			}
			out[lineIdx] = cont.Raw
		}
		return out, nil

	case "16":
		merged := make([]string, len(lineParts[0]))
		copy(merged, lineParts[0])
		owners := make([]bai2FieldLoc, len(lineParts[0]))
		for i := range lineParts[0] {
			owners[i] = bai2FieldLoc{lineIdx: 0, partIdx: i}
		}
		prevBody := strings.TrimRight(rec.Body, " \t")

		_, nextIdx, fErr := lexer.ConsumeFundsFields(merged, 3)
		contIdx := 0
		for contIdx < len(rec.Continuations) && (fErr != "" || len(merged) <= nextIdx+1) {
			if strings.HasSuffix(prevBody, ",") && len(merged) > 0 && merged[len(merged)-1] == "" {
				merged = merged[:len(merged)-1]
				owners = owners[:len(owners)-1]
			}
			lineIdx := contIdx + 1
			if linePayloads[lineIdx] != "" {
				cparts := lineParts[lineIdx]
				for pi, v := range cparts {
					merged = append(merged, v)
					owners = append(owners, bai2FieldLoc{lineIdx: lineIdx, partIdx: pi})
				}
			}
			prevBody = strings.TrimRight(rec.Continuations[contIdx].Body, " \t")
			contIdx++
			_, nextIdx, fErr = lexer.ConsumeFundsFields(merged, 3)
		}

		// Record 16 structure after ConsumeFundsFields:
		// merged[0..nextIdx-1] = structural + FundsType + availability slots (preserved verbatim)
		// merged[nextIdx] = BankRef, merged[nextIdx+1] = CustRef, merged[nextIdx+2:] = DetailText.
		if fErr == "" && len(merged) >= 4 {
			type refSlot struct {
				loc    bai2FieldLoc
				prefix string
				orig   string
			}
			var refSlots [2]refSlot
			var hasRef [2]bool
			if nextIdx < len(merged) && merged[nextIdx] != "" {
				loc := owners[nextIdx]
				orig := merged[nextIdx]
				lineParts[loc.lineIdx][loc.partIdx] = token("BRF", orig, seed, 8)
				refSlots[0] = refSlot{loc: loc, prefix: "BRF", orig: orig}
				hasRef[0] = true
			}
			if nextIdx+1 < len(merged) && merged[nextIdx+1] != "" {
				loc := owners[nextIdx+1]
				orig := merged[nextIdx+1]
				lineParts[loc.lineIdx][loc.partIdx] = token("CRF", orig, seed, 8)
				refSlots[1] = refSlot{loc: loc, prefix: "CRF", orig: orig}
				hasRef[1] = true
			}

			// Collapse DetailText parts per line into a single deterministic TXT / Cnn token.
			textStartPart := make(map[int]int)
			for k := nextIdx + 2; k < len(owners); k++ {
				loc := owners[k]
				if curStart, ok := textStartPart[loc.lineIdx]; !ok || loc.partIdx < curStart {
					textStartPart[loc.lineIdx] = loc.partIdx
				}
			}
			for lIdx, startP := range textStartPart {
				origText := strings.Join(lineParts[lIdx][startP:], ",")
				if origText != "" {
					pref, hexLen := "TXT", 12
					if lIdx > 0 {
						pref = fmt.Sprintf("C%02d", lIdx)
						hexLen = 16
					}
					lineParts[lIdx] = append(lineParts[lIdx][:startP], token(pref, origText, seed, hexLen))
				}
			}

			// Enforce col-80 bounds on lines 0..contIdx without truncating monetary or availability fields.
			for lIdx := 0; lIdx <= contIdx; lIdx++ {
				lineStr := renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
				if lineOrigLens[lIdx] > 80 || len(lineStr) <= 80 {
					continue
				}
				if startP, hasTxt := textStartPart[lIdx]; hasTxt && startP < len(lineParts[lIdx]) && lineParts[lIdx][startP] != "" {
					excess := len(lineStr) - 80
					txt := lineParts[lIdx][startP]
					if excess >= len(txt) {
						lineParts[lIdx][startP] = ""
					} else {
						lineParts[lIdx][startP] = txt[:len(txt)-excess]
					}
					lineStr = renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
				}
				if len(lineStr) > 80 {
					for _, slotIdx := range []int{0, 1} {
						if hasRef[slotIdx] && refSlots[slotIdx].loc.lineIdx == lIdx {
							rs := refSlots[slotIdx]
							lineParts[rs.loc.lineIdx][rs.loc.partIdx] = fitToken(rs.prefix, rs.orig, seed, len(rs.orig))
							lineStr = renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
							if len(lineStr) <= 80 {
								break
							}
						}
					}
				}
			}
		}

		out := make([]string, nLines)
		for lIdx := 0; lIdx <= contIdx; lIdx++ {
			if lIdx > 0 && strings.TrimSpace(linePayloads[lIdx]) == "" {
				out[lIdx] = rec.Continuations[lIdx-1].Raw
				continue
			}
			out[lIdx] = renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
		}
		for j := contIdx; j < len(rec.Continuations); j++ {
			cont := rec.Continuations[j]
			payload := linePayloads[j+1]
			if strings.TrimSpace(payload) == "" {
				out[j+1] = cont.Raw
				continue
			}
			tok := token(fmt.Sprintf("C%02d", j+1), payload, seed, 16)
			lineStr := "88," + tok + lineSlashes[j+1]
			if lineOrigLens[j+1] <= 80 && len(lineStr) > 80 {
				excess := len(lineStr) - 80
				if excess < len(tok) {
					lineStr = "88," + tok[:len(tok)-excess] + lineSlashes[j+1]
				} else {
					lineStr = "88," + fitToken(fmt.Sprintf("C%02d", j+1), payload, seed, len(payload)) + lineSlashes[j+1]
				}
			}
			out[j+1] = lineStr
		}
		return out, nil

	default:
		if unknownMode != "mask" {
			return nil, fmt.Errorf("%w: bai2 record on line %d", ErrUnknownRecord, rec.LineNum)
		}
		out := make([]string, nLines)
		if len(lineParts[0]) == 0 {
			out[0] = token("UNK", rec.Body, seed, 12) + lineSlashes[0]
		} else {
			lineParts[0][0] = "UNK"
			for i := 1; i < len(lineParts[0]); i++ {
				if strings.TrimSpace(lineParts[0][i]) != "" {
					lineParts[0][i] = token("UNK", lineParts[0][i], seed, 8)
				}
			}
			out[0] = strings.Join(lineParts[0], ",") + lineSlashes[0]
		}
		for i, cont := range rec.Continuations {
			payload := linePayloads[i+1]
			if strings.TrimSpace(payload) == "" {
				out[i+1] = cont.Raw
			} else {
				out[i+1] = "88," + token("UNK", payload, seed, 12) + lineSlashes[i+1]
			}
		}
		return out, nil
	}
}

func renderBAI2Parts(lineIdx int, parts []string, slash string) string {
	if lineIdx == 0 {
		return strings.Join(parts, ",") + slash
	}
	return "88," + strings.Join(parts, ",") + slash
}

func joinedLen(fields []string, slash string) int {
	return len(strings.Join(fields, ",")) + len(slash)
}

func redactPairAndFit(fields []string, idx1 int, p1 string, idx2 int, p2, seed, slash string, origLen int) {
	var orig1, orig2 string
	if len(fields) > idx1 && fields[idx1] != "" {
		orig1 = fields[idx1]
		fields[idx1] = token(p1, orig1, seed, 8)
	}
	if len(fields) > idx2 && fields[idx2] != "" {
		orig2 = fields[idx2]
		fields[idx2] = token(p2, orig2, seed, 8)
	}
	if origLen <= 80 && joinedLen(fields, slash) > 80 {
		if orig1 != "" {
			fields[idx1] = fitToken(p1, orig1, seed, len(orig1))
		}
		if joinedLen(fields, slash) > 80 && orig2 != "" {
			fields[idx2] = fitToken(p2, orig2, seed, len(orig2))
		}
	}
}

func isThreeUpperLetters(s string) bool {
	return len(s) == 3 &&
		s[0] >= 'A' && s[0] <= 'Z' &&
		s[1] >= 'A' && s[1] <= 'Z' &&
		s[2] >= 'A' && s[2] <= 'Z'
}

// RedactMT940 masks :20:, :21:, :25:, :25P:, :61: reference tails, and :86: narratives
// while preserving :60F:/:61:/:62F: dates, polarities, currencies, and amounts.
func RedactMT940(r io.Reader, w io.Writer, opts Options) error {
	unknownMode, err := normalizeUnknownMode(opts.UnknownMode)
	if err != nil {
		return err
	}
	stream, err := lexer.TokenizeMT940(r)
	if err != nil {
		return err
	}
	return redactMT940Stream(stream, w, opts, unknownMode)
}

// RedactMT940Bytes masks an in-memory SWIFT MT940 byte slice without copying it via io.ReadAll.
func RedactMT940Bytes(raw []byte, w io.Writer, opts Options) error {
	unknownMode, err := normalizeUnknownMode(opts.UnknownMode)
	if err != nil {
		return err
	}
	stream, err := lexer.TokenizeMT940Bytes(raw)
	if err != nil {
		return err
	}
	return redactMT940Stream(stream, w, opts, unknownMode)
}

func redactMT940Stream(stream *lexer.MT940Stream, w io.Writer, opts Options, unknownMode string) error {
	if len(stream.Statements) == 0 {
		return ErrUnsupportedFormat
	}
	seed := opts.Seed
	if seed == "" {
		seed = defaultSeed
	}
	le := stream.LineEnd

	var out strings.Builder
	for i, stmt := range stream.Statements {
		if stmt.Header != "" {
			for _, hl := range strings.Split(stmt.Header, "\n") {
				cleanHL := redactMT940HeaderLine(hl, seed, opts.RedactRouting)
				if idx := strings.Index(cleanHL, "{4:"); idx >= 0 {
					out.WriteString(cleanHL[:idx+3])
					out.WriteString(le)
				} else {
					out.WriteString(cleanHL)
					out.WriteString(le)
				}
			}
		}
		for _, tag := range stmt.Tags {
			switch tag.Tag {
			case "20":
				out.WriteString(":20:" + token("REF", tag.Value, seed, 10) + le)
			case "21":
				out.WriteString(":21:" + token("REL", tag.Value, seed, 10) + le)
			case "25":
				out.WriteString(":25:" + token("IBAN", tag.Value, seed, 12) + le)
			case "25P":
				parts := strings.SplitN(tag.Value, "\n", 2)
				masked := token("IBAN", parts[0], seed, 12)
				if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
					bicLine := strings.TrimSpace(parts[1])
					if opts.RedactRouting {
						masked += le + iban.SyntheticBIC(bicLine, seed)
					} else {
						masked += le + bicLine
					}
				}
				out.WriteString(":25P:" + masked + le)
			case "61":
				out.WriteString(":61:" + redactMT940Line61(tag.Value, seed) + le)
			case "86":
				out.WriteString(":86:" + token("NARR", tag.Value, seed, 16) + le)
			case "28", "28C", "60F", "60M", "62F", "62M", "64", "65":
				for _, rl := range tag.RawLines {
					out.WriteString(rl + le)
				}
			default:
				if unknownMode != "mask" {
					return fmt.Errorf("%w: mt940 tag :%s: line %d", ErrUnknownRecord, tag.Tag, tag.LineNum)
				}
				out.WriteString(":" + tag.Tag + ":" + token("TAG", tag.Value, seed, 12) + le)
			}
		}
		if stmt.Trailer != "" {
			out.WriteString(stmt.Trailer + le)
		} else if i < len(stream.Statements)-1 && stmt.Header != "" {
			out.WriteString("-" + le)
		}
	}

	_, err := io.WriteString(w, out.String())
	return err
}

func redactMT940Line61(val string, seed string) string {
	lines := strings.Split(val, "\n")
	first := strings.TrimSpace(lines[0])
	if len(first) < 12 {
		return token("RAW61", val, seed, 12)
	}
	pos := 6
	if pos+4 <= len(first) && isDigits(first[pos:pos+4]) {
		pos += 4
	}
	switch {
	case pos+2 <= len(first) && (first[pos:pos+2] == "RC" || first[pos:pos+2] == "RD"):
		pos += 2
	case pos < len(first) && (first[pos] == 'C' || first[pos] == 'D'):
		pos++
	default:
		return token("RAW61", val, seed, 12)
	}
	if pos < len(first) && ((first[pos] >= 'A' && first[pos] <= 'Z') || (first[pos] >= 'a' && first[pos] <= 'z')) {
		pos++
	}
	for pos < len(first) && ((first[pos] >= '0' && first[pos] <= '9') || first[pos] == ',' || first[pos] == '.') {
		pos++
	}
	// Preserve 4-char SWIFT tx type (e.g. NTRF, NMSC).
	if pos+4 <= len(first) {
		pos += 4
	} else {
		pos = len(first)
	}
	prefix := first[:pos]
	refTail := strings.TrimSpace(first[pos:])
	if len(lines) > 1 {
		refTail = strings.TrimSpace(refTail + " " + strings.Join(lines[1:], " "))
	}
	if refTail == "" {
		return prefix
	}
	return prefix + token("R", refTail, seed, 8)
}

func redactMT940HeaderLine(line, seed string, redactRouting bool) string {
	var out strings.Builder
	i := 0
	for i < len(line) {
		if line[i] != '{' {
			out.WriteByte(line[i])
			i++
			continue
		}
		end := consumeBalancedFIN(line[i:])
		if end <= 0 {
			out.WriteString(line[i:])
			break
		}
		blk := line[i : i+end]
		i += end
		switch {
		case strings.HasPrefix(blk, "{3:"):
			out.WriteString(redactMT940Block3(blk, seed))
		case redactRouting && (strings.HasPrefix(blk, "{1:F01") || strings.HasPrefix(blk, "{1:F21")) && len(blk) >= 19:
			lt := synthLT12(blk[6:18], seed)
			out.WriteString(blk[:6] + lt + blk[18:])
		case redactRouting && (strings.HasPrefix(blk, "{2:I940") || strings.HasPrefix(blk, "{2:I950")) && len(blk) >= 20:
			lt := synthLT12(blk[7:19], seed)
			out.WriteString(blk[:7] + lt + blk[19:])
		case redactRouting && (strings.HasPrefix(blk, "{2:O940") || strings.HasPrefix(blk, "{2:O950")) && len(blk) >= 30:
			lt := synthLT12(blk[17:29], seed)
			out.WriteString(blk[:17] + lt + blk[29:])
		default:
			out.WriteString(blk)
		}
	}
	return out.String()
}

func consumeBalancedFIN(s string) int {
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

func synthLT12(origLT, seed string) string {
	bic := iban.SyntheticBIC(origLT[:8]+"XXX", seed)
	branch := "XXX"
	if len(origLT) == 12 {
		branch = origLT[9:12]
		if branch != "XXX" {
			branch = digestHex("BR", branch, seed)[:3]
		}
	}
	return bic[:8] + "A" + branch
}

func redactMT940Block3(blk, seed string) string {
	// blk has form `{3:{tag:val}...}`
	if len(blk) < 4 || !strings.HasPrefix(blk, "{3:") || !strings.HasSuffix(blk, "}") {
		return blk
	}
	inner := blk[3 : len(blk)-1]
	var out strings.Builder
	out.WriteString("{3:")
	pos := 0
	for pos < len(inner) {
		if inner[pos] != '{' {
			out.WriteByte(inner[pos])
			pos++
			continue
		}
		end := consumeBalancedFIN(inner[pos:])
		if end <= 0 {
			out.WriteString(inner[pos:])
			break
		}
		sub := inner[pos : pos+end]
		pos += end
		colon := strings.IndexByte(sub, ':')
		if colon <= 1 || !strings.HasSuffix(sub, "}") {
			out.WriteString(sub)
			continue
		}
		tag := sub[1:colon]
		val := sub[colon+1 : len(sub)-1]
		switch tag {
		case "108":
			out.WriteString("{108:" + token("MUR", val, seed, 12) + "}")
		case "121":
			out.WriteString("{121:" + syntheticUUIDv4(val, seed) + "}")
		case "115":
			out.WriteString("{115:" + token("A115", val, seed, 10) + "}")
		default:
			out.WriteString(sub)
		}
	}
	out.WriteByte('}')
	return out.String()
}

func digestHex(prefix, input, seed string) string {
	h := sha256.New()
	h.Write([]byte(seed))
	h.Write([]byte{0})
	h.Write([]byte(prefix))
	h.Write([]byte{0})
	h.Write([]byte(strings.TrimSpace(input)))
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil)))
}

func token(prefix, input, seed string, hexLen int) string {
	sum := digestHex(prefix, input, seed)
	return prefix + "_" + sum[:min(hexLen, len(sum))]
}

func fitToken(prefix, input, seed string, maxLen int) string {
	sum := digestHex(prefix, input, seed)
	if maxLen <= 1 {
		return sum[:1]
	}
	return prefix[:1] + sum[:min(maxLen-1, len(sum))]
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
