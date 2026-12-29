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
	for _, p := range []string{"02,", "03,", "16,", "49,", "88,", "98,", "99,"} {
		if bytes.HasPrefix(trimmed, []byte(p)) {
			return FormatBAI2
		}
	}
	if bytes.HasPrefix(trimmed, []byte("{1:")) ||
		bytes.HasPrefix(trimmed, []byte("{2:")) ||
		bytes.HasPrefix(trimmed, []byte("{3:")) ||
		bytes.HasPrefix(trimmed, []byte("{4:")) ||
		bytes.HasPrefix(trimmed, []byte(":20:")) {
		return FormatMT940
	}
	for _, p := range []string{":21:", ":25:", ":25P:", ":28:", ":28C:", ":60F:", ":60M:", ":61:", ":62F:", ":62M:"} {
		if bytes.HasPrefix(trimmed, []byte(p)) {
			return FormatMT940
		}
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
	lim := audit.EffectiveMaxStreamBytes()
	raw, err := io.ReadAll(io.LimitReader(r, lim+1))
	if err != nil {
		return "", fmt.Errorf("read input: %w", err)
	}
	if int64(len(raw)) > lim {
		return "", fmt.Errorf("input stream exceeds maximum size of %d bytes", lim)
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
	lim := audit.EffectiveMaxStreamBytes()
	raw, err := io.ReadAll(io.LimitReader(r, lim+1))
	if err != nil {
		return fmt.Errorf("read bai2 stream: %w", err)
	}
	if int64(len(raw)) > lim {
		return fmt.Errorf("bai2 stream exceeds maximum size of %d bytes", lim)
	}
	stream, err := lexer.TokenizeBAI2Bytes(raw)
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
	if lim := audit.EffectiveMaxStreamBytes(); int64(len(raw)) > lim {
		return fmt.Errorf("bai2 stream exceeds maximum size of %d bytes", lim)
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
		expectedFields := 3
		if rec.Code != "49" {
			expectedFields = 4
		}
		out := make([]string, nLines)
		hasBadTrailer := len(lineParts[0]) > expectedFields
		for i := 1; i < len(lineParts[0]) && i < expectedFields; i++ {
			t := strings.TrimSpace(lineParts[0][i])
			if t == "" {
				continue
			}
			if i == 1 {
				if !isSignedDigits(t) {
					hasBadTrailer = true
				}
			} else if !isDigits(t) {
				hasBadTrailer = true
			}
		}
		for ci := range rec.Continuations {
			if strings.TrimSpace(linePayloads[ci+1]) != "" {
				hasBadTrailer = true
			}
		}
		if hasBadTrailer {
			if unknownMode != "mask" {
				return nil, fmt.Errorf("%w: bai2 trailer record %s has unexpected fields on line %d", ErrUnknownRecord, rec.Code, rec.LineNum)
			}
			for i := 1; i < len(lineParts[0]); i++ {
				t := strings.TrimSpace(lineParts[0][i])
				if t == "" {
					continue
				}
				valid := i < expectedFields && ((i == 1 && isSignedDigits(t)) || (i > 1 && isDigits(t)))
				if !valid {
					lineParts[0][i] = token("TRL", t, seed, 8)
				}
			}
			out[0] = strings.Join(lineParts[0], ",") + lineSlashes[0]
			for ci, cont := range rec.Continuations {
				payload := linePayloads[ci+1]
				if strings.TrimSpace(payload) == "" {
					out[ci+1] = cont.Raw
				} else {
					out[ci+1] = "88," + token("TRL", payload, seed, 12) + lineSlashes[ci+1]
				}
			}
			return out, nil
		}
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
		origLine0 := make([]string, len(lineParts[0]))
		copy(origLine0, lineParts[0])
		redactPairAndFit(lineParts[0], 1, p1, 2, p2, seed, lineSlashes[0], lineOrigLens[0])
		// Scrub non-numeric/non-currency header metadata on line 0 (e.g. alphanumeric 01 file_id).
		line0Masked := make([]int, 0)
		for pi := 3; pi < len(lineParts[0]); pi++ {
			trimmed := strings.TrimSpace(lineParts[0][pi])
			if trimmed == "" || isDigits(trimmed) {
				continue
			}
			if rec.Code == "02" && pi == 6 && isThreeUpperLetters(trimmed) {
				continue
			}
			lineParts[0][pi] = token("HDR", trimmed, seed, 8)
			line0Masked = append(line0Masked, pi)
		}
		if lineOrigLens[0] <= 80 && joinedLen(lineParts[0], lineSlashes[0]) > 80 {
			for _, pi := range line0Masked {
				origTrimmed := strings.TrimSpace(origLine0[pi])
				lineParts[0][pi] = fitToken("HDR", origTrimmed, seed, len(origTrimmed))
				if joinedLen(lineParts[0], lineSlashes[0]) <= 80 {
					break
				}
			}
		}

		out := make([]string, nLines)
		out[0] = strings.Join(lineParts[0], ",") + lineSlashes[0]

		for ci, cont := range rec.Continuations {
			lineIdx := ci + 1
			if strings.TrimSpace(linePayloads[lineIdx]) == "" {
				// Preserve prevBody/prevLast across empty 88/ lines so a pending trailing-comma
				// deferral of Receiver/Originator ID is not lost.
				out[lineIdx] = cont.Raw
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
		// Merge logical fields across 03 and all its 88 continuations with per-field ownership
		// so we can redact account number (even when deferred after whitespace `03, /`) and
		// validate/mask every summary tuple field (including item_count and non-deferred 88 lines).
		merged := make([]string, len(lineParts[0]))
		copy(merged, lineParts[0])
		owners := make([]bai2FieldLoc, len(lineParts[0]))
		for i := range lineParts[0] {
			owners[i] = bai2FieldLoc{lineIdx: 0, partIdx: i}
		}
		prevBody := strings.TrimRight(rec.Body, " \t")
		for ci, cont := range rec.Continuations {
			lineIdx := ci + 1
			if strings.TrimSpace(linePayloads[lineIdx]) == "" {
				continue
			}
			// Drop trailing empty slot when previous physical line ended with `,/` (or whitespace-only field 1 `03, /`).
			if strings.HasSuffix(prevBody, ",") && len(merged) > 0 && strings.TrimSpace(merged[len(merged)-1]) == "" {
				merged = merged[:len(merged)-1]
				owners = owners[:len(owners)-1]
			} else if len(merged) == 2 && strings.TrimSpace(merged[1]) == "" {
				merged = merged[:1]
				owners = owners[:1]
			}
			for pi, v := range lineParts[lineIdx] {
				merged = append(merged, v)
				owners = append(owners, bai2FieldLoc{lineIdx: lineIdx, partIdx: pi})
			}
			prevBody = strings.TrimRight(cont.Body, " \t")
		}

		origLineParts := make([][]string, nLines)
		for i := 0; i < nLines; i++ {
			origLineParts[i] = make([]string, len(lineParts[i]))
			copy(origLineParts[i], lineParts[i])
		}
		maskedLocs := make(map[int][]bai2FieldLoc)
		maskedPrefix := make(map[bai2FieldLoc]string)
		markMask := func(loc bai2FieldLoc, pref string) {
			orig := strings.TrimSpace(origLineParts[loc.lineIdx][loc.partIdx])
			if orig == "" {
				return
			}
			hexLen := 8
			if pref == "ACT" {
				hexLen = 10
			}
			lineParts[loc.lineIdx][loc.partIdx] = token(pref, orig, seed, hexLen)
			maskedLocs[loc.lineIdx] = append(maskedLocs[loc.lineIdx], loc)
			maskedPrefix[loc] = pref
		}

		// Field 1: Account Number (always masked).
		if len(merged) > 1 && strings.TrimSpace(merged[1]) != "" {
			markMask(owners[1], "ACT")
		}
		// Field 2: Optional 3-letter ISO currency code.
		if len(merged) > 2 {
			ccy := strings.TrimSpace(merged[2])
			if ccy != "" && !isThreeUpperLetters(ccy) {
				if unknownMode != "mask" {
					return nil, fmt.Errorf("%w: bai2 record 03 invalid currency field on line %d", ErrUnknownRecord, rec.LineNum)
				}
				markMask(owners[2], "F03")
			}
		}
		// Fields 3+: Summary tuples (type_code, amount, item_count, funds_type[, availability...]).
		idx := 3
		for idx < len(merged) {
			tc := strings.TrimSpace(merged[idx])
			if tc == "" && idx == len(merged)-1 {
				break
			}
			if len(tc) != 3 || !isDigits(tc) {
				if unknownMode != "mask" {
					return nil, fmt.Errorf("%w: bai2 record 03 invalid summary type code on line %d", ErrUnknownRecord, rec.LineNum)
				}
				for k := idx; k < len(merged); k++ {
					markMask(owners[k], "F03")
				}
				break
			}
			// Amount (idx+1)
			if idx+1 < len(merged) {
				amt := strings.TrimSpace(merged[idx+1])
				if amt != "" && !isSignedDigits(amt) {
					if unknownMode != "mask" {
						return nil, fmt.Errorf("%w: bai2 record 03 invalid summary amount on line %d", ErrUnknownRecord, rec.LineNum)
					}
					markMask(owners[idx+1], "F03")
				}
			}
			// Item count (idx+2)
			if idx+2 < len(merged) {
				cnt := strings.TrimSpace(merged[idx+2])
				if cnt != "" && !isDigits(cnt) {
					if unknownMode != "mask" {
						return nil, fmt.Errorf("%w: bai2 record 03 invalid summary item_count on line %d", ErrUnknownRecord, rec.LineNum)
					}
					markMask(owners[idx+2], "F03")
				}
			}
			if idx+3 >= len(merged) {
				break
			}
			_, nextIdx, fErr := lexer.ConsumeFundsFields(merged, idx+3)
			if fErr != "" {
				if unknownMode != "mask" {
					return nil, fmt.Errorf("%w: bai2 record 03 invalid funds field on line %d", ErrUnknownRecord, rec.LineNum)
				}
				for k := idx + 3; k < len(merged); k++ {
					markMask(owners[k], "F03")
				}
				break
			}
			idx = nextIdx
		}

		// Fit any masked fields back within column 80 when the original line was <= 80 chars.
		out := make([]string, nLines)
		for lIdx := 0; lIdx < nLines; lIdx++ {
			if lIdx > 0 && strings.TrimSpace(linePayloads[lIdx]) == "" {
				out[lIdx] = rec.Continuations[lIdx-1].Raw
				continue
			}
			lineStr := renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
			if lineOrigLens[lIdx] <= 80 && len(lineStr) > 80 {
				for _, loc := range maskedLocs[lIdx] {
					orig := strings.TrimSpace(origLineParts[loc.lineIdx][loc.partIdx])
					lineParts[loc.lineIdx][loc.partIdx] = fitToken(maskedPrefix[loc], orig, seed, len(orig))
					lineStr = renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
					if len(lineStr) <= 80 {
						break
					}
				}
			}
			out[lIdx] = lineStr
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
		for contIdx < len(rec.Continuations) && (isTruncatedFundsErr(fErr) || (strings.HasSuffix(prevBody, ",") && (fErr != "" || len(merged) <= nextIdx+1))) {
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

		// Fail closed or mask all non-structural fields if FundsType/availability parsing failed,
		// or if type_code/amount itself is non-numeric.
		badHeader := fErr != ""
		if !badHeader && len(merged) > 1 && strings.TrimSpace(merged[1]) != "" && (len(strings.TrimSpace(merged[1])) != 3 || !isDigits(strings.TrimSpace(merged[1]))) {
			badHeader = true
		}
		if !badHeader && len(merged) > 2 && strings.TrimSpace(merged[2]) != "" && !isSignedDigits(strings.TrimSpace(merged[2])) {
			badHeader = true
		}
		if badHeader {
			if unknownMode != "mask" {
				return nil, fmt.Errorf("%w: bai2 record 16 invalid funds or header field on line %d", ErrUnknownRecord, rec.LineNum)
			}
			origParts := make([][]string, contIdx+1)
			for lIdx := 0; lIdx <= contIdx; lIdx++ {
				origParts[lIdx] = make([]string, len(lineParts[lIdx]))
				copy(origParts[lIdx], lineParts[lIdx])
			}
			maskedLocs := make(map[int][]bai2FieldLoc)
			for k := 1; k < len(merged); k++ {
				loc := owners[k]
				orig := strings.TrimSpace(merged[k])
				if orig == "" {
					continue
				}
				if k == 1 && len(orig) == 3 && isDigits(orig) {
					continue
				}
				if k == 2 && isSignedDigits(orig) {
					continue
				}
				lineParts[loc.lineIdx][loc.partIdx] = token("F16", orig, seed, 8)
				maskedLocs[loc.lineIdx] = append(maskedLocs[loc.lineIdx], loc)
			}
			for lIdx := 0; lIdx <= contIdx; lIdx++ {
				lineStr := renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
				if lineOrigLens[lIdx] <= 80 && len(lineStr) > 80 {
					for _, loc := range maskedLocs[lIdx] {
						orig := strings.TrimSpace(origParts[loc.lineIdx][loc.partIdx])
						lineParts[loc.lineIdx][loc.partIdx] = fitToken("F16", orig, seed, len(orig))
						lineStr = renderBAI2Parts(lIdx, lineParts[lIdx], lineSlashes[lIdx])
						if len(lineStr) <= 80 {
							break
						}
					}
				}
			}
		} else if len(merged) >= 4 {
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

func isSignedDigits(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
	} else if s[len(s)-1] == '-' || s[len(s)-1] == '+' {
		s = s[:len(s)-1]
	}
	return isDigits(s)
}

func isTruncatedFundsErr(fErr string) bool {
	return fErr == "funds type V expects value date and time" ||
		fErr == "funds type S expects 3 availability amounts" ||
		fErr == "funds type D expects distribution count" ||
		fErr == "funds type D availability pairs truncated"
}

// RedactMT940 masks :20:, :21:, :25:, :25P:, :61: reference tails, and :86: narratives
// while preserving :60F:/:61:/:62F: dates, polarities, currencies, and amounts.
func RedactMT940(r io.Reader, w io.Writer, opts Options) error {
	unknownMode, err := normalizeUnknownMode(opts.UnknownMode)
	if err != nil {
		return err
	}
	lim := audit.EffectiveMaxStreamBytes()
	raw, err := io.ReadAll(io.LimitReader(r, lim+1))
	if err != nil {
		return fmt.Errorf("read mt940 stream: %w", err)
	}
	if int64(len(raw)) > lim {
		return fmt.Errorf("mt940 stream exceeds maximum size of %d bytes", lim)
	}
	stream, err := lexer.TokenizeMT940Bytes(raw)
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
	if lim := audit.EffectiveMaxStreamBytes(); int64(len(raw)) > lim {
		return fmt.Errorf("mt940 stream exceeds maximum size of %d bytes", lim)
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
				cleanHL, err := redactMT940HeaderLine(hl, seed, opts.RedactRouting, unknownMode)
				if err != nil {
					return err
				}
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
				parts := strings.Split(strings.ReplaceAll(tag.Value, "\r\n", "\n"), "\n")
				masked := token("IBAN", parts[0], seed, 12)
				if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
					bicLine := strings.TrimSpace(parts[1])
					if opts.RedactRouting {
						masked += le + iban.SyntheticBIC(bicLine, seed)
					} else if iban.IsValidBIC(bicLine) {
						masked += le + bicLine
					} else {
						masked += le + token("BIC", bicLine, seed, 11)
					}
				}
				for extraIdx := 2; extraIdx < len(parts); extraIdx++ {
					if strings.TrimSpace(parts[extraIdx]) != "" {
						masked += le + token("TAG", parts[extraIdx], seed, 12)
					}
				}
				out.WriteString(":25P:" + masked + le)
			case "61":
				out.WriteString(":61:" + redactMT940Line61(tag.Value, seed) + le)
			case "86":
				out.WriteString(":86:" + token("NARR", tag.Value, seed, 16) + le)
			case "28", "28C":
				if _, _, _, ok := audit.ParseMT940Tag28C(tag.Value); !ok || len(tag.RawLines) > 1 {
					if unknownMode != "mask" {
						return fmt.Errorf("%w: mt940 tag :%s: invalid or multi-line on line %d", ErrUnknownRecord, tag.Tag, tag.LineNum)
					}
					out.WriteString(":" + tag.Tag + ":" + token("TAG", tag.Value, seed, 12) + le)
					continue
				}
				out.WriteString(tag.RawLines[0] + le)
			case "60F", "60M", "62F", "62M", "64", "65":
				if _, err := audit.ParseMT940Balance(tag.Tag, tag.Value); err != nil || len(tag.RawLines) > 1 {
					if unknownMode != "mask" {
						return fmt.Errorf("%w: mt940 tag :%s: invalid or multi-line on line %d", ErrUnknownRecord, tag.Tag, tag.LineNum)
					}
					out.WriteString(":" + tag.Tag + ":" + token("TAG", tag.Value, seed, 12) + le)
					continue
				}
				out.WriteString(tag.RawLines[0] + le)
			case "13D":
				if len(tag.RawLines) > 1 || !isValidMT940Tag13D(tag.Value) {
					if unknownMode != "mask" {
						return fmt.Errorf("%w: mt940 tag :13D: invalid or multi-line on line %d", ErrUnknownRecord, tag.LineNum)
					}
					out.WriteString(":13D:" + token("TAG", tag.Value, seed, 12) + le)
					continue
				}
				out.WriteString(tag.RawLines[0] + le)
			case "34F":
				if len(tag.RawLines) > 1 || !isValidMT940Tag34F(tag.Value) {
					if unknownMode != "mask" {
						return fmt.Errorf("%w: mt940 tag :34F: invalid or multi-line on line %d", ErrUnknownRecord, tag.LineNum)
					}
					out.WriteString(":34F:" + token("TAG", tag.Value, seed, 12) + le)
					continue
				}
				out.WriteString(tag.RawLines[0] + le)
			case "90D", "90C":
				if len(tag.RawLines) > 1 || !isValidMT940Tag90(tag.Value) {
					if unknownMode != "mask" {
						return fmt.Errorf("%w: mt940 tag :%s: invalid or multi-line on line %d", ErrUnknownRecord, tag.Tag, tag.LineNum)
					}
					out.WriteString(":" + tag.Tag + ":" + token("TAG", tag.Value, seed, 12) + le)
					continue
				}
				out.WriteString(tag.RawLines[0] + le)
			default:
				if unknownMode != "mask" {
					return fmt.Errorf("%w: mt940 tag :%s: line %d", ErrUnknownRecord, tag.Tag, tag.LineNum)
				}
				out.WriteString(":" + tag.Tag + ":" + token("TAG", tag.Value, seed, 12) + le)
			}
		}
		if stmt.Trailer != "" {
			cleanTrl, err := redactMT940Trailer(stmt.Trailer, seed, unknownMode)
			if err != nil {
				return err
			}
			out.WriteString(cleanTrl + le)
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
	case pos+2 <= len(first) && (first[pos:pos+2] == "RC" || first[pos:pos+2] == "RD" || first[pos:pos+2] == "EC" || first[pos:pos+2] == "ED"):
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
	// Preserve 4-char SWIFT tx type only when it strictly matches [SNF][A-Z0-9]{3} (e.g. NTRF, NMSC).
	if pos+4 <= len(first) && isValidMT940TxType(first[pos:pos+4]) {
		pos += 4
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

func redactMT940HeaderLine(line, seed string, redactRouting bool, unknownMode string) (string, error) {
	var out strings.Builder
	i := 0
	for i < len(line) {
		if line[i] != '{' {
			out.WriteByte(line[i])
			i++
			continue
		}
		if strings.HasPrefix(line[i:], "{4:") {
			out.WriteString("{4:")
			break
		}
		end := consumeBalancedFIN(line[i:])
		if end <= 0 {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unbalanced MT940 FIN header block", ErrUnknownRecord)
			}
			out.WriteString(token("HDR", line[i:], seed, 12))
			break
		}
		blk := line[i : i+end]
		i += end
		switch {
		case strings.HasPrefix(blk, "{3:"):
			cleanB3, err := redactMT940Block3(blk, seed, unknownMode)
			if err != nil {
				return "", err
			}
			out.WriteString(cleanB3)
		case strings.HasPrefix(blk, "{5:") && strings.HasSuffix(blk, "}"):
			cleanB5, err := redactMT940Block5(blk, seed, unknownMode)
			if err != nil {
				return "", err
			}
			out.WriteString(cleanB5)
		case redactRouting && (strings.HasPrefix(blk, "{1:F01") || strings.HasPrefix(blk, "{1:F21")) && len(blk) >= 19:
			lt := synthLT12(blk[6:18], seed)
			out.WriteString(blk[:6] + lt + blk[18:])
		case redactRouting && (strings.HasPrefix(blk, "{2:I940") || strings.HasPrefix(blk, "{2:I950") || strings.HasPrefix(blk, "{2:I942")) && len(blk) >= 20:
			lt := synthLT12(blk[7:19], seed)
			out.WriteString(blk[:7] + lt + blk[19:])
		case redactRouting && (strings.HasPrefix(blk, "{2:O940") || strings.HasPrefix(blk, "{2:O950") || strings.HasPrefix(blk, "{2:O942")) && len(blk) >= 30:
			lt := synthLT12(blk[17:29], seed)
			out.WriteString(blk[:17] + lt + blk[29:])
		case strings.HasPrefix(blk, "{1:") || strings.HasPrefix(blk, "{2:"):
			if isValidMT940HeaderBlock12(blk) {
				out.WriteString(blk)
			} else if unknownMode != "mask" {
				return "", fmt.Errorf("%w: malformed MT940 FIN Block 1/2 header", ErrUnknownRecord)
			} else {
				out.WriteString(token("HDR", blk, seed, 12))
			}
		default:
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unknown MT940 FIN header block", ErrUnknownRecord)
			}
			out.WriteString(token("HDR", blk, seed, 12))
		}
	}
	return out.String(), nil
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

func isShortUpperAlnum(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func isValidMT940HeaderBlock12(blk string) bool {
	if len(blk) < 6 || !strings.HasSuffix(blk, "}") {
		return false
	}
	inner := blk[3 : len(blk)-1]
	if strings.HasPrefix(blk, "{1:") {
		if len(inner) < 8 || len(inner) > 40 || (!strings.HasPrefix(inner, "F01") && !strings.HasPrefix(inner, "F21")) {
			return false
		}
	} else if strings.HasPrefix(blk, "{2:") {
		if len(inner) < 12 || len(inner) > 64 || (inner[0] != 'I' && inner[0] != 'O') {
			return false
		}
	} else {
		return false
	}
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func redactMT940Block3(blk, seed, unknownMode string) (string, error) {
	// blk has form `{3:{tag:val}...}`
	if len(blk) < 4 || !strings.HasPrefix(blk, "{3:") || !strings.HasSuffix(blk, "}") {
		if unknownMode != "mask" {
			return "", fmt.Errorf("%w: malformed MT940 Block 3", ErrUnknownRecord)
		}
		return token("B3", blk, seed, 12), nil
	}
	inner := blk[3 : len(blk)-1]
	var out strings.Builder
	out.WriteString("{3:")
	pos := 0
	for pos < len(inner) {
		if inner[pos] != '{' {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unexpected content in MT940 Block 3", ErrUnknownRecord)
			}
			out.WriteString(token("B3", inner[pos:], seed, 12))
			break
		}
		end := consumeBalancedFIN(inner[pos:])
		if end <= 0 {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unbalanced MT940 Block 3 sub-tag", ErrUnknownRecord)
			}
			out.WriteString(token("B3", inner[pos:], seed, 12))
			break
		}
		sub := inner[pos : pos+end]
		pos += end
		colon := strings.IndexByte(sub, ':')
		if colon <= 1 || !strings.HasSuffix(sub, "}") {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: malformed MT940 Block 3 sub-tag", ErrUnknownRecord)
			}
			out.WriteString(token("B3", sub, seed, 12))
			continue
		}
		tag := sub[1:colon]
		val := sub[colon+1 : len(sub)-1]
		switch tag {
		case "103", "111", "113", "119":
			if isShortUpperAlnum(val, 8) {
				out.WriteString(sub)
			} else if unknownMode != "mask" {
				return "", fmt.Errorf("%w: invalid MT940 Block 3 tag %q value", ErrUnknownRecord, tag)
			} else {
				out.WriteString("{" + tag + ":" + token("B3", val, seed, 12) + "}")
			}
		case "108":
			out.WriteString("{108:" + token("MUR", val, seed, 12) + "}")
		case "121":
			out.WriteString("{121:" + syntheticUUIDv4(val, seed) + "}")
		case "115":
			out.WriteString("{115:" + token("A115", val, seed, 10) + "}")
		case "433":
			out.WriteString("{433:" + token("A433", val, seed, 12) + "}")
		case "434":
			out.WriteString("{434:" + token("A434", val, seed, 12) + "}")
		default:
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unknown MT940 Block 3 tag %q", ErrUnknownRecord, tag)
			}
			out.WriteString("{" + tag + ":" + token("B3", val, seed, 12) + "}")
		}
	}
	out.WriteByte('}')
	return out.String(), nil
}

func redactMT940Trailer(trailer, seed, unknownMode string) (string, error) {
	var out strings.Builder
	i := 0
	for i < len(trailer) {
		if trailer[i] != '{' {
			out.WriteByte(trailer[i])
			i++
			continue
		}
		end := consumeBalancedFIN(trailer[i:])
		if end <= 0 {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unbalanced MT940 FIN trailer block", ErrUnknownRecord)
			}
			out.WriteString(token("TRL", trailer[i:], seed, 12))
			break
		}
		blk := trailer[i : i+end]
		i += end
		if strings.HasPrefix(blk, "{5:") && strings.HasSuffix(blk, "}") {
			cleanB5, err := redactMT940Block5(blk, seed, unknownMode)
			if err != nil {
				return "", err
			}
			out.WriteString(cleanB5)
		} else {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unknown MT940 FIN trailer block", ErrUnknownRecord)
			}
			out.WriteString(token("TRL", blk, seed, 12))
		}
	}
	return out.String(), nil
}

func redactMT940Block5(blk, seed, unknownMode string) (string, error) {
	inner := blk[3 : len(blk)-1]
	var out strings.Builder
	out.WriteString("{5:")
	pos := 0
	for pos < len(inner) {
		if inner[pos] != '{' {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unexpected content in MT940 Block 5", ErrUnknownRecord)
			}
			out.WriteString(token("B5", inner[pos:], seed, 12))
			break
		}
		end := consumeBalancedFIN(inner[pos:])
		if end <= 0 {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unbalanced MT940 Block 5 sub-tag", ErrUnknownRecord)
			}
			out.WriteString(token("B5", inner[pos:], seed, 12))
			break
		}
		sub := inner[pos : pos+end]
		pos += end
		colon := strings.IndexByte(sub, ':')
		if colon <= 1 || !strings.HasSuffix(sub, "}") {
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: malformed MT940 Block 5 sub-tag", ErrUnknownRecord)
			}
			out.WriteString(token("B5", sub, seed, 12))
			continue
		}
		tag := sub[1:colon]
		val := sub[colon+1 : len(sub)-1]
		switch tag {
		case "CHK", "MAC", "PAC", "PDE", "PDM", "DLM", "MRF", "SYS", "TNG":
			if val == "" || (tag == "CHK" && len(val) == 12 && isHexString(val)) {
				out.WriteString(sub)
				continue
			}
			out.WriteString("{" + tag + ":" + token("B5", val, seed, 12) + "}")
		default:
			if unknownMode != "mask" {
				return "", fmt.Errorf("%w: unknown MT940 Block 5 tag %q", ErrUnknownRecord, tag)
			}
			out.WriteString("{" + tag + ":" + token("B5", val, seed, 12) + "}")
		}
	}
	out.WriteByte('}')
	return out.String(), nil
}

func isHexString(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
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

func isValidMT940Tag13D(val string) bool {
	s := strings.TrimSpace(val)
	if len(s) != 15 {
		return false
	}
	if !isDigits(s[:10]) || (s[10] != '+' && s[10] != '-') || !isDigits(s[11:15]) {
		return false
	}
	return true
}

func isValidMT940Tag34F(val string) bool {
	s := strings.TrimSpace(val)
	if len(s) < 5 || !isThreeUpperLetters(s[:3]) {
		return false
	}
	rest := s[3:]
	if rest[0] == 'C' || rest[0] == 'D' {
		rest = rest[1:]
	}
	return isMT940AmountChars(rest)
}

func isValidMT940Tag90(val string) bool {
	s := strings.TrimSpace(val)
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || i+3 >= len(s) || !isThreeUpperLetters(s[i:i+3]) {
		return false
	}
	return isMT940AmountChars(s[i+3:])
}

func isMT940AmountChars(s string) bool {
	if s == "" || len(s) > 15 {
		return false
	}
	commas := 0
	digits := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		} else if s[i] == ',' {
			commas++
		} else {
			return false
		}
	}
	return digits > 0 && commas <= 1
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
