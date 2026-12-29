package redact

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

func TestRedactPureHelpersKillers(t *testing.T) {
	// isPAIN001XMLHeader & hasXMLNamespace exact boundaries.
	if isPAIN001XMLHeader("<CSTMRPMTSTS>") {
		t.Fatal("CSTMRPMTSTS must return false")
	}
	if isPAIN001XMLHeader(`<DOCUMENT XMLNS="URN:PAIN.002.001.03">`) {
		t.Fatal("PAIN.002 namespace must return false")
	}
	if !isPAIN001XMLHeader(`<P:CSTMRCDTTRFINITN>`) {
		t.Fatal("prefixed CSTMRCDTTRFINITN should return true")
	}
	if !isPAIN001XMLHeader(`<DOC XMLNS:A_0-9.Z = 'URN:PAIN.001.001.03'>`) {
		t.Fatal("single-quoted prefixed xmlns with spaces/digits/punct should return true")
	}
	if hasXMLNamespace("XMLNS", "PAIN") || hasXMLNamespace("XMLNS:", "PAIN") || hasXMLNamespace("XMLNS:A ", "PAIN") || hasXMLNamespace("XMLNS=", "PAIN") || hasXMLNamespace("XMLNS=\"", "PAIN") {
		t.Fatal("truncated xmlns strings must not match")
	}
	if hasXMLNamespace(`XMLNS="URN:FOO"`, "PAIN") {
		t.Fatal("non-matching xmlns must return false")
	}
	if !hasXMLNamespace(`XMLNS="URN:PAIN`, "PAIN") {
		t.Fatal("unclosed quote containing substr should return true")
	}
	if hasXMLNamespace(`XMLNS:A@="URN:PAIN"`, "PAIN") {
		t.Fatal("'@' is not a valid xmlns prefix char so '=' won't follow")
	}
	if hasXMLNamespace(`XMLNS:A[="URN:PAIN"`, "PAIN") {
		t.Fatal("'[' is not a valid xmlns prefix char")
	}

	// consumeBalancedFIN.
	if consumeBalancedFIN("") != 0 || consumeBalancedFIN("abc") != 0 || consumeBalancedFIN("{abc") != 0 {
		t.Fatal("invalid FIN blocks must return 0")
	}
	if got := consumeBalancedFIN("{3:{108:ABC}}rest"); got != len("{3:{108:ABC}}") {
		t.Fatalf("consumeBalancedFIN = %d", got)
	}

	// synthLT12: len 12 non-XXX branch vs XXX vs len 11.
	sXXX := synthLT12("DEUTDEFFXXXX", "seed")
	if len(sXXX) != 12 || sXXX[8] != 'A' || sXXX[9:] != "XXX" {
		t.Fatalf("synthLT12 XXX: %q", sXXX)
	}
	sBr := synthLT12("DEUTDEFFAB12", "seed")
	if len(sBr) != 12 || sBr[8] != 'A' || sBr[9:] == "B12" || sBr[9:] == "XXX" {
		t.Fatalf("synthLT12 non-XXX branch: %q", sBr)
	}
	s11 := synthLT12("DEUTDEFFXXX", "seed")
	if len(s11) != 12 || s11[9:] != "XXX" {
		t.Fatalf("synthLT12 len 11: %q", s11)
	}

	// isShortUpperAlnum exact boundaries.
	if !isShortUpperAlnum("AZ09", 4) || isShortUpperAlnum("", 4) || isShortUpperAlnum("ABCDE", 4) {
		t.Fatal("isShortUpperAlnum length boundaries failed")
	}
	for _, bad := range []string{"/", ":", "@", "[", "a"} {
		if isShortUpperAlnum(bad, 4) {
			t.Fatalf("isShortUpperAlnum(%q) = true", bad)
		}
	}

	// isThreeUpperLetters exact boundaries.
	for _, ok := range []string{"AAA", "AZZ", "ZAA", "ZZZ"} {
		if !isThreeUpperLetters(ok) {
			t.Fatalf("isThreeUpperLetters(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "AA", "AAAA", "@AA", "[AA", "A@A", "A[A", "AA@", "AA["} {
		if isThreeUpperLetters(bad) {
			t.Fatalf("isThreeUpperLetters(%q) = true", bad)
		}
	}

	// isHexString exact boundaries.
	if !isHexString("09AFaf") || isHexString("") {
		t.Fatal("isHexString valid/empty failed")
	}
	for _, bad := range []string{"/", ":", "@", "G", "`", "g"} {
		if isHexString(bad) {
			t.Fatalf("isHexString(%q) = true", bad)
		}
	}

	// isValidMT940TxType exact boundaries.
	for _, ok := range []string{"STRF", "NCHK", "F09Z"} {
		if !isValidMT940TxType(ok) {
			t.Fatalf("isValidMT940TxType(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "STR", "STRFX", "XTRF", "S/RF", "S:RF", "S@RF", "S[RF"} {
		if isValidMT940TxType(bad) {
			t.Fatalf("isValidMT940TxType(%q) = true", bad)
		}
	}

	// isValidMT940Tag13D exact boundaries.
	if !isValidMT940Tag13D(" 2612251200+0100 ") || !isValidMT940Tag13D("2612251200-0500") {
		t.Fatal("valid 13D rejected")
	}
	for _, bad := range []string{"", "2612251200+010", "2612251200*0100", "261225120a+0100", "2612251200+010a"} {
		if isValidMT940Tag13D(bad) {
			t.Fatalf("isValidMT940Tag13D(%q) = true", bad)
		}
	}

	// isValidMT940Tag34F exact boundaries.
	for _, ok := range []string{"EUR0,", "USDC10,5", "GBPD99,99"} {
		if !isValidMT940Tag34F(ok) {
			t.Fatalf("isValidMT940Tag34F(%q) = false", ok)
		}
	}
	for _, bad := range []string{"", "EUR1", "eur10,", "EU110,", "EURX10,"} {
		if isValidMT940Tag34F(bad) {
			t.Fatalf("isValidMT940Tag34F(%q) = true", bad)
		}
	}

	// isValidMT940Tag90 exact boundaries.
	if !isValidMT940Tag90("1EUR10,00") || !isValidMT940Tag90("12USD0,") {
		t.Fatal("valid tag 90 rejected")
	}
	for _, bad := range []string{"", "EUR10,", "1EUR", "1EU110,", "1EURx"} {
		if isValidMT940Tag90(bad) {
			t.Fatalf("isValidMT940Tag90(%q) = true", bad)
		}
	}

	// isMT940AmountChars exact boundaries (len 15 ok, 16 fail, 1 comma ok, 2 fail, 0 digits fail).
	if !isMT940AmountChars("09,") || !isMT940AmountChars(strings.Repeat("9", 15)) {
		t.Fatal("valid amount chars rejected")
	}
	for _, bad := range []string{"", strings.Repeat("9", 16), ",", "1,2,3", "/", ":", "1.2"} {
		if isMT940AmountChars(bad) {
			t.Fatalf("isMT940AmountChars(%q) = true", bad)
		}
	}

	// fitToken & isDigits & joinedLen.
	if got := fitToken("PREFIX", "v", "s", 1); len(got) != 1 {
		t.Fatalf("fitToken maxLen=1: %q", got)
	}
	if got := fitToken("PREFIX", "v", "s", 0); len(got) != 1 {
		t.Fatalf("fitToken maxLen=0: %q", got)
	}
	if got := fitToken("PREFIX", "v", "s", 6); len(got) != 6 || got[0] != 'P' {
		t.Fatalf("fitToken maxLen=6: %q", got)
	}
	if isDigits("") || !isDigits("09") || isDigits("/") || isDigits(":") {
		t.Fatal("isDigits boundary check failed")
	}
	if got := joinedLen([]string{"a", "bb"}, "/"); got != 5 {
		t.Fatalf("joinedLen = %d, want 5", got)
	}
}

func TestRedactBlock3Block5AndStreamLimits(t *testing.T) {
	// Block 3 strict vs mask modes.
	if _, err := redactMT940Block3("{3:", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("malformed block 3 strict: %v", err)
	}
	if got, err := redactMT940Block3("{3:", "s", "mask"); err != nil || !strings.HasPrefix(got, "B3_") {
		t.Fatalf("malformed block 3 mask: (%q,%v)", got, err)
	}
	if _, err := redactMT940Block3("{3:garbage}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("unexpected content block 3 strict: %v", err)
	}
	if _, err := redactMT940Block3("{3:{108:ABC}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("unbalanced block 3 sub-tag strict: %v", err)
	}
	if _, err := redactMT940Block3("{3:{:val}}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("colon<=1 block 3 sub-tag strict: %v", err)
	}
	if _, err := redactMT940Block3("{3:{103:bad_value!}}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("invalid 103 strict: %v", err)
	}
	if got, err := redactMT940Block3("{3:{103:bad_value!}{999:X}}", "s", "mask"); err != nil || !strings.Contains(got, "B3_") {
		t.Fatalf("invalid/unknown block 3 mask: (%q,%v)", got, err)
	}
	if _, err := redactMT940Block3("{3:{999:X}}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("unknown block 3 tag strict: %v", err)
	}

	// Block 5 & Trailer strict vs mask modes.
	if _, err := redactMT940Trailer("{5:{CHK:0123456789AB}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("unbalanced trailer strict: %v", err)
	}
	if _, err := redactMT940Trailer("{9:UNKNOWN}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("unknown trailer block strict: %v", err)
	}
	if got, err := redactMT940Trailer("{9:UNKNOWN}", "s", "mask"); err != nil || !strings.HasPrefix(got, "TRL_") {
		t.Fatalf("unknown trailer block mask: (%q,%v)", got, err)
	}
	if got, err := redactMT940Block5("{5:{CHK:0123456789AB}{MAC:}{CHK:NOTHEX123456}}", "s", "error"); err != nil ||
		!strings.Contains(got, "{CHK:0123456789AB}") || !strings.Contains(got, "{MAC:}") || !strings.Contains(got, "{CHK:B5_") {
		t.Fatalf("block 5 CHK/MAC handling: (%q,%v)", got, err)
	}
	if _, err := redactMT940Block5("{5:{:x}}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block 5 colon<=1 strict: %v", err)
	}
	if _, err := redactMT940Block5("{5:{ZZZ:x}}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block 5 unknown tag strict: %v", err)
	}
	if got, err := redactMT940Block5("{5:{ZZZ:x}}", "s", "mask"); err != nil || !strings.Contains(got, "{ZZZ:B5_") {
		t.Fatalf("block 5 unknown tag mask: (%q,%v)", got, err)
	}
	if _, err := redactMT940Block5("{5:bad}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block 5 unexpected content strict: %v", err)
	}
	if _, err := redactMT940Block5("{5:{CHK:1}", "s", "error"); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("block 5 unbalanced sub-tag strict: %v", err)
	}

	// Stream size exact limit vs limit+1 for RedactBAI2, RedactMT940, RedactPAIN001.
	origMax := audit.MaxStreamBytes
	audit.MaxStreamBytes = 16
	defer func() { audit.MaxStreamBytes = origMax }()

	over := strings.Repeat("x", 17)
	var out bytes.Buffer
	if err := RedactBAI2(strings.NewReader(over), &out, Options{}); err == nil {
		t.Fatal("over-limit RedactBAI2 should fail")
	}
	if err := RedactBAI2Bytes([]byte(over), &out, Options{}); err == nil {
		t.Fatal("over-limit RedactBAI2Bytes should fail")
	}
	if err := RedactMT940(strings.NewReader(over), &out, Options{}); err == nil {
		t.Fatal("over-limit RedactMT940 should fail")
	}
	if err := RedactMT940Bytes([]byte(over), &out, Options{}); err == nil {
		t.Fatal("over-limit RedactMT940Bytes should fail")
	}
	if err := RedactPAIN001(strings.NewReader(over), &out, Options{}); err == nil {
		t.Fatal("over-limit RedactPAIN001 should fail")
	}
	if err := RedactPAIN001Bytes([]byte(over), &out, Options{}); err == nil {
		t.Fatal("over-limit RedactPAIN001Bytes should fail")
	}
	audit.MaxStreamBytes = origMax

	// sniffUTF16PrefixToUTF8 len < 2 and BE vs LE.
	if got := sniffUTF16PrefixToUTF8([]byte{0xFF}); !bytes.Equal(got, []byte{0xFF}) {
		t.Fatalf("single byte UTF16 prefix should return input, got %x", got)
	}
	if got := string(sniffUTF16PrefixToUTF8([]byte{0xFE, 0xFF, 0x00, 'A', 0x00, 'B'})); got != "AB" {
		t.Fatalf("BE UTF16 prefix = %q, want AB", got)
	}
	if got := string(sniffUTF16PrefixToUTF8([]byte{0xFF, 0xFE, 'C', 0x00, 'D', 0x00})); got != "CD" {
		t.Fatalf("LE UTF16 prefix = %q, want CD", got)
	}
}
