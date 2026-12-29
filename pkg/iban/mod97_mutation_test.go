package iban_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/iban"
)

func TestValidateIBANExactBoundariesAndErrors(t *testing.T) {
	// Shortest registered IBAN: NO (15 chars).
	chkNO, err := iban.ComputeCheckDigits("NO", "86011117947")
	if err != nil {
		t.Fatalf("ComputeCheckDigits NO: %v", err)
	}
	noIBAN := "NO" + chkNO + "86011117947"
	if len(noIBAN) != 15 || !iban.IsValidIBAN(noIBAN) {
		t.Fatalf("expected valid 15-char NO IBAN %s, err=%v", noIBAN, iban.ValidateIBAN(noIBAN))
	}

	// Longest registered IBAN: RU (33 chars).
	ruBBAN := "04452522540817810099910004312"
	chkRU, err := iban.ComputeCheckDigits("RU", ruBBAN)
	if err != nil {
		t.Fatalf("ComputeCheckDigits RU: %v", err)
	}
	ruIBAN := "RU" + chkRU + ruBBAN
	if len(ruIBAN) != 33 || !iban.IsValidIBAN(ruIBAN) {
		t.Fatalf("expected valid 33-char RU IBAN %s, err=%v", ruIBAN, iban.ValidateIBAN(ruIBAN))
	}

	// Exact error sentinel assertions including length boundaries 14/15/34/35.
	errCases := []struct {
		name string
		in   string
		want error
	}{
		{"empty", "", iban.ErrEmptyIBAN},
		{"len 14", "DE893704004405", iban.ErrInvalidIBANLength},
		{"len 34 unknown cc", "ZZ02" + strings.Repeat("1", 30), iban.ErrInvalidIBANFormat},
		{"len 35", "ZZ02" + strings.Repeat("1", 31), iban.ErrInvalidIBANLength},
		{"c0 below A", "@E89370400440532013000", iban.ErrInvalidIBANFormat},
		{"c0 above Z", "[E89370400440532013000", iban.ErrInvalidIBANFormat},
		{"c1 below A", "D@89370400440532013000", iban.ErrInvalidIBANFormat},
		{"c1 above Z", "D[89370400440532013000", iban.ErrInvalidIBANFormat},
		{"c2 below 0", "DE/9370400440532013000", iban.ErrInvalidIBANFormat},
		{"c2 above 9", "DE:9370400440532013000", iban.ErrInvalidIBANFormat},
		{"c3 below 0", "DE8/370400440532013000", iban.ErrInvalidIBANFormat},
		{"c3 above 9", "DE8:370400440532013000", iban.ErrInvalidIBANFormat},
		{"bban slash", "DE89/70400440532013000", iban.ErrInvalidIBANFormat},
		{"bban colon", "DE89:70400440532013000", iban.ErrInvalidIBANFormat},
		{"bban at", "DE89@70400440532013000", iban.ErrInvalidIBANFormat},
		{"bban bracket", "DE89[70400440532013000", iban.ErrInvalidIBANFormat},
		{"unknown cc", "US64SVBKUS6S3300958879", iban.ErrInvalidIBANFormat},
		{"wrong len for DE", "DE893704004405320130", iban.ErrInvalidIBANLength},
		{"bad mod97", "DE88370400440532013000", iban.ErrInvalidIBANMod97},
	}
	for _, tc := range errCases {
		if err := iban.ValidateIBAN(tc.in); !errors.Is(err, tc.want) {
			t.Fatalf("%s: ValidateIBAN(%q) = %v, want %v", tc.name, tc.in, err, tc.want)
		}
		if iban.IsValidIBAN(tc.in) {
			t.Fatalf("%s: IsValidIBAN(%q) = true", tc.name, tc.in)
		}
	}

	// Country boundary letters 'A' and 'Z' accepted in BBAN and ComputeCheckDigits (AZ length is 28).
	azBBAN := "00NABZ000000000013701000"
	chkAZ, err := iban.ComputeCheckDigits("AZ", azBBAN)
	if err != nil {
		t.Fatalf("ComputeCheckDigits AZ: %v", err)
	}
	if !iban.IsValidIBAN("AZ" + chkAZ + azBBAN) {
		t.Fatalf("expected valid AZ IBAN, err=%v", iban.ValidateIBAN("AZ"+chkAZ+azBBAN))
	}

	// ComputeCheckDigits exact boundary errors.
	if _, err := iban.ComputeCheckDigits("D", "12345678901"); !errors.Is(err, iban.ErrInvalidIBANFormat) {
		t.Fatalf("1-char country: got %v", err)
	}
	if _, err := iban.ComputeCheckDigits("DEU", "12345678901"); !errors.Is(err, iban.ErrInvalidIBANFormat) {
		t.Fatalf("3-char country: got %v", err)
	}
	for _, badCC := range []string{"@A", "[A", "A@", "A["} {
		if _, err := iban.ComputeCheckDigits(badCC, "12345678901"); !errors.Is(err, iban.ErrInvalidIBANFormat) {
			t.Fatalf("bad country %q: got %v", badCC, err)
		}
	}
	if _, err := iban.ComputeCheckDigits("DE", "1234567890"); !errors.Is(err, iban.ErrInvalidIBANLength) {
		t.Fatalf("bban len 10: got %v", err)
	}
	if _, err := iban.ComputeCheckDigits("DE", strings.Repeat("A", 31)); !errors.Is(err, iban.ErrInvalidIBANLength) {
		t.Fatalf("bban len 31: got %v", err)
	}
	if chk, err := iban.ComputeCheckDigits("ZZ", "09AZ"+strings.Repeat("0", 26)); err != nil || len(chk) != 2 {
		t.Fatalf("bban len 30 with 0/9/A/Z should pass: chk=%q err=%v", chk, err)
	}
	for _, badChar := range []string{"/", ":", "@", "["} {
		if _, err := iban.ComputeCheckDigits("DE", "1234567890"+badChar); !errors.Is(err, iban.ErrInvalidIBANFormat) {
			t.Fatalf("bban bad char %q: got %v", badChar, err)
		}
	}

	// SyntheticIBAN normalization, boundary country letters, RU 33-char, seed sensitivity.
	synFR := iban.SyntheticIBAN("  fr14 2004 1010 0505 0001 3m02 606 ", "seed-x")
	if synFR[:2] != "FR" || len(synFR) != 27 || !iban.IsValidIBAN(synFR) {
		t.Fatalf("unexpected synFR: %s", synFR)
	}
	synOtherSeed := iban.SyntheticIBAN("fr1420041010050500013m02606", "seed-y")
	if synFR == synOtherSeed {
		t.Fatal("SyntheticIBAN must vary by seed")
	}
	synRU := iban.SyntheticIBAN(ruIBAN, "seed-ru")
	if synRU[:2] != "RU" || len(synRU) != 33 || !iban.IsValidIBAN(synRU) {
		t.Fatalf("unexpected synRU: %s", synRU)
	}
	for _, fallbackIn := range []string{"", "D", "1D89", "D189", "@D89", "[D89", "D@89", "D[89"} {
		s := iban.SyntheticIBAN(fallbackIn, "s")
		if s[:2] != "DE" || len(s) != 22 || !iban.IsValidIBAN(s) {
			t.Fatalf("fallback %q produced %s", fallbackIn, s)
		}
	}
}

func TestValidateBICAndBIC2008AndLEIBoundaries(t *testing.T) {
	// BICFI 2019 allows digits in [0:4]; BIC2008 requires [A-Z]{4}.
	validBIC2019 := []string{"DEUTDEFF", "DEUTDEFFXXX", "0A9ZDE20", "AZAZDE9N09Z", "DEUTDEZP"}
	for _, b := range validBIC2019 {
		if !iban.IsValidBIC(b) {
			t.Fatalf("expected valid BIC2019 %q, err=%v", b, iban.ValidateBIC(b))
		}
	}
	if iban.IsValidBIC2008("0A9ZDE20") {
		t.Fatal("BIC2008 must reject digits in institution prefix")
	}
	if !iban.IsValidBIC2008("DEUTDEFF") || !iban.IsValidBIC2008("AZAZDE9N09Z") {
		t.Fatal("expected valid BIC2008 codes")
	}

	invalidBICs := []string{
		"",
		"DEUTDEF",      // len 7
		"DEUTDEFFX",    // len 9
		"DEUTDEFFXX",   // len 10
		"DEUTDEFFXXXX", // len 12
		"/EUTDEFF",     // prefix below 0
		":EUTDEFF",     // prefix above 9
		"@EUTDEFF",     // prefix below A
		"[EUTDEFF",     // prefix above Z
		"DEUTZZFF",     // unknown ISO 3166 country
		"DEUTDE1F",     // loc0 == '1' (reserved)
		"DEUTDE:F",     // loc0 above 9
		"DEUTDE@F",     // loc0 below A
		"DEUTDE[F",     // loc0 above Z
		"DEUTDEFO",     // loc1 == 'O' (reserved)
		"DEUTDEF/",     // loc1 below 0
		"DEUTDEF:",     // loc1 above 9
		"DEUTDEF@",     // loc1 below A
		"DEUTDEF[",     // loc1 above Z
		"DEUTDEFF/XX",  // branch below 0
		"DEUTDEFF:XX",  // branch above 9
		"DEUTDEFF@XX",  // branch below A
		"DEUTDEFF[XX",  // branch above Z
	}
	for _, bad := range invalidBICs {
		if err := iban.ValidateBIC(bad); !errors.Is(err, iban.ErrInvalidBIC) {
			t.Fatalf("ValidateBIC(%q) = %v, want ErrInvalidBIC", bad, err)
		}
		if iban.IsValidBIC(bad) {
			t.Fatalf("IsValidBIC(%q) = true", bad)
		}
	}
	for _, bad2008 := range []string{"DEUTDEF", "DEUTDEFFX", "@EUTDEFF", "[EUTDEFF", "0EUTDEFF", "9EUTDEFF", "DEUTZZFF"} {
		if err := iban.ValidateBIC2008(bad2008); !errors.Is(err, iban.ErrInvalidBIC) {
			t.Fatalf("ValidateBIC2008(%q) = %v, want ErrInvalidBIC", bad2008, err)
		}
		if iban.IsValidBIC2008(bad2008) {
			t.Fatalf("IsValidBIC2008(%q) = true", bad2008)
		}
	}

	// SyntheticBIC edge cases.
	if s := iban.SyntheticBIC("  deutgbff  ", "s1"); len(s) != 8 || s[4:6] != "GB" || !iban.IsValidBIC2008(s) {
		t.Fatalf("unexpected SyntheticBIC 8-char: %s", s)
	}
	if s := iban.SyntheticBIC("DEUTCHFFXXX", "s1"); len(s) != 11 || s[4:6] != "CH" || !strings.HasSuffix(s, "XXX") || !iban.IsValidBIC2008(s) {
		t.Fatalf("unexpected SyntheticBIC 11-char: %s", s)
	}
	for _, fb := range []string{"12345", "AAAA1A", "AAAAA1", "AAAA@A", "AAAA[A"} {
		s := iban.SyntheticBIC(fb, "s1")
		if s[4:6] != "DE" || len(s) != 11 || !iban.IsValidBIC2008(s) {
			t.Fatalf("SyntheticBIC(%q) = %s", fb, s)
		}
	}
	if iban.SyntheticBIC("DEUTDEFF", "s1") == iban.SyntheticBIC("DEUTDEFF", "s2") {
		t.Fatal("SyntheticBIC must vary by seed")
	}

	// ValidateLEI boundaries.
	base18 := "09AZ001KJTIIGC8Y1R"
	var validLEI string
	for d := 2; d <= 98; d++ {
		cand := base18 + string([]byte{byte('0' + d/10), byte('0' + d%10)})
		if iban.ValidateLEI(cand) == nil {
			validLEI = cand
			break
		}
	}
	if validLEI == "" {
		t.Fatal("failed to construct valid LEI with 0/9/A/Z boundaries")
	}
	for _, badLEI := range []string{
		strings.Repeat("A", 19),
		strings.Repeat("A", 21),
		"/" + validLEI[1:],
		":" + validLEI[1:],
		"@" + validLEI[1:],
		"[" + validLEI[1:],
		base18 + "/2",
		base18 + ":2",
		base18 + "0/",
		base18 + "0:",
	} {
		if err := iban.ValidateLEI(badLEI); !errors.Is(err, iban.ErrInvalidLEI) {
			t.Fatalf("ValidateLEI(%q) = %v, want ErrInvalidLEI", badLEI, err)
		}
	}

	// SyntheticLEI structural assertions & case/space normalization.
	syn1 := iban.SyntheticLEI("  "+strings.ToLower(validLEI)+" ", "s1")
	syn2 := iban.SyntheticLEI(validLEI, "s1")
	if syn1 != syn2 || syn1[4:6] != "00" || iban.ValidateLEI(syn1) != nil {
		t.Fatalf("unexpected SyntheticLEI: %q vs %q", syn1, syn2)
	}
	for i := 0; i < 4; i++ {
		if syn1[i] < '0' || syn1[i] > '9' {
			t.Fatalf("expected digit LOU prefix at %d in %s", i, syn1)
		}
	}
}
