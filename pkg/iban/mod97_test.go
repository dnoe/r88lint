package iban_test

import (
	"testing"

	"github.com/dnoe/r88lint/pkg/iban"
)

func TestValidateAndSynthesizeIBAN(t *testing.T) {
	validIBANs := []string{
		"DE89370400440532013000",
		"GB29NWBK60161331926819",
		"NL91ABNA0417164300",
		"FR1420041010050500013M02606",
		"SE4550000000058398257466",
		"CH9300762011623852957",
	}
	for _, v := range validIBANs {
		if !iban.IsValidIBAN(v) {
			t.Fatalf("expected valid IBAN %s, got err=%v", v, iban.ValidateIBAN(v))
		}
		syn := iban.SyntheticIBAN(v, "seed-1")
		if syn == v {
			t.Fatalf("synthetic IBAN did not mask original")
		}
		if len(syn) != len(v) || syn[:2] != v[:2] || !iban.IsValidIBAN(syn) {
			t.Fatalf("synthetic IBAN %s invalid for %s: err=%v", syn, v, iban.ValidateIBAN(syn))
		}
		if syn != iban.SyntheticIBAN(v, "seed-1") {
			t.Fatalf("synthetic IBAN not deterministic")
		}
	}

	if n, ok := iban.CountryLength("DE"); !ok || n != 22 {
		t.Fatalf("expected DE length 22, got (%d,%v)", n, ok)
	}
	if _, ok := iban.CountryLength("ZZ"); ok {
		t.Fatalf("unexpected registered length for ZZ")
	}

	// Unregistered country codes (e.g. ZZ, US) must be rejected; YE (30 chars) must be accepted.
	chkZZ, err := iban.ComputeCheckDigits("ZZ", "00112233445566")
	if err != nil {
		t.Fatalf("ComputeCheckDigits ZZ: %v", err)
	}
	zzIBAN := "ZZ" + chkZZ + "00112233445566"
	if iban.IsValidIBAN(zzIBAN) {
		t.Fatalf("expected unregistered-country IBAN %s to be rejected", zzIBAN)
	}
	if iban.IsValidIBAN("US64SVBKUS6S3300958879") {
		t.Fatalf("expected non-IBAN country US to be rejected")
	}
	chkYE, err := iban.ComputeCheckDigits("YE", "00001234567890123456789012")
	if err != nil {
		t.Fatalf("ComputeCheckDigits YE: %v", err)
	}
	yeIBAN := "YE" + chkYE + "00001234567890123456789012"
	if !iban.IsValidIBAN(yeIBAN) {
		t.Fatalf("expected valid YE 30-char IBAN %s", yeIBAN)
	}
	synZZ := iban.SyntheticIBAN(zzIBAN, "seed-1")
	if !iban.IsValidIBAN(synZZ) || synZZ[:2] != "DE" {
		t.Fatalf("expected DE fallback synthetic IBAN for unregistered country, got %s", synZZ)
	}
	// Fallback on non-IBAN input
	if synFallback := iban.SyntheticIBAN("12345", "seed-1"); !iban.IsValidIBAN(synFallback) || synFallback[:2] != "DE" {
		t.Fatalf("expected valid DE fallback synthetic IBAN, got %s", synFallback)
	}

	invalidIBANs := []string{
		"",
		"SHORT",
		"DE89 3704 0044 0532 0130 00", // spaces forbidden in electronic format
		"de89370400440532013000",      // lowercase
		"1289370400440532013000",      // non-alpha country
		"DEAA370400440532013000",      // non-digit check digits
		"DE8937040044053201300!",      // punctuation
		"DE893704004405320130",        // wrong length for DE (20 != 22)
		"DE00370400440532013000",      // Mod-97 mismatch
		"ZZ00" + "1234567890123456789012345678901", // 35 chars > 34
	}
	for _, bad := range invalidIBANs {
		if iban.IsValidIBAN(bad) {
			t.Errorf("expected invalid IBAN for len=%d", len(bad))
		}
	}

	if _, err := iban.ComputeCheckDigits("1A", "123456789012"); err == nil {
		t.Fatalf("expected bad country error")
	}
	if _, err := iban.ComputeCheckDigits("DE", "SHORT"); err == nil {
		t.Fatalf("expected short BBAN error")
	}
	if _, err := iban.ComputeCheckDigits("DE", "12345678901234567!"); err == nil {
		t.Fatalf("expected bad char BBAN error")
	}
}

func TestValidateBICAndLEI(t *testing.T) {
	for _, b := range []string{"DEUTDEFF", "DEUTDEFFXXX", "COBADEFF500", "CHASUS33"} {
		if !iban.IsValidBIC(b) {
			t.Fatalf("expected valid BIC %s", b)
		}
		syn := iban.SyntheticBIC(b, "s1")
		if !iban.IsValidBIC(syn) || len(syn) != len(b) || syn[4:6] != b[4:6] || syn == b {
			t.Fatalf("unexpected SyntheticBIC(%s) = %s", b, syn)
		}
	}
	if synShort := iban.SyntheticBIC("BAD", "s1"); !iban.IsValidBIC(synShort) {
		t.Fatalf("expected valid fallback SyntheticBIC, got %s", synShort)
	}
	for _, bad := range []string{"", "SHORT", "DEUT12FF", "deutdeff", "DEUTDE!F", "DEUTDEFFXX", "DEUTDEFFXX!"} {
		if iban.IsValidBIC(bad) {
			t.Errorf("expected invalid BIC %q", bad)
		}
	}

	// Valid ISO 17442 LEI (5493001KJTIIGC8Y1R12 -> verify via Mod-97 generator)
	base18 := "5493001KJTIIGC8Y1R"
	// Find check digits 00..99 such that ValidateLEI passes:
	found := ""
	for d := 0; d < 100; d++ {
		cand := base18 + string([]byte{byte('0' + d/10), byte('0' + d%10)})
		if iban.ValidateLEI(cand) == nil {
			found = cand
			break
		}
	}
	if found == "" {
		t.Fatalf("failed to find valid Mod-97 LEI check digits")
	}
	for _, badLEI := range []string{"", "SHORT", "5493001kjtiigc8y1r12", base18 + "AA", base18 + "!", found[:19] + string([]byte{((found[19]-'0')+1)%10 + '0'})} {
		if iban.ValidateLEI(badLEI) == nil {
			t.Errorf("expected invalid LEI for %q", badLEI)
		}
	}

	synLEI1 := iban.SyntheticLEI(found, "seed-1")
	synLEI2 := iban.SyntheticLEI(found, "seed-1")
	synLEIOther := iban.SyntheticLEI(found, "seed-2")
	if synLEI1 != synLEI2 || synLEI1 == found || synLEI1 == synLEIOther {
		t.Fatalf("unexpected SyntheticLEI determinism/uniqueness: %q vs %q vs %q", synLEI1, synLEI2, synLEIOther)
	}
	if err := iban.ValidateLEI(synLEI1); err != nil {
		t.Fatalf("SyntheticLEI %q failed ValidateLEI: %v", synLEI1, err)
	}
	if err := iban.ValidateLEI(synLEIOther); err != nil {
		t.Fatalf("SyntheticLEI %q failed ValidateLEI: %v", synLEIOther, err)
	}
}

func TestForbiddenMod97CheckDigits000199(t *testing.T) {
	// Find BBANs with check digits "02", "97", and "98", verify valid, then check that replacing
	// "02"->"99", "97"->"00", and "98"->"01" (all of which satisfy mod97 == 1) still fails ValidateIBAN.
	var found02, found97, found98 bool
	for n := 0; n < 1000 && (!found02 || !found97 || !found98); n++ {
		bban := "370400440532013" + string([]byte{byte('0' + (n/100)%10), byte('0' + (n/10)%10), byte('0' + n%10)})
		chk, err := iban.ComputeCheckDigits("DE", bban)
		if err != nil {
			t.Fatalf("ComputeCheckDigits: %v", err)
		}
		if chk == "02" && !found02 {
			found02 = true
			if err := iban.ValidateIBAN("DE02" + bban); err != nil {
				t.Fatalf("expected DE02 IBAN valid, got %v", err)
			}
			if err := iban.ValidateIBAN("DE99" + bban); err != iban.ErrInvalidIBANMod97 {
				t.Fatalf("expected DE99 IBAN -> ErrInvalidIBANMod97, got %v", err)
			}
		}
		if chk == "97" && !found97 {
			found97 = true
			if err := iban.ValidateIBAN("DE97" + bban); err != nil {
				t.Fatalf("expected DE97 IBAN valid, got %v", err)
			}
			if err := iban.ValidateIBAN("DE00" + bban); err != iban.ErrInvalidIBANMod97 {
				t.Fatalf("expected DE00 IBAN -> ErrInvalidIBANMod97, got %v", err)
			}
		}
		if chk == "98" && !found98 {
			found98 = true
			if err := iban.ValidateIBAN("DE98" + bban); err != nil {
				t.Fatalf("expected DE98 IBAN valid, got %v", err)
			}
			if err := iban.ValidateIBAN("DE01" + bban); err != iban.ErrInvalidIBANMod97 {
				t.Fatalf("expected DE01 IBAN -> ErrInvalidIBANMod97, got %v", err)
			}
		}
	}
	if !found02 || !found97 || !found98 {
		t.Fatalf("did not find check digits 02, 97, and 98 in search space")
	}

	// ISO 17442 LEI: check digits "02", "97", "98" valid vs "99", "00", "01" rejected even when mod97 == 1.
	findLEIForChk := func(targetChk string) string {
		for n := 0; n < 1000; n++ {
			cand18 := "5493001KJTIIGC8" + string([]byte{byte('0' + (n/100)%10), byte('0' + (n/10)%10), byte('0' + n%10)})
			if iban.ValidateLEI(cand18+targetChk) == nil {
				return cand18
			}
		}
		t.Fatalf("failed to find LEI body with check digits %s", targetChk)
		return ""
	}
	pairs := []struct {
		validChk     string
		forbiddenChk string
	}{
		{"02", "99"},
		{"97", "00"},
		{"98", "01"},
	}
	for _, p := range pairs {
		body := findLEIForChk(p.validChk)
		if err := iban.ValidateLEI(body + p.validChk); err != nil {
			t.Fatalf("expected LEI %s valid, got %v", body+p.validChk, err)
		}
		if err := iban.ValidateLEI(body + p.forbiddenChk); err != iban.ErrInvalidLEI {
			t.Fatalf("expected LEI with check digits %s -> ErrInvalidLEI, got %v", p.forbiddenChk, err)
		}
	}
}

func FuzzValidateIBAN(f *testing.F) {
	f.Add("DE89370400440532013000")
	f.Add("GB29 NWBK 6016 1331 9268 19")
	f.Add("FR7630006000011234567890189")
	f.Add("DE00370400440532013000")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 256 {
			return
		}
		_ = iban.ValidateIBAN(s)
		_ = iban.ValidateBIC(s)
		_ = iban.ValidateLEI(s)
	})
}
