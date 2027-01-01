package iban

import (
	"errors"
	"strings"
	"testing"
)

func TestMutationBoostMod97(t *testing.T) {
	// ValidateIBAN country-code ASCII boundaries ('@' < 'A', '[' > 'Z').
	for _, s := range []string{"@E89370400440532013000", "[E89370400440532013000", "D@89370400440532013000", "D[89370400440532013000"} {
		if err := ValidateIBAN(s); !errors.Is(err, ErrInvalidIBANFormat) {
			t.Errorf("ValidateIBAN(%q) = %v, want ErrInvalidIBANFormat", s, err)
		}
	}
	// Exact ASCII boundaries 'A' and 'Z' accepted past country check (AT = 20 chars, ZA invalid unknown country).
	if err := ValidateIBAN("AT611904300234573201"); err != nil {
		t.Errorf("valid AT IBAN failed: %v", err)
	}
	if err := ValidateIBAN("AZ21NABZ00000000137010001944"); err != nil {
		t.Errorf("valid AZ IBAN failed: %v", err)
	}

	// ComputeCheckDigits country boundary 'A' vs '@'.
	if _, err := ComputeCheckDigits("@E", "370400440532013000"); !errors.Is(err, ErrInvalidIBANFormat) {
		t.Error("expected ErrInvalidIBANFormat for @E")
	}
	if _, err := ComputeCheckDigits("D@", "370400440532013000"); !errors.Is(err, ErrInvalidIBANFormat) {
		t.Error("expected ErrInvalidIBANFormat for D@")
	}
	if chk, err := ComputeCheckDigits("AZ", "NABZ00000000137010001944"); err != nil || chk != "21" {
		t.Fatalf("ComputeCheckDigits(AZ) = (%q, %v), want (21, nil)", chk, err)
	}

	// SyntheticIBAN length==2 country code boundary and LC/BH/SC/TL (len > 32? LC=32).
	if got := SyntheticIBAN("GB", "seed1"); !strings.HasPrefix(got, "GB") || len(got) != 22 || !IsValidIBAN(got) {
		t.Errorf("SyntheticIBAN(GB) = %q", got)
	}
	if got := SyntheticIBAN("AZ", "seed1"); !strings.HasPrefix(got, "AZ") || len(got) != 28 || !IsValidIBAN(got) {
		t.Errorf("SyntheticIBAN(AZ) = %q", got)
	}

	// ValidateBIC and ValidateBIC2008 boundary chars: 'A', 'Z', '0', '9', '2', 'N', 'P'.
	if err := ValidateBIC("AZ09DE20XXX"); err != nil {
		t.Errorf("expected AZ09DE20XXX valid, got %v", err)
	}
	if err := ValidateBIC("A@09DE20XXX"); !errors.Is(err, ErrInvalidBIC) {
		t.Errorf("expected A@09DE20XXX invalid, got %v", err)
	}
	if err := ValidateBIC("AZ09DE2NXXX"); err != nil {
		t.Errorf("expected AZ09DE2NXXX valid, got %v", err)
	}
	if err := ValidateBIC("AZ09DE2PXXX"); err != nil {
		t.Errorf("expected AZ09DE2PXXX valid, got %v", err)
	}
	if err := ValidateBIC("AZ09DE2OXXX"); !errors.Is(err, ErrInvalidBIC) {
		t.Errorf("expected AZ09DE2OXXX invalid (O disallowed), got %v", err)
	}
	if err := ValidateBIC("AZ09DE290Z9"); err != nil {
		t.Errorf("expected AZ09DE290Z9 valid, got %v", err)
	}
	if err := ValidateBIC("AZ09DE29A@Z"); !errors.Is(err, ErrInvalidBIC) {
		t.Errorf("expected AZ09DE29A@Z invalid, got %v", err)
	}
	if err := ValidateBIC2008("AZBZDEFF"); err != nil {
		t.Errorf("expected AZBZDEFF valid, got %v", err)
	}
	if err := ValidateBIC2008("ABZ9DEFF"); !errors.Is(err, ErrInvalidBIC) {
		t.Errorf("expected ABZ9DEFF invalid for BIC2008, got %v", err)
	}
	// SyntheticBIC exact len==6 boundary preserving country code.
	if got := SyntheticBIC("XXXXGB", "seed1"); len(got) != 11 || got[4:6] != "GB" {
		t.Errorf("SyntheticBIC(XXXXGB) = %q, want len 11 with GB", got)
	}

	// ValidateLEI boundaries: char at index 17 invalid, check digits non-digit boundaries ('/' < '0', ':' > '9').
	validLEI := SyntheticLEI("orig", "seed1")
	if err := ValidateLEI(validLEI); err != nil {
		t.Fatalf("SyntheticLEI produced invalid LEI %q: %v", validLEI, err)
	}
	bad17 := validLEI[:17] + "@" + validLEI[18:]
	if err := ValidateLEI(bad17); !errors.Is(err, ErrInvalidLEI) {
		t.Errorf("expected bad char at index 17 invalid, got %v", err)
	}
	for _, chk := range []string{"/2", ":2", "2/", "2:"} {
		cand := validLEI[:18] + chk
		if err := ValidateLEI(cand); !errors.Is(err, ErrInvalidLEI) {
			t.Errorf("expected check digits %q invalid, got %v", chk, err)
		}
	}
	// SyntheticLEI determinism and check-digit range.
	if got2 := SyntheticLEI("orig", "seed1"); got2 != validLEI {
		t.Fatalf("SyntheticLEI not deterministic: %q != %q", got2, validLEI)
	}
}
