package baicodes

import (
	"errors"
	"math"
	"testing"
)

func TestMutationBoostCodes(t *testing.T) {
	// SafeAddInt64 / SafeSubInt64 exact zero and overflow boundaries.
	if got, err := SafeAddInt64(math.MaxInt64, 0); err != nil || got != math.MaxInt64 {
		t.Fatalf("SafeAddInt64(Max, 0) = (%d, %v)", got, err)
	}
	if got, err := SafeAddInt64(math.MinInt64, 0); err != nil || got != math.MinInt64 {
		t.Fatalf("SafeAddInt64(Min, 0) = (%d, %v)", got, err)
	}
	if got, err := SafeSubInt64(math.MaxInt64, 0); err != nil || got != math.MaxInt64 {
		t.Fatalf("SafeSubInt64(Max, 0) = (%d, %v)", got, err)
	}
	if got, err := SafeSubInt64(math.MinInt64, 0); err != nil || got != math.MinInt64 {
		t.Fatalf("SafeSubInt64(Min, 0) = (%d, %v)", got, err)
	}
	if _, err := SafeAddInt64(math.MaxInt64, 1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow, got %v", err)
	}
	if _, err := SafeSubInt64(math.MinInt64, 1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow, got %v", err)
	}

	// ParseImpliedMinorUnits exact MaxInt64 and MinInt64 boundaries.
	if got, err := ParseImpliedMinorUnits("9223372036854775807"); err != nil || got != math.MaxInt64 {
		t.Fatalf("ParseImpliedMinorUnits(MaxInt64) = (%d, %v)", got, err)
	}
	if got, err := ParseImpliedMinorUnits("-9223372036854775808"); err != nil || got != math.MinInt64 {
		t.Fatalf("ParseImpliedMinorUnits(MinInt64) = (%d, %v)", got, err)
	}
	if _, err := ParseImpliedMinorUnits("9223372036854775808"); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected overflow for MaxInt64+1, got %v", err)
	}

	// ParseDecimalMinorUnits exact precision boundary and overflow boundary.
	if got, err := ParseDecimalMinorUnits("1.25", 2); err != nil || got != 125 {
		t.Fatalf("ParseDecimalMinorUnits(1.25, 2) = (%d, %v)", got, err)
	}
	if got, err := ParseDecimalMinorUnits("1.2500", 2); err != nil || got != 125 {
		t.Fatalf("ParseDecimalMinorUnits(1.2500, 2) = (%d, %v)", got, err)
	}
	if _, err := ParseDecimalMinorUnits("1.251", 2); err == nil {
		t.Fatal("expected precision error for 1.251 with decimals=2")
	}
	if got, err := ParseDecimalMinorUnits("92233720368547758.07", 2); err != nil || got != math.MaxInt64 {
		t.Fatalf("ParseDecimalMinorUnits(MaxInt64) = (%d, %v)", got, err)
	}
	if got, err := ParseDecimalMinorUnits("-92233720368547758.08", 2); err != nil || got != math.MinInt64 {
		t.Fatalf("ParseDecimalMinorUnits(MinInt64) = (%d, %v)", got, err)
	}
	if _, err := ParseDecimalMinorUnits("922337203685477580.8", 1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected overflow, got %v", err)
	}

	// FormatMinorUnits decimals==18 vs decimals==19 boundary and zero.
	if got := FormatMinorUnits(0, 2); got != "0.00" {
		t.Fatalf("FormatMinorUnits(0, 2) = %q, want 0.00", got)
	}
	if got := FormatMinorUnits(1, 18); got != "0.000000000000000001" {
		t.Fatalf("FormatMinorUnits(1, 18) = %q", got)
	}
	if got := FormatMinorUnits(-1, 19); got != "-0.0000000000000000001" {
		t.Fatalf("FormatMinorUnits(-1, 19) = %q", got)
	}

	// Lookup & IsCustomCode boundaries ('0', '9', '/', ':').
	for _, tc := range []struct {
		code string
		want bool
	}{
		{"900", true},
		{"909", true},
		{"990", true},
		{"999", true},
		{"9/0", false},
		{"9:0", false},
		{"90/", false},
		{"90:", false},
	} {
		if got := IsCustomCode(tc.code); got != tc.want {
			t.Errorf("IsCustomCode(%q) = %v, want %v", tc.code, got, tc.want)
		}
		if info, ok := Lookup(tc.code); ok != tc.want || (ok && !info.Custom) {
			t.Errorf("Lookup(%q) = (%+v, %v), want custom=%v", tc.code, info, ok, tc.want)
		}
	}

	// IsValidYYMMDD pivot 70 -> 1970 (non-leap) vs 69 -> 2069, and 72 -> 1972 (leap), 00 -> 2000 (leap).
	if IsValidYYMMDD("700229") {
		t.Fatal("1970-02-29 must be invalid")
	}
	if !IsValidYYMMDD("720229") {
		t.Fatal("1972-02-29 must be valid")
	}
	if !IsValidYYMMDD("000229") {
		t.Fatal("2000-02-29 must be valid")
	}
	if IsValidYYMMDD("260100") {
		t.Fatal("day 00 must be invalid")
	}
	if !IsValidYYMMDD("260101") {
		t.Fatal("day 01 must be valid")
	}
	if !IsValidYYMMDD("260131") {
		t.Fatal("day 31 must be valid")
	}
	if IsValidYYMMDD("260132") {
		t.Fatal("day 32 must be invalid")
	}
	if IsValidYYMMDD("26010a") {
		t.Fatal("non-digit last char must be invalid")
	}

	// IsValidMMDD boundaries.
	if !IsValidMMDD("0229") {
		t.Fatal("0229 must be valid")
	}
	if IsValidMMDD("0230") {
		t.Fatal("0230 must be invalid")
	}
	if IsValidMMDD("0100") {
		t.Fatal("0100 must be invalid")
	}
	if !IsValidMMDD("0101") {
		t.Fatal("0101 must be valid")
	}
	if IsValidMMDD("010a") {
		t.Fatal("non-digit last char must be invalid")
	}
}
