// Package iban implements zero-dependency ISO 13616 IBAN length and ISO 7064 Mod-97-10
// verification, deterministic Mod-97 synthetic IBAN generation, ISO 9362 BICFI validation,
// and ISO 17442 LEI validation.
package iban

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrEmptyIBAN          = errors.New("empty IBAN")
	ErrInvalidIBANFormat  = errors.New("invalid IBAN format or whitespace")
	ErrInvalidIBANLength  = errors.New("invalid IBAN length for country")
	ErrInvalidIBANMod97   = errors.New("IBAN failed ISO 7064 Mod-97-10 check")
	ErrInvalidBIC         = errors.New("invalid ISO 9362 BIC/BICFI code")
	ErrInvalidLEI         = errors.New("invalid ISO 17442 LEI identifier")
)

// iso13616Lengths maps 2-letter ISO 3166-1 country codes to their mandated ISO 13616 IBAN length.
var iso13616Lengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28,
	"BA": 20, "BE": 16, "BG": 22, "BH": 22, "BI": 27, "BR": 29, "BY": 28,
	"CH": 21, "CR": 22, "CY": 28, "CZ": 24,
	"DE": 22, "DJ": 27, "DK": 18, "DO": 28,
	"EE": 20, "EG": 29, "ES": 24,
	"FI": 18, "FK": 18, "FO": 18, "FR": 27,
	"GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28,
	"HN": 28, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27,
	"JO": 30,
	"KW": 30, "KZ": 20,
	"LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25,
	"MC": 27, "MD": 24, "ME": 22, "MK": 19, "MN": 20, "MR": 27, "MT": 31, "MU": 30,
	"NI": 28, "NL": 18, "NO": 15,
	"OM": 23,
	"PK": 24, "PL": 28, "PS": 29, "PT": 25,
	"QA": 29,
	"RO": 24, "RS": 22, "RU": 33,
	"SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28,
	"TL": 23, "TN": 24, "TR": 26,
	"UA": 29,
	"VA": 22, "VG": 24,
	"XK": 20,
}

// CountryLength returns the ISO 13616 IBAN length for a 2-letter uppercase country code, if registered.
func CountryLength(country string) (int, bool) {
	n, ok := iso13616Lengths[country]
	return n, ok
}

// ValidateIBAN validates an electronic-format IBAN (no embedded spaces, uppercase ASCII,
// ISO 13616 country length when registered, and ISO 7064 Mod-97-10 remainder == 1).
// Diagnostic errors never echo raw IBAN characters.
func ValidateIBAN(raw string) error {
	if raw == "" {
		return ErrEmptyIBAN
	}
	if len(raw) < 15 || len(raw) > 34 {
		return ErrInvalidIBANLength
	}
	if raw[0] < 'A' || raw[0] > 'Z' || raw[1] < 'A' || raw[1] > 'Z' {
		return ErrInvalidIBANFormat
	}
	if raw[2] < '0' || raw[2] > '9' || raw[3] < '0' || raw[3] > '9' {
		return ErrInvalidIBANFormat
	}
	if chk := raw[2:4]; chk < "02" || chk > "98" {
		return ErrInvalidIBANMod97
	}
	for i := 4; i < len(raw); i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return ErrInvalidIBANFormat
		}
	}
	cc := raw[:2]
	if expectedLen, known := iso13616Lengths[cc]; known && len(raw) != expectedLen {
		return ErrInvalidIBANLength
	}
	if mod97IBAN(raw) != 1 {
		return ErrInvalidIBANMod97
	}
	return nil
}

// IsValidIBAN reports whether raw is a valid electronic IBAN.
func IsValidIBAN(raw string) bool {
	return ValidateIBAN(raw) == nil
}

// ComputeCheckDigits calculates the 2-digit ISO 7064 Mod-97-10 check digits ("02".."98")
// for an uppercase 2-letter country code and uppercase alphanumeric BBAN.
func ComputeCheckDigits(country, bban string) (string, error) {
	if len(country) != 2 || country[0] < 'A' || country[0] > 'Z' || country[1] < 'A' || country[1] > 'Z' {
		return "", ErrInvalidIBANFormat
	}
	if len(bban) < 11 || len(bban) > 30 {
		return "", ErrInvalidIBANLength
	}
	for i := 0; i < len(bban); i++ {
		c := bban[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return "", ErrInvalidIBANFormat
		}
	}
	candidate := country + "00" + bban
	rem := mod97IBAN(candidate)
	chk := 98 - rem
	return fmt.Sprintf("%02d", chk), nil
}

// SyntheticIBAN generates a deterministic, Mod-97-valid synthetic IBAN from original and seed,
// preserving the 2-letter country code and exact ISO 13616 length when valid (falling back to DE / 22 chars).
func SyntheticIBAN(original, seed string) string {
	trimmed := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(original), " ", ""))
	cc := "DE"
	totalLen := 22
	if len(trimmed) >= 2 && trimmed[0] >= 'A' && trimmed[0] <= 'Z' && trimmed[1] >= 'A' && trimmed[1] <= 'Z' {
		cand := trimmed[:2]
		if l, ok := iso13616Lengths[cand]; ok {
			cc = cand
			totalLen = l
		} else if len(trimmed) >= 15 && len(trimmed) <= 34 {
			cc = cand
			totalLen = len(trimmed)
		}
	}
	bbanLen := totalLen - 4

	h := sha256.New()
	h.Write([]byte(seed))
	h.Write([]byte{0})
	h.Write([]byte("IBAN"))
	h.Write([]byte{0})
	h.Write([]byte(trimmed))
	digest := h.Sum(nil)

	var bban strings.Builder
	bban.Grow(bbanLen)
	for i := 0; i < bbanLen; i++ {
		b := digest[i%len(digest)]
		// Mix index so lengths > 32 never repeat identically.
		d := (int(b) + i*7) % 10
		bban.WriteByte(byte('0' + d))
	}
	bbanStr := bban.String()
	chk, _ := ComputeCheckDigits(cc, bbanStr)
	return cc + chk + bbanStr
}

// ValidateBIC validates an ISO 9362 8- or 11-character uppercase BIC / BICFI code.
func ValidateBIC(raw string) error {
	if len(raw) != 8 && len(raw) != 11 {
		return ErrInvalidBIC
	}
	// First 4 chars: institution/bank code (letters A-Z; ISO 9362:2019 allows alphanumeric in party prefix, standard bank BICs A-Z0-9, country [4:6] strictly A-Z).
	for i := 0; i < 4; i++ {
		c := raw[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return ErrInvalidBIC
		}
	}
	// Country code [4:6] must be uppercase ISO 3166-1 alpha-2 letters.
	if raw[4] < 'A' || raw[4] > 'Z' || raw[5] < 'A' || raw[5] > 'Z' {
		return ErrInvalidBIC
	}
	// Location [6:8] and optional branch [8:11]: uppercase alphanumeric.
	for i := 6; i < len(raw); i++ {
		c := raw[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return ErrInvalidBIC
		}
	}
	return nil
}

// IsValidBIC reports whether raw is a valid 8- or 11-character BICFI.
func IsValidBIC(raw string) bool {
	return ValidateBIC(raw) == nil
}

// SyntheticBIC returns a deterministic 8- or 11-character ISO 9362 BIC preserving country code [4:6].
func SyntheticBIC(original, seed string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(original))
	cc := "DE"
	if len(trimmed) >= 6 && trimmed[4] >= 'A' && trimmed[4] <= 'Z' && trimmed[5] >= 'A' && trimmed[5] <= 'Z' {
		cc = trimmed[4:6]
	}
	h := sha256.Sum256([]byte(seed + "\x00BIC\x00" + trimmed))
	var bank [4]byte
	for i := 0; i < 4; i++ {
		bank[i] = byte('A' + (int(h[i]) % 26))
	}
	loc0 := byte('A' + (int(h[4]) % 26))
	loc1 := byte('2' + (int(h[5]) % 8)) // avoid '0'/'1' passive/test BIC markers
	base := string(bank[:]) + cc + string([]byte{loc0, loc1})
	if len(trimmed) == 8 {
		return base
	}
	return base + "XXX"
}

// ValidateLEI validates a 20-character ISO 17442 Legal Entity Identifier (Mod-97-10 == 1).
func ValidateLEI(raw string) error {
	if len(raw) != 20 {
		return ErrInvalidLEI
	}
	for i := 0; i < 18; i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return ErrInvalidLEI
		}
	}
	if raw[18] < '0' || raw[18] > '9' || raw[19] < '0' || raw[19] > '9' {
		return ErrInvalidLEI
	}
	if chk := raw[18:20]; chk < "02" || chk > "98" {
		return ErrInvalidLEI
	}
	if mod97AlphaNum(raw) != 1 {
		return ErrInvalidLEI
	}
	return nil
}

// SyntheticLEI generates a deterministic, ISO 17442 Mod-97-10 valid 20-character LEI
// matching `[A-Z0-9]{18}[0-9]{2}` with check digits in `02..98`.
func SyntheticLEI(original, seed string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(original))
	h := sha256.Sum256([]byte(seed + "\x00LEI\x00" + trimmed))
	var body [18]byte
	for i := 0; i < 4; i++ {
		body[i] = byte('0' + (int(h[i]) % 10))
	}
	// Avoid all-zero LOU prefix while keeping ISO 17442 reserved zeroes at [4:6].
	if body[0] == '0' && body[1] == '0' && body[2] == '0' && body[3] == '0' {
		body[3] = '9'
	}
	body[4] = '0'
	body[5] = '0'
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for i := 6; i < 18; i++ {
		body[i] = alphabet[int(h[i])%len(alphabet)]
	}
	rem := mod97AlphaNum(string(body[:]) + "00")
	chk := 98 - rem
	return fmt.Sprintf("%s%02d", string(body[:]), chk)
}

func mod97IBAN(iban string) int {
	// Rearrange IBAN: move first 4 chars to the end, then stream Mod-97.
	rem := 0
	for pass := 0; pass < 2; pass++ {
		start, end := 4, len(iban)
		if pass == 1 {
			start, end = 0, 4
		}
		for i := start; i < end; i++ {
			rem = feedMod97Char(rem, iban[i])
		}
	}
	return rem
}

func mod97AlphaNum(s string) int {
	rem := 0
	for i := 0; i < len(s); i++ {
		rem = feedMod97Char(rem, s[i])
	}
	return rem
}

func feedMod97Char(rem int, c byte) int {
	if c >= '0' && c <= '9' {
		return (rem*10 + int(c-'0')) % 97
	}
	val := int(c-'A') + 10
	rem = (rem*10 + (val / 10)) % 97
	rem = (rem*10 + (val % 10)) % 97
	return rem
}
