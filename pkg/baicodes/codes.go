// Package baicodes provides the standard 3-digit BAI2 type code dictionary
// and strictly integer (int64) minor-unit monetary parsing and formatting helpers.
package baicodes

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// Level identifies the BAI2 record level at which a type code appears.
type Level string

const (
	LevelStatus  Level = "Status"
	LevelSummary Level = "Summary"
	LevelDetail  Level = "Detail"
)

// Polarity identifies the directional sign of a BAI2 type code.
type Polarity string

const (
	PolarityCredit Polarity = "Credit"
	PolarityDebit  Polarity = "Debit"
	PolarityInfo   Polarity = "Info"
	PolarityMixed  Polarity = "Mixed"
)

// Info describes a single 3-digit BAI2 type code.
type Info struct {
	Code        string   `json:"code"`
	Level       Level    `json:"level"`
	Polarity    Polarity `json:"polarity"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Custom      bool     `json:"custom,omitempty"`
}

var (
	// ErrInvalidAmount indicates an unparseable or malformed monetary string.
	ErrInvalidAmount = errors.New("invalid monetary amount")
	// ErrOverflow indicates an int64 overflow during monetary parsing or arithmetic.
	ErrOverflow = errors.New("monetary int64 overflow")
)

// CurrencyDecimals returns the standard ISO 4217 minor-unit exponent for a currency code.
func CurrencyDecimals(currency string) int {
	switch strings.ToUpper(strings.TrimSpace(currency)) {
	case "BIF", "CLP", "DJF", "GNF", "ISK", "JPY", "KMF", "KRW", "PYG", "RWF", "UGX", "UYI", "VND", "VUV", "XAF", "XOF", "XPF":
		return 0
	case "BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND":
		return 3
	case "CLF", "UYW":
		return 4
	default:
		return 2
	}
}

// IsValidISO4217 reports whether currency is an active 3-letter uppercase ISO 4217 currency code.
func IsValidISO4217(currency string) bool {
	if len(currency) != 3 {
		return false
	}
	_, ok := iso4217Currencies[currency]
	return ok
}

var iso4217Currencies = map[string]struct{}{
	"AED": {}, "AFN": {}, "ALL": {}, "AMD": {}, "ANG": {}, "AOA": {}, "ARS": {}, "AUD": {}, "AWG": {}, "AZN": {},
	"BAM": {}, "BBD": {}, "BDT": {}, "BGN": {}, "BHD": {}, "BIF": {}, "BMD": {}, "BND": {}, "BOB": {}, "BOV": {},
	"BRL": {}, "BSD": {}, "BTN": {}, "BWP": {}, "BYN": {}, "BZD": {}, "CAD": {}, "CDF": {}, "CHE": {}, "CHF": {},
	"CHW": {}, "CLF": {}, "CLP": {}, "CNY": {}, "COP": {}, "COU": {}, "CRC": {}, "CUP": {}, "CVE": {}, "CZK": {},
	"DJF": {}, "DKK": {}, "DOP": {}, "DZD": {}, "EGP": {}, "ERN": {}, "ETB": {}, "EUR": {}, "FJD": {}, "FKP": {},
	"GBP": {}, "GEL": {}, "GHS": {}, "GIP": {}, "GMD": {}, "GNF": {}, "GTQ": {}, "GYD": {}, "HKD": {}, "HNL": {},
	"HTG": {}, "HUF": {}, "IDR": {}, "ILS": {}, "INR": {}, "IQD": {}, "IRR": {}, "ISK": {}, "JMD": {}, "JOD": {},
	"JPY": {}, "KES": {}, "KGS": {}, "KHR": {}, "KMF": {}, "KPW": {}, "KRW": {}, "KWD": {}, "KYD": {}, "KZT": {},
	"LAK": {}, "LBP": {}, "LKR": {}, "LRD": {}, "LSL": {}, "LYD": {}, "MAD": {}, "MDL": {}, "MGA": {}, "MKD": {},
	"MMK": {}, "MNT": {}, "MOP": {}, "MRU": {}, "MUR": {}, "MVR": {}, "MWK": {}, "MXN": {}, "MXV": {}, "MYR": {},
	"MZN": {}, "NAD": {}, "NGN": {}, "NIO": {}, "NOK": {}, "NPR": {}, "NZD": {}, "OMR": {}, "PAB": {}, "PEN": {},
	"PGK": {}, "PHP": {}, "PKR": {}, "PLN": {}, "PYG": {}, "QAR": {}, "RON": {}, "RSD": {}, "RUB": {}, "RWF": {},
	"SAR": {}, "SBD": {}, "SCR": {}, "SDG": {}, "SEK": {}, "SGD": {}, "SHP": {}, "SLE": {}, "SLL": {}, "SOS": {},
	"SRD": {}, "SSP": {}, "STN": {}, "SVC": {}, "SYP": {}, "SZL": {}, "THB": {}, "TJS": {}, "TMT": {}, "TND": {},
	"TOP": {}, "TRY": {}, "TTD": {}, "TWD": {}, "TZS": {}, "UAH": {}, "UGX": {}, "USD": {}, "USN": {}, "UYI": {},
	"UYU": {}, "UYW": {}, "UZS": {}, "VED": {}, "VES": {}, "VND": {}, "VUV": {}, "WST": {}, "XAF": {}, "XAG": {},
	"XAU": {}, "XBA": {}, "XBB": {}, "XBC": {}, "XBD": {}, "XCD": {}, "XCG": {}, "XDR": {}, "XOF": {}, "XPD": {},
	"XPF": {}, "XPT": {}, "XSU": {}, "XTS": {}, "XUA": {}, "XXX": {}, "YER": {}, "ZAR": {}, "ZMW": {}, "ZWG": {},
	"ZWL": {},
}

// SafeAddInt64 returns a + b or ErrOverflow if the signed 64-bit sum overflows.
func SafeAddInt64(a, b int64) (int64, error) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, ErrOverflow
	}
	return a + b, nil
}

// SafeSubInt64 returns a - b or ErrOverflow if the signed 64-bit difference overflows.
func SafeSubInt64(a, b int64) (int64, error) {
	if (b < 0 && a > math.MaxInt64+b) || (b > 0 && a < math.MinInt64+b) {
		return 0, ErrOverflow
	}
	return a - b, nil
}

// SafeNegInt64 negates v or returns ErrOverflow if v == math.MinInt64.
func SafeNegInt64(v int64) (int64, error) {
	if v == math.MinInt64 {
		return 0, ErrOverflow
	}
	return -v, nil
}

// ParseImpliedMinorUnits parses a BAI2 integer amount string (already expressed in minor units,
// e.g. "12500", "-12500", "+12500", or "12500-" trailing sign) strictly as int64.
// An empty string returns 0, nil as permitted for omitted optional BAI2 fields.
func ParseImpliedMinorUnits(s string) (int64, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, nil
	}
	neg := false
	if strings.HasPrefix(raw, "-") {
		neg = true
		raw = raw[1:]
	} else if strings.HasPrefix(raw, "+") {
		raw = raw[1:]
	} else if strings.HasSuffix(raw, "-") {
		neg = true
		raw = raw[:len(raw)-1]
	} else if strings.HasSuffix(raw, "+") {
		raw = raw[:len(raw)-1]
	}
	if raw == "" {
		return 0, fmt.Errorf("%w: empty sign-only token", ErrInvalidAmount)
	}
	var acc uint64
	const limitPos = uint64(math.MaxInt64)
	const limitNeg = uint64(math.MaxInt64) + 1
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%w: non-digit character in integer amount", ErrInvalidAmount)
		}
		d := uint64(c - '0')
		if acc > (limitNeg-d)/10 {
			return 0, ErrOverflow
		}
		acc = acc*10 + d
	}
	if neg {
		if acc == limitNeg {
			return math.MinInt64, nil
		}
		return -int64(acc), nil
	}
	if acc > limitPos {
		return 0, ErrOverflow
	}
	return int64(acc), nil
}

// ParseDecimalMinorUnits parses a decimal string (supporting '.' or ',' decimal separator,
// optional leading/trailing '+'/'-', and scaling to `decimals` minor units) strictly using int64.
func ParseDecimalMinorUnits(s string, decimals int) (int64, error) {
	if decimals < 0 || decimals > 6 {
		return 0, fmt.Errorf("%w: unsupported decimals %d", ErrInvalidAmount, decimals)
	}
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, fmt.Errorf("%w: empty amount", ErrInvalidAmount)
	}
	neg := false
	if strings.HasPrefix(raw, "-") {
		neg = true
		raw = raw[1:]
	} else if strings.HasPrefix(raw, "+") {
		raw = raw[1:]
	} else if strings.HasSuffix(raw, "-") {
		neg = true
		raw = raw[:len(raw)-1]
	} else if strings.HasSuffix(raw, "+") {
		raw = raw[:len(raw)-1]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("%w: empty sign-only token", ErrInvalidAmount)
	}

	sepIdx := -1
	for i := 0; i < len(raw); i++ {
		if raw[i] == '.' || raw[i] == ',' {
			if sepIdx != -1 {
				return 0, fmt.Errorf("%w: multiple decimal separators", ErrInvalidAmount)
			}
			sepIdx = i
		} else if raw[i] < '0' || raw[i] > '9' {
			return 0, fmt.Errorf("%w: invalid character in decimal amount", ErrInvalidAmount)
		}
	}

	intPart := raw
	fracPart := ""
	if sepIdx >= 0 {
		intPart = raw[:sepIdx]
		fracPart = raw[sepIdx+1:]
	}
	if intPart == "" && fracPart == "" {
		return 0, fmt.Errorf("%w: missing digits around decimal separator", ErrInvalidAmount)
	}
	if len(fracPart) > decimals {
		// Reject silent truncation unless trailing digits are all zero.
		for i := decimals; i < len(fracPart); i++ {
			if fracPart[i] != '0' {
				return 0, fmt.Errorf("%w: precision exceeds %d decimals", ErrInvalidAmount, decimals)
			}
		}
		fracPart = fracPart[:decimals]
	}

	var acc uint64
	const limitNeg = uint64(math.MaxInt64) + 1
	for i := 0; i < len(intPart); i++ {
		d := uint64(intPart[i] - '0')
		if acc > (limitNeg-d)/10 {
			return 0, ErrOverflow
		}
		acc = acc*10 + d
	}
	for i := 0; i < decimals; i++ {
		var d uint64
		if i < len(fracPart) {
			d = uint64(fracPart[i] - '0')
		}
		if acc > (limitNeg-d)/10 {
			return 0, ErrOverflow
		}
		acc = acc*10 + d
	}

	if neg {
		if acc == limitNeg {
			return math.MinInt64, nil
		}
		return -int64(acc), nil
	}
	if acc > uint64(math.MaxInt64) {
		return 0, ErrOverflow
	}
	return int64(acc), nil
}

// FormatMinorUnits formats an int64 minor-unit amount deterministically as a decimal string
// (for example, FormatMinorUnits(-1425075, 2) == "-14250.75").
func FormatMinorUnits(minor int64, decimals int) string {
	if decimals <= 0 {
		return fmt.Sprintf("%d", minor)
	}
	neg := minor < 0
	var mag uint64
	if neg {
		if minor == math.MinInt64 {
			mag = uint64(math.MaxInt64) + 1
		} else {
			mag = uint64(-minor)
		}
	} else {
		mag = uint64(minor)
	}
	if decimals > 18 {
		digits := strconv.FormatUint(mag, 10)
		if len(digits) <= decimals {
			digits = strings.Repeat("0", decimals+1-len(digits)) + digits
		}
		split := len(digits) - decimals
		res := digits[:split] + "." + digits[split:]
		if neg {
			return "-" + res
		}
		return res
	}
	scale := uint64(1)
	for i := 0; i < decimals; i++ {
		scale *= 10
	}
	whole := mag / scale
	frac := mag % scale
	if neg {
		return fmt.Sprintf("-%d.%0*d", whole, decimals, frac)
	}
	return fmt.Sprintf("%d.%0*d", whole, decimals, frac)
}

var registry = map[string]Info{
	// Status codes (010 - 079)
	"010": {Code: "010", Level: LevelStatus, Polarity: PolarityInfo, Category: "Opening Balance", Description: "Opening Ledger Balance"},
	"011": {Code: "011", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Opening Ledger MTD"},
	"012": {Code: "012", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Opening Ledger YTD"},
	"015": {Code: "015", Level: LevelStatus, Polarity: PolarityInfo, Category: "Closing Balance", Description: "Closing Ledger Balance"},
	"020": {Code: "020", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Ledger MTD"},
	"021": {Code: "021", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Ledger Previous Month"},
	"022": {Code: "022", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Aggregate Balance Adjustments"},
	"024": {Code: "024", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Ledger YTD Previous Month"},
	"025": {Code: "025", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Ledger YTD"},
	"030": {Code: "030", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Current Ledger Balance"},
	"037": {Code: "037", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "ACH Net Position"},
	"039": {Code: "039", Level: LevelStatus, Polarity: PolarityInfo, Category: "Opening Balance", Description: "Opening Available Balance"},
	"040": {Code: "040", Level: LevelStatus, Polarity: PolarityInfo, Category: "Opening Balance", Description: "Opening Available (0-Day Float)"},
	"041": {Code: "041", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Opening Available MTD"},
	"042": {Code: "042", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Opening Available YTD"},
	"043": {Code: "043", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Available Balance Previous Month"},
	"044": {Code: "044", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Disbursing Opening Available Balance"},
	"045": {Code: "045", Level: LevelStatus, Polarity: PolarityInfo, Category: "Closing Balance", Description: "Closing Available Balance"},
	"050": {Code: "050", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Available MTD"},
	"051": {Code: "051", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Available Last Month"},
	"054": {Code: "054", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Available YTD Last Month"},
	"055": {Code: "055", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Closing Available YTD"},
	"056": {Code: "056", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Loan Balance"},
	"057": {Code: "057", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Total Investment Position"},
	"059": {Code: "059", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Current Available Balance (CRS)"},
	"060": {Code: "060", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Current Available Balance"},
	"061": {Code: "061", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Current Available MTD"},
	"062": {Code: "062", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Current Available YTD"},
	"063": {Code: "063", Level: LevelStatus, Polarity: PolarityInfo, Category: "Float", Description: "Total Float"},
	"065": {Code: "065", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Target Balance"},
	"066": {Code: "066", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Adjusted Balance"},
	"067": {Code: "067", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Adjusted Balance MTD"},
	"068": {Code: "068", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Adjusted Balance YTD"},
	"070": {Code: "070", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "0-Day Float"},
	"072": {Code: "072", Level: LevelStatus, Polarity: PolarityInfo, Category: "Float", Description: "1-Day Float"},
	"073": {Code: "073", Level: LevelStatus, Polarity: PolarityInfo, Category: "Float", Description: "Float Adjustment"},
	"074": {Code: "074", Level: LevelStatus, Polarity: PolarityInfo, Category: "Float", Description: "2 or More Days Float"},
	"075": {Code: "075", Level: LevelStatus, Polarity: PolarityInfo, Category: "Float", Description: "3 or More Days Float"},
	"076": {Code: "076", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Adjustment to Balances"},
	"077": {Code: "077", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Adjustment to Balances MTD"},
	"078": {Code: "078", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "Average Adjustment to Balances YTD"},
	"079": {Code: "079", Level: LevelStatus, Polarity: PolarityInfo, Category: "Balance", Description: "4-Day Float"},

	// Credit Summary & Detail (100 - 399)
	"100": {Code: "100", Level: LevelSummary, Polarity: PolarityCredit, Category: "Total Credits", Description: "Total Credits"},
	"101": {Code: "101", Level: LevelSummary, Polarity: PolarityCredit, Category: "Total Credits", Description: "Total Credit Amount MTD"},
	"105": {Code: "105", Level: LevelSummary, Polarity: PolarityCredit, Category: "Total Credits", Description: "Credits Not Detailed"},
	"106": {Code: "106", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "Deposits Subject to Funding"},
	"107": {Code: "107", Level: LevelSummary, Polarity: PolarityCredit, Category: "Adjustment", Description: "Total Adjustment Credits YTD"},
	"108": {Code: "108", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Credit (Any Type)"},
	"109": {Code: "109", Level: LevelSummary, Polarity: PolarityCredit, Category: "Lockbox", Description: "Current Day Total Lockbox Deposits"},
	"110": {Code: "110", Level: LevelSummary, Polarity: PolarityCredit, Category: "Lockbox", Description: "Total Lockbox Deposits"},
	"115": {Code: "115", Level: LevelDetail, Polarity: PolarityCredit, Category: "Lockbox", Description: "Lockbox Deposit"},
	"116": {Code: "116", Level: LevelDetail, Polarity: PolarityCredit, Category: "Lockbox", Description: "Item in Lockbox Deposit"},
	"118": {Code: "118", Level: LevelDetail, Polarity: PolarityCredit, Category: "Lockbox", Description: "Lockbox Adjustment Credit"},
	"120": {Code: "120", Level: LevelSummary, Polarity: PolarityCredit, Category: "EDI", Description: "EDI Transaction Credit"},
	"121": {Code: "121", Level: LevelDetail, Polarity: PolarityCredit, Category: "EDI", Description: "EDI Transaction Detail Credit"},
	"130": {Code: "130", Level: LevelSummary, Polarity: PolarityCredit, Category: "Concentration", Description: "Total Concentration Credits"},
	"131": {Code: "131", Level: LevelSummary, Polarity: PolarityCredit, Category: "DTC", Description: "Total Depository Transfer Check (DTC) Credits"},
	"135": {Code: "135", Level: LevelDetail, Polarity: PolarityCredit, Category: "DTC", Description: "DTC Concentration Credit"},
	"136": {Code: "136", Level: LevelDetail, Polarity: PolarityCredit, Category: "DTC", Description: "Item in DTC Deposit"},
	"140": {Code: "140", Level: LevelSummary, Polarity: PolarityCredit, Category: "ACH", Description: "Total ACH Credits"},
	"142": {Code: "142", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "ACH Credit Received"},
	"143": {Code: "143", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "Item in ACH Deposit"},
	"145": {Code: "145", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "ACH Concentration Credit"},
	"146": {Code: "146", Level: LevelSummary, Polarity: PolarityCredit, Category: "Bankcard", Description: "Total Bank Card Deposits"},
	"147": {Code: "147", Level: LevelDetail, Polarity: PolarityCredit, Category: "Bankcard", Description: "Individual Bank Card Deposit"},
	"150": {Code: "150", Level: LevelSummary, Polarity: PolarityCredit, Category: "ACH", Description: "Total Preauthorized Payment Credits"},
	"155": {Code: "155", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "Preauthorized Draft Credit"},
	"160": {Code: "160", Level: LevelSummary, Polarity: PolarityCredit, Category: "ACH", Description: "Total ACH Disbursing Funding Credits"},
	"162": {Code: "162", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "Corporate Trade Payment Settlement Credit"},
	"163": {Code: "163", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "Corporate Trade Payment Credit"},
	"164": {Code: "164", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "Corporate Trade Payment Credit (With Addenda)"},
	"165": {Code: "165", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "Preauthorized ACH Credit"},
	"166": {Code: "166", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "ACH Settlement Credit"},
	"167": {Code: "167", Level: LevelSummary, Polarity: PolarityCredit, Category: "ACH", Description: "ACH Settlement Credits"},
	"168": {Code: "168", Level: LevelDetail, Polarity: PolarityCredit, Category: "ACH", Description: "ACH Return Item or Adjustment Settlement Credit"},
	"169": {Code: "169", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Miscellaneous ACH Credit"},
	"170": {Code: "170", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "Total Other Check Deposits"},
	"171": {Code: "171", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Individual Loan Deposit"},
	"172": {Code: "172", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Deposit Correction Credit"},
	"173": {Code: "173", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Bank Prepared Deposit"},
	"174": {Code: "174", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Other Deposit"},
	"175": {Code: "175", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Check Deposit (Package)"},
	"176": {Code: "176", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Re-presented Check Deposit"},
	"178": {Code: "178", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "List Post Credits"},
	"180": {Code: "180", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "Total Loan Proceeds"},
	"182": {Code: "182", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "Total Bank Prepared Deposits"},
	"184": {Code: "184", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Draft Deposit"},
	"185": {Code: "185", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "Total Miscellaneous Deposits"},
	"186": {Code: "186", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Cash Letter Credit"},
	"187": {Code: "187", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Cash Letter Adjustment Credit"},
	"188": {Code: "188", Level: LevelSummary, Polarity: PolarityCredit, Category: "Deposit", Description: "Total Cash Letter Credits"},
	"189": {Code: "189", Level: LevelDetail, Polarity: PolarityCredit, Category: "Deposit", Description: "Cash Letter Adjustment"},
	"190": {Code: "190", Level: LevelSummary, Polarity: PolarityCredit, Category: "Wire", Description: "Total Incoming Money Transfers"},
	"191": {Code: "191", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Individual Incoming Internal Money Transfer"},
	"195": {Code: "195", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Incoming Money Transfer (Wire)"},
	"196": {Code: "196", Level: LevelDetail, Polarity: PolarityCredit, Category: "Adjustment", Description: "Money Transfer Adjustment"},
	"198": {Code: "198", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Compensation Credit"},
	"200": {Code: "200", Level: LevelSummary, Polarity: PolarityCredit, Category: "ZBA", Description: "Total Automatic Transfer Credits"},
	"201": {Code: "201", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "Individual Automatic Transfer Credit"},
	"202": {Code: "202", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Book Transfer Credit"},
	"205": {Code: "205", Level: LevelSummary, Polarity: PolarityCredit, Category: "Wire", Description: "Total Book Transfer Credits"},
	"206": {Code: "206", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Book Transfer Credit"},
	"207": {Code: "207", Level: LevelSummary, Polarity: PolarityCredit, Category: "Wire", Description: "Total International Money Transfer Credits"},
	"208": {Code: "208", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Individual International Money Transfer Credit"},
	"210": {Code: "210", Level: LevelSummary, Polarity: PolarityCredit, Category: "Wire", Description: "Total International Credits"},
	"212": {Code: "212", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Foreign Letter of Credit"},
	"213": {Code: "213", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Letter of Credit"},
	"214": {Code: "214", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Foreign Exchange of Credit"},
	"215": {Code: "215", Level: LevelSummary, Polarity: PolarityCredit, Category: "FX", Description: "Total Foreign Exchange Credits"},
	"216": {Code: "216", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Foreign Remittance Credit"},
	"218": {Code: "218", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Foreign Collection Credit"},
	"221": {Code: "221", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Foreign Check Purchase"},
	"222": {Code: "222", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Foreign Checks Deposited"},
	"224": {Code: "224", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Commission"},
	"226": {Code: "226", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "International Money Market Trading"},
	"227": {Code: "227", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Standing Order"},
	"229": {Code: "229", Level: LevelDetail, Polarity: PolarityCredit, Category: "FX", Description: "Miscellaneous International Credit"},
	"230": {Code: "230", Level: LevelSummary, Polarity: PolarityCredit, Category: "Securities", Description: "Total Security Credits"},
	"231": {Code: "231", Level: LevelSummary, Polarity: PolarityCredit, Category: "Collection", Description: "Total Collection Credits"},
	"232": {Code: "232", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Sale of Debt Security"},
	"233": {Code: "233", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Securities Sold"},
	"234": {Code: "234", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Sale of Equity Security"},
	"235": {Code: "235", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Matured Reverse Repurchase Order"},
	"236": {Code: "236", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Maturity of Debt Security"},
	"237": {Code: "237", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Individual Collection Credit"},
	"238": {Code: "238", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Collection of Dividends"},
	"240": {Code: "240", Level: LevelSummary, Polarity: PolarityCredit, Category: "Securities", Description: "Total Coupon Collections - Banks"},
	"242": {Code: "242", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Collection of Interest"},
	"244": {Code: "244", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Interest/Matured Principal Payment"},
	"245": {Code: "245", Level: LevelSummary, Polarity: PolarityCredit, Category: "Securities", Description: "Monthly Dividends"},
	"246": {Code: "246", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Commercial Paper"},
	"247": {Code: "247", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Capital Change"},
	"248": {Code: "248", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Savings Bonds Sales Adjustment"},
	"249": {Code: "249", Level: LevelDetail, Polarity: PolarityCredit, Category: "Securities", Description: "Miscellaneous Security Credit"},
	"250": {Code: "250", Level: LevelSummary, Polarity: PolarityCredit, Category: "Checks", Description: "Total Checks Posted and Returned"},
	"251": {Code: "251", Level: LevelSummary, Polarity: PolarityCredit, Category: "Return", Description: "Total Debit Reversals"},
	"252": {Code: "252", Level: LevelDetail, Polarity: PolarityCredit, Category: "Return", Description: "Debit Reversal"},
	"254": {Code: "254", Level: LevelDetail, Polarity: PolarityCredit, Category: "Adjustment", Description: "Posting Error Correction Credit"},
	"255": {Code: "255", Level: LevelDetail, Polarity: PolarityCredit, Category: "Return", Description: "Check Posted and Returned"},
	"256": {Code: "256", Level: LevelSummary, Polarity: PolarityCredit, Category: "Return", Description: "Total ACH Return Items"},
	"257": {Code: "257", Level: LevelDetail, Polarity: PolarityCredit, Category: "Return", Description: "Individual ACH Return Item"},
	"258": {Code: "258", Level: LevelDetail, Polarity: PolarityCredit, Category: "Return", Description: "ACH Reversal Credit"},
	"260": {Code: "260", Level: LevelSummary, Polarity: PolarityCredit, Category: "Collection", Description: "Total Rejected Credits"},
	"261": {Code: "261", Level: LevelDetail, Polarity: PolarityCredit, Category: "Collection", Description: "Individual Rejected Credit"},
	"263": {Code: "263", Level: LevelDetail, Polarity: PolarityCredit, Category: "Adjustment", Description: "Overdraft"},
	"266": {Code: "266", Level: LevelDetail, Polarity: PolarityCredit, Category: "Return", Description: "Return Item"},
	"268": {Code: "268", Level: LevelDetail, Polarity: PolarityCredit, Category: "Adjustment", Description: "Return Item Adjustment"},
	"270": {Code: "270", Level: LevelSummary, Polarity: PolarityCredit, Category: "ZBA", Description: "Total ZBA Credits"},
	"274": {Code: "274", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "Cumulative ZBA or Disbursement Credits"},
	"275": {Code: "275", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "ZBA Credit"},
	"276": {Code: "276", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "ZBA Float Adjustment"},
	"277": {Code: "277", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "ZBA Credit Transfer"},
	"278": {Code: "278", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "ZBA Credit Adjustment"},
	"280": {Code: "280", Level: LevelSummary, Polarity: PolarityCredit, Category: "ZBA", Description: "Total Controlled Disbursing Credits"},
	"281": {Code: "281", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "Individual Controlled Disbursing Credit"},
	"285": {Code: "285", Level: LevelSummary, Polarity: PolarityCredit, Category: "ZBA", Description: "Total DTC Disbursing Credits"},
	"286": {Code: "286", Level: LevelDetail, Polarity: PolarityCredit, Category: "ZBA", Description: "Individual DTC Disbursing Credit"},
	"294": {Code: "294", Level: LevelSummary, Polarity: PolarityCredit, Category: "ATM", Description: "Total ATM Credits"},
	"295": {Code: "295", Level: LevelDetail, Polarity: PolarityCredit, Category: "ATM", Description: "ATM Credit"},
	"301": {Code: "301", Level: LevelDetail, Polarity: PolarityCredit, Category: "Commercial", Description: "Commercial Deposit"},
	"302": {Code: "302", Level: LevelSummary, Polarity: PolarityCredit, Category: "Commercial", Description: "Correspondent Bank Deposit"},
	"303": {Code: "303", Level: LevelSummary, Polarity: PolarityCredit, Category: "Commercial", Description: "Total Wire Transfers In - Foreign"},
	"304": {Code: "304", Level: LevelSummary, Polarity: PolarityCredit, Category: "Commercial", Description: "Total Wire Transfers In - Domestic"},
	"305": {Code: "305", Level: LevelSummary, Polarity: PolarityCredit, Category: "Commercial", Description: "Total Fed Funds Sold"},
	"306": {Code: "306", Level: LevelDetail, Polarity: PolarityCredit, Category: "Commercial", Description: "Fed Funds Sold"},
	"307": {Code: "307", Level: LevelSummary, Polarity: PolarityCredit, Category: "Trust", Description: "Total Trust Credits"},
	"308": {Code: "308", Level: LevelDetail, Polarity: PolarityCredit, Category: "Trust", Description: "Trust Credit"},
	"309": {Code: "309", Level: LevelSummary, Polarity: PolarityCredit, Category: "Sweep", Description: "Total Value Dated Funds"},
	"310": {Code: "310", Level: LevelSummary, Polarity: PolarityCredit, Category: "Commercial", Description: "Total Commercial Deposits"},
	"315": {Code: "315", Level: LevelSummary, Polarity: PolarityCredit, Category: "Wire", Description: "Total International Credits (B/A)"},
	"316": {Code: "316", Level: LevelSummary, Polarity: PolarityCredit, Category: "Wire", Description: "Total Foreign Remittance Credits"},
	"318": {Code: "318", Level: LevelSummary, Polarity: PolarityCredit, Category: "FX", Description: "Total Foreign Check Purchases"},
	"319": {Code: "319", Level: LevelSummary, Polarity: PolarityCredit, Category: "FX", Description: "Total Foreign Checks Deposited"},
	"340": {Code: "340", Level: LevelSummary, Polarity: PolarityCredit, Category: "Collection", Description: "Total Broker Deposits"},
	"342": {Code: "342", Level: LevelDetail, Polarity: PolarityCredit, Category: "Collection", Description: "Broker Deposit"},
	"350": {Code: "350", Level: LevelSummary, Polarity: PolarityCredit, Category: "Investment", Description: "Total Investment Sold"},
	"351": {Code: "351", Level: LevelDetail, Polarity: PolarityCredit, Category: "Investment", Description: "Investment Sold"},
	"352": {Code: "352", Level: LevelSummary, Polarity: PolarityCredit, Category: "Sweep", Description: "Total Cash Center Credits"},
	"353": {Code: "353", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "Cash Center Credit"},
	"354": {Code: "354", Level: LevelDetail, Polarity: PolarityCredit, Category: "Interest", Description: "Interest Credit"},
	"355": {Code: "355", Level: LevelSummary, Polarity: PolarityCredit, Category: "Interest", Description: "Total Interest Credits"},
	"356": {Code: "356", Level: LevelSummary, Polarity: PolarityCredit, Category: "Sweep", Description: "Total Investment Interest Credits"},
	"357": {Code: "357", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "Credit Adjustment"},
	"358": {Code: "358", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "YTD Adjustment Credit"},
	"359": {Code: "359", Level: LevelDetail, Polarity: PolarityCredit, Category: "Interest", Description: "Interest Adjustment Credit"},
	"360": {Code: "360", Level: LevelSummary, Polarity: PolarityCredit, Category: "Credit", Description: "Total Credits Less Wire Transfers and Returned Checks"},
	"361": {Code: "361", Level: LevelSummary, Polarity: PolarityCredit, Category: "Sweep", Description: "Grand Total Credits Less Fedwire"},
	"362": {Code: "362", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Correspondent Collection"},
	"363": {Code: "363", Level: LevelDetail, Polarity: PolarityCredit, Category: "Wire", Description: "Correspondent Collection Adjustment"},
	"364": {Code: "364", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Loan Participation"},
	"366": {Code: "366", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "Currency and Coin Deposited"},
	"367": {Code: "367", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "Food Stamp Letter"},
	"368": {Code: "368", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "Food Stamp Adjustment"},
	"369": {Code: "369", Level: LevelDetail, Polarity: PolarityCredit, Category: "Sweep", Description: "Clearing Settlement Credit"},
	"370": {Code: "370", Level: LevelSummary, Polarity: PolarityCredit, Category: "Credit", Description: "Total Back Value Credits"},
	"372": {Code: "372", Level: LevelDetail, Polarity: PolarityCredit, Category: "Adjustment", Description: "Back Value Adjustment"},
	"373": {Code: "373", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Customer Payroll"},
	"374": {Code: "374", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Statement Recap"},
	"376": {Code: "376", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Savings Bond Letter or Adjustment"},
	"377": {Code: "377", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Treasury Tax and Loan Credit"},
	"378": {Code: "378", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Transfer of Treasury Credit"},
	"379": {Code: "379", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Government Check Cash Letter Credit"},
	"381": {Code: "381", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Government Check Adjustment"},
	"382": {Code: "382", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Postal Money Order Credit"},
	"383": {Code: "383", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Postal Money Order Adjustment"},
	"384": {Code: "384", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Cash Letter Auto Charge Credit"},
	"385": {Code: "385", Level: LevelSummary, Polarity: PolarityCredit, Category: "Credit", Description: "Total Universal Credits"},
	"386": {Code: "386", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Cash Letter Auto Charge Adjustment"},
	"387": {Code: "387", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Fine-Sort Cash Letter Credit"},
	"388": {Code: "388", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "FRB Fine-Sort Cash Letter Adjustment"},
	"390": {Code: "390", Level: LevelSummary, Polarity: PolarityCredit, Category: "Credit", Description: "Total Miscellaneous Credits"},
	"391": {Code: "391", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Universal Credit"},
	"392": {Code: "392", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Freight Payment Credit"},
	"393": {Code: "393", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Itemized Credit Over $10,000"},
	"394": {Code: "394", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Cumulative Credits"},
	"395": {Code: "395", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Check Reversal"},
	"397": {Code: "397", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Float Adjustment Credit"},
	"398": {Code: "398", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Miscellaneous Fee Refund"},
	"399": {Code: "399", Level: LevelDetail, Polarity: PolarityCredit, Category: "Credit", Description: "Miscellaneous Credit"},

	// Debit Summary & Detail (400 - 699)
	"400": {Code: "400", Level: LevelSummary, Polarity: PolarityDebit, Category: "Total Debits", Description: "Total Debits"},
	"401": {Code: "401", Level: LevelSummary, Polarity: PolarityDebit, Category: "Total Debits", Description: "Total Debit Amount MTD"},
	"403": {Code: "403", Level: LevelSummary, Polarity: PolarityDebit, Category: "Total Debits", Description: "Today's Total Debits"},
	"405": {Code: "405", Level: LevelSummary, Polarity: PolarityDebit, Category: "Total Debits", Description: "Total Debit Less Wire Transfers and Chargebacks"},
	"406": {Code: "406", Level: LevelSummary, Polarity: PolarityDebit, Category: "Total Debits", Description: "Debits Not Detailed"},
	"408": {Code: "408", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Float Adjustment Debit"},
	"409": {Code: "409", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Debit (Any Type)"},
	"410": {Code: "410", Level: LevelSummary, Polarity: PolarityDebit, Category: "ZBA", Description: "Total YTD Adjustment"},
	"412": {Code: "412", Level: LevelSummary, Polarity: PolarityDebit, Category: "Disbursement", Description: "Total Controlled Disbursing Debits"},
	"415": {Code: "415", Level: LevelDetail, Polarity: PolarityDebit, Category: "Lockbox", Description: "Lockbox Debit"},
	"416": {Code: "416", Level: LevelSummary, Polarity: PolarityDebit, Category: "ZBA", Description: "Total Universal Debits"},
	"420": {Code: "420", Level: LevelSummary, Polarity: PolarityDebit, Category: "EDI", Description: "EDI Transaction Debits"},
	"421": {Code: "421", Level: LevelDetail, Polarity: PolarityDebit, Category: "EDI", Description: "EDI Transaction Debit"},
	"430": {Code: "430", Level: LevelSummary, Polarity: PolarityDebit, Category: "Checks", Description: "Total Payable-Through Drafts"},
	"435": {Code: "435", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Payable-Through Draft"},
	"445": {Code: "445", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "ACH Concentration Debit"},
	"446": {Code: "446", Level: LevelSummary, Polarity: PolarityDebit, Category: "ACH", Description: "Total ACH Disbursement Funding Debits"},
	"447": {Code: "447", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "ACH Disbursement Funding Debit"},
	"450": {Code: "450", Level: LevelSummary, Polarity: PolarityDebit, Category: "ACH", Description: "Total ACH Debits"},
	"451": {Code: "451", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "ACH Debit Received"},
	"452": {Code: "452", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "Item in ACH Disbursement or Debit"},
	"455": {Code: "455", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "Preauthorized ACH Debit"},
	"462": {Code: "462", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "Account Holder Initiated ACH Debit"},
	"463": {Code: "463", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "Corporate Trade Payment Debit"},
	"464": {Code: "464", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "Corporate Trade Payment Debit (With Addenda)"},
	"465": {Code: "465", Level: LevelSummary, Polarity: PolarityDebit, Category: "ACH", Description: "Corporate Trade Payment Settlement"},
	"466": {Code: "466", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "ACH Settlement"},
	"467": {Code: "467", Level: LevelSummary, Polarity: PolarityDebit, Category: "ACH", Description: "ACH Settlement Debits"},
	"468": {Code: "468", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "ACH Return Item or Adjustment Settlement"},
	"469": {Code: "469", Level: LevelDetail, Polarity: PolarityDebit, Category: "ACH", Description: "Miscellaneous ACH Debit"},
	"470": {Code: "470", Level: LevelSummary, Polarity: PolarityDebit, Category: "Checks", Description: "Total Check Paid"},
	"471": {Code: "471", Level: LevelSummary, Polarity: PolarityDebit, Category: "Checks", Description: "Total Check Paid - Cumulative MTD"},
	"472": {Code: "472", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Cumulative Checks Paid"},
	"474": {Code: "474", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Certified Check Debit"},
	"475": {Code: "475", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Check Paid"},
	"476": {Code: "476", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Federal Reserve Bank Letter Debit"},
	"477": {Code: "477", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Bank Originated Debit"},
	"478": {Code: "478", Level: LevelSummary, Polarity: PolarityDebit, Category: "Checks", Description: "List Post Debits"},
	"479": {Code: "479", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "List Post Debit"},
	"480": {Code: "480", Level: LevelSummary, Polarity: PolarityDebit, Category: "Loan", Description: "Total Loan Payments"},
	"481": {Code: "481", Level: LevelDetail, Polarity: PolarityDebit, Category: "Loan", Description: "Individual Loan Payment"},
	"482": {Code: "482", Level: LevelSummary, Polarity: PolarityDebit, Category: "Loan", Description: "Total Bank-Originated Debits"},
	"484": {Code: "484", Level: LevelDetail, Polarity: PolarityDebit, Category: "Checks", Description: "Draft Debit"},
	"485": {Code: "485", Level: LevelSummary, Polarity: PolarityDebit, Category: "DTC", Description: "Total DTC Debits"},
	"486": {Code: "486", Level: LevelDetail, Polarity: PolarityDebit, Category: "Cash Letter", Description: "Cash Letter Debit"},
	"487": {Code: "487", Level: LevelDetail, Polarity: PolarityDebit, Category: "Cash Letter", Description: "Cash Letter Adjustment"},
	"489": {Code: "489", Level: LevelDetail, Polarity: PolarityDebit, Category: "Cash Letter", Description: "Cash Letter Adjustment"},
	"490": {Code: "490", Level: LevelSummary, Polarity: PolarityDebit, Category: "Wire", Description: "Total Outgoing Money Transfers"},
	"491": {Code: "491", Level: LevelDetail, Polarity: PolarityDebit, Category: "Wire", Description: "Individual Outgoing Internal Money Transfer"},
	"493": {Code: "493", Level: LevelDetail, Polarity: PolarityDebit, Category: "Wire", Description: "Customer Terminal Initiated Money Transfer"},
	"495": {Code: "495", Level: LevelDetail, Polarity: PolarityDebit, Category: "Wire", Description: "Outgoing Money Transfer (Wire)"},
	"496": {Code: "496", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Money Transfer Adjustment"},
	"498": {Code: "498", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Compensation"},
	"500": {Code: "500", Level: LevelSummary, Polarity: PolarityDebit, Category: "ZBA", Description: "Total Automatic Transfer Debits"},
	"501": {Code: "501", Level: LevelDetail, Polarity: PolarityDebit, Category: "ZBA", Description: "Individual Automatic Transfer Debit"},
	"502": {Code: "502", Level: LevelDetail, Polarity: PolarityDebit, Category: "Wire", Description: "Book Transfer Debit"},
	"505": {Code: "505", Level: LevelSummary, Polarity: PolarityDebit, Category: "Wire", Description: "Total Book Transfer Debits"},
	"506": {Code: "506", Level: LevelDetail, Polarity: PolarityDebit, Category: "Wire", Description: "Book Transfer Debit"},
	"507": {Code: "507", Level: LevelSummary, Polarity: PolarityDebit, Category: "Wire", Description: "Total International Money Transfer Debits"},
	"508": {Code: "508", Level: LevelDetail, Polarity: PolarityDebit, Category: "Wire", Description: "Individual International Money Transfer Debit"},
	"510": {Code: "510", Level: LevelSummary, Polarity: PolarityDebit, Category: "Wire", Description: "Total International Debits"},
	"512": {Code: "512", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Letter of Credit Debit"},
	"513": {Code: "513", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Letter of Credit"},
	"514": {Code: "514", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Foreign Exchange Debit"},
	"515": {Code: "515", Level: LevelSummary, Polarity: PolarityDebit, Category: "FX", Description: "Total Foreign Exchange Debits"},
	"516": {Code: "516", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Foreign Remittance Debit"},
	"518": {Code: "518", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Foreign Collection Debit"},
	"522": {Code: "522", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Foreign Checks Paid"},
	"524": {Code: "524", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Commission"},
	"526": {Code: "526", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "International Money Market Trading"},
	"527": {Code: "527", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Standing Order"},
	"529": {Code: "529", Level: LevelDetail, Polarity: PolarityDebit, Category: "FX", Description: "Miscellaneous International Debit"},
	"530": {Code: "530", Level: LevelSummary, Polarity: PolarityDebit, Category: "Securities", Description: "Total Security Debits"},
	"531": {Code: "531", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Securities Purchased"},
	"532": {Code: "532", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Amount of Securities Purchased"},
	"533": {Code: "533", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Debit for Securities"},
	"534": {Code: "534", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Purchase of Equity Securities"},
	"535": {Code: "535", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Purchase of Debt Securities"},
	"536": {Code: "536", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Miscellaneous Security Debit"},
	"537": {Code: "537", Level: LevelSummary, Polarity: PolarityDebit, Category: "Securities", Description: "Total Collection Debit"},
	"538": {Code: "538", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Matured Repurchase Order"},
	"540": {Code: "540", Level: LevelSummary, Polarity: PolarityDebit, Category: "Securities", Description: "Total Coupon Collection Debit"},
	"541": {Code: "541", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Bankers' Acceptances"},
	"542": {Code: "542", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Purchase of Debt Securities"},
	"543": {Code: "543", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Domestic Collection"},
	"544": {Code: "544", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Interest/Matured Principal Payment"},
	"546": {Code: "546", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Commercial Paper"},
	"547": {Code: "547", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Capital Change"},
	"548": {Code: "548", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Savings Bonds Sales Adjustment"},
	"549": {Code: "549", Level: LevelDetail, Polarity: PolarityDebit, Category: "Securities", Description: "Miscellaneous Security Debit"},
	"550": {Code: "550", Level: LevelSummary, Polarity: PolarityDebit, Category: "Return", Description: "Total Deposited Items Returned"},
	"551": {Code: "551", Level: LevelSummary, Polarity: PolarityDebit, Category: "Return", Description: "Total Credit Reversals"},
	"552": {Code: "552", Level: LevelDetail, Polarity: PolarityDebit, Category: "Return", Description: "Credit Reversal"},
	"554": {Code: "554", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Posting Error Correction Debit"},
	"555": {Code: "555", Level: LevelDetail, Polarity: PolarityDebit, Category: "Return", Description: "Deposited Item Returned"},
	"556": {Code: "556", Level: LevelSummary, Polarity: PolarityDebit, Category: "Return", Description: "Total ACH Return Items"},
	"557": {Code: "557", Level: LevelDetail, Polarity: PolarityDebit, Category: "Return", Description: "Individual ACH Return Item"},
	"558": {Code: "558", Level: LevelDetail, Polarity: PolarityDebit, Category: "Return", Description: "ACH Reversal Debit"},
	"560": {Code: "560", Level: LevelSummary, Polarity: PolarityDebit, Category: "Return", Description: "Total Rejected Debits"},
	"561": {Code: "561", Level: LevelDetail, Polarity: PolarityDebit, Category: "Return", Description: "Individual Rejected Debit"},
	"563": {Code: "563", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Overdraft"},
	"564": {Code: "564", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Overdraft Fee"},
	"566": {Code: "566", Level: LevelDetail, Polarity: PolarityDebit, Category: "Return", Description: "Return Item"},
	"567": {Code: "567", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Return Item Fee"},
	"568": {Code: "568", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Return Item Adjustment"},
	"570": {Code: "570", Level: LevelSummary, Polarity: PolarityDebit, Category: "ZBA", Description: "Total ZBA Debits"},
	"574": {Code: "574", Level: LevelDetail, Polarity: PolarityDebit, Category: "ZBA", Description: "Cumulative ZBA Debits"},
	"575": {Code: "575", Level: LevelDetail, Polarity: PolarityDebit, Category: "ZBA", Description: "ZBA Debit"},
	"577": {Code: "577", Level: LevelDetail, Polarity: PolarityDebit, Category: "ZBA", Description: "ZBA Debit Transfer"},
	"578": {Code: "578", Level: LevelDetail, Polarity: PolarityDebit, Category: "ZBA", Description: "ZBA Debit Adjustment"},
	"580": {Code: "580", Level: LevelSummary, Polarity: PolarityDebit, Category: "Disbursement", Description: "Total Controlled Disbursing Debits"},
	"581": {Code: "581", Level: LevelDetail, Polarity: PolarityDebit, Category: "Disbursement", Description: "Individual Controlled Disbursing Debit"},
	"590": {Code: "590", Level: LevelSummary, Polarity: PolarityDebit, Category: "DTC", Description: "Total DTC Debits"},
	"594": {Code: "594", Level: LevelSummary, Polarity: PolarityDebit, Category: "ATM", Description: "Total ATM Debits"},
	"595": {Code: "595", Level: LevelDetail, Polarity: PolarityDebit, Category: "ATM", Description: "ATM Debit"},
	"596": {Code: "596", Level: LevelSummary, Polarity: PolarityDebit, Category: "Adjustment", Description: "Total APR Debits"},
	"597": {Code: "597", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "ARP Debit"},
	"601": {Code: "601", Level: LevelSummary, Polarity: PolarityDebit, Category: "Sweep", Description: "Estimated Total Disbursement"},
	"602": {Code: "602", Level: LevelSummary, Polarity: PolarityDebit, Category: "Sweep", Description: "Adjusted Total Disbursement"},
	"610": {Code: "610", Level: LevelSummary, Polarity: PolarityDebit, Category: "Checks", Description: "Total Funds Required"},
	"611": {Code: "611", Level: LevelSummary, Polarity: PolarityDebit, Category: "Wire", Description: "Total Wire Transfers Out - Foreign"},
	"612": {Code: "612", Level: LevelSummary, Polarity: PolarityDebit, Category: "Wire", Description: "Total Wire Transfers Out - Domestic"},
	"613": {Code: "613", Level: LevelSummary, Polarity: PolarityDebit, Category: "Commercial", Description: "Total Fed Funds Purchased"},
	"614": {Code: "614", Level: LevelDetail, Polarity: PolarityDebit, Category: "Commercial", Description: "Fed Funds Purchased"},
	"615": {Code: "615", Level: LevelSummary, Polarity: PolarityDebit, Category: "Trust", Description: "Total Trust Debits"},
	"616": {Code: "616", Level: LevelDetail, Polarity: PolarityDebit, Category: "Trust", Description: "Trust Debit"},
	"620": {Code: "620", Level: LevelSummary, Polarity: PolarityDebit, Category: "Sweep", Description: "Total Commercial Deposits Debit"},
	"622": {Code: "622", Level: LevelDetail, Polarity: PolarityDebit, Category: "Broker", Description: "Broker Debit"},
	"627": {Code: "627", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Fed Funds Purchased"},
	"629": {Code: "629", Level: LevelDetail, Polarity: PolarityDebit, Category: "Sweep", Description: "Cash Center Debit"},
	"630": {Code: "630", Level: LevelSummary, Polarity: PolarityDebit, Category: "Checks", Description: "Total Debit Adjustments"},
	"631": {Code: "631", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Debit Adjustment"},
	"633": {Code: "633", Level: LevelDetail, Polarity: PolarityDebit, Category: "Trust", Description: "Trust Debit"},
	"634": {Code: "634", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "YTD Adjustment Debit"},
	"640": {Code: "640", Level: LevelSummary, Polarity: PolarityDebit, Category: "Fee", Description: "Total Escrow Debits"},
	"641": {Code: "641", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Individual Escrow Debit"},
	"644": {Code: "644", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Individual Back Value Debit"},
	"646": {Code: "646", Level: LevelSummary, Polarity: PolarityDebit, Category: "Fee", Description: "Transfer Calculation Debit"},
	"650": {Code: "650", Level: LevelSummary, Polarity: PolarityDebit, Category: "Investment", Description: "Total Investments Purchased"},
	"651": {Code: "651", Level: LevelDetail, Polarity: PolarityDebit, Category: "Investment", Description: "Investment Purchased"},
	"654": {Code: "654", Level: LevelDetail, Polarity: PolarityDebit, Category: "Interest", Description: "Interest Debit"},
	"655": {Code: "655", Level: LevelSummary, Polarity: PolarityDebit, Category: "Interest", Description: "Total Interest Debits"},
	"656": {Code: "656", Level: LevelDetail, Polarity: PolarityDebit, Category: "Sweep", Description: "Sweep Principal Debit"},
	"657": {Code: "657", Level: LevelDetail, Polarity: PolarityDebit, Category: "Sweep", Description: "Futures Debit"},
	"658": {Code: "658", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Principal Payments Debit"},
	"659": {Code: "659", Level: LevelDetail, Polarity: PolarityDebit, Category: "Interest", Description: "Interest Adjustment Debit"},
	"661": {Code: "661", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Account Analysis Fee"},
	"662": {Code: "662", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Correspondent Collection Debit"},
	"663": {Code: "663", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Correspondent Collection Adjustment"},
	"664": {Code: "664", Level: LevelDetail, Polarity: PolarityDebit, Category: "Loan", Description: "Loan Participation"},
	"665": {Code: "665", Level: LevelSummary, Polarity: PolarityDebit, Category: "Fee", Description: "Intercept Debits"},
	"666": {Code: "666", Level: LevelDetail, Polarity: PolarityDebit, Category: "Cash", Description: "Currency and Coin Shipped"},
	"667": {Code: "667", Level: LevelDetail, Polarity: PolarityDebit, Category: "Cash", Description: "Food Stamp Letter"},
	"668": {Code: "668", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Food Stamp Adjustment"},
	"669": {Code: "669", Level: LevelDetail, Polarity: PolarityDebit, Category: "Settlement", Description: "Clearing Settlement Debit"},
	"670": {Code: "670", Level: LevelSummary, Polarity: PolarityDebit, Category: "Back Value", Description: "Total Back Value Debits"},
	"672": {Code: "672", Level: LevelDetail, Polarity: PolarityDebit, Category: "Adjustment", Description: "Back Value Adjustment"},
	"673": {Code: "673", Level: LevelDetail, Polarity: PolarityDebit, Category: "Payroll", Description: "Customer Payroll"},
	"674": {Code: "674", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Statement Recap"},
	"676": {Code: "676", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "Savings Bond Letter or Adjustment"},
	"677": {Code: "677", Level: LevelDetail, Polarity: PolarityDebit, Category: "Treasury", Description: "Treasury Tax and Loan Debit"},
	"678": {Code: "678", Level: LevelDetail, Polarity: PolarityDebit, Category: "Treasury", Description: "Transfer of Treasury Debit"},
	"679": {Code: "679", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Government Check Cash Letter Debit"},
	"681": {Code: "681", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Government Check Adjustment"},
	"682": {Code: "682", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Postal Money Order Debit"},
	"683": {Code: "683", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Postal Money Order Adjustment"},
	"684": {Code: "684", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Cash Letter Auto Charge Debit"},
	"685": {Code: "685", Level: LevelSummary, Polarity: PolarityDebit, Category: "Debit", Description: "Total Universal Debits"},
	"686": {Code: "686", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Cash Letter Auto Charge Adjustment"},
	"687": {Code: "687", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Fine-Sort Cash Letter Debit"},
	"688": {Code: "688", Level: LevelDetail, Polarity: PolarityDebit, Category: "FRB", Description: "FRB Fine-Sort Cash Letter Adjustment"},
	"690": {Code: "690", Level: LevelSummary, Polarity: PolarityDebit, Category: "Debit", Description: "Total Miscellaneous Debits"},
	"691": {Code: "691", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Universal Debit"},
	"692": {Code: "692", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Freight Payment Debit"},
	"693": {Code: "693", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Itemized Debit Over $10,000"},
	"694": {Code: "694", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Deposit Reversal"},
	"695": {Code: "695", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Deposit Reversal (Bank Originated)"},
	"696": {Code: "696", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Regular Collection Debit"},
	"697": {Code: "697", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Cumulative Debits"},
	"698": {Code: "698", Level: LevelDetail, Polarity: PolarityDebit, Category: "Fee", Description: "Miscellaneous Fee"},
	"699": {Code: "699", Level: LevelDetail, Polarity: PolarityDebit, Category: "Debit", Description: "Miscellaneous Debit"},

	// Loan, Sweep & Supplemental Codes (700 - 899)
	"701": {Code: "701", Level: LevelStatus, Polarity: PolarityInfo, Category: "Loan", Description: "Principal Loan Balance"},
	"703": {Code: "703", Level: LevelStatus, Polarity: PolarityInfo, Category: "Loan", Description: "Available Commitment Amount"},
	"705": {Code: "705", Level: LevelStatus, Polarity: PolarityInfo, Category: "Loan", Description: "Payment Amount Due"},
	"707": {Code: "707", Level: LevelStatus, Polarity: PolarityInfo, Category: "Loan", Description: "Principal Amount Past Due"},
	"709": {Code: "709", Level: LevelStatus, Polarity: PolarityInfo, Category: "Loan", Description: "Interest Amount Past Due"},
	"720": {Code: "720", Level: LevelSummary, Polarity: PolarityCredit, Category: "Loan", Description: "Total Loan Payment"},
	"721": {Code: "721", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Interest"},
	"722": {Code: "722", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Principal"},
	"723": {Code: "723", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Escrow"},
	"724": {Code: "724", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Late Charges"},
	"725": {Code: "725", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Buydown"},
	"726": {Code: "726", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Misc. Fees"},
	"727": {Code: "727", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Insurance"},
	"728": {Code: "728", Level: LevelDetail, Polarity: PolarityCredit, Category: "Loan", Description: "Amount Applied to Service Charge"},
	"760": {Code: "760", Level: LevelSummary, Polarity: PolarityDebit, Category: "Loan", Description: "Total Loan Disbursements"},
	"761": {Code: "761", Level: LevelDetail, Polarity: PolarityDebit, Category: "Loan", Description: "Loan Disbursement"},
	"890": {Code: "890", Level: LevelDetail, Polarity: PolarityInfo, Category: "Non-Monetary", Description: "Contains Non-Monetary Information"},
}

// Lookup returns the Info for a 3-digit BAI2 code.
// Codes in the 900-999 range follow ANSI X9.121 custom sub-ranges (900-919 Status,
// 920-934 Credit Summary, 935-959 Credit Detail, 960-974 Debit Summary, 975-999 Debit Detail).
func Lookup(code string) (Info, bool) {
	c := strings.TrimSpace(code)
	if info, ok := registry[c]; ok {
		return info, true
	}
	if len(c) == 3 && c[0] == '9' && c[1] >= '0' && c[1] <= '9' && c[2] >= '0' && c[2] <= '9' {
		lvl := LevelDetail
		pol := PolarityInfo
		switch {
		case c >= "900" && c <= "919":
			lvl = LevelStatus
			pol = PolarityInfo
		case c >= "920" && c <= "934":
			lvl = LevelSummary
			pol = PolarityCredit
		case c >= "935" && c <= "959":
			lvl = LevelDetail
			pol = PolarityCredit
		case c >= "960" && c <= "974":
			lvl = LevelSummary
			pol = PolarityDebit
		case c >= "975" && c <= "999":
			lvl = LevelDetail
			pol = PolarityDebit
		}
		return Info{
			Code:        c,
			Level:       lvl,
			Polarity:    pol,
			Category:    "Bank Custom",
			Description: "Bank-Defined Custom Type Code (" + c + ")",
			Custom:      true,
		}, true
	}
	return Info{}, false
}

// IsCustomCode reports whether code falls in the bank-defined 900-999 range.
func IsCustomCode(code string) bool {
	c := strings.TrimSpace(code)
	return len(c) == 3 && c[0] == '9' && c[1] >= '0' && c[1] <= '9' && c[2] >= '0' && c[2] <= '9'
}

// All returns every standard BAI2 code in sorted order.
func All() []Info {
	out := make([]Info, 0, len(registry))
	for _, v := range registry {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Code < out[j].Code
	})
	return out
}

// Count returns the number of standard codes in the dictionary.
func Count() int {
	return len(registry)
}

// DaysInMonth returns the Gregorian number of days in (year, month), or 0 for invalid months.
func DaysInMonth(year, month int) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if (year%4 == 0 && year%100 != 0) || (year%400 == 0) {
			return 29
		}
		return 28
	default:
		return 0
	}
}

// IsValidYYMMDD reports whether yymmdd is a 6-digit calendar date in 1900..2099
// (using the 1969/2000 banking pivot: 70..99 -> 19xx, 00..69 -> 20xx).
func IsValidYYMMDD(yymmdd string) bool {
	if len(yymmdd) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if yymmdd[i] < '0' || yymmdd[i] > '9' {
			return false
		}
	}
	yy := int(yymmdd[0]-'0')*10 + int(yymmdd[1]-'0')
	mm := int(yymmdd[2]-'0')*10 + int(yymmdd[3]-'0')
	dd := int(yymmdd[4]-'0')*10 + int(yymmdd[5]-'0')
	year := 2000 + yy
	if yy >= 70 {
		year = 1900 + yy
	}
	dim := DaysInMonth(year, mm)
	return dim > 0 && dd >= 1 && dd <= dim
}

// IsValidMMDD reports whether mmdd is a syntactically valid MM/DD calendar pair
// (allowing Feb 29 since MT940 :61: entry dates omit year).
func IsValidMMDD(mmdd string) bool {
	if len(mmdd) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if mmdd[i] < '0' || mmdd[i] > '9' {
			return false
		}
	}
	mm := int(mmdd[0]-'0')*10 + int(mmdd[1]-'0')
	dd := int(mmdd[2]-'0')*10 + int(mmdd[3]-'0')
	dim := DaysInMonth(2024, mm) // 2024 is leap year so 0229 is permitted at lexer/audit level
	return dim > 0 && dd >= 1 && dd <= dim
}
