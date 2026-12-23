package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"strings"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/iban"
)

// RedactPAIN001 deterministically masks IBANs (synthesizing ISO 7064 Mod-97-10 valid IBANs),
// non-IBAN account IDs, party names, postal addresses, identifiers (MsgId, PmtInfId, InstrId,
// EndToEndId, UETR), and remittance text inside an ISO 20022 pain.001.001.* XML document,
// while preserving NbOfTxs, CtrlSum, InstdAmt, currencies, execution dates, and XSD max-lengths.
func RedactPAIN001(r io.Reader, w io.Writer, opts Options) error {
	if _, err := normalizeUnknownMode(opts.UnknownMode); err != nil {
		return err
	}
	lim := audit.EffectiveMaxStreamBytes()
	raw, err := io.ReadAll(io.LimitReader(r, lim+1))
	if err != nil {
		return fmt.Errorf("read pain.001: %w", err)
	}
	return RedactPAIN001Bytes(raw, w, opts)
}

// RedactPAIN001Bytes masks an in-memory pain.001.001.* XML byte slice without copying it via io.ReadAll.
func RedactPAIN001Bytes(raw []byte, w io.Writer, opts Options) error {
	unkMode, err := normalizeUnknownMode(opts.UnknownMode)
	if err != nil {
		return err
	}
	if lim := audit.EffectiveMaxStreamBytes(); int64(len(raw)) > lim {
		return fmt.Errorf("pain.001 stream exceeds maximum size of %d bytes", lim)
	}

	seed := opts.Seed
	if seed == "" {
		seed = defaultSeed
	}

	dec, limitErr := audit.NewPAINXMLDecoder(bytes.NewReader(raw))

	var out bytes.Buffer
	out.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	enc := xml.NewEncoder(&out)

	var (
		stack       []string
		hasDocument bool
		hasInitn    bool
		tokens      int
	)

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			if limitErr != nil && *limitErr != nil {
				return *limitErr
			}
			return fmt.Errorf("decode pain.001 xml: %w", err)
		}
		tokens++
		if tokens > 2_000_000 {
			return fmt.Errorf("%w: XML token limit exceeded", audit.ErrXMLSecurity)
		}

		switch t := tok.(type) {
		case xml.Comment:
			continue
		case xml.ProcInst:
			continue
		case xml.Directive:
			return fmt.Errorf("%w: XML directives are forbidden", audit.ErrXMLSecurity)
		case xml.StartElement:
			local := t.Name.Local
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, local)
			if len(stack) > 64 {
				return fmt.Errorf("%w: XML nesting depth exceeded", audit.ErrXMLSecurity)
			}
			if len(stack) == 1 {
				if local != "Document" || !strings.HasPrefix(strings.TrimSpace(t.Name.Space), "urn:iso:std:iso:20022:tech:xsd:pain.001.001.") {
					return fmt.Errorf("%w: XML root is not ISO 20022 pain.001.001.* Document", ErrUnsupportedFormat)
				}
				hasDocument = true
			}
			if len(stack) == 2 && local == "CstmrCdtTrfInitn" && parent == "Document" {
				hasInitn = true
			}
			if (local == "SplmtryData" || painInAncestor(stack, "SplmtryData")) && unkMode != "mask" {
				return fmt.Errorf("%w: supplementary data <SplmtryData> encountered during strict redaction", ErrUnknownRecord)
			}

			cleanSE := xml.StartElement{Name: xml.Name{Local: local}}
			wroteXMLNS := false
			wroteXSI := false
			for _, attr := range t.Attr {
				if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" {
					if len(stack) == 1 && attr.Name.Space == "xmlns" && attr.Name.Local == "xsi" && !wroteXSI && attr.Value != "" {
						cleanSE.Attr = append(cleanSE.Attr, xml.Attr{Name: xml.Name{Local: "xmlns:xsi"}, Value: attr.Value})
						wroteXSI = true
					} else if len(stack) == 1 && !wroteXMLNS && attr.Value != "" {
						cleanSE.Attr = append(cleanSE.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: attr.Value})
						wroteXMLNS = true
					}
					continue
				}
				if attr.Name.Local == "Ccy" && attr.Name.Space == "" {
					cleanSE.Attr = append(cleanSE.Attr, xml.Attr{Name: xml.Name{Local: "Ccy"}, Value: attr.Value})
					continue
				}
				if attr.Name.Space == "http://www.w3.org/2001/XMLSchema-instance" || attr.Name.Space == "xsi" {
					cleanSE.Attr = append(cleanSE.Attr, xml.Attr{Name: xml.Name{Local: "xsi:" + attr.Name.Local}, Value: attr.Value})
					continue
				}
				cleanSE.Attr = append(cleanSE.Attr, xml.Attr{
					Name:  xml.Name{Local: attr.Name.Local},
					Value: painBoundedToken("ATTR", attr.Value, seed, 10),
				})
			}
			if len(stack) == 1 && !wroteXMLNS && t.Name.Space != "" {
				cleanSE.Attr = append(cleanSE.Attr, xml.Attr{Name: xml.Name{Local: "xmlns"}, Value: t.Name.Space})
			}
			if err := enc.EncodeToken(cleanSE); err != nil {
				return err
			}

		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if err := enc.EncodeToken(xml.EndElement{Name: xml.Name{Local: t.Name.Local}}); err != nil {
				return err
			}

		case xml.CharData:
			txt := string(t)
			trimmed := strings.TrimSpace(txt)
			if trimmed == "" || len(stack) == 0 {
				if err := enc.EncodeToken(t); err != nil {
					return err
				}
				continue
			}
			cur := stack[len(stack)-1]
			var masked string
			if cur == "SplmtryData" || painInAncestor(stack, "SplmtryData") {
				masked = painBoundedToken("EXT", trimmed, seed, 12)
			} else {
				var ok bool
				masked, ok = maskPAIN001CharData(stack, trimmed, seed, opts.RedactRouting)
				if !ok {
					if unkMode != "mask" {
						return fmt.Errorf("%w: unrecognized XML element <%s>", ErrUnknownRecord, cur)
					}
					masked = painBoundedToken("UNK", trimmed, seed, 12)
				}
			}
			if err := enc.EncodeToken(xml.CharData([]byte(masked))); err != nil {
				return err
			}
		}
	}

	if !hasDocument || !hasInitn {
		return fmt.Errorf("%w: missing pain.001 Document/CstmrCdtTrfInitn", ErrUnsupportedFormat)
	}
	if err := enc.Flush(); err != nil {
		return err
	}
	_, err = w.Write(out.Bytes())
	return err
}

func maskPAIN001CharData(stack []string, val, seed string, redactRouting bool) (string, bool) {
	leaf := stack[len(stack)-1]
	parent := ""
	if len(stack) >= 2 {
		parent = stack[len(stack)-2]
	}

	switch leaf {
	case "IBAN":
		return iban.SyntheticIBAN(val, seed), true
	case "BBAN", "UPIC", "DmstAcct", "PrtryAcct":
		return painBoundedToken("ACCT", val, seed, 12), true
	case "BIC", "BICFI", "AnyBIC":
		if redactRouting {
			return iban.SyntheticBIC(val, seed), true
		}
		return val, true
	case "LEI":
		return iban.SyntheticLEI(val, seed), true
	case "MmbId":
		if redactRouting {
			if len(val) == 9 && isNineDigits(val) {
				return syntheticMod10ABA(val, seed), true
			}
			return painBoundedToken("CLR", val, seed, 8), true
		}
		return val, true
	case "MsgId", "PmtInfId", "InstrId", "TxId", "AcctSvcrRef", "ClrSysRef", "MndtId":
		return painBoundedToken("ID", val, seed, 16), true
	case "EndToEndId":
		if strings.EqualFold(val, "NOTPROVIDED") {
			return "NOTPROVIDED", true
		}
		return painBoundedToken("E2E", val, seed, 16), true
	case "UETR":
		return syntheticUUIDv4(val, seed), true
	case "Nm":
		if (parent == "FinInstnId" || painInAncestor(stack, "DbtrAgt") || painInAncestor(stack, "CdtrAgt") || painInAncestor(stack, "IntrmyAgt1")) && !redactRouting {
			return val, true
		}
		return painBoundedToken("PARTY", val, seed, 12), true
	case "Id":
		if parent == "Prxy" {
			return painBoundedToken("PRXY", val, seed, 10), true
		}
		if parent == "Othr" || parent == "PrvtId" || parent == "OrgId" {
			return painBoundedToken("ACCT", val, seed, 12), true
		}
		return painBoundedToken("ID", val, seed, 10), true
	case "TaxId", "RegnId", "TaxTp":
		return painBoundedToken("TAX", val, seed, 10), true
	case "BirthDt":
		return "1970-01-01", true
	case "CtryOfBirth", "CtryOfRes":
		return "XX", true
	case "PrvcOfBirth", "CityOfBirth":
		return painBoundedToken("BIRTH", val, seed, 10), true
	case "StrtNm", "BldgNb", "PstCd", "TwnNm", "TwnLctnNm", "DstrctNm", "CtrySubDvsn", "Dept", "SubDept", "BldgNm", "Flr", "PstBx", "Room", "AdrLine", "CareOf", "UnitNb":
		return painBoundedToken("ADR", val, seed, 10), true
	case "Ustrd", "AddtlRmtInf", "AddtlInf", "InstrInf", "InstrForDbtrAgt", "InstrForCdtrAgt", "InstrForNxtAgt", "Desc", "Inf", "MemoFld":
		return painBoundedToken("RMT", val, seed, 16), true
	case "Ref":
		if painInAncestor(stack, "RmtInf") || parent == "CdtrRefInf" {
			return painBoundedToken("RMT", val, seed, 16), true
		}
		return painBoundedToken("REF", val, seed, 12), true
	case "Nb", "RefNb", "ChqNb", "CertId":
		return painBoundedToken("REF", val, seed, 12), true
	case "PhneNb", "MobNb", "FaxNb", "EmailAdr", "EmailPurp", "URLAdr", "JobTitl", "Rspnsblty":
		return painBoundedToken("CTC", val, seed, 10), true
	case "Issr":
		return painBoundedToken("ISSR", val, seed, 8), true
	case "Prtry":
		if parent == "Authstn" {
			return painBoundedToken("AUTH", val, seed, 10), true
		}
		if isAllowedPAINPrtryParent(parent) {
			return val, true
		}
		return "", false
	case "Tp":
		if parent == "Prtry" || painInAncestor(stack, "RgltryRptg") || painInAncestor(stack, "Tax") {
			return painBoundedToken("TP", val, seed, 6), true
		}
		return "", false
	default:
		if isAllowedPAINStructuralLeaf(leaf) {
			return val, true
		}
		return "", false
	}
}

func isAllowedPAINPrtryParent(parent string) bool {
	switch parent {
	case "CdOrPrtry", "SchmeNm", "SvcLvl", "LclInstrm", "CtgyPurp", "Purp", "Rsn", "Sts", "Tp", "SubTp", "ClrSysId", "ChanlTp":
		return true
	default:
		return false
	}
}

func isAllowedPAINStructuralLeaf(leaf string) bool {
	switch leaf {
	case "Amt", "InstdAmt", "CtrlSum", "DuePyblAmt", "DscntApldAmt", "CdtNoteAmt",
		"TaxAmt", "RmtdAmt", "TaxblBaseAmt", "TtlTaxblBaseAmt", "TtlTaxAmt", "EqvtAmt",
		"NbOfTxs", "XchgRate", "Rate", "Mltplr", "CntPerPrd":
		return true
	case "Ccy", "CcyOfTrf", "UnitCcy", "Ctry", "TaxtnCtry":
		return true
	case "CreDtTm", "ReqdExctnDt", "Dt", "DtTm", "FrDt", "ToDt", "IntrBkSttlmDt",
		"TradDt", "DtOfSgntr", "RltdDt", "PoolgAdjstmntDt":
		return true
	case "PmtMtd", "BtchBookg", "ChrgBr", "InstrPrty", "SttlmPrty", "ClrChanl",
		"CdtDbtInd", "AmdmntInd", "CpyDplctInd", "ChrgInclInd", "DbtCdtrRptgInd",
		"Cd", "SeqTp", "Frqcy", "PtInTm", "NmPrfx", "PrefrdMtd", "ChqTp", "FrmsCd":
		return true
	default:
		return false
	}
}

func painInAncestor(stack []string, name string) bool {
	for i := len(stack) - 2; i >= 0; i-- {
		if stack[i] == name {
			return true
		}
	}
	return false
}

func painBoundedToken(prefix, val, seed string, hexChars int) string {
	h := sha256.Sum256([]byte(seed + "\x00" + prefix + "\x00" + val))
	hx := strings.ToUpper(hex.EncodeToString(h[:]))
	out := prefix + "_" + hx[:hexChars]
	return out
}

func syntheticUUIDv4(val, seed string) string {
	h := sha256.Sum256([]byte(seed + "\x00UETR\x00" + val))
	var b [16]byte
	copy(b[:], h[:16])
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	hx := hex.EncodeToString(b[:])
	return hx[0:8] + "-" + hx[8:12] + "-" + hx[12:16] + "-" + hx[16:20] + "-" + hx[20:32]
}

func isNineDigits(s string) bool {
	if len(s) != 9 {
		return false
	}
	for i := 0; i < 9; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func syntheticMod10ABA(orig, seed string) string {
	h := sha256.Sum256([]byte(seed + "\x00ABA\x00" + orig))
	var d [9]int
	// Use valid US Fed district prefix 01..12 so routing looks structurally standard and is never 000000000.
	dist := 1 + (int(h[0]) % 12)
	d[0] = dist / 10
	d[1] = dist % 10
	for i := 2; i < 8; i++ {
		d[i] = int(h[i]) % 10
	}
	weighted := 3*(d[0]+d[3]+d[6]) + 7*(d[1]+d[4]+d[7]) + (d[2] + d[5])
	d[8] = (10 - (weighted % 10)) % 10
	var out [9]byte
	for i := 0; i < 9; i++ {
		out[i] = byte('0' + d[i])
	}
	return string(out[:])
}
