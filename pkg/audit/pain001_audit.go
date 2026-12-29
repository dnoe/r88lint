package audit

import (
	"bufio"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/iban"
)

// ErrXMLSecurity is returned when an XML stream contains DTD/ENTITY directives or exceeds depth/token limits.
var ErrXMLSecurity = errors.New("xml security policy violation")

const (
	maxPAINXMLDepth  = 64
	maxPAINXMLTokens = 2_000_000
	ctrlSumScale     = 4 // ISO 4217 currencies have at most 4 decimal places (CLF, UYW).
)

var pow10Table = [5]int64{1, 10, 100, 1000, 10000}

type painDocument struct {
	XMLName          xml.Name
	CstmrCdtTrfInitn painInitiation `xml:"CstmrCdtTrfInitn"`
}

type painInitiation struct {
	GrpHdr painGrpHdr   `xml:"GrpHdr"`
	PmtInf []painPmtInf `xml:"PmtInf"`
}

type painGrpHdr struct {
	MsgId    string    `xml:"MsgId"`
	CreDtTm  string    `xml:"CreDtTm"`
	NbOfTxs  string    `xml:"NbOfTxs"`
	CtrlSum  string    `xml:"CtrlSum"`
	InitgPty painParty `xml:"InitgPty"`
}

type painExecDate struct {
	Dt   string `xml:"Dt"`
	DtTm string `xml:"DtTm"`
	Raw  string `xml:",chardata"`
}

type painPmtInf struct {
	PmtInfId    string       `xml:"PmtInfId"`
	PmtMtd      string       `xml:"PmtMtd"`
	BtchBookg   string       `xml:"BtchBookg"`
	NbOfTxs     string       `xml:"NbOfTxs"`
	CtrlSum     string       `xml:"CtrlSum"`
	ReqdExctnDt painExecDate `xml:"ReqdExctnDt"`
	Dbtr        painParty    `xml:"Dbtr"`
	DbtrAcct    painAcct     `xml:"DbtrAcct"`
	DbtrAgt     painAgent    `xml:"DbtrAgt"`
	UltmtDbtr   painParty    `xml:"UltmtDbtr"`
	ChrgBr      string       `xml:"ChrgBr"`
	CdtTrfTxInf []painTxInfo `xml:"CdtTrfTxInf"`
}

type painParty struct {
	Nm string `xml:"Nm"`
	Id struct {
		OrgId struct {
			LEI string `xml:"LEI"`
		} `xml:"OrgId"`
	} `xml:"Id"`
}

type painAcct struct {
	Id struct {
		IBAN string `xml:"IBAN"`
		Othr struct {
			Id string `xml:"Id"`
		} `xml:"Othr"`
	} `xml:"Id"`
	Ccy string `xml:"Ccy"`
}

type painAgent struct {
	FinInstnId struct {
		BICFI       string `xml:"BICFI"`
		BIC         string `xml:"BIC"`
		LEI         string `xml:"LEI"`
		Nm          string `xml:"Nm"`
		ClrSysMmbId struct {
			MmbId string `xml:"MmbId"`
		} `xml:"ClrSysMmbId"`
		Othr struct {
			Id string `xml:"Id"`
		} `xml:"Othr"`
	} `xml:"FinInstnId"`
}

type painAmount struct {
	Ccy   string `xml:"Ccy,attr"`
	Value string `xml:",chardata"`
}

type painTxInfo struct {
	PmtId struct {
		InstrId    string `xml:"InstrId"`
		EndToEndId string `xml:"EndToEndId"`
		UETR       string `xml:"UETR"`
	} `xml:"PmtId"`
	Amt struct {
		InstdAmt []painAmount `xml:"InstdAmt"`
		EqvtAmt  *struct {
			Amt      painAmount `xml:"Amt"`
			CcyOfTrf string     `xml:"CcyOfTrf"`
		} `xml:"EqvtAmt"`
	} `xml:"Amt"`
	ChrgBr     string    `xml:"ChrgBr"`
	UltmtDbtr  painParty `xml:"UltmtDbtr"`
	IntrmyAgt1 painAgent `xml:"IntrmyAgt1"`
	IntrmyAgt2 painAgent `xml:"IntrmyAgt2"`
	IntrmyAgt3 painAgent `xml:"IntrmyAgt3"`
	CdtrAgt    painAgent `xml:"CdtrAgt"`
	Cdtr       painParty `xml:"Cdtr"`
	CdtrAcct   painAcct  `xml:"CdtrAcct"`
	UltmtCdtr  painParty `xml:"UltmtCdtr"`
}

// AuditPAIN001 streams and verifies an ISO 20022 pain.001.001.* CustomerCreditTransferInitiation
// XML payload: DTD/XXE/depth hardening, GrpHdr & PmtInf NbOfTxs and int64 10^4-scaled CtrlSum proofs,
// ISO 13616 IBAN Mod-97-10 check digits, ISO 9362 BICFI syntax, RFC 4122 UETR syntax, and ISO 4217 amounts.
func AuditPAIN001(r io.Reader) (*Report, error) {
	normReader, decodedUTF16, limitErr := newPAINXMLReader(r)
	guard := newPAINXMLGuard(normReader, decodedUTF16)
	tdec := xml.NewTokenDecoder(guard)

	var doc painDocument
	if err := tdec.Decode(&doc); err != nil {
		if *limitErr != nil {
			return nil, *limitErr
		}
		if errors.Is(err, ErrXMLSecurity) {
			return nil, err
		}
		var synErr *xml.SyntaxError
		if errors.As(err, &synErr) {
			return nil, fmt.Errorf("decode pain.001 xml: syntax error at line %d", synErr.Line)
		}
		return nil, fmt.Errorf("decode pain.001 xml: malformed XML")
	}
	if *limitErr != nil {
		return nil, *limitErr
	}

	ns := strings.TrimSpace(doc.XMLName.Space)
	const painPrefix = "urn:iso:std:iso:20022:tech:xsd:pain.001.001."
	if doc.XMLName.Local != "Document" || !strings.HasPrefix(ns, painPrefix) || !guard.sawCstmrCdtTrfInitn {
		return nil, fmt.Errorf("unsupported XML document (expected ISO 20022 pain.001.001.* CstmrCdtTrfInitn)")
	}
	verStr := strings.TrimPrefix(ns, painPrefix)
	if len(verStr) != 2 || verStr[0] < '0' || verStr[0] > '9' || verStr[1] < '0' || verStr[1] > '9' {
		return nil, fmt.Errorf("unsupported pain.001 schema version %q", verStr)
	}
	verNum, _ := strconv.Atoi(verStr)
	if verNum < 2 || verNum > 13 {
		return nil, fmt.Errorf("unsupported pain.001 schema version %q", verStr)
	}
	usesBICFI := verNum >= 4
	usesExecDateChoice := verNum >= 8

	rep := &Report{
		Format:      "pain.001",
		Valid:       true,
		Reconciled:  true,
		GroupCount:  len(doc.CstmrCdtTrfInitn.PmtInf),
		RecordCount: guard.elements,
	}

	addErr := func(code, rec, msg string) {
		rep.Errors = append(rep.Errors, Issue{
			Severity: SeverityError,
			Code:     code,
			Line:     1,
			Record:   rec,
			Message:  msg,
		})
	}

	hdr := doc.CstmrCdtTrfInitn.GrpHdr
	msgID := strings.TrimSpace(hdr.MsgId)
	if msgID == "" || utf8.RuneCountInString(msgID) > 35 {
		addErr("PAIN001_INVALID_MSGID", "GrpHdr", "GrpHdr/MsgId must be 1..35 characters")
	}
	creDtTm := strings.TrimSpace(hdr.CreDtTm)
	if creDtTm == "" {
		addErr("PAIN001_MISSING_CREDTTM", "GrpHdr", "GrpHdr/CreDtTm is required")
	} else if !isStrictISODateTime(creDtTm) {
		addErr("PAIN001_INVALID_CREDTTM", "GrpHdr", "GrpHdr/CreDtTm must be a valid ISO 8601 date-time")
	}
	if strings.TrimSpace(hdr.InitgPty.Nm) == "" {
		rep.Warnings = append(rep.Warnings, Issue{
			Severity: SeverityWarning,
			Code:     "PAIN001_MISSING_INITGPTY_NAME",
			Line:     1,
			Record:   "GrpHdr",
			Message:  "GrpHdr/InitgPty/Nm is empty",
		})
	}
	validatePAINPartyLEI(hdr.InitgPty, "GrpHdr/InitgPty", addErr)

	hdrNbOfTxs, hdrNbErr := parseStrictUint(hdr.NbOfTxs)
	if hdrNbErr != nil {
		addErr("PAIN001_INVALID_NBOFTXS", "GrpHdr", "GrpHdr/NbOfTxs must be an unsigned integer")
	}

	if len(doc.CstmrCdtTrfInitn.PmtInf) == 0 {
		addErr("PAIN001_NO_BATCHES", "CstmrCdtTrfInitn", "pain.001 document contains zero PmtInf batches")
	}

	var (
		fileTxCount   int
		fileScaledSum int64
		fileMaxDecs   int
		fileOverflow  bool
		fileCcy       string
		fileMixedCcy  bool
	)

	for bIdx, pmt := range doc.CstmrCdtTrfInitn.PmtInf {
		rep.AccountCount++
		bNum := bIdx + 1
		pmtID := strings.TrimSpace(pmt.PmtInfId)
		if pmtID == "" || utf8.RuneCountInString(pmtID) > 35 {
			addErr("PAIN001_INVALID_PMTINFID", "PmtInf", fmt.Sprintf("batch #%d PmtInfId must be 1..35 characters", bNum))
		}
		mtd := strings.ToUpper(strings.TrimSpace(pmt.PmtMtd))
		if mtd != "TRF" && mtd != "TRA" && mtd != "CHK" {
			addErr("PAIN001_INVALID_PMTMTD", "PmtInf", fmt.Sprintf("batch #%d PmtMtd must be TRF, TRA, or CHK", bNum))
		}
		if bb := strings.TrimSpace(pmt.BtchBookg); bb != "" && bb != "true" && bb != "false" && bb != "1" && bb != "0" {
			addErr("PAIN001_INVALID_BTCHBOOKG", "PmtInf", fmt.Sprintf("batch #%d BtchBookg must be boolean (true/false/1/0)", bNum))
		}
		if cb := strings.TrimSpace(pmt.ChrgBr); cb != "" && !isValidChrgBr(cb) {
			addErr("PAIN001_INVALID_CHRGBR", "PmtInf", fmt.Sprintf("batch #%d ChrgBr must be DEBT, CRED, SHAR, or SLEV", bNum))
		}
		dtStr := strings.TrimSpace(pmt.ReqdExctnDt.Dt)
		dtTmStr := strings.TrimSpace(pmt.ReqdExctnDt.DtTm)
		rawDtStr := strings.TrimSpace(pmt.ReqdExctnDt.Raw)
		if dtStr != "" && dtTmStr != "" {
			addErr("PAIN001_AMBIGUOUS_EXECUTION_DATE", "PmtInf", fmt.Sprintf("batch #%d ReqdExctnDt must contain either <Dt> or <DtTm>, not both", bNum))
		} else if dtStr != "" {
			if !isStrictISODate(dtStr) {
				addErr("PAIN001_INVALID_EXECUTION_DATE", "PmtInf", fmt.Sprintf("batch #%d ReqdExctnDt/Dt must be a strict YYYY-MM-DD date", bNum))
			}
		} else if dtTmStr != "" {
			if !isStrictISODateTime(dtTmStr) {
				addErr("PAIN001_INVALID_EXECUTION_DATE", "PmtInf", fmt.Sprintf("batch #%d ReqdExctnDt/DtTm must be a strict ISO 8601 date-time", bNum))
			}
		} else if usesExecDateChoice {
			addErr("PAIN001_V09_EXECUTION_DATE_CHOICE", "PmtInf", fmt.Sprintf("batch #%d pain.001.001.%02d+ ReqdExctnDt requires child <Dt> or <DtTm>", bNum, verNum))
			if !isStrictISODate(rawDtStr) {
				addErr("PAIN001_INVALID_EXECUTION_DATE", "PmtInf", fmt.Sprintf("batch #%d ReqdExctnDt is missing or invalid YYYY-MM-DD date", bNum))
			}
		} else if !isStrictISODate(rawDtStr) {
			addErr("PAIN001_INVALID_EXECUTION_DATE", "PmtInf", fmt.Sprintf("batch #%d ReqdExctnDt is missing or invalid YYYY-MM-DD date", bNum))
		}

		if strings.TrimSpace(pmt.Dbtr.Nm) == "" {
			addErr("PAIN001_MISSING_DEBTOR_NAME", "Dbtr", fmt.Sprintf("batch #%d Dbtr/Nm is required", bNum))
		}
		validatePAINPartyLEI(pmt.Dbtr, fmt.Sprintf("batch #%d Dbtr", bNum), addErr)
		validatePAINPartyLEI(pmt.UltmtDbtr, fmt.Sprintf("batch #%d UltmtDbtr", bNum), addErr)
		validatePAINAccount(pmt.DbtrAcct, fmt.Sprintf("batch #%d DbtrAcct", bNum), addErr)
		validatePAINAgent(pmt.DbtrAgt, true, usesBICFI, verNum, fmt.Sprintf("batch #%d DbtrAgt", bNum), addErr)

		if len(pmt.CdtTrfTxInf) == 0 {
			addErr("PAIN001_EMPTY_BATCH", "PmtInf", fmt.Sprintf("batch #%d contains zero CdtTrfTxInf transactions", bNum))
		}

		var (
			batchTxCount   int
			batchScaledSum int64
			batchMaxDecs   int
			batchOverflow  bool
			batchCcy       string
			batchMixedCcy  bool
		)

		for tIdx, tx := range pmt.CdtTrfTxInf {
			tNum := tIdx + 1
			batchTxCount++
			fileTxCount++
			rep.TransactionCount++

			e2e := strings.TrimSpace(tx.PmtId.EndToEndId)
			if e2e == "" || utf8.RuneCountInString(e2e) > 35 {
				addErr("PAIN001_INVALID_ENDTOENDID", "CdtTrfTxInf", fmt.Sprintf("batch #%d tx #%d EndToEndId must be 1..35 characters", bNum, tNum))
			}
			if instr := strings.TrimSpace(tx.PmtId.InstrId); utf8.RuneCountInString(instr) > 35 {
				addErr("PAIN001_INVALID_INSTRID", "CdtTrfTxInf", fmt.Sprintf("batch #%d tx #%d InstrId exceeds 35 characters", bNum, tNum))
			}
			if uetr := strings.TrimSpace(tx.PmtId.UETR); uetr != "" && !isValidUUIDv4(uetr) {
				addErr("PAIN001_INVALID_UETR", "CdtTrfTxInf", fmt.Sprintf("batch #%d tx #%d UETR is not a valid RFC 4122 lowercase UUIDv4", bNum, tNum))
			}

			if cb := strings.TrimSpace(tx.ChrgBr); cb != "" && !isValidChrgBr(cb) {
				addErr("PAIN001_INVALID_CHRGBR", "CdtTrfTxInf", fmt.Sprintf("batch #%d tx #%d ChrgBr must be DEBT, CRED, SHAR, or SLEV", bNum, tNum))
			}

			if len(tx.Amt.InstdAmt) > 1 {
				addErr("PAIN001_DUPLICATE_AMOUNT", "Amt", fmt.Sprintf("batch #%d tx #%d duplicate InstdAmt elements", bNum, tNum))
			}
			var firstInstd painAmount
			if len(tx.Amt.InstdAmt) > 0 {
				firstInstd = tx.Amt.InstdAmt[0]
			}
			hasInstd := len(tx.Amt.InstdAmt) > 0 && (strings.TrimSpace(firstInstd.Ccy) != "" || strings.TrimSpace(firstInstd.Value) != "")
			hasEqvt := tx.Amt.EqvtAmt != nil && (strings.TrimSpace(tx.Amt.EqvtAmt.Amt.Ccy) != "" || strings.TrimSpace(tx.Amt.EqvtAmt.Amt.Value) != "" || strings.TrimSpace(tx.Amt.EqvtAmt.CcyOfTrf) != "")
			var ccy, amtVal string
			amtElemName := "InstdAmt"
			if hasInstd && hasEqvt {
				addErr("PAIN001_AMBIGUOUS_AMOUNT", "Amt", fmt.Sprintf("batch #%d tx #%d Amt must contain either InstdAmt or EqvtAmt, not both", bNum, tNum))
				ccy = strings.ToUpper(strings.TrimSpace(firstInstd.Ccy))
				amtVal = strings.TrimSpace(firstInstd.Value)
			} else if hasEqvt {
				amtElemName = "EqvtAmt"
				ccy = strings.ToUpper(strings.TrimSpace(tx.Amt.EqvtAmt.Amt.Ccy))
				amtVal = strings.TrimSpace(tx.Amt.EqvtAmt.Amt.Value)
				ccyOfTrf := strings.ToUpper(strings.TrimSpace(tx.Amt.EqvtAmt.CcyOfTrf))
				if !isAllUpperLetters(ccyOfTrf) || len(ccyOfTrf) != 3 {
					addErr("PAIN001_INVALID_CURRENCY", "EqvtAmt", fmt.Sprintf("batch #%d tx #%d EqvtAmt/CcyOfTrf missing valid 3-letter currency", bNum, tNum))
				}
			} else {
				ccy = strings.ToUpper(strings.TrimSpace(firstInstd.Ccy))
				amtVal = strings.TrimSpace(firstInstd.Value)
			}

			if !isAllUpperLetters(ccy) || len(ccy) != 3 {
				addErr("PAIN001_INVALID_CURRENCY", amtElemName, fmt.Sprintf("batch #%d tx #%d %s missing valid 3-letter @Ccy", bNum, tNum, amtElemName))
			} else {
				if batchCcy == "" {
					batchCcy = ccy
				} else if batchCcy != ccy {
					batchMixedCcy = true
				}
				if fileCcy == "" {
					fileCcy = ccy
				} else if fileCcy != ccy {
					fileMixedCcy = true
				}
			}

			decs := baicodes.CurrencyDecimals(ccy)
			if decs > batchMaxDecs {
				batchMaxDecs = decs
			}
			if decs > fileMaxDecs {
				fileMaxDecs = decs
			}
			if !isStrictUnsignedXMLDecimal(amtVal) {
				addErr("PAIN001_INVALID_AMOUNT", amtElemName, fmt.Sprintf("batch #%d tx #%d %s must be an unsigned '.' decimal", bNum, tNum, amtElemName))
			} else {
				minor, err := baicodes.ParseDecimalMinorUnits(amtVal, decs)
				if err != nil {
					addErr("PAIN001_INVALID_AMOUNT", amtElemName, fmt.Sprintf("batch #%d tx #%d %s invalid for %s precision", bNum, tNum, amtElemName, ccy))
				} else if minor <= 0 {
					addErr("PAIN001_NONPOSITIVE_AMOUNT", amtElemName, fmt.Sprintf("batch #%d tx #%d %s must be > 0", bNum, tNum, amtElemName))
				} else {
					scaled, sErr := scaleTo10k(minor, decs)
					if sErr != nil {
						batchOverflow = true
						fileOverflow = true
						addErr("PAIN001_INT64_OVERFLOW", amtElemName, "int64 overflow scaling transaction amount")
					} else {
						var ovf error
						batchScaledSum, ovf = baicodes.SafeAddInt64(batchScaledSum, scaled)
						if ovf != nil {
							batchOverflow = true
							addErr("PAIN001_INT64_OVERFLOW", "PmtInf", "int64 overflow summing batch CtrlSum")
						}
						fileScaledSum, ovf = baicodes.SafeAddInt64(fileScaledSum, scaled)
						if ovf != nil {
							fileOverflow = true
							addErr("PAIN001_INT64_OVERFLOW", "GrpHdr", "int64 overflow summing file CtrlSum")
						}
					}
				}
			}

			if strings.TrimSpace(tx.Cdtr.Nm) == "" {
				addErr("PAIN001_MISSING_CREDITOR_NAME", "Cdtr", fmt.Sprintf("batch #%d tx #%d Cdtr/Nm is required", bNum, tNum))
			}
			validatePAINPartyLEI(tx.UltmtDbtr, fmt.Sprintf("batch #%d tx #%d UltmtDbtr", bNum, tNum), addErr)
			validatePAINPartyLEI(tx.Cdtr, fmt.Sprintf("batch #%d tx #%d Cdtr", bNum, tNum), addErr)
			validatePAINPartyLEI(tx.UltmtCdtr, fmt.Sprintf("batch #%d tx #%d UltmtCdtr", bNum, tNum), addErr)
			cdtrIBAN := strings.TrimSpace(tx.CdtrAcct.Id.IBAN)
			cdtrOthr := strings.TrimSpace(tx.CdtrAcct.Id.Othr.Id)
			if mtd != "CHK" || cdtrIBAN != "" || cdtrOthr != "" {
				validatePAINAccount(tx.CdtrAcct, fmt.Sprintf("batch #%d tx #%d CdtrAcct", bNum, tNum), addErr)
			}
			validatePAINAgent(tx.IntrmyAgt1, false, usesBICFI, verNum, fmt.Sprintf("batch #%d tx #%d IntrmyAgt1", bNum, tNum), addErr)
			validatePAINAgent(tx.IntrmyAgt2, false, usesBICFI, verNum, fmt.Sprintf("batch #%d tx #%d IntrmyAgt2", bNum, tNum), addErr)
			validatePAINAgent(tx.IntrmyAgt3, false, usesBICFI, verNum, fmt.Sprintf("batch #%d tx #%d IntrmyAgt3", bNum, tNum), addErr)
			validatePAINAgent(tx.CdtrAgt, false, usesBICFI, verNum, fmt.Sprintf("batch #%d tx #%d CdtrAgt", bNum, tNum), addErr)
		}

		// Optional PmtInf-level NbOfTxs and CtrlSum reconciliation.
		actBatchCnt := batchTxCount
		cntMatched := true
		if strings.TrimSpace(pmt.NbOfTxs) != "" {
			parsedCnt, err := parseStrictUint(pmt.NbOfTxs)
			if err != nil {
				cntMatched = false
				addErr("PAIN001_INVALID_BATCH_NBOFTXS", "PmtInf", fmt.Sprintf("batch #%d PmtInf/NbOfTxs is not an unsigned integer", bNum))
			} else {
				actBatchCnt = parsedCnt
				if parsedCnt != batchTxCount {
					cntMatched = false
					addErr("PAIN001_BATCH_NBOFTXS_MISMATCH", "PmtInf", fmt.Sprintf("batch #%d counted %d txs vs PmtInf/NbOfTxs %d", bNum, batchTxCount, parsedCnt))
				}
			}
		}

		if strings.TrimSpace(pmt.CtrlSum) != "" && !batchOverflow {
			ctrlScaled, ctrlDecs, cErr := parseScaled10k(pmt.CtrlSum)
			if cErr != nil {
				addErr("PAIN001_INVALID_BATCH_CTRLSUM", "PmtInf", fmt.Sprintf("batch #%d PmtInf/CtrlSum is invalid decimal", bNum))
			} else {
				dispDecs := batchMaxDecs
				if ctrlDecs > dispDecs {
					dispDecs = ctrlDecs
				}
				expMinor := downscaleFrom10k(batchScaledSum, dispDecs)
				actMinor := downscaleFrom10k(ctrlScaled, dispDecs)
				diffScaled, _ := baicodes.SafeSubInt64(batchScaledSum, ctrlScaled)
				diffMinor := downscaleFrom10k(diffScaled, dispDecs)
				matched := diffScaled == 0 && cntMatched
				dispCcy := batchCcy
				if batchMixedCcy {
					dispCcy = "MIXED"
				}
				rep.Checks = append(rep.Checks, ControlCheck{
					Scope:         "batch",
					Index:         bNum,
					Line:          1,
					ExpectedMinor: expMinor,
					ActualMinor:   actMinor,
					DiffMinor:     diffMinor,
					Expected:      formatScaled10k(batchScaledSum, dispDecs),
					Actual:        formatScaled10k(ctrlScaled, dispDecs),
					Diff:          formatScaled10k(diffScaled, dispDecs),
					Currency:      dispCcy,
					ExpectedCount: batchTxCount,
					ActualCount:   actBatchCnt,
					Matched:       matched,
				})
				if diffScaled != 0 {
					addErr("PAIN001_BATCH_CTRLSUM_MISMATCH", "PmtInf",
						fmt.Sprintf("batch #%d CtrlSum mismatch: computed %s vs PmtInf/CtrlSum %s",
							bNum, formatScaled10k(batchScaledSum, dispDecs), formatScaled10k(ctrlScaled, dispDecs)))
				}
			}
		}
	}

	// File-level GrpHdr NbOfTxs & CtrlSum check.
	fileCntMatched := hdrNbErr == nil && hdrNbOfTxs == fileTxCount
	if hdrNbErr == nil && hdrNbOfTxs != fileTxCount {
		addErr("PAIN001_GRPHDR_NBOFTXS_MISMATCH", "GrpHdr", fmt.Sprintf("counted %d txs vs GrpHdr/NbOfTxs %d", fileTxCount, hdrNbOfTxs))
	}

	if !fileOverflow {
		dispDecs := fileMaxDecs
		actScaled := fileScaledSum
		ctrlMatched := true
		if strings.TrimSpace(hdr.CtrlSum) != "" {
			parsedCtrl, ctrlDecs, cErr := parseScaled10k(hdr.CtrlSum)
			if cErr != nil {
				ctrlMatched = false
				addErr("PAIN001_INVALID_GRPHDR_CTRLSUM", "GrpHdr", "GrpHdr/CtrlSum is invalid decimal")
			} else {
				actScaled = parsedCtrl
				if ctrlDecs > dispDecs {
					dispDecs = ctrlDecs
				}
				if parsedCtrl != fileScaledSum {
					ctrlMatched = false
					addErr("PAIN001_GRPHDR_CTRLSUM_MISMATCH", "GrpHdr",
						fmt.Sprintf("GrpHdr/CtrlSum mismatch: computed %s vs GrpHdr/CtrlSum %s",
							formatScaled10k(fileScaledSum, dispDecs), formatScaled10k(parsedCtrl, dispDecs)))
				}
			}
		}
		diffScaled, _ := baicodes.SafeSubInt64(fileScaledSum, actScaled)
		dispCcy := fileCcy
		if fileMixedCcy {
			dispCcy = "MIXED"
		}
		rep.Checks = append(rep.Checks, ControlCheck{
			Scope:         "file",
			Index:         1,
			Line:          1,
			ExpectedMinor: downscaleFrom10k(fileScaledSum, dispDecs),
			ActualMinor:   downscaleFrom10k(actScaled, dispDecs),
			DiffMinor:     downscaleFrom10k(diffScaled, dispDecs),
			Expected:      formatScaled10k(fileScaledSum, dispDecs),
			Actual:        formatScaled10k(actScaled, dispDecs),
			Diff:          formatScaled10k(diffScaled, dispDecs),
			Currency:      dispCcy,
			ExpectedCount: fileTxCount,
			ActualCount:   hdrNbOfTxs,
			Matched:       fileCntMatched && ctrlMatched,
		})
	}

	if len(rep.Errors) > 0 {
		rep.Valid = false
		rep.Reconciled = false
	}
	for _, c := range rep.Checks {
		if !c.Matched {
			rep.Reconciled = false
		}
	}
	return rep, nil
}

func validatePAINAccount(acct painAcct, label string, addErr func(code, rec, msg string)) {
	ib := strings.TrimSpace(acct.Id.IBAN)
	othr := strings.TrimSpace(acct.Id.Othr.Id)
	if ib == "" && othr == "" {
		addErr("PAIN001_MISSING_ACCOUNT_ID", "Acct", label+" requires <IBAN> or <Othr><Id>")
		return
	}
	if ib != "" && othr != "" {
		addErr("PAIN001_AMBIGUOUS_ACCOUNT_ID", "Acct", label+" must contain either <IBAN> or <Othr><Id>, not both")
	}
	if ib != "" {
		if err := iban.ValidateIBAN(ib); err != nil {
			addErr("PAIN001_INVALID_IBAN", "IBAN", label+" invalid IBAN ("+err.Error()+")")
		}
	}
	if othr != "" && utf8.RuneCountInString(othr) > 34 {
		addErr("PAIN001_INVALID_ACCOUNT_ID", "Acct", label+" <Othr><Id> exceeds Max34Text limit")
	}
	if ccy := strings.TrimSpace(acct.Ccy); ccy != "" && (!isAllUpperLetters(ccy) || len(ccy) != 3) {
		addErr("PAIN001_INVALID_ACCOUNT_CURRENCY", "Acct", label+" invalid 3-letter Ccy")
	}
}

func validatePAINPartyLEI(pty painParty, label string, addErr func(code, rec, msg string)) {
	if lei := strings.TrimSpace(pty.Id.OrgId.LEI); lei != "" {
		if err := iban.ValidateLEI(lei); err != nil {
			addErr("PAIN001_INVALID_LEI", "LEI", label+" invalid ISO 17442 LEI")
		}
	}
}

func validatePAINAgent(agt painAgent, required, usesBICFI bool, verNum int, label string, addErr func(code, rec, msg string)) {
	bicfi := strings.TrimSpace(agt.FinInstnId.BICFI)
	bic := strings.TrimSpace(agt.FinInstnId.BIC)
	lei := strings.TrimSpace(agt.FinInstnId.LEI)
	mmb := strings.TrimSpace(agt.FinInstnId.ClrSysMmbId.MmbId)
	nm := strings.TrimSpace(agt.FinInstnId.Nm)
	othr := strings.TrimSpace(agt.FinInstnId.Othr.Id)
	if required && bicfi == "" && bic == "" && lei == "" && mmb == "" && nm == "" && othr == "" {
		addErr("PAIN001_MISSING_DEBTOR_AGENT", "DbtrAgt", label+" is required (FinInstnId is empty)")
		return
	}
	if !usesBICFI && bicfi != "" {
		addErr("PAIN001_VERSION_ELEMENT_MISMATCH", "FinInstnId", fmt.Sprintf("%s uses <BICFI> inside pain.001.001.%02d (expected <BIC>)", label, verNum))
	}
	if usesBICFI && bic != "" {
		addErr("PAIN001_VERSION_ELEMENT_MISMATCH", "FinInstnId", fmt.Sprintf("%s uses <BIC> inside pain.001.001.%02d+ (expected <BICFI>)", label, verNum))
	}
	chosen := firstNonEmpty(bicfi, bic)
	if chosen != "" {
		var err error
		if verNum <= 7 {
			err = iban.ValidateBIC2008(chosen)
		} else {
			err = iban.ValidateBIC(chosen)
		}
		if err != nil {
			addErr("PAIN001_INVALID_BIC", "FinInstnId", label+" invalid ISO 9362 BIC")
		}
	}
	if lei != "" {
		if err := iban.ValidateLEI(lei); err != nil {
			addErr("PAIN001_INVALID_LEI", "FinInstnId", label+" invalid ISO 17442 LEI")
		}
	}
}

func scaleTo10k(minor int64, decs int) (int64, error) {
	factor := pow10Table[ctrlSumScale-decs]
	if minor > 0 && minor > (9223372036854775807/factor) {
		return 0, baicodes.ErrOverflow
	}
	return minor * factor, nil
}

func downscaleFrom10k(scaled int64, decs int) int64 {
	return scaled / pow10Table[ctrlSumScale-decs]
}

func parseScaled10k(raw string) (scaled int64, decsSeen int, err error) {
	s := strings.TrimSpace(raw)
	if !isStrictUnsignedXMLDecimal(s) {
		return 0, 0, baicodes.ErrInvalidAmount
	}
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		decsSeen = len(s) - dot - 1
		if decsSeen > ctrlSumScale {
			// Allow trailing zeros beyond 4 places (e.g. "10.50000"), reject non-zero >4 fractional digits.
			for i := dot + 1 + ctrlSumScale; i < len(s); i++ {
				if s[i] != '0' {
					return 0, 0, baicodes.ErrInvalidAmount
				}
			}
			s = s[:dot+1+ctrlSumScale]
			decsSeen = ctrlSumScale
		}
	}
	v, err := baicodes.ParseDecimalMinorUnits(s, ctrlSumScale)
	return v, decsSeen, err
}

func formatScaled10k(scaled int64, dispDecs int) string {
	full := baicodes.FormatMinorUnits(scaled, ctrlSumScale) // e.g. "511.2550"
	if dispDecs == ctrlSumScale {
		return full
	}
	dot := strings.IndexByte(full, '.')
	// Trim trailing zeros down to dispDecs without losing non-zero precision if mixed currencies differ.
	end := len(full)
	minEnd := dot + 1 + dispDecs
	for end > minEnd && full[end-1] == '0' {
		end--
	}
	if end == dot+1 {
		return full[:dot]
	}
	return full[:end]
}

func parseStrictUint(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" || !isAllDigits(s) {
		return 0, fmt.Errorf("invalid unsigned integer")
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("integer out of range")
	}
	return v, nil
}

func isStrictUnsignedXMLDecimal(s string) bool {
	if s == "" {
		return false
	}
	dots := 0
	digits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if i == 0 || i == len(s)-1 {
				return false
			}
			dots++
			if dots > 1 {
				return false
			}
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		digits++
	}
	return digits > 0 && digits <= 18
}

func isValidChrgBr(s string) bool {
	switch s {
	case "DEBT", "CRED", "SHAR", "SLEV":
		return true
	default:
		return false
	}
}

func isStrictISODate(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	yStr, mStr, dStr := s[:4], s[5:7], s[8:10]
	if !isAllDigits(yStr) || !isAllDigits(mStr) || !isAllDigits(dStr) {
		return false
	}
	yr, _ := strconv.Atoi(yStr)
	mo, _ := strconv.Atoi(mStr)
	da, _ := strconv.Atoi(dStr)
	if yr < 1970 || yr > 2199 {
		return false
	}
	dim := baicodes.DaysInMonth(yr, mo)
	return dim > 0 && da >= 1 && da <= dim
}

func isStrictISODateTime(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 19 || s[10] != 'T' {
		return false
	}
	if !isStrictISODate(s[:10]) {
		return false
	}
	if s[13] != ':' || s[16] != ':' {
		return false
	}
	hStr, mStr, secStr := s[11:13], s[14:16], s[17:19]
	if !isAllDigits(hStr) || !isAllDigits(mStr) || !isAllDigits(secStr) {
		return false
	}
	hh, _ := strconv.Atoi(hStr)
	mm, _ := strconv.Atoi(mStr)
	ss, _ := strconv.Atoi(secStr)
	if hh > 23 || mm > 59 || ss > 59 {
		return false
	}
	rest := s[19:]
	if len(rest) > 0 && rest[0] == '.' {
		i := 1
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 1 {
			return false
		}
		rest = rest[i:]
	}
	if rest == "" || rest == "Z" {
		return true
	}
	if len(rest) == 6 && (rest[0] == '+' || rest[0] == '-') && rest[3] == ':' && isAllDigits(rest[1:3]) && isAllDigits(rest[4:6]) {
		oh, _ := strconv.Atoi(rest[1:3])
		om, _ := strconv.Atoi(rest[4:6])
		return oh <= 23 && om <= 59
	}
	return false
}

func isValidUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
			continue
		}
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	// ISO 20022 UUIDv4Identifier requires version nibble [14] == '4' and variant nibble [19] in {8,9,a,b}.
	if s[14] != '4' {
		return false
	}
	varNib := s[19]
	return varNib == '8' || varNib == '9' || varNib == 'a' || varNib == 'b'
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

type painXMLGuard struct {
	dec                 *xml.Decoder
	depth               int
	tokens              int
	elements            int
	sawCstmrCdtTrfInitn bool
}

func newPAINXMLGuard(r io.Reader, decodedUTF16 bool) *painXMLGuard {
	dec := xml.NewDecoder(r)
	dec.Strict = true
	dec.Entity = map[string]string{}
	dec.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		switch strings.ToUpper(strings.TrimSpace(charset)) {
		case "UTF-8", "UTF8":
			return input, nil
		case "UTF-16", "UTF16", "UTF-16LE", "UTF-16BE":
			if decodedUTF16 {
				return input, nil
			}
			return nil, fmt.Errorf("UTF-16 XML requires BOM")
		case "ISO-8859-1", "ISO_8859-1", "ISO8859-1", "LATIN1", "LATIN-1":
			return &painLatin1Reader{src: input}, nil
		case "WINDOWS-1252", "CP1252":
			return &painLatin1Reader{src: input, cp1252: true}, nil
		default:
			return nil, fmt.Errorf("unsupported XML charset %q", charset)
		}
	}
	return &painXMLGuard{dec: dec}
}

// NewPAINXMLDecoder returns a strict xml.Decoder with UTF-8 BOM, UTF-16 BOM, ISO-8859-1, and Windows-1252 decoding.
func NewPAINXMLDecoder(r io.Reader) (*xml.Decoder, *error) {
	nr, decodedUTF16, limitErr := newPAINXMLReader(r)
	guard := newPAINXMLGuard(nr, decodedUTF16)
	return guard.dec, limitErr
}

func (g *painXMLGuard) Token() (xml.Token, error) {
	tok, err := g.dec.Token()
	if err != nil {
		return tok, err
	}
	g.tokens++
	if g.tokens > maxPAINXMLTokens {
		return nil, fmt.Errorf("%w: XML token limit exceeded", ErrXMLSecurity)
	}
	switch t := tok.(type) {
	case xml.Directive:
		return nil, fmt.Errorf("%w: XML directives are forbidden", ErrXMLSecurity)
	case xml.StartElement:
		g.depth++
		g.elements++
		if g.depth > maxPAINXMLDepth {
			return nil, fmt.Errorf("%w: XML nesting depth limit (%d) exceeded", ErrXMLSecurity, maxPAINXMLDepth)
		}
		if g.depth == 2 && t.Name.Local == "CstmrCdtTrfInitn" {
			g.sawCstmrCdtTrfInitn = true
		}
	case xml.EndElement:
		if g.depth > 0 {
			g.depth--
		}
	}
	return tok, nil
}

type painLimitReader struct {
	r         io.Reader
	remaining int64
	limitErr  *error
}

func (l *painLimitReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var b [1]byte
		n, err := l.r.Read(b[:])
		if n > 0 {
			e := fmt.Errorf("pain.001 stream exceeds %d bytes", EffectiveMaxStreamBytes())
			*l.limitErr = e
			return 0, e
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

type painUTF16Reader struct {
	src    io.Reader
	little bool
	buf    []byte
	out    []byte
	eof    bool
}

func (u *painUTF16Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(u.out) == 0 {
		if u.eof {
			if len(u.buf) > 0 {
				u.buf = nil
				return 0, io.ErrUnexpectedEOF
			}
			return 0, io.EOF
		}
		var tmp [4096]byte
		n, err := u.src.Read(tmp[:])
		if err != nil && err != io.EOF {
			return 0, err
		}
		if err == io.EOF {
			u.eof = true
		}
		if n > 0 {
			u.buf = append(u.buf, tmp[:n]...)
		}
		even := len(u.buf) &^ 1
		if even >= 2 && !u.eof {
			var last uint16
			if u.little {
				last = binary.LittleEndian.Uint16(u.buf[even-2:])
			} else {
				last = binary.BigEndian.Uint16(u.buf[even-2:])
			}
			if last >= 0xD800 && last <= 0xDBFF {
				even -= 2
			}
		}
		if even > 0 {
			units := make([]uint16, even/2)
			for i := range units {
				if u.little {
					units[i] = binary.LittleEndian.Uint16(u.buf[i*2:])
				} else {
					units[i] = binary.BigEndian.Uint16(u.buf[i*2:])
				}
			}
			for _, rn := range utf16.Decode(units) {
				u.out = utf8.AppendRune(u.out, rn)
			}
			copy(u.buf, u.buf[even:])
			u.buf = u.buf[:len(u.buf)-even]
		}
		if len(u.out) == 0 {
			if u.eof {
				if len(u.buf) > 0 {
					u.buf = nil
					return 0, io.ErrUnexpectedEOF
				}
				return 0, io.EOF
			}
			if n == 0 && err == nil {
				return 0, io.ErrNoProgress
			}
		}
	}
	copied := copy(p, u.out)
	u.out = u.out[copied:]
	return copied, nil
}

type painLatin1Reader struct {
	src    io.Reader
	cp1252 bool
	out    []byte
	buf    [1024]byte
	eof    bool
}

var painCP1252Table = [32]rune{
	0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
	0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
	0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
	0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
}

func (l *painLatin1Reader) Read(p []byte) (int, error) {
	if len(l.out) == 0 {
		if l.eof {
			return 0, io.EOF
		}
		n, err := l.src.Read(l.buf[:])
		if err != nil && err != io.EOF {
			return 0, err
		}
		if err == io.EOF {
			l.eof = true
		}
		for i := 0; i < n; i++ {
			c := l.buf[i]
			rn := rune(c)
			if l.cp1252 && c >= 0x80 && c <= 0x9F {
				rn = painCP1252Table[c-0x80]
			}
			l.out = utf8.AppendRune(l.out, rn)
		}
		if len(l.out) == 0 && l.eof {
			return 0, io.EOF
		}
	}
	copied := copy(p, l.out)
	l.out = l.out[copied:]
	return copied, nil
}

func newPAINXMLReader(r io.Reader) (io.Reader, bool, *error) {
	var limitErr error
	lr := &painLimitReader{r: r, remaining: EffectiveMaxStreamBytes(), limitErr: &limitErr}
	br := bufio.NewReaderSize(lr, 4096)
	bom, _ := br.Peek(3)
	if len(bom) >= 2 && bom[0] == 0xFF && bom[1] == 0xFE {
		_, _ = br.Discard(2)
		return &painUTF16Reader{src: br, little: true}, true, &limitErr
	}
	if len(bom) >= 2 && bom[0] == 0xFE && bom[1] == 0xFF {
		_, _ = br.Discard(2)
		return &painUTF16Reader{src: br, little: false}, true, &limitErr
	}
	if len(bom) == 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}
	return br, false, &limitErr
}
