package audit_test

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/iban"
)

var painPropPow10 = [5]int64{1, 10, 100, 1000, 10000}

type painPropTx struct {
	e2e        string
	uetr       string
	ccy        string
	decs       int
	minor      int64
	scaled     int64
	cdtrName   string
	cdtrIBAN   string
	cdtrBIC    string
	amtLineIdx int
	uetrIdx    int
	cdtrIBIdx  int
}

type painPropBatch struct {
	pmtInfID    string
	execDate    string
	dbtrName    string
	dbtrIBAN    string
	dbtrBIC     string
	nbOfTxs     int
	scaledSum   int64
	maxDecs     int
	nbLineIdx   int
	ctrlLineIdx int
	dbtrIBIdx   int
	txs         []painPropTx
}

type generatedPAIN001 struct {
	isV09       bool
	lines       []string
	raw         string
	totalTxs    int
	fileScaled  int64
	fileMaxDecs int
	hdrNbIdx    int
	hdrCtrlIdx  int
	batches     []painPropBatch
}

func genPropIBAN(rng *rand.Rand) string {
	countries := []string{"DE", "FR", "GB", "NL", "ES", "SE", "IT", "CH", "AT", "BE"}
	cc := countries[rng.IntN(len(countries))]
	totalLen, ok := iban.CountryLength(cc)
	if !ok {
		cc = "DE"
		totalLen = 22
	}
	bbanLen := totalLen - 4
	const alphaNum = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var b strings.Builder
	b.Grow(bbanLen)
	for i := 0; i < bbanLen; i++ {
		if i < 4 {
			b.WriteByte(alphaNum[rng.IntN(len(alphaNum))])
		} else {
			b.WriteByte('0' + byte(rng.IntN(10)))
		}
	}
	bban := b.String()
	chk, err := iban.ComputeCheckDigits(cc, bban)
	if err != nil {
		panic(fmt.Sprintf("ComputeCheckDigits(%q, %q): %v", cc, bban, err))
	}
	return cc + chk + bban
}

func genPropUUIDv4(rng *rand.Rand) string {
	var raw [16]byte
	for i := 0; i < 16; i++ {
		raw[i] = byte(rng.IntN(256))
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uint32(raw[0])<<24|uint32(raw[1])<<16|uint32(raw[2])<<8|uint32(raw[3]),
		uint16(raw[4])<<8|uint16(raw[5]),
		uint16(raw[6])<<8|uint16(raw[7]),
		uint16(raw[8])<<8|uint16(raw[9]),
		uint64(raw[10])<<40|uint64(raw[11])<<32|uint64(raw[12])<<24|uint64(raw[13])<<16|uint64(raw[14])<<8|uint64(raw[15]),
	)
}

func formatPropScaled10k(scaled int64, dispDecs int) string {
	full := baicodes.FormatMinorUnits(scaled, 4)
	if dispDecs == 4 {
		return full
	}
	dot := strings.IndexByte(full, '.')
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

func genValidPAIN001Doc(rng *rand.Rand, trial int) generatedPAIN001 {
	currencies := []string{"JPY", "USD", "EUR", "KWD", "CLF"}
	bics := []string{"COBADEFFXXX", "DEUTDEFFXXX", "ESSESESSXXX", "BNPAFRPPXXX", "CHASUS33XXX", "NWBKGB2LXXX"}

	isV09 := rng.IntN(2) == 0
	ver := "03"
	bicTag := "BIC"
	if isV09 {
		ver = "09"
		bicTag = "BICFI"
	}

	numBatches := 1 + rng.IntN(5)
	var out generatedPAIN001
	out.isV09 = isV09

	var lines []string
	lines = append(lines,
		`<?xml version="1.0" encoding="UTF-8"?>`,
		fmt.Sprintf(`<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.%s">`, ver),
		`  <CstmrCdtTrfInitn>`,
		`    <GrpHdr>`,
		fmt.Sprintf(`      <MsgId>MSG-PROP-%04d</MsgId>`, trial),
		`      <CreDtTm>2026-12-15T10:00:00Z</CreDtTm>`,
	)
	out.hdrNbIdx = len(lines)
	lines = append(lines, ``) // placeholder for GrpHdr/NbOfTxs
	out.hdrCtrlIdx = len(lines)
	lines = append(lines, ``) // placeholder for GrpHdr/CtrlSum
	lines = append(lines,
		`      <InitgPty><Nm>ACME TREASURY PROP</Nm></InitgPty>`,
		`    </GrpHdr>`,
	)

	for b := 0; b < numBatches; b++ {
		nTxs := 1 + rng.IntN(10)
		batch := painPropBatch{
			pmtInfID: fmt.Sprintf("PMT-%04d-%d", trial, b+1),
			execDate: fmt.Sprintf("2026-12-%02d", 10+rng.IntN(18)),
			dbtrName: fmt.Sprintf("DEBTOR CORP %d", b+1),
			dbtrIBAN: genPropIBAN(rng),
			dbtrBIC:  bics[rng.IntN(len(bics))],
			nbOfTxs:  nTxs,
		}

		lines = append(lines,
			`    <PmtInf>`,
			fmt.Sprintf(`      <PmtInfId>%s</PmtInfId>`, batch.pmtInfID),
			`      <PmtMtd>TRF</PmtMtd>`,
		)
		batch.nbLineIdx = len(lines)
		lines = append(lines, ``) // placeholder for PmtInf/NbOfTxs
		batch.ctrlLineIdx = len(lines)
		lines = append(lines, ``) // placeholder for PmtInf/CtrlSum
		if isV09 {
			lines = append(lines, fmt.Sprintf(`      <ReqdExctnDt><Dt>%s</Dt></ReqdExctnDt>`, batch.execDate))
		} else {
			lines = append(lines, fmt.Sprintf(`      <ReqdExctnDt>%s</ReqdExctnDt>`, batch.execDate))
		}
		lines = append(lines, fmt.Sprintf(`      <Dbtr><Nm>%s</Nm></Dbtr>`, batch.dbtrName))
		batch.dbtrIBIdx = len(lines)
		lines = append(lines,
			fmt.Sprintf(`      <DbtrAcct><Id><IBAN>%s</IBAN></Id></DbtrAcct>`, batch.dbtrIBAN),
			fmt.Sprintf(`      <DbtrAgt><FinInstnId><%s>%s</%s></FinInstnId></DbtrAgt>`, bicTag, batch.dbtrBIC, bicTag),
		)

		for tIdx := 0; tIdx < nTxs; tIdx++ {
			ccy := currencies[rng.IntN(len(currencies))]
			decs := baicodes.CurrencyDecimals(ccy)
			if decs > batch.maxDecs {
				batch.maxDecs = decs
			}
			if decs > out.fileMaxDecs {
				out.fileMaxDecs = decs
			}
			// Ensure >= 2 minor units so -1 minor-unit mutation remains strictly > 0.
			minor := int64(2 + rng.IntN(500_000))
			scaled := minor * painPropPow10[4-decs]
			batch.scaledSum += scaled
			out.fileScaled += scaled
			out.totalTxs++

			tx := painPropTx{
				e2e:      fmt.Sprintf("E2E-%d-%d-%d", trial, b+1, tIdx+1),
				ccy:      ccy,
				decs:     decs,
				minor:    minor,
				scaled:   scaled,
				cdtrName: fmt.Sprintf("CREDITOR %d %d", b+1, tIdx+1),
				cdtrIBAN: genPropIBAN(rng),
				cdtrBIC:  bics[rng.IntN(len(bics))],
			}

			lines = append(lines,
				`      <CdtTrfTxInf>`,
				`        <PmtId>`,
				fmt.Sprintf(`          <EndToEndId>%s</EndToEndId>`, tx.e2e),
			)
			if isV09 {
				tx.uetr = genPropUUIDv4(rng)
				tx.uetrIdx = len(lines)
				lines = append(lines, fmt.Sprintf(`          <UETR>%s</UETR>`, tx.uetr))
			}
			lines = append(lines, `        </PmtId>`)
			tx.amtLineIdx = len(lines)
			lines = append(lines,
				fmt.Sprintf(`        <Amt><InstdAmt Ccy="%s">%s</InstdAmt></Amt>`, ccy, baicodes.FormatMinorUnits(minor, decs)),
				fmt.Sprintf(`        <CdtrAgt><FinInstnId><%s>%s</%s></FinInstnId></CdtrAgt>`, bicTag, tx.cdtrBIC, bicTag),
				fmt.Sprintf(`        <Cdtr><Nm>%s</Nm></Cdtr>`, tx.cdtrName),
			)
			tx.cdtrIBIdx = len(lines)
			lines = append(lines,
				fmt.Sprintf(`        <CdtrAcct><Id><IBAN>%s</IBAN></Id></CdtrAcct>`, tx.cdtrIBAN),
				`      </CdtTrfTxInf>`,
			)
			batch.txs = append(batch.txs, tx)
		}

		lines[batch.nbLineIdx] = fmt.Sprintf(`      <NbOfTxs>%d</NbOfTxs>`, batch.nbOfTxs)
		lines[batch.ctrlLineIdx] = fmt.Sprintf(`      <CtrlSum>%s</CtrlSum>`, formatPropScaled10k(batch.scaledSum, batch.maxDecs))
		lines = append(lines, `    </PmtInf>`)
		out.batches = append(out.batches, batch)
	}

	lines[out.hdrNbIdx] = fmt.Sprintf(`      <NbOfTxs>%d</NbOfTxs>`, out.totalTxs)
	lines[out.hdrCtrlIdx] = fmt.Sprintf(`      <CtrlSum>%s</CtrlSum>`, formatPropScaled10k(out.fileScaled, out.fileMaxDecs))
	lines = append(lines,
		`  </CstmrCdtTrfInitn>`,
		`</Document>`,
	)
	out.lines = lines
	out.raw = strings.Join(lines, "\n") + "\n"
	return out
}

func mutateSingleIBANChar(rng *rand.Rand, s string) (string, int) {
	pos := rng.IntN(len(s))
	b := []byte(s)
	orig := b[pos]
	if orig >= '0' && orig <= '9' {
		b[pos] = '0' + byte((int(orig-'0')+1+rng.IntN(9))%10)
	} else {
		b[pos] = 'A' + byte((int(orig-'A')+1+rng.IntN(25))%26)
	}
	return string(b), pos
}

func corruptUUIDv4OneChar(rng *rand.Rand, uetr string) string {
	b := []byte(uetr)
	switch rng.IntN(4) {
	case 0:
		// Corrupt version nibble at index 14 (must be '4').
		choices := []byte{'1', '3', '5', '0', 'f'}
		b[14] = choices[rng.IntN(len(choices))]
	case 1:
		// Corrupt variant nibble at index 19 (must be 8,9,a,b).
		choices := []byte{'0', '4', 'c', 'f'}
		b[19] = choices[rng.IntN(len(choices))]
	case 2:
		// Corrupt a hyphen position.
		hyphens := []int{8, 13, 18, 23}
		b[hyphens[rng.IntN(len(hyphens))]] = 'x'
	default:
		// Replace a hex character with an invalid non-hex char.
		b[0] = 'g'
	}
	return string(b)
}

func hasPAINIssueCode(rep *audit.Report, code string) bool {
	if rep == nil {
		return false
	}
	for _, iss := range rep.Errors {
		if iss.Code == code {
			return true
		}
	}
	return false
}

func assertPAINMutationFails(t *testing.T, seed1, seed2 uint64, iter int, label, mutatedXML string, wantCodes ...string) {
	t.Helper()
	rep, err := audit.AuditPAIN001(strings.NewReader(mutatedXML))
	if err != nil {
		t.Fatalf("seed=(%d,%d) iter=%d [%s] unexpected parse error: %v\n%s", seed1, seed2, iter, label, err, mutatedXML)
	}
	if rep.Valid && rep.Reconciled {
		t.Fatalf("seed=(%d,%d) iter=%d [%s] mutation unexpectedly passed!\n%s", seed1, seed2, iter, label, mutatedXML)
	}
	for _, wc := range wantCodes {
		if !hasPAINIssueCode(rep, wc) {
			t.Fatalf("seed=(%d,%d) iter=%d [%s] missing expected finding %s; got errors=%+v\n%s",
				seed1, seed2, iter, label, wc, rep.Errors, mutatedXML)
		}
	}
}

// TestPropertyPAIN001ValidAndFaultSensitivity runs 200 randomized pain.001.001.03/.09 trials
// across 0/2/3/4-decimal currencies, verifying clean PASS and strict 1-unit/1-char fault detection.
func TestPropertyPAIN001ValidAndFaultSensitivity(t *testing.T) {
	const seed1, seed2 uint64 = 20261215, 1001
	rng := rand.New(rand.NewPCG(seed1, seed2))

	for i := 0; i < 200; i++ {
		g := genValidPAIN001Doc(rng, i)
		rep, err := audit.AuditPAIN001(strings.NewReader(g.raw))
		if err != nil {
			t.Fatalf("seed=(%d,%d) iter=%d AuditPAIN001 error: %v\n%s", seed1, seed2, i, err, g.raw)
		}
		if !rep.Valid || !rep.Reconciled || len(rep.Errors) != 0 {
			t.Fatalf("seed=(%d,%d) iter=%d valid pain.001 failed: valid=%t recon=%t errs=%+v\n%s",
				seed1, seed2, i, rep.Valid, rep.Reconciled, rep.Errors, g.raw)
		}
		if rep.GroupCount != len(g.batches) || rep.TransactionCount != g.totalTxs {
			t.Fatalf("seed=(%d,%d) iter=%d count mismatch got=(batches=%d,txs=%d) want=(%d,%d)",
				seed1, seed2, i, rep.GroupCount, rep.TransactionCount, len(g.batches), g.totalTxs)
		}
		// Verify exact file CtrlSum and NbOfTxs check.
		var sawFileCheck bool
		for _, chk := range rep.Checks {
			if !chk.Matched {
				t.Fatalf("seed=(%d,%d) iter=%d unmatched check: %+v", seed1, seed2, i, chk)
			}
			if chk.Scope == "file" {
				sawFileCheck = true
				wantCtrl := formatPropScaled10k(g.fileScaled, g.fileMaxDecs)
				if chk.Expected != wantCtrl || chk.Actual != wantCtrl || chk.ExpectedCount != g.totalTxs || chk.ActualCount != g.totalTxs {
					t.Fatalf("seed=(%d,%d) iter=%d file check mismatch got=%+v want=(ctrl=%s,cnt=%d)",
						seed1, seed2, i, chk, wantCtrl, g.totalTxs)
				}
			}
		}
		if !sawFileCheck {
			t.Fatalf("seed=(%d,%d) iter=%d missing file ControlCheck", seed1, seed2, i)
		}

		cloneWith := func(lineIdx int, newLine string) string {
			cp := append([]string(nil), g.lines...)
			cp[lineIdx] = newLine
			return strings.Join(cp, "\n") + "\n"
		}

		delta := int64(1)
		if rng.IntN(2) == 0 {
			delta = -1
		}

		// Pick random batch & random tx within that batch for mutations.
		bIdx := rng.IntN(len(g.batches))
		batch := g.batches[bIdx]
		tIdx := rng.IntN(len(batch.txs))
		tx := batch.txs[tIdx]

		// 1. +/-1 minor unit on InstdAmt -> batch & file CtrlSum mismatch.
		mutInstd := fmt.Sprintf(`        <Amt><InstdAmt Ccy="%s">%s</InstdAmt></Amt>`, tx.ccy, baicodes.FormatMinorUnits(tx.minor+delta, tx.decs))
		assertPAINMutationFails(t, seed1, seed2, i, "InstdAmt+/-1",
			cloneWith(tx.amtLineIdx, mutInstd),
			"PAIN001_BATCH_CTRLSUM_MISMATCH", "PAIN001_GRPHDR_CTRLSUM_MISMATCH")

		// 2. +/-1 minor unit on PmtInf/CtrlSum.
		batchStep := painPropPow10[4-batch.maxDecs]
		mutBatchCtrl := fmt.Sprintf(`      <CtrlSum>%s</CtrlSum>`, formatPropScaled10k(batch.scaledSum+delta*batchStep, batch.maxDecs))
		assertPAINMutationFails(t, seed1, seed2, i, "PmtInf/CtrlSum+/-1",
			cloneWith(batch.ctrlLineIdx, mutBatchCtrl),
			"PAIN001_BATCH_CTRLSUM_MISMATCH")

		// 3. +/-1 minor unit on GrpHdr/CtrlSum.
		fileStep := painPropPow10[4-g.fileMaxDecs]
		mutHdrCtrl := fmt.Sprintf(`      <CtrlSum>%s</CtrlSum>`, formatPropScaled10k(g.fileScaled+delta*fileStep, g.fileMaxDecs))
		assertPAINMutationFails(t, seed1, seed2, i, "GrpHdr/CtrlSum+/-1",
			cloneWith(g.hdrCtrlIdx, mutHdrCtrl),
			"PAIN001_GRPHDR_CTRLSUM_MISMATCH")

		// 4. +/-1 on PmtInf/NbOfTxs.
		cntDelta := 1
		if batch.nbOfTxs > 1 && rng.IntN(2) == 0 {
			cntDelta = -1
		}
		mutBatchNb := fmt.Sprintf(`      <NbOfTxs>%d</NbOfTxs>`, batch.nbOfTxs+cntDelta)
		assertPAINMutationFails(t, seed1, seed2, i, "PmtInf/NbOfTxs+/-1",
			cloneWith(batch.nbLineIdx, mutBatchNb),
			"PAIN001_BATCH_NBOFTXS_MISMATCH")

		// 5. +/-1 on GrpHdr/NbOfTxs.
		hdrCntDelta := 1
		if g.totalTxs > 1 && rng.IntN(2) == 0 {
			hdrCntDelta = -1
		}
		mutHdrNb := fmt.Sprintf(`      <NbOfTxs>%s</NbOfTxs>`, strconv.Itoa(g.totalTxs+hdrCntDelta))
		assertPAINMutationFails(t, seed1, seed2, i, "GrpHdr/NbOfTxs+/-1",
			cloneWith(g.hdrNbIdx, mutHdrNb),
			"PAIN001_GRPHDR_NBOFTXS_MISMATCH")

		// 6a. 1-char flip at any position in Debtor IBAN.
		badDbtrIBAN, dbtrPos := mutateSingleIBANChar(rng, batch.dbtrIBAN)
		assertPAINMutationFails(t, seed1, seed2, i, fmt.Sprintf("DbtrIBAN-pos%d", dbtrPos),
			cloneWith(batch.dbtrIBIdx, fmt.Sprintf(`      <DbtrAcct><Id><IBAN>%s</IBAN></Id></DbtrAcct>`, badDbtrIBAN)),
			"PAIN001_INVALID_IBAN")

		// 6b. 1-char flip at any position in Creditor IBAN.
		badCdtrIBAN, cdtrPos := mutateSingleIBANChar(rng, tx.cdtrIBAN)
		assertPAINMutationFails(t, seed1, seed2, i, fmt.Sprintf("CdtrIBAN-pos%d", cdtrPos),
			cloneWith(tx.cdtrIBIdx, fmt.Sprintf(`        <CdtrAcct><Id><IBAN>%s</IBAN></Id></CdtrAcct>`, badCdtrIBAN)),
			"PAIN001_INVALID_IBAN")

		// 7. 1-char corruption in .09 UETR.
		if g.isV09 {
			badUETR := corruptUUIDv4OneChar(rng, tx.uetr)
			assertPAINMutationFails(t, seed1, seed2, i, "UETR-1char",
				cloneWith(tx.uetrIdx, fmt.Sprintf(`          <UETR>%s</UETR>`, badUETR)),
				"PAIN001_INVALID_UETR")
		}
	}
}
