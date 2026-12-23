package audit_test

import (
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
)

type bai2GenConfig struct {
	groups      int
	maxAccts    int
	maxTxs      int
	allowWrap88 bool
	crlf        bool
	bom         bool
}

type generatedBAI2 struct {
	raw        string
	groups     int
	accts      int
	txs        int
	lines      []string
	idx03Amt   []int // line indices of 03 summary records
	idx16Amt   []int // line indices of 16 records
	idx49      []int
	idx98      []int
	idx99      int
	lineEnding string
}

func genBAI2SummaryFunds(rng *rand.Rand) string {
	switch rng.IntN(5) {
	case 0:
		return "Z"
	case 1:
		return "0"
	case 2:
		return "V,261208,0900"
	case 3:
		return "S,1000,2000,3000"
	default:
		return "D,2,1,500,2,500"
	}
}

func genValidBAI2(rng *rand.Rand, cfg bai2GenConfig) generatedBAI2 {
	le := "\n"
	if cfg.crlf {
		le = "\r\n"
	}
	ccys := []string{"USD", "EUR", "GBP", "JPY", "KWD"}
	sumCodes := []string{"010", "015", "100", "400"}
	detCodes := []string{"165", "195", "475", "495", "142", "451"}

	var out generatedBAI2
	out.lineEnding = le
	out.groups = cfg.groups

	lines := []string{
		fmt.Sprintf("01,SND%06d,RCV%06d,261208,0800,%03d,,,2/", rng.IntN(999999), rng.IntN(999999), rng.IntN(999)),
	}
	var fileSum int64
	fileLines := 1 // 01

	for g := 0; g < cfg.groups; g++ {
		ccy := ccys[rng.IntN(len(ccys))]
		lines = append(lines, fmt.Sprintf("02,ORG%04d,RCV%04d,1,261207,2359,%s,2/", g+1, g+1, ccy))
		groupLines := 1
		var groupSum int64

		nAccts := 1 + rng.IntN(cfg.maxAccts)
		out.accts += nAccts
		for a := 0; a < nAccts; a++ {
			acctNum := fmt.Sprintf("%010d", 1000000000+rng.IntN(899999999))
			var acctSum int64
			var acctLines int

			nSummaries := 1 + rng.IntN(3)
			var sumChunks []string
			for s := 0; s < nSummaries; s++ {
				sc := sumCodes[s%len(sumCodes)]
				amt := rng.Int64N(2_000_000) - 500_000
				if sc == "100" && amt < 0 {
					amt = -amt
				}
				acctSum += amt
				amtStr := strconv.FormatInt(amt, 10)
				if amt < 0 && rng.IntN(2) == 0 {
					amtStr = strconv.FormatInt(-amt, 10) + "-"
				}
				cnt := ""
				if s >= 2 {
					cnt = fmt.Sprintf("%d", 1+rng.IntN(5))
				}
				sumChunks = append(sumChunks, fmt.Sprintf("%s,%s,%s,%s",
					sc, amtStr, cnt, genBAI2SummaryFunds(rng)))
			}

			out.idx03Amt = append(out.idx03Amt, len(lines))
			if cfg.allowWrap88 && len(sumChunks) > 1 && rng.IntN(2) == 0 {
				lines = append(lines, fmt.Sprintf("03,%s,%s,%s/", acctNum, ccy, sumChunks[0]))
				acctLines++
				for _, chunk := range sumChunks[1:] {
					lines = append(lines, fmt.Sprintf("88,%s/", chunk))
					acctLines++
				}
			} else {
				lines = append(lines, fmt.Sprintf("03,%s,%s,%s/", acctNum, ccy, strings.Join(sumChunks, ",")))
				acctLines++
			}

			nTxs := rng.IntN(cfg.maxTxs + 1)
			out.txs += nTxs
			for tIdx := 0; tIdx < nTxs; tIdx++ {
				tcode := detCodes[rng.IntN(len(detCodes))]
				amt := rng.Int64N(500_000)
				acctSum += amt
				funds := genBAI2SummaryFunds(rng)
				out.idx16Amt = append(out.idx16Amt, len(lines))
				lines = append(lines, fmt.Sprintf("16,%s,%d,%s,BR%06d,CR%06d,TXT%06d/",
					tcode, amt, funds, rng.IntN(999999), rng.IntN(999999), rng.IntN(999999)))
				acctLines++
				if rng.IntN(2) == 0 {
					lines = append(lines, fmt.Sprintf("88,ORIG CO NAME:CORP %d,IND ID:%d/", tIdx+1, 1000+tIdx))
					acctLines++
				}
			}

			acctLines++ // 49
			out.idx49 = append(out.idx49, len(lines))
			lines = append(lines, fmt.Sprintf("49,%d,%d/", acctSum, acctLines))
			groupSum += acctSum
			groupLines += acctLines
		}

		groupLines++ // 98
		out.idx98 = append(out.idx98, len(lines))
		lines = append(lines, fmt.Sprintf("98,%d,%d,%d/", groupSum, nAccts, groupLines))
		fileSum += groupSum
		fileLines += groupLines
	}

	fileLines++ // 99
	out.idx99 = len(lines)
	lines = append(lines, fmt.Sprintf("99,%d,%d,%d/", fileSum, cfg.groups, fileLines))
	out.lines = lines

	joined := strings.Join(lines, le) + le
	if cfg.bom {
		joined = "\xEF\xBB\xBF" + joined
	}
	out.raw = joined
	return out
}

type generatedMT940 struct {
	raw        string
	stmts      int
	txs        int
	lines      []string
	idxOpen    []int
	idx61      []int
	idxClose   []int
	decs       []int
	lineEnding string
}

func formatMT940Signed(mag int64, decs int) string {
	s := strings.ReplaceAll(baicodes.FormatMinorUnits(mag, decs), ".", ",")
	if decs == 0 {
		s += ","
	}
	return s
}

func genValidMT940(rng *rand.Rand, numStmts, maxTx int, swiftBlocks, crlf, bom bool) generatedMT940 {
	le := "\n"
	if crlf {
		le = "\r\n"
	}
	ccys := []string{"EUR", "USD", "GBP", "JPY", "KWD"}
	pols := []string{"C", "D", "RC", "RD"}
	fundsCodes := []string{"", "E", "N", "F"}
	txTypes := []string{"NTRF", "NMSC", "NCHK", "NDDT"}

	var out generatedMT940
	out.stmts = numStmts
	out.lineEnding = le
	var lines []string

	sharedIBAN := ""
	sharedCcy := ""
	runningAcrossPages := int64(0)
	inOpenChain := false

	for s := 0; s < numStmts; s++ {
		ccy := ccys[rng.IntN(len(ccys))]
		if inOpenChain {
			ccy = sharedCcy
		}
		decs := baicodes.CurrencyDecimals(ccy)
		out.decs = append(out.decs, decs)

		if swiftBlocks {
			lines = append(lines, fmt.Sprintf("{1:F01TESTBANKXXXX000000%04d}{2:I940TESTBANKXXXXN}{4:", s+1))
		}
		lines = append(lines, fmt.Sprintf(":20:STMTREF%04d", s+1))
		iban := fmt.Sprintf("IBAN9900%010d", rng.IntN(999999999))
		if inOpenChain {
			iban = sharedIBAN
		}
		lines = append(lines, fmt.Sprintf(":25:%s", iban))

		var openAmt int64
		openTag := "60F"
		if inOpenChain {
			openTag = "60M"
			openAmt = runningAcrossPages
			lines = append(lines, fmt.Sprintf(":28C:00001/%03d", s+1))
		} else {
			sharedIBAN = iban
			sharedCcy = ccy
			openAmt = rng.Int64N(2_000_000) - 500_000
			if swiftBlocks && numStmts > 1 {
				lines = append(lines, fmt.Sprintf(":28C:%05d/001", s+1))
			}
		}
		openPol := "C"
		openMag := openAmt
		if openAmt < 0 {
			openPol = "D"
			openMag = -openAmt
		}
		out.idxOpen = append(out.idxOpen, len(lines))
		openDate := "261207"
		if inOpenChain {
			openDate = "261208"
		}
		lines = append(lines, fmt.Sprintf(":%s:%s%s%s%s", openTag, openPol, openDate, ccy, formatMT940Signed(openMag, decs)))

		running := openAmt
		nTx := rng.IntN(maxTx + 1)
		out.txs += nTx
		for tIdx := 0; tIdx < nTx; tIdx++ {
			pol := pols[rng.IntN(len(pols))]
			mag := 1 + rng.Int64N(500_000)
			if pol == "D" || pol == "RC" {
				running -= mag
			} else {
				running += mag
			}
			entry := ""
			if rng.IntN(2) == 0 {
				entry = "1208"
			}
			fc := fundsCodes[rng.IntN(len(fundsCodes))]
			tt := txTypes[rng.IntN(len(txTypes))]
			out.idx61 = append(out.idx61, len(lines))
			lines = append(lines, fmt.Sprintf(":61:261208%s%s%s%s%sREF%04d",
				entry, pol, fc, formatMT940Signed(mag, decs), tt, tIdx+1))
			if rng.IntN(2) == 0 {
				lines = append(lines, fmt.Sprintf(":86:SEPA LINE1 %d", tIdx+1))
				if rng.IntN(2) == 0 {
					lines = append(lines, fmt.Sprintf("?20DETAIL %d", tIdx+1))
				}
			}
		}

		closePol := "C"
		closeMag := running
		if running < 0 {
			closePol = "D"
			closeMag = -running
		}
		closeTag := "62F"
		if swiftBlocks && s < numStmts-1 && (inOpenChain || (s == 0 && rng.IntN(2) == 0)) {
			closeTag = "62M"
			inOpenChain = true
			runningAcrossPages = running
		} else {
			inOpenChain = false
		}
		out.idxClose = append(out.idxClose, len(lines))
		lines = append(lines, fmt.Sprintf(":%s:%s261208%s%s", closeTag, closePol, ccy, formatMT940Signed(closeMag, decs)))
		if swiftBlocks {
			lines = append(lines, "-}")
		}
	}

	out.lines = lines
	joined := strings.Join(lines, le) + le
	if bom {
		joined = "\xEF\xBB\xBF" + joined
	}
	out.raw = joined
	return out
}

func mutateBAI2FieldByDelta(line string, fieldIdx int, delta int64) string {
	trimmed := strings.TrimSuffix(line, "/")
	parts := strings.Split(trimmed, ",")
	v, err := baicodes.ParseImpliedMinorUnits(parts[fieldIdx])
	if err != nil {
		panic(fmt.Sprintf("mutateBAI2FieldByDelta parse %q: %v", parts[fieldIdx], err))
	}
	parts[fieldIdx] = strconv.FormatInt(v+delta, 10)
	return strings.Join(parts, ",") + "/"
}

// TestPropertyBAI2ValidAndOneCentFaultSensitivity verifies 300 randomized BAI2 files
// reconcile cleanly, and that every +/-1 minor unit or +/-1 count mutation fails closed.
func TestPropertyBAI2ValidAndOneCentFaultSensitivity(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 88))
	for i := 0; i < 300; i++ {
		cfg := bai2GenConfig{
			groups:      1 + rng.IntN(3),
			maxAccts:    3,
			maxTxs:      4,
			allowWrap88: true,
			crlf:        rng.IntN(2) == 0,
			bom:         rng.IntN(4) == 0,
		}
		g := genValidBAI2(rng, cfg)
		rep, err := audit.AuditBAI2(strings.NewReader(g.raw))
		if err != nil {
			t.Fatalf("case %d AuditBAI2 error: %v", i, err)
		}
		if !rep.Valid || !rep.Reconciled {
			t.Fatalf("case %d valid BAI2 failed: errs=%+v checks=%+v\n%s", i, rep.Errors, rep.Checks, g.raw)
		}
		if rep.GroupCount != g.groups || rep.AccountCount != g.accts || rep.TransactionCount != g.txs {
			t.Fatalf("case %d count mismatch got=(%d,%d,%d) want=(%d,%d,%d)",
				i, rep.GroupCount, rep.AccountCount, rep.TransactionCount, g.groups, g.accts, g.txs)
		}

		cloneWith := func(idx int, newLine string) string {
			cp := append([]string(nil), g.lines...)
			cp[idx] = newLine
			return strings.Join(cp, g.lineEnding) + g.lineEnding
		}

		// 1. Mutate first 03 summary amount by +/-1 cent -> must fail reconciliation.
		delta := int64(1)
		if rng.IntN(2) == 0 {
			delta = -1
		}
		mut03 := mutateBAI2FieldByDelta(g.lines[g.idx03Amt[0]], 4, delta)
		if r03, _ := audit.AuditBAI2(strings.NewReader(cloneWith(g.idx03Amt[0], mut03))); r03.Valid || r03.Reconciled {
			t.Fatalf("case %d missed +/-1 mutation on 03 summary", i)
		}

		// 2. Mutate 49 trailer total by +1 and count by +1 -> must fail reconciliation.
		mut49Amt := mutateBAI2FieldByDelta(g.lines[g.idx49[0]], 1, 1)
		if r49, _ := audit.AuditBAI2(strings.NewReader(cloneWith(g.idx49[0], mut49Amt))); r49.Valid || r49.Reconciled {
			t.Fatalf("case %d missed +1 total mutation on 49", i)
		}
		mut49Cnt := mutateBAI2FieldByDelta(g.lines[g.idx49[0]], 2, 1)
		if r49c, _ := audit.AuditBAI2(strings.NewReader(cloneWith(g.idx49[0], mut49Cnt))); r49c.Valid || r49c.Reconciled {
			t.Fatalf("case %d missed +1 count mutation on 49", i)
		}

		// 3. Mutate 98 account count by +1 and 99 total by -1 -> must fail reconciliation.
		mut98Acct := mutateBAI2FieldByDelta(g.lines[g.idx98[0]], 2, 1)
		if r98, _ := audit.AuditBAI2(strings.NewReader(cloneWith(g.idx98[0], mut98Acct))); r98.Valid || r98.Reconciled {
			t.Fatalf("case %d missed +1 account count mutation on 98", i)
		}
		mut99Amt := mutateBAI2FieldByDelta(g.lines[g.idx99], 1, -1)
		if r99, _ := audit.AuditBAI2(strings.NewReader(cloneWith(g.idx99, mut99Amt))); r99.Valid || r99.Reconciled {
			t.Fatalf("case %d missed -1 total mutation on 99", i)
		}

		// 4. If present, mutate first 16 detail amount by +/-1 cent -> must fail reconciliation.
		if len(g.idx16Amt) > 0 {
			mut16 := mutateBAI2FieldByDelta(g.lines[g.idx16Amt[0]], 2, delta)
			if r16, _ := audit.AuditBAI2(strings.NewReader(cloneWith(g.idx16Amt[0], mut16))); r16.Valid || r16.Reconciled {
				t.Fatalf("case %d missed +/-1 mutation on 16", i)
			}
		}
	}
}

// TestPropertyMT940ValidAndOneCentFaultSensitivity verifies 300 randomized MT940 batches
// reconcile cleanly, and +/-1 minor-unit or polarity mutations always fail closed.
func TestPropertyMT940ValidAndOneCentFaultSensitivity(t *testing.T) {
	rng := rand.New(rand.NewPCG(2026, 940))
	for i := 0; i < 300; i++ {
		g := genValidMT940(rng, 1+rng.IntN(3), 5, rng.IntN(2) == 0, rng.IntN(2) == 0, rng.IntN(4) == 0)
		rep, err := audit.AuditMT940(strings.NewReader(g.raw))
		if err != nil {
			t.Fatalf("case %d AuditMT940 error: %v", i, err)
		}
		if !rep.Valid || !rep.Reconciled {
			t.Fatalf("case %d valid MT940 failed: errs=%+v checks=%+v\n%s", i, rep.Errors, rep.Checks, g.raw)
		}
		if rep.AccountCount != g.stmts || rep.TransactionCount != g.txs {
			t.Fatalf("case %d count mismatch got=(%d,%d) want=(%d,%d)",
				i, rep.AccountCount, rep.TransactionCount, g.stmts, g.txs)
		}

		cloneWith := func(idx int, newLine string) string {
			cp := append([]string(nil), g.lines...)
			cp[idx] = newLine
			return strings.Join(cp, g.lineEnding) + g.lineEnding
		}

		// 1. Mutate closing balance of statement 0 by 1 minor unit.
		closeLine := g.lines[g.idxClose[0]]
		bal, bErr := audit.ParseMT940Balance("62F", closeLine[5:])
		if bErr != nil {
			t.Fatalf("case %d ParseMT940Balance: %v", i, bErr)
		}
		newCloseAmt := bal.AmountMinor + 1
		if newCloseAmt == 0 {
			newCloseAmt = 1
		}
		pol := "C"
		mag := newCloseAmt
		if newCloseAmt < 0 {
			pol = "D"
			mag = -newCloseAmt
		}
		mutClose := fmt.Sprintf(":%s:%s%s%s%s", closeLine[1:4], pol, bal.Date, bal.Currency, formatMT940Signed(mag, g.decs[0]))
		rClose, _ := audit.AuditMT940(strings.NewReader(cloneWith(g.idxClose[0], mutClose)))
		if rClose.Valid || rClose.Reconciled || !hasErrCode(rClose, "MT940_BALANCE_MISMATCH") {
			t.Fatalf("case %d missed closing +/-1 mutation: %+v", i, rClose.Errors)
		}

		// 2. If statement has a :61:, flip polarity (C<->D or RC<->RD) at exact polarity index -> must fail closed.
		if len(g.idx61) > 0 {
			l61 := g.lines[g.idx61[0]]
			polPos := 10
			if len(l61) >= 14 && l61[10] >= '0' && l61[10] <= '9' && l61[11] >= '0' && l61[11] <= '9' && l61[12] >= '0' && l61[12] <= '9' && l61[13] >= '0' && l61[13] <= '9' {
				polPos = 14
			}
			flipped := l61
			switch {
			case strings.HasPrefix(l61[polPos:], "RC"):
				flipped = l61[:polPos] + "RD" + l61[polPos+2:]
			case strings.HasPrefix(l61[polPos:], "RD"):
				flipped = l61[:polPos] + "RC" + l61[polPos+2:]
			case l61[polPos] == 'C':
				flipped = l61[:polPos] + "D" + l61[polPos+1:]
			case l61[polPos] == 'D':
				flipped = l61[:polPos] + "C" + l61[polPos+1:]
			}
			rFlip, _ := audit.AuditMT940(strings.NewReader(cloneWith(g.idx61[0], flipped)))
			if rFlip.Valid || rFlip.Reconciled {
				t.Fatalf("case %d missed :61: polarity flip %q -> %q", i, l61, flipped)
			}
		}
	}
}

// TestScaleLargeStatements validates exact reconciliation on 10,000 BAI2 and 5,000 MT940 entries.
func TestScaleLargeStatements(t *testing.T) {
	// 10,000 BAI2 detail records
	var sb strings.Builder
	sb.WriteString("01,SCALE88,CORP88,261208,0800,001,,,2/\n")
	sb.WriteString("02,CORP88,SCALE88,1,261207,2359,USD,2/\n")
	sb.WriteString("03,9988776655,USD,010,100000,,Z/\n")
	var acctSum int64 = 100000
	acctLines := 1
	for i := 1; i <= 10000; i++ {
		amt := int64((i % 97) * 100)
		acctSum += amt
		fmt.Fprintf(&sb, "16,165,%d,Z,BR%06d,CR%06d,TX %d/\n", amt, i, i, i)
		acctLines++
	}
	acctLines++
	fmt.Fprintf(&sb, "49,%d,%d/\n", acctSum, acctLines)
	fmt.Fprintf(&sb, "98,%d,1,%d/\n", acctSum, acctLines+2)
	fmt.Fprintf(&sb, "99,%d,1,%d/\n", acctSum, acctLines+4)

	repBAI, err := audit.AuditBAI2(strings.NewReader(sb.String()))
	if err != nil || !repBAI.Valid || !repBAI.Reconciled || repBAI.TransactionCount != 10000 {
		t.Fatalf("10k BAI2 scale test failed: err=%v valid=%v recon=%v tx=%d errs=%+v",
			err, repBAI.Valid, repBAI.Reconciled, repBAI.TransactionCount, repBAI.Errors)
	}

	// 5,000 MT940 entries
	var mt strings.Builder
	mt.WriteString(":20:SCALEMT940\n:25:DE89370400440532013000\n:60F:C261207EUR0,00\n")
	var net int64
	for i := 1; i <= 5000; i++ {
		amt := int64(i) * 100
		if i%2 == 0 {
			net -= amt
			fmt.Fprintf(&mt, ":61:2612081208D%sNTRFREF%d\n", formatMT940Signed(amt, 2), i)
		} else {
			net += amt
			fmt.Fprintf(&mt, ":61:2612081208C%sNTRFREF%d\n", formatMT940Signed(amt, 2), i)
		}
	}
	closePol := "C"
	closeMag := net
	if net < 0 {
		closePol = "D"
		closeMag = -net
	}
	fmt.Fprintf(&mt, ":62F:%s261208EUR%s\n", closePol, formatMT940Signed(closeMag, 2))
	repMT, err := audit.AuditMT940(strings.NewReader(mt.String()))
	if err != nil || !repMT.Valid || !repMT.Reconciled || repMT.TransactionCount != 5000 {
		t.Fatalf("5k MT940 scale test failed: err=%v valid=%v recon=%v tx=%d errs=%+v",
			err, repMT.Valid, repMT.Reconciled, repMT.TransactionCount, repMT.Errors)
	}
}
