package audit_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
)

func buildBenchBAI2(nTx int) []byte {
	var buf bytes.Buffer
	buf.WriteString("01,BENCH88,CORP88,261208,0800,001,,,2/\n")
	buf.WriteString("02,CORP88,BENCH88,1,261207,2359,USD,2/\n")
	buf.WriteString("03,1122334455,USD,010,100000,,Z/\n")
	var sum int64 = 100000
	lines := 1
	for i := 0; i < nTx; i++ {
		amt := int64((i%50 + 1) * 100)
		sum += amt
		fmt.Fprintf(&buf, "16,165,%d,Z,BR%06d,CR%06d,BENCH TX %d/\n", amt, i, i, i)
		lines++
	}
	lines++
	fmt.Fprintf(&buf, "49,%d,%d/\n", sum, lines)
	fmt.Fprintf(&buf, "98,%d,1,%d/\n", sum, lines+2)
	fmt.Fprintf(&buf, "99,%d,1,%d/\n", sum, lines+4)
	return buf.Bytes()
}

func buildBenchMT940(nTx int) []byte {
	var buf bytes.Buffer
	buf.WriteString("{1:F01BENCHXXXX0000000001}{4:\n:20:BENCHMT940\n:25:DE89370400440532013000\n:60F:C261207EUR0,00\n")
	var sum int64
	for i := 0; i < nTx; i++ {
		sum += 1000
		fmt.Fprintf(&buf, ":61:2612081208C10,00NTRFREF%06d\n:86:BENCHMARK NARRATIVE %d\n", i, i)
	}
	fmt.Fprintf(&buf, ":62F:C261208EUR%s\n-}\n", formatMT940Signed(sum, 2))
	return buf.Bytes()
}

func BenchmarkAuditBAI2_1000Tx(b *testing.B) {
	payload := buildBenchBAI2(1000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := audit.AuditBAI2(bytes.NewReader(payload))
		if err != nil || !rep.Valid || !rep.Reconciled {
			b.Fatalf("unexpected audit failure: %v %+v", err, rep)
		}
	}
}

func BenchmarkAuditMT940_1000Tx(b *testing.B) {
	payload := buildBenchMT940(1000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := audit.AuditMT940(bytes.NewReader(payload))
		if err != nil || !rep.Valid || !rep.Reconciled {
			b.Fatalf("unexpected audit failure: %v %+v", err, rep)
		}
	}
}

func BenchmarkAuditBAI2_10MiB_Reader(b *testing.B) {
	payload := buildBenchBAI2(230000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := audit.AuditBAI2(bytes.NewReader(payload))
		if err != nil || !rep.Valid || !rep.Reconciled {
			b.Fatalf("unexpected audit failure: %v %+v", err, rep)
		}
	}
}

func BenchmarkAuditBAI2_10MiB_Bytes(b *testing.B) {
	payload := buildBenchBAI2(230000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := audit.AuditBAI2Bytes(payload)
		if err != nil || !rep.Valid || !rep.Reconciled {
			b.Fatalf("unexpected audit failure: %v %+v", err, rep)
		}
	}
}

func BenchmarkAuditMT940_10MiB_Reader(b *testing.B) {
	payload := buildBenchMT940(170000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := audit.AuditMT940(bytes.NewReader(payload))
		if err != nil || !rep.Valid || !rep.Reconciled {
			b.Fatalf("unexpected audit failure: %v %+v", err, rep)
		}
	}
}

func BenchmarkAuditMT940_10MiB_Bytes(b *testing.B) {
	payload := buildBenchMT940(170000)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep, err := audit.AuditMT940Bytes(payload)
		if err != nil || !rep.Valid || !rep.Reconciled {
			b.Fatalf("unexpected audit failure: %v %+v", err, rep)
		}
	}
}
