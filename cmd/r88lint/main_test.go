package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/redact"
)

func TestCLISubcommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	jpm := filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai")
	corrupt := filepath.Join("..", "..", "testdata", "04_bai2_corrupt_49_total.bai")
	mt := filepath.Join("..", "..", "testdata", "09_mt940_sepa_valid.sta")

	// Help, version, no args, unknown subcommand.
	if code := run(nil, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("empty args exit=%d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"help"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("help failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "r88lint 0.1.2") {
		t.Fatalf("version failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"bogus"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("bogus subcommand exit=%d, want 2", code)
	}

	// check --json valid
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--json", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("check valid failed (%d): %s", code, errBuf.String())
	}
	var chk map[string]any
	if err := json.Unmarshal(out.Bytes(), &chk); err != nil {
		t.Fatalf("invalid check json: %v", err)
	}
	if chk["reconciled"] != true {
		t.Fatalf("expected reconciled=true, got %v", chk["reconciled"])
	}

	// check human valid + MT940 --format + corrupt exit 1 + missing/bad flags
	out.Reset()
	if code := run([]string{"check", "--format", "mt940", mt}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "[PASS]") {
		t.Fatalf("check mt940 failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", corrupt}, strings.NewReader(""), &out, &errBuf); code != 1 || !strings.Contains(out.String(), "[FAIL]") {
		t.Fatalf("expected exit 1 on corrupt file, got %d", code)
	}
	if code := run([]string{"check", "--format", "xml", jpm}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on bad format, got %d", code)
	}
	if code := run([]string{"check", "/nonexistent/file.bai"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing file, got %d", code)
	}
	if code := run([]string{"check", "--badflag"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on bad flag, got %d", code)
	}

	// explain: single text, single --json, custom 900, --list, --list --json, unknown, missing arg, bad flag
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "165"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Preauthorized ACH Credit") {
		t.Fatalf("explain 165 failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"explain", "--json", "165"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"code": "165"`) {
		t.Fatalf("explain --json 165 failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"explain", "925"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Bank-defined custom") {
		t.Fatalf("explain 925 failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"explain", "--list"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "010") {
		t.Fatalf("explain --list failed (%d)", code)
	}
	out.Reset()
	if code := run([]string{"explain", "--list", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"010"`) {
		t.Fatalf("explain --list --json failed (%d)", code)
	}
	if code := run([]string{"explain", "99X"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("explain unknown exit=%d, want 1", code)
	}
	if code := run([]string{"explain"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("explain missing arg exit=%d, want 2", code)
	}
	if code := run([]string{"explain", "--badflag"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("explain bad flag exit=%d, want 2", code)
	}

	// redact -> pipe back into check + -o file + errors
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", "--seed", "myseed", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("redact failed (%d): %s", code, errBuf.String())
	}
	redacted := out.String()
	out.Reset()
	if code := run([]string{"check", "-"}, strings.NewReader(redacted), &out, &errBuf); code != 0 {
		t.Fatalf("check redacted stdin failed (%d): %s", code, errBuf.String())
	}
	tmpOut := filepath.Join(t.TempDir(), "out.bai")
	if code := run([]string{"redact", "-o", tmpOut, jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("redact -o failed (%d): %s", code, errBuf.String())
	}
	if b, err := os.ReadFile(tmpOut); err != nil || len(b) == 0 {
		t.Fatalf("expected redacted file written: %v", err)
	}
	if code := run([]string{"redact", "-o", "/nonexistent_dir_xyz/out.bai", jpm}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on unwritable -o, got %d", code)
	}
	if code := run([]string{"redact", "/nonexistent.bai"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on missing input, got %d", code)
	}
	if code := run([]string{"redact", "--badflag"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on bad flag, got %d", code)
	}

	// preview must NOT emit normalized transactions; test both text and --json
	out.Reset()
	if code := run([]string{"preview", "--json", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("preview json failed (%d)", code)
	}
	if strings.Contains(out.String(), "\"transactions\"") || strings.Contains(out.String(), "ACME") {
		t.Fatalf("preview leaked transaction or PII details: %s", out.String())
	}
	out.Reset()
	if code := run([]string{"preview", mt}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Checksums:") {
		t.Fatalf("preview text failed (%d): %s", code, out.String())
	}
	if code := run([]string{"preview", "/nonexistent.bai"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("preview missing file exit=%d, want 2", code)
	}
	if code := run([]string{"preview", "--badflag"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("preview bad flag exit=%d, want 2", code)
	}

	// check text with warnings
	missingSlash := filepath.Join("..", "..", "testdata", "03_bai2_missing_slash_crlf.bai")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", missingSlash}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "WARN") {
		t.Fatalf("expected PASS with WARN line, got code=%d out=%s", code, out.String())
	}

	// redact --format bai2/mt940/invalid and scanner error (>1MiB single line)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", "--format", "bai2", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "SND_") || strings.Contains(out.String(), "1234567890") {
		t.Fatalf("redact --format bai2 failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"redact", "--format", "mt940", mt}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), ":25:IBAN_") {
		t.Fatalf("redact --format mt940 failed (%d): %s", code, out.String())
	}
	if code := run([]string{"redact", "--format", "bogus", jpm}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("redact bad format exit=%d, want 2", code)
	}
	if code := run([]string{"redact", "--unknown-tags", "bogus", jpm}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("redact bad --unknown-tags exit=%d, want 2", code)
	}
	if code := run([]string{"redact", "-"}, strings.NewReader("<Document><IBAN>SECRET_XML</IBAN></Document>"), &out, &errBuf); code != 1 {
		t.Fatalf("redact XML fail-closed exit=%d, want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", "--unknown-tags", "mask", "-"}, strings.NewReader(":20:R1\n:25:IBAN1\n:60F:C261208EUR0,00\n:90D:MASKME\n:62F:C261208EUR0,00\n"), &out, &errBuf); code != 0 || strings.Contains(out.String(), "MASKME") || !strings.Contains(out.String(), ":90D:TAG_") {
		t.Fatalf("redact --unknown-tags mask failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	huge := "16," + strings.Repeat("Z", 1024*1024+16) + "/\n"
	if code := run([]string{"redact", "-"}, strings.NewReader(huge), &out, &errBuf); code != 1 {
		t.Fatalf("redact >1MiB line exit=%d, want 1", code)
	}

	// preview --format bai2/invalid and scanner error
	out.Reset()
	if code := run([]string{"preview", "--format", "bai2", jpm}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Format:       bai2") {
		t.Fatalf("preview --format bai2 failed (%d): %s", code, out.String())
	}
	if code := run([]string{"preview", "--format", "bogus", jpm}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("preview bad format exit=%d, want 2", code)
	}
	if code := run([]string{"preview", "-"}, strings.NewReader(huge), &out, &errBuf); code != 2 {
		t.Fatalf("preview >1MiB line exit=%d, want 2", code)
	}

	// pain.001 check, redact, and preview via CLI
	painXML := `<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09"><CstmrCdtTrfInitn><GrpHdr><MsgId>M1</MsgId><CreDtTm>2026-12-09T10:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><CtrlSum>10.00</CtrlSum><InitgPty><Nm>SECRET CO</Nm></InitgPty></GrpHdr><PmtInf><PmtInfId>P1</PmtInfId><PmtMtd>TRF</PmtMtd><ReqdExctnDt><Dt>2026-12-10</Dt></ReqdExctnDt><Dbtr><Nm>SECRET CO</Nm></Dbtr><DbtrAcct><Id><IBAN>DE89370400440532013000</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>DEUTDEFFXXX</BICFI></FinInstnId></DbtrAgt><CdtTrfTxInf><PmtId><EndToEndId>E2E-1</EndToEndId></PmtId><Amt><InstdAmt Ccy="EUR">10.00</InstdAmt></Amt><Cdtr><Nm>SECRET VENDOR</Nm></Cdtr><CdtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></CdtrAcct></CdtTrfTxInf></PmtInf></CstmrCdtTrfInitn></Document>`
	out.Reset()
	if code := run([]string{"check", "-"}, strings.NewReader(painXML), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "format=pain.001") {
		t.Fatalf("check pain.001 failed (%d): %s %s", code, out.String(), errBuf.String())
	}
	out.Reset()
	if code := run([]string{"redact", "--format", "pain.001", "--redact-routing", "-"}, strings.NewReader(painXML), &out, &errBuf); code != 0 || strings.Contains(out.String(), "SECRET") {
		t.Fatalf("redact pain.001 failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// Trailing flags, extra positional args, check/preview -h pain.001 help, isocode subcommand, and auditAuto fail-closed on camt.053/pain.002/NACHA.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "-h"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(errBuf.String(), "pain.001") {
		t.Fatalf("expected check -h to mention pain.001, code=%d err=%s", code, errBuf.String())
	}
	errBuf.Reset()
	if code := run([]string{"preview", "-h"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(errBuf.String(), "pain.001") {
		t.Fatalf("expected preview -h to mention pain.001, code=%d err=%s", code, errBuf.String())
	}

	// Trailing flags after positional argument must work rather than being silently ignored.
	trailingOut := filepath.Join(t.TempDir(), "trailing.bai")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"redact", jpm, "-o", trailingOut, "--redact-routing", "--seed=trail-seed"}, strings.NewReader(""), &out, &errBuf); code != 0 || out.Len() != 0 {
		t.Fatalf("trailing flags redact failed: code=%d stdoutLen=%d err=%s", code, out.Len(), errBuf.String())
	}
	if b, err := os.ReadFile(trailingOut); err != nil || len(b) == 0 {
		t.Fatalf("expected trailing -o file written: err=%v", err)
	}
	out.Reset()
	if code := run([]string{"check", jpm, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"reconciled": true`) {
		t.Fatalf("check trailing --json failed (%d): %s", code, out.String())
	}

	// Extra positional arguments must fail closed with exit code 2 across all subcommands.
	for _, badArgs := range [][]string{
		{"check", jpm, mt},
		{"check", "--", jpm, mt},
		{"preview", jpm, mt},
		{"redact", jpm, mt},
		{"explain", "165", "175"},
		{"explain", "--list", "165"},
		{"isocode", "AC04", "RJCT"},
		{"isocode", "--list", "AC04"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(badArgs, strings.NewReader(""), &out, &errBuf); code != 2 {
			t.Fatalf("expected exit 2 for extra args %v, got %d (err=%s)", badArgs, code, errBuf.String())
		}
	}

	// isocode subcommand: --list, --category status (including all 9 status codes), lookup reason + status, unknown exit 1, zero-match JSON [].
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"isocode", "--list"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "AC04") || !strings.Contains(out.String(), "RJCT") {
		t.Fatalf("isocode --list failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"isocode", "--category", "status", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("isocode --category status --json failed (%d): %s", code, errBuf.String())
	}
	for _, stCode := range []string{"ACCP", "ACSC", "ACSP", "ACTC", "ACWC", "PART", "PDNG", "RCVD", "RJCT"} {
		if !strings.Contains(out.String(), `"`+stCode+`"`) {
			t.Fatalf("missing status code %s in isocode --category status output: %s", stCode, out.String())
		}
	}
	out.Reset()
	if code := run([]string{"isocode", "--category", "no-such-category", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected [] for zero-match isocode --json, got code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"isocode", "AC04"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "ClosedAccountNumber") {
		t.Fatalf("isocode AC04 failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"isocode", "AC04", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"ClosedAccountNumber"`) {
		t.Fatalf("isocode AC04 --json failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"isocode", "RJCT"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Rejected") {
		t.Fatalf("isocode RJCT failed (%d): %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"isocode", "RJCT", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 || !strings.Contains(out.String(), `"Rejected"`) {
		t.Fatalf("isocode RJCT --json failed (%d): %s", code, out.String())
	}
	if code := run([]string{"isocode", "ZZZZ"}, strings.NewReader(""), &out, &errBuf); code != 1 {
		t.Fatalf("isocode unknown exit=%d, want 1", code)
	}
	if code := run([]string{"isocode", "--badflag"}, strings.NewReader(""), &out, &errBuf); code != 2 {
		t.Fatalf("isocode --badflag exit=%d, want 2", code)
	}

	// check & preview --format auto must fail closed with exit 2 on unsupported XML (camt.053, pain.002) and NACHA ACH,
	// while still auditing bare MT940/BAI2 fragments without 01,/:20: headers as exit 1.
	unsupportedPayloads := []string{
		`<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"><BkToCstmrStmt/></Document>`,
		`<?xml version="1.0"?><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.002.001.10"><CstmrPmtStsRpt/></Document>`,
		"101 021000021 1234567892612080900A094101BANK                   COMPANY                        \n",
	}
	for _, sample := range unsupportedPayloads {
		for _, sub := range []string{"check", "preview"} {
			out.Reset()
			errBuf.Reset()
			if code := run([]string{sub, "-"}, strings.NewReader(sample), &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "unsupported") {
				t.Fatalf("expected %s exit 2 on unsupported input %q, got code=%d out=%q err=%q", sub, sample[:20], code, out.String(), errBuf.String())
			}
		}
	}
	out.Reset()
	if code := run([]string{"check", "-"}, strings.NewReader(":25:DE89370400440532013000\n:62F:C261208EUR0,00\n"), &out, &errBuf); code != 1 {
		t.Fatalf("expected bare MT940 fragment missing :20:/:60F: to return exit 1, got %d", code)
	}

	// Max input size check (temporary low limit)
	origMax := maxInputBytes
	maxInputBytes = 32
	t.Cleanup(func() { maxInputBytes = origMax })
	if code := run([]string{"check", "-"}, strings.NewReader(strings.Repeat("A", 64)), &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "exceeds maximum size") {
		t.Fatalf("expected max size error exit=2, got code=%d err=%s", code, errBuf.String())
	}
}

func TestCLIHelpJSONErrorsVersionAndMaxStreamBytes(t *testing.T) {
	// Subcommand --help exits 0 across all subcommands.
	for _, sub := range []string{"check", "explain", "isocode", "redact", "preview"} {
		var out, errBuf bytes.Buffer
		if code := run([]string{sub, "--help"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("%s --help returned %d, want 0 (stderr=%s)", sub, code, errBuf.String())
		}
	}

	// check --json and preview --json emit structured JSON error reports on readInput / auditAuto / extra-arg failures.
	for _, sub := range []string{"check", "preview"} {
		for _, tc := range []struct {
			args []string
			in   string
		}{
			{[]string{sub, "--json", "/nonexistent-r88-file.bai"}, ""},
			{[]string{sub, "--json", "-"}, "not a valid statement"},
			{[]string{sub, "--json", "a.bai", "b.bai"}, ""},
		} {
			var out, errBuf bytes.Buffer
			code := run(tc.args, strings.NewReader(tc.in), &out, &errBuf)
			if code != 2 {
				t.Fatalf("%v returned %d, want 2", tc.args, code)
			}
			var rep map[string]any
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("%v did not emit valid JSON error on stdout: err=%v out=%q", tc.args, err, out.String())
			}
			if rep["valid"] != false {
				t.Fatalf("%v JSON valid=%v, want false", tc.args, rep["valid"])
			}
		}
	}

	// version strips leading 'v' when injected via -ldflags.
	origVer := version
	version = "v9.8.7"
	t.Cleanup(func() { version = origVer })
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != "r88lint 9.8.7" {
		t.Fatalf("version normalization failed: code=%d out=%q", code, out.String())
	}

	// audit.MaxStreamBytes dynamically bounds AuditBAI2, AuditMT940, AuditPAIN001, RedactBAI2, RedactMT940.
	origAuditMax := audit.MaxStreamBytes
	audit.MaxStreamBytes = 16
	t.Cleanup(func() { audit.MaxStreamBytes = origAuditMax })
	big := strings.Repeat("01,SND,RCV,261208,0800,1,,,2/\n", 4)
	if _, err := audit.AuditBAI2(strings.NewReader(big)); err == nil {
		t.Fatalf("expected audit.MaxStreamBytes error on AuditBAI2")
	}
	if _, err := audit.AuditMT940(strings.NewReader(big)); err == nil {
		t.Fatalf("expected audit.MaxStreamBytes error on AuditMT940")
	}
	if _, err := audit.AuditPAIN001(strings.NewReader(big)); err == nil {
		t.Fatalf("expected audit.MaxStreamBytes error on AuditPAIN001")
	}
	if err := redact.RedactBAI2(strings.NewReader(big), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected audit.MaxStreamBytes error on RedactBAI2")
	}
	if err := redact.RedactMT940(strings.NewReader(big), &bytes.Buffer{}, redact.Options{}); err == nil {
		t.Fatalf("expected audit.MaxStreamBytes error on RedactMT940")
	}
	audit.MaxStreamBytes = origAuditMax

	// RedactAuto recognizes :60F: at byte 0.
	var redOut bytes.Buffer
	fmtType, err := redact.RedactAuto(strings.NewReader(":60F:C261208EUR10,00\n:62F:C261208EUR10,00\n"), &redOut, redact.Options{Seed: "s"})
	if err != nil || fmtType != redact.FormatMT940 {
		t.Fatalf("RedactAuto :60F: at byte 0 failed: fmt=%q err=%v", fmtType, err)
	}
}
