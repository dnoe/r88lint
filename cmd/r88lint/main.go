package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/isocodes"
	"github.com/dnoe/r88lint/pkg/redact"
)

var version = "0.1.0"

var maxInputBytes int64 = 64 * 1024 * 1024

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "r88lint %s\n", version)
		return 0
	case "check":
		return runCheck(args[1:], stdin, stdout, stderr)
	case "explain":
		return runExplain(args[1:], stdout, stderr)
	case "isocode":
		return runISOCode(args[1:], stdout, stderr)
	case "redact":
		return runRedact(args[1:], stdin, stdout, stderr)
	case "preview":
		return runPreview(args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `r88lint - Deterministic BAI2, MT940 & pain.001 structural linter, checksum auditor & PII redactor

Usage:
  r88lint check [--json] [--format auto|bai2|mt940|pain.001] <file|->
  r88lint explain [--json] [--list] [<code>]
  r88lint isocode [--json] [--list] [--category <cat>] [<code>]
  r88lint redact [--seed <salt>] [--format auto|bai2|mt940|pain.001] [--redact-routing] [--unknown-tags fail|mask] [-o <out>] <file|->
  r88lint preview [--json] [--format auto|bai2|mt940|pain.001] <file|->
  r88lint version`)
}

func readInput(path string, stdin io.Reader) ([]byte, error) {
	var src io.Reader
	if path == "" || path == "-" {
		src = stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		src = f
	}
	raw, err := io.ReadAll(io.LimitReader(src, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxInputBytes {
		return nil, fmt.Errorf("input exceeds maximum size of %d bytes", maxInputBytes)
	}
	return raw, nil
}

func auditAuto(raw []byte, format string) (*audit.Report, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" || f == "auto" {
		switch redact.SniffFormat(raw) {
		case redact.FormatMT940:
			f = "mt940"
		case redact.FormatPAIN001:
			f = "pain.001"
		default:
			f = "bai2"
		}
	}
	switch f {
	case "bai2":
		return audit.AuditBAI2(bytes.NewReader(raw))
	case "mt940":
		return audit.AuditMT940(bytes.NewReader(raw))
	case "pain.001", "pain001":
		return audit.AuditPAIN001(bytes.NewReader(raw))
	default:
		return nil, fmt.Errorf("unsupported format %q (expected auto, bai2, mt940, or pain.001)", format)
	}
}

func runCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON report")
	format := fs.String("format", "auto", "statement format: auto, bai2, mt940")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := "-"
	if fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	raw, err := readInput(path, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading input: %v\n", err)
		return 2
	}
	rep, err := auditAuto(raw, *format)
	if err != nil {
		fmt.Fprintf(stderr, "audit error: %v\n", err)
		return 2
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		status := "FAIL"
		if rep.Valid && rep.Reconciled {
			status = "PASS"
		}
		fmt.Fprintf(stdout, "[%s] format=%s valid=%t reconciled=%t groups=%d accounts=%d txs=%d records=%d\n",
			status, rep.Format, rep.Valid, rep.Reconciled, rep.GroupCount, rep.AccountCount, rep.TransactionCount, rep.RecordCount)
		for _, c := range rep.Checks {
			mark := "OK"
			if !c.Matched {
				mark = "MISMATCH"
			}
			fmt.Fprintf(stdout, "  check[%s#%d line=%d]: %s expected=%s actual=%s diff=%s (count %d/%d)\n",
				c.Scope, c.Index, c.Line, mark, c.Expected, c.Actual, c.Diff, c.ExpectedCount, c.ActualCount)
		}
		for _, w := range rep.Warnings {
			fmt.Fprintf(stdout, "  WARN line %d [%s]: %s\n", w.Line, w.Code, w.Message)
		}
		for _, e := range rep.Errors {
			fmt.Fprintf(stdout, "  ERR  line %d [%s]: %s\n", e.Line, e.Code, e.Message)
		}
	}
	if !rep.Valid || !rep.Reconciled {
		return 1
	}
	return 0
}

func runExplain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON")
	listAll := fs.Bool("list", false, "list all standard BAI2 codes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *listAll {
		all := baicodes.All()
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(all)
			return 0
		}
		for _, info := range all {
			fmt.Fprintf(stdout, "%s  %-7s  %-6s  %-14s  %s\n", info.Code, info.Level, info.Polarity, info.Category, info.Description)
		}
		return 0
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "usage: r88lint explain [--json] [--list] <code>")
		return 2
	}
	code := strings.TrimSpace(fs.Arg(0))
	info, ok := baicodes.Lookup(code)
	if !ok {
		fmt.Fprintf(stderr, "unknown BAI2 code %q\n", code)
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(info)
		return 0
	}
	fmt.Fprintf(stdout, "%s: %s\n  Level:    %s\n  Polarity: %s\n  Category: %s\n", info.Code, info.Description, info.Level, info.Polarity, info.Category)
	if info.Custom {
		fmt.Fprintln(stdout, "  Note:     Bank-defined custom 900-series code")
	}
	return 0
}

func runRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seed := fs.String("seed", "", "optional deterministic HMAC/SHA-256 redaction seed")
	format := fs.String("format", "auto", "statement format: auto, bai2, mt940, pain.001")
	redactRouting := fs.Bool("redact-routing", false, "also mask public BIC/ABA routing codes on XML formats")
	unknownTags := fs.String("unknown-tags", "fail", "handling for unrecognized records/tags: fail, mask")
	outPath := fs.String("o", "", "output file path (defaults to stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	mode := strings.ToLower(strings.TrimSpace(*unknownTags))
	if mode != "" && mode != "fail" && mode != "mask" {
		fmt.Fprintf(stderr, "unsupported --unknown-tags value %q (expected fail or mask)\n", *unknownTags)
		return 2
	}
	path := "-"
	if fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	raw, err := readInput(path, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading input: %v\n", err)
		return 2
	}
	var outBuf bytes.Buffer
	opts := redact.Options{Seed: *seed, RedactRouting: *redactRouting, UnknownMode: mode}
	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "", "auto":
		_, err = redact.RedactAuto(bytes.NewReader(raw), &outBuf, opts)
	case "bai2":
		err = redact.RedactBAI2(bytes.NewReader(raw), &outBuf, opts)
	case "mt940":
		err = redact.RedactMT940(bytes.NewReader(raw), &outBuf, opts)
	case "pain.001", "pain001":
		err = redact.RedactPAIN001(bytes.NewReader(raw), &outBuf, opts)
	default:
		fmt.Fprintf(stderr, "unsupported format %q (expected auto, bai2, mt940, or pain.001)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "redaction error: %v\n", err)
		return 1
	}
	if *outPath != "" && *outPath != "-" {
		if err := os.WriteFile(*outPath, outBuf.Bytes(), 0o600); err != nil {
			fmt.Fprintf(stderr, "write output error: %v\n", err)
			return 2
		}
		return 0
	}
	_, _ = stdout.Write(outBuf.Bytes())
	return 0
}

type previewSummary struct {
	Format           string               `json:"format"`
	Valid            bool                 `json:"valid"`
	Reconciled       bool                 `json:"reconciled"`
	Bytes            int                  `json:"bytes"`
	GroupCount       int                  `json:"group_count"`
	AccountCount     int                  `json:"account_count"`
	TransactionCount int                  `json:"transaction_count"`
	RecordCount      int                  `json:"record_count"`
	ErrorCount       int                  `json:"error_count"`
	WarningCount     int                  `json:"warning_count"`
	Checks           []audit.ControlCheck `json:"checks,omitempty"`
	Notice           string               `json:"notice"`
}

func runPreview(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("preview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON structural preview")
	format := fs.String("format", "auto", "statement format: auto, bai2, mt940")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	path := "-"
	if fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	raw, err := readInput(path, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading input: %v\n", err)
		return 2
	}
	rep, err := auditAuto(raw, *format)
	if err != nil {
		fmt.Fprintf(stderr, "preview error: %v\n", err)
		return 2
	}

	prev := previewSummary{
		Format:           rep.Format,
		Valid:            rep.Valid,
		Reconciled:       rep.Reconciled,
		Bytes:            len(raw),
		GroupCount:       rep.GroupCount,
		AccountCount:     rep.AccountCount,
		TransactionCount: rep.TransactionCount,
		RecordCount:      rep.RecordCount,
		ErrorCount:       len(rep.Errors),
		WarningCount:     len(rep.Warnings),
		Checks:           rep.Checks,
		Notice:           "r88lint provides structural auditing only; normalized JSON and Record 88/:86: extraction are available via record88.dev",
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(prev)
		return 0
	}

	fmt.Fprintf(stdout, "Format:       %s\nBytes:        %d\nValid:        %t\nReconciled:   %t\nGroups:       %d\nAccounts:     %d\nTransactions: %d\nRecords:      %d\nErrors:       %d\nWarnings:     %d\n",
		prev.Format, prev.Bytes, prev.Valid, prev.Reconciled, prev.GroupCount, prev.AccountCount, prev.TransactionCount, prev.RecordCount, prev.ErrorCount, prev.WarningCount)
	var scopes []string
	for _, c := range prev.Checks {
		scopes = append(scopes, fmt.Sprintf("%s#%d=%t", c.Scope, c.Index, c.Matched))
	}
	sort.Strings(scopes)
	if len(scopes) > 0 {
		fmt.Fprintf(stdout, "Checksums:    %s\n", strings.Join(scopes, ", "))
	}
	fmt.Fprintln(stdout, prev.Notice)
	return 0
}

func runISOCode(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("isocode", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON output")
	listAll := fs.Bool("list", false, "list all ISO 20022 status reason codes")
	category := fs.String("category", "", "filter by category")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *listAll || fs.NArg() == 0 {
		items := isocodes.Search("", *category)
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(items)
			return 0
		}
		for _, it := range items {
			fmt.Fprintf(stdout, "%-5s %-12s %-14s %s — %s\n", it.Code, it.Severity, it.Category, it.Name, it.Description)
		}
		return 0
	}
	code := strings.TrimSpace(fs.Arg(0))
	if info, ok := isocodes.Lookup(code); ok {
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(info)
			return 0
		}
		fmt.Fprintf(stdout, "Code:        %s (%s)\nCategory:    %s\nSeverity:    %s\nDescription: %s\nRemediation: %s\n",
			info.Code, info.Name, info.Category, info.Severity, info.Description, info.Remediation)
		return 0
	}
	if st, ok := isocodes.LookupStatus(code); ok {
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		fmt.Fprintf(stdout, "Status:      %s (%s)\nSeverity:    %s\nDescription: %s\n",
			st.Code, st.Name, st.Severity, st.Description)
		return 0
	}
	fmt.Fprintf(stderr, "unknown ISO 20022 code %q\n", code)
	return 1
}
