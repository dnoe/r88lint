# `r88lint`

Zero-dependency, zero-float (`int64` minor units) structural linter, mathematical checksum verifier, 3-digit BAI2 type code dictionary, and checksum-preserving PII redactor for **BAI2** and **SWIFT MT940** bank statements.

[![CI](https://github.com/dnoe/r88lint/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/r88lint/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dnoe/r88lint)](https://github.com/dnoe/r88lint/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

* **Zero float arithmetic:** Every monetary value is parsed, summed, and audited strictly as `int64` minor units.
* **Exact `49`/`98`/`99` & `:60F:`/`:62F:` reconciliation:** Detects off-by-one-cent trailer mismatches, unclosed groups/accounts, missing `/` terminators, and `RC`/`RD` reversal sign errors.
* **Checksum-preserving PII redaction:** Masks account numbers, sender/receiver IDs, bank/customer references, and `Record 88`/`:86:` narratives deterministically while keeping column-80 limits and control totals 100% valid.
* **165+ BAI2 codes:** Built-in `explain` dictionary covering status (`010`–`079`), credit (`100`–`399`), debit (`400`–`699`), loan (`700`–`899`), and custom (`900`–`999`) codes.

> Looking for full `Record 88` / `:86:` bank-specific key-value extraction, ISO 20022 `camt.053.001.02/.08`, `pain.001` generation, or NACHA ACH parsing?
>
> **[record88.dev](https://record88.dev)** · **[Live Workbench](https://record88.dev/#workbench)** · **[Docs Hub](https://record88.dev/docs)** · **[LLMs.txt](https://record88.dev/llms.txt)**

---

## Install

### Prebuilt Static Binaries

Download standalone `CGO_ENABLED=0` archives (`linux`, `darwin`, `windows` for `amd64` and `arm64`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/dnoe/r88lint/releases):

```bash
# Example: macOS Apple Silicon (verify checksum via SHA256SUMS.txt)
curl -fsSLO https://github.com/dnoe/r88lint/releases/latest/download/r88lint_v0.1.0_darwin_arm64.tar.gz
tar -xzf r88lint_v0.1.0_darwin_arm64.tar.gz r88lint
./r88lint version
```

Or build from source with Go 1.23+:

```bash
go install github.com/dnoe/r88lint/cmd/r88lint@latest
```

---

## CLI Usage

```bash
# Verify structural integrity and exact int64 checksums (exit 0 on pass, 1 on failure)
r88lint check statement.bai
r88lint check --json statement.sta

# Explain a 3-digit BAI2 type code (or list all standard codes)
r88lint explain 165
r88lint explain --list

# Deterministically scrub PII while preserving checksums and column-80 wraps
r88lint redact --format auto statement.bai | r88lint check -

# High-level structural summary (no transaction payloads or PII)
r88lint preview --json --format auto statement.bai
```

---

## Protocol Reference Guides (`record88.dev/docs`)

- [BAI2 & Record 88 Multi-Bank Dialects](https://record88.dev/docs/bai2-record-88-parsing)
- [ISO 20022 `camt.053.001.02` & `.08` Migration Guide](https://record88.dev/docs/iso-20022-camt053-migration)
- [ISO 20022 `pain.001` Payment File Compiler](https://record88.dev/docs/iso-20022-pain001-generator)
- [SWIFT MT940 & SEPA Field `:86:` Reconciliation](https://record88.dev/docs/mt940-sepa-86-reconciliation)
- [NACHA ACH Parsing & ABA Mod-10 Validation](https://record88.dev/docs/nacha-ach-aba-mod10-validation)
- [Zero-Float `int64` Treasury Ledger & Idempotency](https://record88.dev/docs/int64-reconciliation-idempotency)
- [Full Documentation Index](https://record88.dev/docs) · [LLMs.txt](https://record88.dev/llms.txt)

---

## Go Library

```go
import (
	"github.com/dnoe/r88lint/pkg/audit"
	"github.com/dnoe/r88lint/pkg/baicodes"
	"github.com/dnoe/r88lint/pkg/redact"
)
```

---

## Verification & Quality Guarantees

`r88lint` enforces >99% statement coverage under `-race` across zero-dependency Go packages with multi-layered automated verification:

- **24 multi-bank & multi-currency torture fixtures** (`testdata/`): JPM, BofA, Wells Fargo, Citi, PNC, HSBC, Deutsche Bank, and Barclays patterns (`USD`, `EUR`, `GBP`, `JPY`, `KWD`, CRLF/LF, UTF-8 BOM, missing `/` terminators, `V`/`S`/`D` funds types, `60M`/`62M` pages, and `RC`/`RD` reversals).
- **`math/big.Int` differential oracle** (`pkg/baicodes/property_test.go`): 10,000+ randomized and boundary checks proving exact parity between integer `int64` arithmetic/parsing and arbitrary-precision `big.Int`.
- **Property-based ±1 minor-unit & polarity fault-sensitivity tests** (`pkg/audit/property_test.go`): 600 randomized multi-group BAI2 and multi-statement MT940 batches plus 10,000-tx / 5,000-tx scale suites verifying every single 1-cent, count, or sign mutation fails closed.
- **Metamorphic redaction invariants** (`pkg/redact/property_test.go`): 500 randomized canary-seeded statements proving determinism, zero PII leakage, column-80 adherence, line-ending preservation, and identical re-audited `Checks`.
- **8 native Go fuzz targets** across `pkg/baicodes`, `pkg/lexer`, `pkg/audit`, and `pkg/redact`.
- **Compiled binary CLI E2E pipeline tests** (`cmd/r88lint/cli_e2e_test.go`), concurrency `-race` suites, AST zero-float & zero-dependency guards (`pkg/audit/nofloat_test.go`), runnable godoc examples, and allocation benchmarks.

```bash
go vet ./...
go test -count=1 -race -coverprofile=coverage.out ./...
go test -bench=. -benchmem ./...
```
