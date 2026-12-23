VERSION ?= v0.1.2
DIST_DIR ?= dist

.PHONY: test race coverage fuzz bench build-all clean

test:
	go vet ./...
	go test -count=1 ./...

race:
	go vet ./...
	go test -count=1 -race ./...

coverage:
	go test -count=1 -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

fuzz:
	go test -fuzz=FuzzParseImpliedMinorUnits -fuzztime=3s ./pkg/baicodes
	go test -fuzz=FuzzParseDecimalMinorUnits -fuzztime=3s ./pkg/baicodes
	go test -fuzz=FuzzValidateIBAN -fuzztime=3s ./pkg/iban
	go test -fuzz=FuzzTokenizeBAI2 -fuzztime=3s ./pkg/lexer
	go test -fuzz=FuzzTokenizeMT940 -fuzztime=3s ./pkg/lexer
	go test -fuzz=FuzzAuditBAI2NoPanic -fuzztime=3s ./pkg/audit
	go test -fuzz=FuzzAuditMT940NoPanic -fuzztime=3s ./pkg/audit
	go test -fuzz=FuzzAuditPAIN001 -fuzztime=3s ./pkg/audit
	go test -fuzz=FuzzAuditAndRedactBAI2 -fuzztime=3s ./pkg/redact
	go test -fuzz=FuzzAuditAndRedactMT940 -fuzztime=3s ./pkg/redact
	go test -fuzz=FuzzRedactPAIN001 -fuzztime=3s ./pkg/redact

bench:
	go test -run='^$$' -bench=. -benchtime=100ms -benchmem ./...

build-all:
	@rm -rf "$(DIST_DIR)"
	@mkdir -p "$(DIST_DIR)"
	@for target in \
		"linux amd64" \
		"linux arm64" \
		"darwin amd64" \
		"darwin arm64" \
		"windows amd64" \
		"windows arm64"; do \
		set -- $$target; \
		os="$$1"; arch="$$2"; ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		stage="$(DIST_DIR)/stage_$${os}_$${arch}"; \
		mkdir -p "$$stage"; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -ldflags="-s -w -X main.version=$${VERSION#v}" -o "$$stage/r88lint$$ext" ./cmd/r88lint; \
		cp LICENSE README.md "$$stage/"; \
		if [ "$$os" = "windows" ]; then \
			(cd "$$stage" && zip -q "../r88lint_$(VERSION)_$${os}_$${arch}.zip" "r88lint$$ext" LICENSE README.md); \
		else \
			tar -C "$$stage" -czf "$(DIST_DIR)/r88lint_$(VERSION)_$${os}_$${arch}.tar.gz" "r88lint$$ext" LICENSE README.md; \
		fi; \
		rm -rf "$$stage"; \
	done
	@(cd "$(DIST_DIR)" && (sha256sum r88lint_*.tar.gz r88lint_*.zip 2>/dev/null || shasum -a 256 r88lint_*.tar.gz r88lint_*.zip) > SHA256SUMS.txt)
	@ls -lh "$(DIST_DIR)"

clean:
	rm -rf "$(DIST_DIR)" coverage.out
