.PHONY: all build vet test dep-audit verify-offline tamper-audit mirror-audit diff-roots render-charts render-explorer harvest manifest verify-manifest clean

GO ?= GOTOOLCHAIN=local go
BIN := bin/zarf-trust
SHA256 ?= $(shell command -v sha256sum >/dev/null 2>&1 && echo "sha256sum" || echo "shasum -a 256")

all: build vet dep-audit verify-offline tamper-audit mirror-audit diff-roots render-charts render-explorer test verify-manifest

build:
	@mkdir -p bin
	$(GO) build -o $(BIN) ./cmd/zarf-trust

vet:
	$(GO) vet ./...

test:
	$(GO) test -race -count=1 ./...

# Mirrors Zarf v1.1.1 #5763 (hack/cli-dependency-denylist.txt): proves zero
# Cosign or cloud-SDK credential helpers are linked into the compiled CLI.
dep-audit:
	@if $(GO) list -deps ./cmd/zarf-trust | grep -E "cosign|ecr-login|docker-credential-acr|aws-sdk|azure-sdk|cloud.google.com"; then \
		echo "FAIL: disallowed Cosign or cloud-SDK package linked into $(BIN)"; \
		exit 1; \
	fi
	@echo "PASS: 0 Cosign / AWS / Azure / GCP SDK packages linked into $(BIN)"

verify-offline: build
	./$(BIN) verify --corpus corpus --policy corpus/trusted-signers.yaml --out results/offline_verification_report.json

tamper-audit: build
	./$(BIN) tamper-audit --corpus corpus --trusted-root corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json --out results/tamper_matrix.json

mirror-audit: build verify-offline
	./$(BIN) mirror-audit --corpus corpus --policy corpus/trusted-signers.yaml --verify-report results/offline_verification_report.json --arch amd64 --out results/zep0080_kyverno_matrix.json

diff-roots: build
	./$(BIN) diff-roots --left corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json --right corpus/trust_roots/sigstore_public_tuf_2026-12-17.trusted_root.json --out results/trusted_root_diff.json

render-charts: build
	./$(BIN) render-charts --results results --out-dir docs/figures

render-explorer: build
	./$(BIN) render-explorer --results results --out-dir docs

# Online opt-in re-harvest against live GHCR (not run by `make all`).
harvest: build
	./$(BIN) harvest --corpus corpus --out results/harvest_summary.json

manifest:
	@LC_ALL=C find corpus examples docs results .github cmd internal go.mod go.sum LICENSE LICENSE-DATA CITATION.cff Makefile README.md -type f \
		! -name '*.tmp' ! -name '.DS_Store' ! -path '*/.vercel/*' | sort | xargs $(SHA256) > MANIFEST.sha256
	@echo "Wrote $$(wc -l < MANIFEST.sha256 | tr -d ' ') SHA-256 entries to MANIFEST.sha256"

verify-manifest:
	@$(SHA256) -c MANIFEST.sha256 >/dev/null && echo "PASS: $$(wc -l < MANIFEST.sha256 | tr -d ' ') files match MANIFEST.sha256"

clean:
	rm -rf bin/
