# zarf-airgap-trust

**Pure-Go `sigstore-go v1.3.0` + `oras-go/v2` Offline Supply-Chain Verification Toolkit, 11-Target OpenSSF/Zarf `v1.1.1` Evidence Corpus, and ZEP-0080 Air-Gap Admission Benchmark.**

Built directly around Zarf `v1.1.1`'s stated migration from Cosign to **`sigstore-go`** (`zarf#5177`, `#5408`, `#5763`), **`ZEP-0080`** (`zarf-dev/proposals#81` OCI Referrer Preservation), **`ZEP-0050`** (Dual-SBOM Integrity), **`ZEP-0038`** (`proposals#40` Fail-Closed Image Policy), and **`zarf#4899`** (Trusted Signers).

- **Zero Cosign CLI / zero cloud-SDK bloat:** `make dep-audit` proves **0** `cosign`, `ecr-login`, `docker-credential-acr`, `aws-sdk`, `azure-sdk`, or `cloud.google.com` packages linked into `bin/zarf-trust`.
- **Mathematically enforced air-gap isolation:** Every offline verify, tamper, and mirror test runs under a panicking `http.RoundTripper` (`internal/airgap/guard.go`) proving **0 outbound HTTP requests** — plus kernel-level `docker run --network none` enforcement in CI.
- **Zero mocked cryptography:** Verifies **21/21 real live Sigstore v0.3 bundles** (16 keyless Fulcio bundles **with CTLog SCTs enabled** + 5 AWS/GCP KMS bundles with Rekor + RFC3161 TSA) harvested from **11 live production releases** on `2026-12-17`, and passes **12/12 real cryptographic tamper & invariant controls**.

---

## 1. Live 11-Target OpenSSF & Zarf `v1.1.1` Evidence Matrix

![Live OpenSSF & Zarf v1.1.1 Offline Supply-Chain Evidence Matrix](docs/figures/fig1_openssf_trust_matrix.svg)

| Target Release | Ecosystem | Trust Method | GHCR `/referrers` | Per-Arch Signed? | RFC3161 TSA | Offline `sigstore-go` (`0` HTTP) | Key Finding |
|---|---|---|---|---|---|---|---|
| `ghcr.io/zarf-dev/zarf/agent:v1.1.1` | Zarf | AWS KMS RSA-4096 | `404` + **empty-trap** | Index only | Yes (`1`) | **VERIFIED** (`1/1`) | Proves offline key+Rekor+TSA verify without Zarf `cosign.go:436` live TUF fetch; `2` unsigned BuildKit attestations |
| `ghcr.io/zarf-dev/packages/init:v1.1.1` | Zarf | Fulcio (`release.yml`) | OCI layer | `amd64`, `arm64` | No (`0`) | **VERIFIED** (`2/2`, SCT OK) | `skeleton/multi` unsigned; `0` TSA (`UseSigningConfig: false`) |
| `ghcr.io/zarf-dev/packages/v1beta1/init:v1.1.1` | Zarf | Fulcio (`publish-v1beta1-...`) | OCI layer | `amd64`, `arm64` | No (`0`) | **VERIFIED** (`2/2`, SCT OK) | `#5743` SAN differs from `release.yml`; verified with Fulcio OID `.1.14` (`sourceRepositoryRef`) pinned |
| `ghcr.io/zarf-dev/components/init/zarf-agent:v1.1.1` | Zarf | Fulcio (`publish-v1beta1-...`) | `404` -> fallback | Single manifest | No (`0`) | **VERIFIED** (`1/1`, SCT OK) | Signed OCI 1.1 referrer; undocumented in Zarf `RELEASES.md` |
| `ghcr.io/ossf/oss-crs-runner:latest` | OpenSSF | Fulcio keyless | `404` -> fallback | Single manifest | Yes (`1`) | **VERIFIED** (`3/3`, SCT OK) | Gold-standard triple Bundle v0.3: `cosign/sign/v1` + `SLSA v1` + `SPDX v3` (Rekor inactive shard `119305...`) |
| `ghcr.io/ossf/scorecard:v5.7.0` | OpenSSF | Fulcio keyless | `404` -> fallback | Index only | Yes (`1`) | **VERIFIED** (`1/1`, SCT OK) | Index-only signing fails stock air-gap Kyverno (`FAIL_INDEX_ONLY`); Deliverable #4 pilot |
| `ghcr.io/sigstore/cosign/cosign:v3.1.6` | Sigstore | Dual (Google OIDC + GCP KMS) | `404` -> fallback | **Index + amd64 + arm64** | Yes (`1`) | **VERIFIED** (`6/6`, 3 SCT OK) | Reference-grade per-platform dual signing; `82.5%` single-arch payload savings across 6 arches |
| `ghcr.io/sigstore/rekor/rekor-server:v1.6.6` | Sigstore | Mixed (GH OIDC SLSA + GCP KMS) | `404` -> fallback | Index only | Mixed (`0`/`1`) | **VERIFIED** (`2/2`, 1 SCT OK) | Repo `.github/workflows/cosign.pub` is **stale** (different key from GCP KMS, proven in `NC-05`); `2` unsigned BuildKit attestations |
| `ghcr.io/guacsec/guac:v1.1.0` | OpenSSF | Fulcio keyless | `404` + **empty-trap** | **Index + amd64 + arm64** | Yes (`1`) | **VERIFIED** (`3/3`, SCT OK) | Passes stock air-gap Kyverno; carries unsigned `540 KB` legacy `.sbom` tag |
| `ghcr.io/google/osv-scanner:v2.8.0` | OpenSSF | Unsigned control | `404` | Unsigned | No (`0`) | **UNSIGNED CTRL** | `0` signatures; `2` **unsigned** BuildKit `attestation-manifest` entries rejected in `NC-09` |
| `ghcr.io/fluxcd/source-controller:v1.5.0` | CNCF | Legacy `.sig`/`.att` | `404` | Legacy `.sig` | No (`0`) | **LEGACY SET-ONLY** | Legacy Cosign v2 annotations (Rekor SET only, no Merkle proof, no TSA) |

---

## 2. Answering `@AustinAbro321`'s Dec 16 `ZEP-0080` (`proposals#81`) Kyverno Question

![ZEP-0080 Single-Arch Air-Gap Extraction vs Kyverno Admission Verification](docs/figures/fig3_zep0080_kyverno_admission.svg)

`internal/mirror/mirror.go` constructs real single-arch (`linux/amd64`) **OCI 1.1 Image Layouts** via `oras-go/v2 content/oci` attaching ZEP-0080's `application/vnd.zarf.image-index-evidence.v1` (`743–2,382 B`) and evaluates stock Kyverno `verifyImages` against Zarf Agent's mutated `127.0.0.1:31999/<repo>:<tag>-zarf-<crc32>` references:

- **Single-arch extraction saves `47.5%–82.5%` of container payload bytes** (`67.8 MB` vs `386.8 MB` on 6-arch `cosign:v3.1.6`; `35.3 MB` vs `67.2 MB` on `scorecard:v5.7.0`; `64.4 MB` vs `122.7 MB` on `zarf/agent:v1.1.1`).
- **Stock Kyverno `verifyImages` PASSES on `4/7` signed container targets** (`cosign:v3.1.6`, `guac:v1.1.0`, `oss-crs-runner:latest`, `zarf/components/init/zarf-agent:v1.1.1`; `4/9` total incl. 2 negative/legacy controls) and **FAILS (`FAIL_INDEX_ONLY`) on `3/7` signed targets** (`zarf/agent:v1.1.1`, `scorecard:v5.7.0`, `rekor-server:v1.6.6`) — empirically confirming `@AustinAbro321`'s Dec 16 observation.
- **ZEP-0080's `image-index-evidence.v1` bridge** rescues all `3` index-only targets for CLI/Zarf verification (read back from the written `oras-go/v2` OCI layout and cryptographically verified offline via `sigstore-go` across `7/7` signed targets with only `810–1,609 B` of index bytes), **while upstream per-platform signing (`~5–11 KB/arch`, Deliverable #4)** makes stock Kyverno pass natively with zero custom admission extensions.

---

## 3. 12-Control Cryptographic Tamper & Air-Gap Isolation Audit

![12-Control Cryptographic Tamper & Air-Gap Isolation Audit](docs/figures/fig2_airgap_tamper_verification.svg)

Highlights from `results/tamper_matrix.json` (`12/12` PASSED, `0` outbound HTTP):
- **`NC-02` & `NC-03` (`zarf#5743`):** Reproduces Zarf `v1.1.1`'s `release.yml` vs `publish-v1beta1-init-package.yml` SAN failure AND proves **Fulcio OID `1.3.6.1.4.1.57264.1.14` (`sourceRepositoryRef`)** blocks reusable-workflow branch spoofing inside `sigstore-go`.
- **`NC-05` (Rekor stale key):** Proves `sigstore/rekor`'s repo `.github/workflows/cosign.pub` fails cryptographic verification against live `rekor-server:v1.6.6`.
- **`NC-08` (`zarf#5823`):** Emits actionable 64-char hex Rekor log keyID mismatch diagnostics (`c0d23d6a...` absent from custom root) instead of opaque verification failures.
- **`NC-11` (`layout/package.go:1034`):** Blocks un-checksummed file smuggling via `Build.ProvenanceFiles` before signature verification.
- **`NC-12` (`cosign.go:436-448`):** Proves AWS KMS `zarf/agent:v1.1.1` (static key + Rekor + RFC3161 TSA) verifies **100% offline** in `sigstore-go` (`TrustedMaterialCollection{trustedRoot, keyMat}`), avoiding Zarf `v1.1.1`'s live TUF network fetch when `opts.Key != ""`.

---

## 4. Mapping to All 4 OpenSSF LFX Zarf Deliverables

| LFX Deliverable | Repository Artifacts |
|---|---|
| **1. Secure Release Best Practices** | [`docs/SECURE_RELEASE_BEST_PRACTICES.md`](docs/SECURE_RELEASE_BEST_PRACTICES.md), [`corpus/trusted-signers.yaml`](corpus/trusted-signers.yaml) |
| **2. Two Reference Workflows (Standalone + Incremental)** | [`.github/workflows/reference-standalone-release.yml`](.github/workflows/reference-standalone-release.yml), [`.github/workflows/reference-incremental-addon.yml`](.github/workflows/reference-incremental-addon.yml) (all actions 40-char SHA-pinned, least-privilege `id-token: write`, digest-only handoff, OID `.1.14` guard) |
| **3. Validated Consumer Offline Workflow** | [`cmd/zarf-trust/`](cmd/zarf-trust/main.go), [`docs/CONSUMER_OFFLINE_PLAYBOOK.md`](docs/CONSUMER_OFFLINE_PLAYBOOK.md), [`examples/v1beta1-packages/`](examples/v1beta1-packages/), [`.github/workflows/ci-offline-verify.yml`](.github/workflows/ci-offline-verify.yml) |
| **4. Upstream OpenSSF Gap Proposals** | [`docs/UPSTREAM_OPENSSF_GAPS.md`](docs/UPSTREAM_OPENSSF_GAPS.md) (`ossf/scorecard`, `guacsec/guac`, `sigstore/rekor`, `google/osv-scanner`, plus Zarf issue/ZEP alignment) |

---

## 5. Quickstart (100% Offline Verification)

Requires **Go 1.26+** only (zero Docker daemon, zero Cosign binary, zero network access):

```bash
# Build, vet, audit zero Cosign/cloud-SDK linkage, replay all 11 targets & 12 tamper controls
# offline under PoisonTransport, run ZEP-0080 OCI-layout audit, render SVGs, run -race tests,
# and verify SHA-256 manifest:
make all
```

Optional live re-harvest against `ghcr.io` (requires internet access):
```bash
make harvest
```

## Licensing
- Code & workflows: **Apache-2.0** ([`LICENSE`](LICENSE)).
- Empirical benchmark JSONs & SVG figures: **CC BY 4.0** ([`LICENSE-DATA`](LICENSE-DATA)).
- Citation metadata: [`CITATION.cff`](CITATION.cff).
