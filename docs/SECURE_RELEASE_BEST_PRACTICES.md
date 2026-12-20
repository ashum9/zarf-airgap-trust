# Secure Release Best Practices for Air-Gap Software Delivery (LFX Deliverable #1)

This guide distills concrete, empirically verified release practices derived from auditing **11 live OCI production releases** across **Zarf `v1.1.1`**, **OpenSSF** (`oss-crs-runner`, `scorecard`, `guac`, `osv-scanner`), **Sigstore** (`cosign`, `rekor-server`), and **CNCF** (`fluxcd/source-controller`) using pure-Go `sigstore-go v1.3.0` and `oras-go/v2` under strict zero-network isolation (`results/offline_verification_report.json`, `results/zep0080_kyverno_matrix.json`).

---

## 1. The Five Concrete Failure Modes Observed in Real OpenSSF Releases

1. **Multi-Arch Index-Only Signing Breaks Single-Arch Air-Gap Admission (`ZEP-0080` / `zarf-dev/proposals#81`):**
   - `ghcr.io/zarf-dev/zarf/agent:v1.1.1`, `ghcr.io/ossf/scorecard:v5.7.0`, and `ghcr.io/sigstore/rekor/rekor-server:v1.6.6` sign **only** the multi-arch OCI index digest (`0` referrers on `linux/amd64` and `linux/arm64`).
   - When Zarf extracts a single architecture (`linux/amd64`) into an air-gap package — saving **47.5% to 82.5%** of container payload bytes — and Zarf Agent rewrites pods to `127.0.0.1:31999/<repo>:<tag>-zarf-<crc32>`, stock **Kyverno `verifyImages`** resolves the running platform manifest digest and **rejects the pod (`FAIL_INDEX_ONLY`)**.
   - **Fix:** Sign **both** the multi-arch OCI index digest AND every child platform manifest digest in CI (`~5–11 KB` per architecture — measured `4.4–6.6 KB` KMS, `7.1–7.3 KB` Google OIDC, `10.1–10.8 KB` GitHub Actions keyless — vs carrying `32–319 MB` of unused architectures). `sigstore/cosign:v3.1.6` and `guacsec/guac:v1.1.0` already demonstrate this pattern and pass stock air-gap Kyverno cleanly.
2. **GHCR Referrers API `404` & the ORAS `application/vnd.oci.empty.v1+json` Filter Trap:**
   - Every single GHCR target (`11/11`) returned **HTTP `404`** on `/v2/<repo>/referrers/<digest>`, forcing fallback to the OCI 1.1 `sha256-<hex>` tag.
   - On `ghcr.io/zarf-dev/zarf/agent:v1.1.1` and `ghcr.io/guacsec/guac:v1.1.0`, the GHCR fallback index advertises `artifactType: "application/vnd.oci.empty.v1+json"` on its descriptor even though the referenced manifest carries `application/vnd.dev.sigstore.bundle.v0.3+json`. Any consumer filtering `Referrers(ctx, desc, "application/vnd.dev.sigstore.bundle.v0.3+json")` silently discovers **zero** signatures!
   - **Fix:** Consumers and mirroring tools (ZEP-0080) must enumerate referrers with an **empty `artifactType` filter (`""`)** and inspect each fetched referrer manifest's `artifactType` and `layers[].mediaType`.
3. **Reusable-Workflow (`workflow_call`) SAN Spoofing (`zarf-dev/zarf#5743`):**
   - When a release delegates signing to a reusable workflow (such as Zarf's `.github/workflows/publish-v1beta1-init-package.yml`), Fulcio sets the certificate SAN from GitHub's `job_workflow_ref` (the *called* workflow ref).
   - If consumers pin only `--certificate-identity ".../publish-v1beta1-init-package.yml@refs/tags/v1.1.1"`, an unprotected branch calling that tagged workflow receives a certificate with the same SAN.
   - **Fix:** Always enforce Fulcio OID **`1.3.6.1.4.1.57264.1.14` (`sourceRepositoryRef`)** and **`1.3.6.1.4.1.57264.1.12` (`sourceRepositoryURI`)** in both producer guards (see `.github/workflows/reference-incremental-addon.yml`) and consumer verifiers (`sigstore-go` `certificate.Extensions`, proven in control `NC-03`).
4. **Intra-Release Trust-Root Splits & Stale Key Files:**
   - A single release tag frequently mixes incompatible trust models: Zarf `v1.1.1` spans **AWS KMS RSA-4096** (`zarf/agent`), **Fulcio keyless via `release.yml`** (`v1alpha1/init`, 0 TSA), **Fulcio keyless via `publish-v1beta1-init-package.yml`** (`v1beta1/init` & `components/init/*`, 0 TSA), and **unsigned** GoReleaser binaries/checksums/SBOMs/OpenVEX (`#2704`) + unsigned `skeleton/multi`.
   - `sigstore/rekor:v1.6.6` mixes keyless SLSA v1 (`0` TSA) with GCP KMS signature (`1` TSA) on one image, while the repo's `.github/workflows/cosign.pub` is a **different key** from the GCP KMS key (`release-cosign.pub`) that actually signed the release (proven in `NC-05`).
   - **Fix:** Publish one machine-readable **release trust policy** (`corpus/trusted-signers.yaml`, prototyping `zarf#4899`) alongside the release, and delete or clearly deprecate stale `.pub` files in git.
5. **Unsigned Metadata Masquerading as Trust Evidence:**
   - `google/osv-scanner:v2.8.0`, `zarf/agent:v1.1.1`, and `rekor-server:v1.6.6` embed inline Docker BuildKit `attestation-manifest` entries (`application/vnd.in-toto+json`) that are **cryptographically unsigned** (`NC-09`).
   - `guacsec/guac:v1.1.0` attaches an unsigned legacy `.sbom` tag (`540 KB`), whereas `ossf/oss-crs-runner:latest` demonstrates the target state: **signed** Sigstore Bundle v0.3 DSSE referrers for all three predicates (`cosign/sign/v1`, `slsa.dev/provenance/v1`, `spdx.dev/Document/v3`).
   - Per `@Racer159`'s ZEP-0050 security principle (`zarf#5758`), downstream packagers (Zarf) should **preserve both** Zarf's Syft-generated SBOM and signed upstream supplier SBOMs rather than letting a supplier SBOM silently overwrite scanner visibility.

---

## 2. Producer Checklist (What Must Travel Across the Air-Gap Boundary)

| Evidence Class | Recommended Format | Air-Gap Requirement | Reference Example |
|---|---|---|---|
| **OCI Signatures** | Cosign v3 **Sigstore Bundle v0.3** (`application/vnd.dev.sigstore.bundle.v0.3+json`) as OCI 1.1 referrer | Sign **both** multi-arch index **and** every platform manifest digest; enable `--use-signing-config=true` so both Rekor inclusion proof AND RFC3161 TSA timestamp travel inside the bundle. | `sigstore/cosign:v3.1.6`, `.github/workflows/reference-standalone-release.yml` |
| **Build Provenance & SBOM** | Signed DSSE in-toto attestations (`slsa.dev/provenance/v1` + `spdx.dev/Document/v3` or CycloneDX) attached as OCI 1.1 referrers | Never rely on unsigned BuildKit `attestation-manifest` or unsigned `.sbom` tags. Keep both supplier SBOM and Zarf Syft SBOM. | `ghcr.io/ossf/oss-crs-runner:latest` |
| **CLI / Tarball / VEX Assets** | `checksums.txt` signed as Sigstore Bundle v0.3 (`checksums.txt.sigstore.json`) covering binaries, SBOMs, and OpenVEX | Closes `zarf#2704` with a single offline `verify-blob` step before extracting tarballs. | `.github/workflows/reference-standalone-release.yml` |
| **Offline Trust Material** | Pinned `trusted_root.json` (TUF snapshot) + any static/KMS `.pub` files + declarative `trusted-signers.yaml` | Ship exact SHA-256 of `trusted_root.json`; pin `sourceRepositoryRef` (OID `.1.14`) and `defaultUnmatched: fail-closed` (`ZEP-0038`). | `corpus/trusted-signers.yaml`, `corpus/trust_roots/` |
| **CI Hygiene** | 40-char commit-SHA pinned actions; `id-token: write` scoped ONLY to signing job; digest-only handoff between build and sign | Prevents mutable tag substitution and cross-job OIDC token theft. | `.github/workflows/reference-standalone-release.yml`, `reference-incremental-addon.yml` |

---

## 3. Standalone vs. Incremental Adoption Patterns (LFX Deliverable #2)

- **Pattern A — Standalone (New Release Pipeline):** See [`.github/workflows/reference-standalone-release.yml`](../.github/workflows/reference-standalone-release.yml). Separates `build-and-collect` (`contents: read` only) from `sign-and-package-airgap` (`id-token: write`), verifies handoff SHA-256 digests before signing, snapshots `trusted_root.json`, signs with Bundle v0.3 + SigningConfig (Rekor + TSA), and offline-verifies inside `docker run --network none` before publishing.
- **Pattern B — Incremental Add-On (Existing Release Pipeline):** See [`.github/workflows/reference-incremental-addon.yml`](../.github/workflows/reference-incremental-addon.yml). Leaves existing GoReleaser / Buildx jobs completely untouched, consumes only immutable `@sha256:<64-hex>` outputs via `workflow_call`, guards `github.ref == expected_source_ref`, runs `zarf-trust verify` shift-left before packaging, and emits consumer verification commands pinning Fulcio OID `1.3.6.1.4.1.57264.1.14`.
