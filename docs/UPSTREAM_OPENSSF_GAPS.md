# Upstream OpenSSF Release-Evidence Gap Proposals (LFX Deliverable #4)

Each proposal below is grounded in live OCI manifests, Sigstore v0.3 bundles, and offline verification replays captured on **2026-12-17** (`results/offline_verification_report.json`, `results/zep0080_kyverno_matrix.json`, `results/tamper_matrix.json`). No speculative PRs are filed upstream without maintainer triage (`zarf-dev/zarf#5719`, `#5812`).

---

## Pilot 1 — `ossf/scorecard` (`v5.7.0`, `ghcr.io/ossf/scorecard:v5.7.0`)

- **Verified State (`2026-12-17`):**
  - Multi-arch OCI index `sha256:70b14bcf41b0a1dda48742257a95bf284f81a6dca866e5c96e3f533bb102666f` (`linux/amd64` + `linux/arm64`, total payload `67.2 MB`, `linux/amd64` `35.3 MB` -> **47.5%** single-arch savings).
  - Signed via Fulcio keyless Sigstore Bundle v0.3 (`publishimage.yml@refs/tags/v5.7.0`, Rekor v1 `logIndex: 3985424182`, RFC3161 TSA = 1) **only at the multi-arch index digest** (`0` referrers on `linux/amd64` `sha256:69be4ad6...` or `linux/arm64`).
  - GitHub Release binaries ship `multiple.intoto.jsonl` (SLSA v3) + unsigned `scorecard_checksums.txt`, with no SBOM or OpenVEX.
- **Concrete Air-Gap Consumer Impact:**
  - When Zarf packages `linux/amd64` for an air-gapped cluster (`examples/v1beta1-packages/scorecard-v5.7.0/zarf.yaml`), stock Kyverno `verifyImages` returns **`FAIL_INDEX_ONLY`** because the running platform manifest digest has zero OCI referrers.
- **Minimal Upstream Proposal (Fits Existing `publishimage.yml`):**
  1. Extend the Cosign v3 signing step in `.github/workflows/publishimage.yml` to sign each child platform manifest digest (`linux/amd64`, `linux/arm64`) alongside the index digest (`~10.4 KB` per arch for GitHub Actions keyless Sigstore bundles).
  2. Attach a signed SPDX/CycloneDX SBOM OCI 1.1 referrer (matching `ghcr.io/ossf/oss-crs-runner:latest`) and a signed `scorecard_checksums.txt.sigstore.json` bundle on GitHub Releases.

---

## Pilot 2 — `guacsec/guac` (`v1.1.0`, `ghcr.io/guacsec/guac:v1.1.0`)

- **Verified State (`2026-12-17`):**
  - **Strength:** Already signs **both** the multi-arch manifest list (`sha256:1d138a38...`) **and** `linux/amd64` (`sha256:87ec231e...`) + `linux/arm64` with Fulcio keyless Sigstore Bundle v0.3 + RFC3161 TSA -> **PASSES** stock air-gap Kyverno `verifyImages`!
  - **Gap 1 (Unsigned Legacy SBOM):** Ships a `540 KB` unsigned legacy `sha256-...sbom` tag (`text/spdx+json`) instead of a signed OCI 1.1 DSSE SBOM referrer.
  - **Gap 2 (GHCR Fallback Empty-Type Trap):** GHCR's fallback tag advertises `artifactType: application/vnd.oci.empty.v1+json` on index descriptors, breaking consumers that filter `Referrers` by `sigstore.bundle` mediaType.
  - **Gap 3 (Consumer Verification Docs):** Release verification instructions reference older `.pem`/`.sig` flags rather than the published `guac_checksums.txt.bundle` and offline `--trusted-root` steps.
- **Minimal Upstream Proposal (Fits Existing `release.yaml`):**
  1. Replace the unsigned legacy `.sbom` upload with `cosign attest --new-bundle-format --use-signing-config=true --type spdxjson` so SBOMs travel as cryptographically signed OCI 1.1 referrers.
  2. Update consumer verification docs with exact offline `cosign verify-blob --bundle guac_checksums.txt.bundle --trusted-root ...` and OCI verification commands.

---

## Pilot 3 — `sigstore/rekor` (`v1.6.6`, `ghcr.io/sigstore/rekor/rekor-server:v1.6.6`)

- **Verified State (`2026-12-17`):**
  - Multi-arch index `sha256:a5205bef...` (`91.3 MB` total, `47.5 MB` `linux/amd64` -> **48.0%** savings) carries 2 OCI 1.1 referrers: keyless SLSA v1 provenance (`build_container.yml@refs/tags/v1.6.6`, **0 RFC3161 TSA**) + GCP KMS Cosign signature (`release-cosign.pub`, **1 RFC3161 TSA**), plus 2 **unsigned** BuildKit `attestation-manifest` entries.
  - **Gap 1 (Stale Repo Key Trap — Proven in `NC-05`):** `.github/workflows/cosign.pub` in `sigstore/rekor` (`SPKI NNAZfINKAoKB179OAVRQysVjVTd+nEEuj8M98HqKMc0=`) does **not** match the actual GCP KMS key (`SPKI rbgIqwcUgkJ7ehNbmfZAWAVTdXxGRUtJ1tryJ8Ga748=`) signing `rekor-server:v1.6.6`! Offline consumers trusting the repository's `cosign.pub` fail verification (`NC-05`).
  - **Gap 2 (Index-Only Signing):** `linux/amd64` (`sha256:30ffec87...`) and `linux/arm64` have `0` referrers -> **`FAIL_INDEX_ONLY`** in stock air-gap Kyverno.
  - **Gap 3 (TSA Asymmetry):** Keyless SLSA v1 referrer lacks RFC3161 TSA (`0`), unlike the KMS signature (`1`).
- **Minimal Upstream Proposal:**
  1. Remove or clearly document `.github/workflows/cosign.pub` and link consumers directly to the active GCP KMS public key + exact SPKI SHA-256 fingerprint.
  2. Sign per-platform child digests alongside the multi-arch index (matching `sigstore/cosign:v3.1.6`) and enable TSA timestamps on the SLSA attestation.

---

## Pilot 4 — `google/osv-scanner` (`v2.8.0`, `ghcr.io/google/osv-scanner:v2.8.0`)

- **Verified State (`2026-12-17`):**
  - Multi-arch OCI index `sha256:ac5adadd...` (`204.7 MB` total, `104.9 MB` `linux/amd64` -> **48.8%** savings) has **0** OCI 1.1 referrers and **0** legacy `.sig`/`.att`/`.sbom` tags (`HTTP 404` across all paths).
  - Embeds 2 **unsigned** BuildKit `attestation-manifest` entries (`SPDX` + `SLSA v1`) — explicitly rejected under fail-closed policy in `NC-09`.
- **Minimal Upstream Proposal:**
  - Add a Cosign v3 keyless signing step (`--new-bundle-format --use-signing-config=true`) signing both index and platform manifests in the container release workflow, complementing the existing `multiple.intoto.jsonl` binary provenance.

---

## Alignment With Active `zarf-dev` Discussions & Maintainer Roadmap (No Unsolicited PRs)

| Maintainer Issue / ZEP | Direct Empirical Contribution From `zarf-airgap-trust` |
|---|---|
| **`zarf-dev/proposals#81` (`ZEP-0080`)** — `@brandtkeller` & `@AustinAbro321` (Dec 16 review) | Quantifies exact single-arch payload savings (`47.5%–82.5%`), proves `image-index-evidence.v1` index-bytes overhead (`743–2,382 B`), confirms stock Kyverno fails on `3/7` signed container targets (`zarf/agent`, `scorecard`, `rekor-server`), and proves the GHCR `empty.v1+json` ORAS filter workaround. |
| **`zarf-dev/zarf#5177` & `#5408` + `v1.1.1` `sigstore-go` migration** | Working `sigstore-go v1.3.0` offline verifier (`make dep-audit`: **0** Cosign / AWS / Azure / GCP SDK packages linked) verifying **21/21** real bundles (keyless + AWS KMS + GCP KMS + Rekor active/inactive shards + RFC3161 TSA + CTLog SCTs) with `0` outbound HTTP calls. |
| **`zarf-dev/zarf#4899` (Trusted Signers) + `proposals#40` (`ZEP-0038`)** | Declarative heterogeneous YAML policy (`corpus/trusted-signers.yaml`) supporting keyless + static/KMS keys, specificity glob scoring, `defaultUnmatched: fail-closed` (`NC-10`), and Fulcio OID `.1.14` pinning (`NC-03`). |
| **`zarf-dev/zarf#5743` & `#5823` & `#2704`** | Reproduces `#5743` SAN mismatch (`NC-02`) + reusable-workflow `sourceRepositoryRef` spoofing defense (`NC-03`), implements actionable 64-char hex Rekor log-ID diagnostics (`NC-08` for `#5823`), and provides a drop-in SHA-pinned `checksums.txt.sigstore.json` signing pattern (`#2704`). |
