# Offline Consumer Verification Playbook & Zarf `v1.1.1` Audit Log (LFX Deliverable #3)

This document provides exact, reproducible offline verification steps for consumers operating inside disconnected networks, plus the line-verified technical audit of **Zarf `v1.1.1`** (`6ab12123`, `main` `bc4e5080`) that motivates our pure-Go `sigstore-go v1.3.0` implementation.

---

## 1. Zero-Network Consumer Verification in 30 Seconds

Every offline verification step in this repository executes under a panicking `http.DefaultTransport` + poisoned Go `net.DefaultResolver` (`internal/airgap/guard.go`), proving **0 outbound HTTP or Go DNS calls** (and CI additionally enforces kernel-level socket isolation via `docker run --network none`):

```bash
# 1. Verify all 11 harvested Zarf/OpenSSF/Sigstore/CNCF targets strictly offline:
make verify-offline
# -> 9 verified, 1 expected-unsigned, 1 legacy-control, 0 failed (21/21 bundles, 0 outbound HTTP)

# 2. Run all 12 real cryptographic negative controls & air-gap proofs:
make tamper-audit
# -> 12/12 controls PASSED (outbound HTTP=0)

# 3. Build single-arch ZEP-0080 OCI layouts & evaluate Kyverno admission outcomes:
make mirror-audit
# -> 9 evaluated | Stock Kyverno PASS=4, FAIL_INDEX_ONLY=3 | ZEP-0080 bridge PASS=7

# 4. Run full race-enabled Go suite + dependency denylist check + SHA-256 manifest:
make all
```

### Container-Enforced Air-Gap Verification (`--network none`)

In CI (`.github/workflows/ci-offline-verify.yml`) and air-gapped Linux hosts, kernel-level network isolation (`docker run --network none`) guarantees no socket egress is even possible:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/zarf-trust-linux ./cmd/zarf-trust
docker run --rm --network none -v "$PWD:/repo:ro" -v "/tmp/airgap-out:/out:rw" -w /repo alpine:3.21 \
  ./bin/zarf-trust-linux verify \
    --base-dir /repo \
    --corpus /repo/corpus \
    --policy /repo/corpus/trusted-signers.yaml \
    --out /out/offline_verification_report.json
```

---

## 2. Exact Consumer Verification Commands for Zarf `v1.1.1` (Fixing `#5743`)

Zarf `v1.1.1` ships four distinct signed artifact families (plus unsigned CLI binaries `#2704`). Consumers MUST match each artifact to its actual trust root and Fulcio SAN:

1. **Default `v1beta1` Init Package** (`oci://ghcr.io/zarf-dev/packages/v1beta1/init:v1.1.1`, fetched by `zarf tools download-init` & `zarf init`):
   - **Actual Fulcio SAN:** `https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1` *(NOT `release.yml`, which fails `#5743` — reproduced in `NC-02`!)*
   - **Recommended extra guard (`NC-03`):** Pin Fulcio OID `1.3.6.1.4.1.57264.1.14` (`sourceRepositoryRef = refs/tags/v1.1.1`) and `1.3.6.1.4.1.57264.1.12` (`sourceRepositoryURI = https://github.com/zarf-dev/zarf`).
   - **RFC3161 TSA:** `0` timestamps (Rekor v1 inclusion proof + SET only, because Zarf sets `UseSigningConfig: false`).
   ```bash
   zarf package verify oci://ghcr.io/zarf-dev/packages/v1beta1/init:v1.1.1 \
     --trusted-root corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     --certificate-identity "https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1"
   ```
2. **Deprecated `v1alpha1` Init Package** (`zarf-init-{amd64,arm64}-v1.1.1.tar.zst` / `oci://ghcr.io/zarf-dev/packages/init:v1.1.1`):
   - **Actual Fulcio SAN:** `https://github.com/zarf-dev/zarf/.github/workflows/release.yml@refs/tags/v1.1.1` (note: `skeleton/multi` is unsigned).
3. **`v1beta1` Init Component Configs** (`oci://ghcr.io/zarf-dev/components/init/*:v1.1.1`):
   - **Actual Fulcio SAN:** `https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1` (OCI 1.1 fallback-tag Sigstore bundle referrer; currently undocumented in `RELEASES.md`).
4. **Zarf Agent Container Image** (`ghcr.io/zarf-dev/zarf/agent:v1.1.1`, index `sha256:2c680d2675f3a467...`):
   - **Actual Trust Root:** Static **AWS KMS RSA-4096** key (`https://zarf.dev/cosign.pub`, SPKI SHA-256 hint `Yb7JFJqVtp+Z9G3YD/oB/C/vR4IGxpNfmzoqhJLImJw=`), Rekor v1 (`logIndex: 4431657786`), **1 RFC3161 TSA timestamp**, signed at **index digest only** (`linux/amd64` and `linux/arm64` unsigned).

---

## 3. TrustedRoot Freshness & Rekor Shard Rollover Audit

Running `zarf-trust diff-roots` compared Zarf `v1.1.1`'s `src/pkg/signing/embedded_trusted_root.json` (committed `2026-05-26`) against today's live Sigstore Public Good TUF target (`2026-12-17`):
- **SHA-256:** `6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66` (**byte-identical**).
- **Rekor shard rollover continuity:** Rekor v1 rolled from shard `1193050959916656506` (observed on `oss-crs-runner`, `scorecard`, `cosign`, `guac`) to active shard `4550998590437189948` (observed on `zarf v1.1.1` & `rekor v1.6.6`) under the **same** P-256 keyID `c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d`.
- **Actionable `#5823` failure diagnostic (`NC-08`):** When a custom or rotated `trusted_root.json` lacks the bundle's Rekor log keyID, `zarf-trust` prints the exact missing 64-char hex log keyID, log index, and available root keyIDs instead of an opaque "not enough verified log entries" error.

---

## 4. Concrete Code & Documentation Gaps Audited in Zarf `v1.1.1` (`main` `bc4e5080`)

| # | Area | Exact File & Line | Verified Technical Finding | Demonstrated Mitigation in `zarf-airgap-trust` |
|---|---|---|---|---|
| **1** | **Air-Gap Key+TSA/Tlog Bug** | `src/pkg/signing/cosign.go:369,436-448` + `layout/package.go:489-492` | Embedded `trusted_root.json` is skipped whenever `opts.Key != ""`. For key-signed bundles with Rekor tlog or auto-enabled TSA timestamps, Cosign's `verifyOfflineWithKey` returns `false` and invokes `cosign.TrustedRoot()`, attempting a **live TUF fetch** (`tuf-repo-cdn.sigstore.dev`) in an air-gap! | `internal/verifier/verifier.go` combines `root.TrustedMaterialCollection{trustedRoot, keyMat}` in `sigstore-go v1.3.0`; `NC-12` proves AWS KMS `zarf/agent:v1.1.1` (key+Rekor+TSA) verifies with `0` outbound HTTP. |
| **2** | **Hardcoded `IgnoreSCT: true`** | `src/pkg/signing/cosign.go:155,392,401` | Certificate Transparency SCT verification is hardcoded off with no CLI opt-in, even though `embedded_trusted_root.json` ships both Sigstore CT logs. | `zarf-trust` enables `verify.WithSignedCertificateTimestamps(1)` by default; `16/16` live keyless bundles pass SCT checks offline. |
| **3** | **Unexposed Fulcio Source-Ref Flags** | `src/pkg/signing/cosign.go:468-472` vs `src/cmd/package.go` | `cosign.go` forwards `CertGithubWorkflowRef/Repository/Sha`, yet CLI never exposes flags to pin Fulcio OID `1.3.6.1.4.1.57264.1.14` (`sourceRepositoryRef`). | `policy.SignerRule.SourceRepositoryRef` + `verify.NewCertificateIdentity` (`NC-03`). |
| **4** | **Pre-Signature `ProvenanceFiles` Smuggling** | `src/pkg/packager/layout/package.go:234-258,1034-1038` | `validatePackageIntegrity` runs *before* `VerifyPackageSignature` and excludes `Build.ProvenanceFiles` whenever `zarf.yaml` self-declares `signed: true`. Under `VerifyNever`/`VerifyIfPossible`, un-checksummed files can be smuggled. | `ValidateZarfDirSignatureFirst` (`NC-11`) only honors `provenanceFiles` after cryptographic verification passes. |
| **5** | **`verify oci://` Partial Pull Logging** | `src/cmd/package.go:2336,2351` + `layout/package.go:1051-1054` | Metadata-only pull sets `isPartial=true`, skipping component/image checksum checks while still printing `INF checksum verification status=PASSED`. | Clearly documented for consumers; `zarf-trust` verifies explicit manifest/layer digests. |
| **6** | **`publish oci:// -> oci://` Ignores `--verify`** | `src/cmd/package.go:1844,1915-1944` | Registers `--verify=always` and keyless flags, then bypasses them completely in `packager.PublishFromOCI`. | Documented as high-priority verification gap. |
| **7** | **`package sign` Missing `PreRunE` & `--key` Bypass** | `src/cmd/package.go:2093-2110,2225-2232` + `layout/package.go:343-347` | Omits `PreRunE: o.preRunE` (ignoring Viper `package.verify`); `--key --overwrite` skips existing-sig check unless `--verify=always`; duplicates `VersionRequirement` on re-sign. | Documented cleanly (no unsolicited PR opened per `#5719`/`#5812`). |
| **8** | **Cosign Credential-Helper Bloat (`#5763`)** | `go.mod:11-18` + `v1.1.1` release notes | Interim `replace` stubs required until Zarf migrates from `cosign/v3` to `sigstore-go` (`#5177`, `#5408`). | `make dep-audit` proves **0** Cosign / AWS / Azure / GCP SDK packages linked into `zarf-trust`. |
| **9** | **Docs / CLI Mismatches** | `.goreleaser.yaml:76-86`, `RELEASES.md:104-114`, `english.go:467,485`, `sboms.mdx:31,37` | `#5743` (`release.yml` vs `publish-v1beta1-init-package.yml`); `zarf package verify` on unsigned package fails despite docs; `zarf component verify` never auto-enables TSA; `syft packages` deprecated in Syft `v1.57.2`; `sboms.tar` vs `sboms/` inconsistency. | Tracked against `#5743`/`#5791` and Deliverable #4. |
