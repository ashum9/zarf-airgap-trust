package verifier

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ashum9/zarf-airgap-trust/internal/airgap"
	"github.com/ashum9/zarf-airgap-trust/internal/harvester"
	"github.com/ashum9/zarf-airgap-trust/internal/policy"
)

// TamperCaseResult records one executed cryptographic negative-control or
// air-gap enforcement test.
type TamperCaseResult struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Category        string `json:"category"` // "Digest", "Identity/OID", "Key", "Rekor/TSA", "Policy", "AirGap"
	TargetSource    string `json:"targetSource"`
	ZarfIssueRef    string `json:"zarfIssueRef"`
	ExpectedOutcome string `json:"expectedOutcome"` // "REJECT" or "PASS_OFFLINE"
	ActualOutcome   string `json:"actualOutcome"`
	Passed          bool   `json:"passed"`
	Evidence        string `json:"evidence"`
}

// TamperAuditReport is written to results/tamper_matrix.json.
type TamperAuditReport struct {
	GeneratedAt         time.Time          `json:"generatedAt"`
	TotalControls       int                `json:"totalControls"`
	PassedControls      int                `json:"passedControls"`
	AirGapEnforced      bool               `json:"airGapEnforced"`
	OutboundHTTPBlocked int64              `json:"outboundHTTPBlocked"`
	Cases               []TamperCaseResult `json:"cases"`
}

// RunTamperSuite executes all 12 real cryptographic negative-control & air-gap
// invariant checks against the live-harvested offline corpus under a panicking
// PoisonTransport (proving zero outbound network calls), asserting the exact
// cryptographic failure reason for every negative control.
func RunTamperSuite(baseDir, corpusDir, trustedRootPath string) (*TamperAuditReport, error) {
	guard, restore := airgap.Install(true)
	defer restore()

	eng, err := NewEngine(trustedRootPath, baseDir)
	if err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "zarf-trust-tamper-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	loadEvidence := func(id string) (harvester.TargetEvidence, string, error) {
		tDir := filepath.Join(corpusDir, "targets", id)
		raw, rerr := os.ReadFile(filepath.Join(tDir, "evidence.json"))
		if rerr != nil {
			return harvester.TargetEvidence{}, "", rerr
		}
		var ev harvester.TargetEvidence
		if uerr := json.Unmarshal(raw, &ev); uerr != nil {
			return harvester.TargetEvidence{}, "", uerr
		}
		return ev, tDir, nil
	}

	var cases []TamperCaseResult

	v1bEv, v1bDir, err := loadEvidence("zarf-init-v1beta1-v1.1.1")
	if err != nil {
		return nil, fmt.Errorf("load zarf-init-v1beta1 evidence: %w", err)
	}
	v1bPkg := firstSignedZarfPkg(v1bEv)
	v1bBundle := filepath.Join(v1bDir, v1bPkg.BundleSigFile)
	v1bZarfYAMLBytes, err := os.ReadFile(filepath.Join(v1bDir, v1bPkg.ZarfYAMLFile))
	if err != nil {
		return nil, err
	}
	v1bDigest := sha256.Sum256(v1bZarfYAMLBytes)
	v1bDigestHex := hex.EncodeToString(v1bDigest[:])

	// NC-01: 1-bit flip in zarf.yaml digest -> must fail specifically on digest mismatch.
	flipped := v1bDigest
	flipped[0] ^= 0x01
	r1 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          v1bBundle,
		ArtifactDigestHex:   hex.EncodeToString(flipped[:]),
		Scope:               "nc-01-digest-flip",
		Method:              "keyless",
		CertificateIssuer:   "https://token.actions.githubusercontent.com",
		CertificateIdentity: "https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1",
		RequireSCT:          true,
		RequireTlog:         true,
	})
	cases = append(cases, TamperCaseResult{
		ID:              "NC-01",
		Name:            "1-bit artifact digest flip (zarf.yaml)",
		Category:        "Digest",
		TargetSource:    "zarf-init-v1beta1-v1.1.1",
		ZarfIssueRef:    "ZEP-0053",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r1.Verified),
		Passed:          !r1.Verified && strings.Contains(r1.FailureReason, "artifact does not match digest"),
		Evidence:        trimErr(r1.FailureReason),
	})

	// NC-02: Zarf #5743 exact documented SAN mismatch (release.yml vs publish-v1beta1-init-package.yml).
	r2 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          v1bBundle,
		ArtifactDigestHex:   v1bDigestHex,
		Scope:               "nc-02-5743-san-mismatch",
		Method:              "keyless",
		CertificateIssuer:   "https://token.actions.githubusercontent.com",
		CertificateIdentity: "https://github.com/zarf-dev/zarf/.github/workflows/release.yml@refs/tags/v1.1.1",
		RequireSCT:          true,
		RequireTlog:         true,
	})
	cases = append(cases, TamperCaseResult{
		ID:              "NC-02",
		Name:            "Zarf #5743 documented SAN mismatch (release.yml vs v1beta1)",
		Category:        "Identity/OID",
		TargetSource:    "zarf-init-v1beta1-v1.1.1",
		ZarfIssueRef:    "zarf#5743",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r2.Verified),
		Passed:          !r2.Verified && strings.Contains(r2.FailureReason, "expected SAN value"),
		Evidence:        trimErr(r2.FailureReason),
	})

	// NC-03: Reusable-workflow SourceRepositoryRef OID 1.3.6.1.4.1.57264.1.14 spoofing guard (#5743).
	r3 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          v1bBundle,
		ArtifactDigestHex:   v1bDigestHex,
		Scope:               "nc-03-source-ref-oid-spoof",
		Method:              "keyless",
		CertificateIssuer:   "https://token.actions.githubusercontent.com",
		CertificateIdentity: "https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1",
		SourceRepositoryURI: "https://github.com/zarf-dev/zarf",
		SourceRepositoryRef: "refs/tags/v9.9.9-expected-release",
		RequireSCT:          true,
		RequireTlog:         true,
	})
	cases = append(cases, TamperCaseResult{
		ID:              "NC-03",
		Name:            "Reusable-workflow source_repository_ref OID spoof guard",
		Category:        "Identity/OID",
		TargetSource:    "zarf-init-v1beta1-v1.1.1",
		ZarfIssueRef:    "zarf#5743 (OID .1.14)",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r3.Verified),
		Passed:          !r3.Verified && strings.Contains(r3.FailureReason, "expected SourceRepositoryRef"),
		Evidence:        trimErr(r3.FailureReason),
	})

	// NC-04: Wrong OIDC issuer on real Scorecard v5.7.0 bundle.
	scEv, scDir, err := loadEvidence("openssf-scorecard-v5.7.0")
	if err != nil {
		return nil, err
	}
	scRef := scEv.IndexReferrers[0]
	r4 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          filepath.Join(scDir, scRef.BundleFile),
		ArtifactDigestHex:   strings.TrimPrefix(scRef.SubjectDigest, "sha256:"),
		Scope:               "nc-04-wrong-issuer",
		Method:              "keyless",
		CertificateIssuer:   "https://accounts.google.com",
		CertificateIdentity: "https://github.com/ossf/scorecard/.github/workflows/publishimage.yml@refs/tags/v5.7.0",
		RequireSCT:          true,
		RequireTlog:         true,
	})
	cases = append(cases, TamperCaseResult{
		ID:              "NC-04",
		Name:            "Wrong OIDC issuer (Google vs GitHub Actions)",
		Category:        "Identity/OID",
		TargetSource:    "openssf-scorecard-v5.7.0",
		ZarfIssueRef:    "zarf#4899",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r4.Verified),
		Passed:          !r4.Verified && strings.Contains(r4.FailureReason, "expected issuer value"),
		Evidence:        trimErr(r4.FailureReason),
	})

	// NC-05: Real sigstore/rekor repo stale .github/workflows/cosign.pub key mismatch trap!
	rkEv, rkDir, err := loadEvidence("sigstore-rekor-server-v1.6.6")
	if err != nil {
		return nil, err
	}
	var rkKeyRef harvester.ReferrerArtifact
	for _, ref := range rkEv.IndexReferrers {
		if strings.Contains(ref.DSSEPredicateType, "cosign/sign") {
			rkKeyRef = ref
			break
		}
	}
	r5 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:        filepath.Join(rkDir, rkKeyRef.BundleFile),
		ArtifactDigestHex: strings.TrimPrefix(rkKeyRef.SubjectDigest, "sha256:"),
		Scope:             "nc-05-rekor-stale-cosign-pub",
		Method:            "key",
		PublicKeyPath:     "corpus/trust_roots/rekor_repo_stale_cosign.pub",
		RequireTlog:       true,
		RequireTSA:        true,
	})
	hasHintDiag := false
	ev5 := trimErr(r5.FailureReason)
	for _, d := range r5.Diagnostics {
		if strings.Contains(d, "public key hint mismatch") {
			hasHintDiag = true
			ev5 = d + " | sigstore-go: " + trimErr(r5.FailureReason)
		}
	}
	cases = append(cases, TamperCaseResult{
		ID:              "NC-05",
		Name:            "Wrong static/KMS key (rekor repo stale cosign.pub vs GCP KMS)",
		Category:        "Key",
		TargetSource:    "sigstore-rekor-server-v1.6.6",
		ZarfIssueRef:    "Deliverable #4 (Rekor)",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r5.Verified),
		Passed:          !r5.Verified && hasHintDiag,
		Evidence:        trimErr(ev5),
	})

	// NC-06: Stripped Rekor tlog + stripped TSA with RequireObserverTime=true (RequireTlog=false)
	// so sigstore-go explicitly exercises observer-timestamp verification on the expired Fulcio cert!
	strippedPath := filepath.Join(tmpDir, "stripped_tlog.json")
	if err := stripTlogAndTSA(v1bBundle, strippedPath); err != nil {
		return nil, err
	}
	r6 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          strippedPath,
		ArtifactDigestHex:   v1bDigestHex,
		Scope:               "nc-06-stripped-tlog-tsa",
		Method:              "keyless",
		CertificateIssuer:   "https://token.actions.githubusercontent.com",
		CertificateIdentity: "https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1",
		RequireSCT:          true,
		RequireTlog:         false,
		RequireObserverTime: true,
	})
	cases = append(cases, TamperCaseResult{
		ID:              "NC-06",
		Name:            "Stripped Rekor tlog & TSA (no verified observer timestamp)",
		Category:        "Rekor/TSA",
		TargetSource:    "zarf-init-v1beta1-v1.1.1",
		ZarfIssueRef:    "ZEP-0053",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r6.Verified),
		Passed:          !r6.Verified && strings.Contains(r6.FailureReason, "failed to verify timestamps"),
		Evidence:        trimErr(r6.FailureReason),
	})

	// NC-07: Corrupted Rekor Merkle inclusion proof ONLY (SET kept intact so
	// sigstore-go actually executes tlog.VerifyInclusion Merkle/checkpoint checks!).
	crsEv, crsDir, err := loadEvidence("openssf-oss-crs-runner-latest")
	if err != nil {
		return nil, err
	}
	crsRef := crsEv.IndexReferrers[0]
	corruptProofPath := filepath.Join(tmpDir, "corrupt_rekor_merkle_only.json")
	if err := corruptRekorMerkleProofOnly(filepath.Join(crsDir, crsRef.BundleFile), corruptProofPath); err != nil {
		return nil, err
	}
	r7 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          corruptProofPath,
		ArtifactDigestHex:   strings.TrimPrefix(crsRef.SubjectDigest, "sha256:"),
		Scope:               "nc-07-corrupt-rekor-merkle",
		Method:              "keyless",
		CertificateIssuer:   "https://token.actions.githubusercontent.com",
		CertificateIdentity: "https://github.com/ossf/oss-crs-actions/.github/workflows/oss-crs-image.yaml@refs/heads/main",
		RequireSCT:          true,
		RequireTlog:         true,
	})
	cases = append(cases, TamperCaseResult{
		ID:              "NC-07",
		Name:            "Corrupted Rekor Merkle inclusion proof (valid SET kept)",
		Category:        "Rekor/TSA",
		TargetSource:    "openssf-oss-crs-runner-latest",
		ZarfIssueRef:    "ZEP-0053",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r7.Verified),
		Passed:          !r7.Verified && strings.Contains(r7.FailureReason, "calculated root"),
		Evidence:        trimErr(r7.FailureReason),
	})

	// NC-08: Unknown Rekor log keyID in stale/custom trusted_root.json -> actionable hex log-ID diagnostic (#5823).
	strippedRootPath := filepath.Join(tmpDir, "missing_rekor_v1_root.json")
	if err := removeRekorV1FromTrustedRoot(trustedRootPath, strippedRootPath); err != nil {
		return nil, err
	}
	staleEng, err := NewEngine(strippedRootPath, baseDir)
	if err != nil {
		return nil, err
	}
	r8 := staleEng.VerifyBundle(VerifyBundleOptions{
		BundlePath:          v1bBundle,
		ArtifactDigestHex:   v1bDigestHex,
		Scope:               "nc-08-missing-rekor-log-id",
		Method:              "keyless",
		CertificateIssuer:   "https://token.actions.githubusercontent.com",
		CertificateIdentity: "https://github.com/zarf-dev/zarf/.github/workflows/publish-v1beta1-init-package.yml@refs/tags/v1.1.1",
		RequireSCT:          true,
		RequireTlog:         true,
	})
	hasDiag := len(r8.Diagnostics) == 1 && strings.Contains(r8.Diagnostics[0], "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d")
	ev8 := trimErr(r8.FailureReason)
	if hasDiag {
		ev8 = r8.Diagnostics[0]
	}
	cases = append(cases, TamperCaseResult{
		ID:              "NC-08",
		Name:            "Missing Rekor log keyID diagnostic on stale trusted_root",
		Category:        "Rekor/TSA",
		TargetSource:    "zarf-init-v1beta1-v1.1.1",
		ZarfIssueRef:    "zarf#5823",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   verdictLabel(r8.Verified),
		Passed:          !r8.Verified && hasDiag,
		Evidence:        ev8,
	})

	// NC-09: Unsigned BuildKit attestation-manifest rejected under strict keyless policy (osv-scanner v2.8.0).
	osvEv, osvDir, err := loadEvidence("google-osv-scanner-v2.8.0")
	if err != nil {
		return nil, err
	}
	strictPol := &policy.TrustPolicy{
		DefaultUnmatched: policy.UnmatchedFailClosed,
		RequireTlog:      true,
		Signers: []policy.SignerRule{{
			Name:                "strict-osv-scanner",
			MatchRef:            "ghcr.io/google/osv-scanner:*",
			Method:              "keyless",
			CertificateIssuer:   "https://token.actions.githubusercontent.com",
			CertificateIdentity: "https://github.com/google/osv-scanner/.github/workflows/release.yml@refs/tags/v2.8.0",
		}},
	}
	r9 := eng.VerifyTarget(osvEv, osvDir, strictPol)
	cases = append(cases, TamperCaseResult{
		ID:              "NC-09",
		Name:            "Unsigned BuildKit attestation-manifest rejected (osv-scanner)",
		Category:        "Policy",
		TargetSource:    "google-osv-scanner-v2.8.0",
		ZarfIssueRef:    "ZEP-0080",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   map[bool]string{true: "REJECTED", false: r9.OverallStatus}[r9.OverallStatus == "FAILED"],
		Passed:          r9.OverallStatus == "FAILED" && r9.UnsignedBuildKitCount > 0 && strings.Contains(r9.Error, "no Sigstore bundles found"),
		Evidence:        fmt.Sprintf("%d unsigned BuildKit attestation-manifests present; rejected (%s)", r9.UnsignedBuildKitCount, r9.Error),
	})

	// NC-10: ZEP-0038 (proposals#40) unmatched image rejected under fail-closed policy.
	_, matchErr := strictPol.Match("ghcr.io/untrusted/sidecar:v1.0.0")
	cases = append(cases, TamperCaseResult{
		ID:              "NC-10",
		Name:            "Unmatched image glob rejected by fail-closed policy",
		Category:        "Policy",
		TargetSource:    "ghcr.io/untrusted/sidecar:v1.0.0",
		ZarfIssueRef:    "ZEP-0038 (proposals#40)",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   map[bool]string{true: "REJECTED", false: "ALLOWED"}[matchErr != nil],
		Passed:          matchErr != nil && strings.Contains(matchErr.Error(), "fail-closed"),
		Evidence:        trimErr(fmt.Sprint(matchErr)),
	})

	// NC-11: Pre-signature Build.ProvenanceFiles smuggling blocked (including nested subdirectory!).
	smuggleDir := filepath.Join(tmpDir, "smuggle_pkg")
	if err := os.MkdirAll(filepath.Join(smuggleDir, "components"), 0o755); err != nil {
		return nil, err
	}
	_ = os.WriteFile(filepath.Join(smuggleDir, "zarf.yaml"), []byte("apiVersion: zarf.dev/v1beta1\nkind: ZarfPackageConfig\nbuild:\n  signed: true\n  provenanceFiles:\n    - components/smuggled.sh\n"), 0o644)
	_ = os.WriteFile(filepath.Join(smuggleDir, "checksums.txt"), []byte(""), 0o644)
	_ = os.WriteFile(filepath.Join(smuggleDir, "components", "smuggled.sh"), []byte("#!/bin/sh\necho pwned\n"), 0o644)
	smuggleErr := ValidateZarfDirSignatureFirst(smuggleDir, false)
	cases = append(cases, TamperCaseResult{
		ID:              "NC-11",
		Name:            "Pre-signature Build.ProvenanceFiles smuggling blocked",
		Category:        "Policy",
		TargetSource:    "synthetic-zarf-pkg",
		ZarfIssueRef:    "layout/package.go:1034",
		ExpectedOutcome: "REJECT",
		ActualOutcome:   map[bool]string{true: "REJECTED", false: "ALLOWED"}[smuggleErr != nil],
		Passed:          smuggleErr != nil && strings.Contains(smuggleErr.Error(), "components/smuggled.sh"),
		Evidence:        trimErr(fmt.Sprint(smuggleErr)),
	})

	// NC-12: Real AWS KMS key + Rekor + TSA verification (zarf/agent:v1.1.1) passes 100% offline under panicking PoisonTransport!
	agEv, agDir, err := loadEvidence("zarf-agent-v1.1.1")
	if err != nil {
		return nil, err
	}
	agRef := agEv.IndexReferrers[0]
	r12 := eng.VerifyBundle(VerifyBundleOptions{
		BundlePath:        filepath.Join(agDir, agRef.BundleFile),
		ArtifactDigestHex: strings.TrimPrefix(agRef.SubjectDigest, "sha256:"),
		Scope:             "nc-12-airgap-kms-rekor-tsa",
		Method:            "key",
		PublicKeyPath:     "corpus/trust_roots/zarf_agent_cosign.pub",
		RequireTlog:       true,
		RequireTSA:        true,
	})
	probeGuard := &airgap.PoisonTransport{PanicOnRequest: false}
	probeClient := &http.Client{Transport: probeGuard}
	_, probeErr := probeClient.Get("https://tuf-repo-cdn.sigstore.dev/timestamp.json")
	cases = append(cases, TamperCaseResult{
		ID:              "NC-12",
		Name:            "AWS KMS key + Rekor + TSA offline verify (0 outbound HTTP)",
		Category:        "AirGap",
		TargetSource:    "zarf-agent-v1.1.1",
		ZarfIssueRef:    "cosign.go:436-448",
		ExpectedOutcome: "PASS_OFFLINE",
		ActualOutcome:   map[bool]string{true: "PASS_OFFLINE", false: "FAILED"}[r12.Verified && guard.BlockedCount() == 0],
		Passed:          r12.Verified && guard.BlockedCount() == 0 && probeErr != nil && probeGuard.BlockedCount() == 1,
		Evidence:        fmt.Sprintf("verified=%v, rekorLogIndex=%d, tsaCount=%d, outboundHTTP=%d (PoisonTransport active)", r12.Verified, r12.RekorLogIndex, r12.RFC3161TimestampCount, guard.BlockedCount()),
	})

	passed := 0
	for _, c := range cases {
		if c.Passed {
			passed++
		}
	}
	return &TamperAuditReport{
		GeneratedAt:         time.Now().UTC(),
		TotalControls:       len(cases),
		PassedControls:      passed,
		AirGapEnforced:      true,
		OutboundHTTPBlocked: guard.BlockedCount(),
		Cases:               cases,
	}, nil
}

func firstSignedZarfPkg(ev harvester.TargetEvidence) harvester.ZarfEmbeddedPackage {
	for _, zp := range ev.ZarfEmbeddedPackages {
		if zp.HasBundleSig && !zp.IsSkeleton {
			return zp
		}
	}
	return harvester.ZarfEmbeddedPackage{}
}

func verdictLabel(verified bool) string {
	if verified {
		return "VERIFIED"
	}
	return "REJECTED"
}

func trimErr(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 180 {
		return s[:177] + "..."
	}
	return s
}

func stripTlogAndTSA(srcPath, dstPath string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if vm, ok := m["verificationMaterial"].(map[string]any); ok {
		vm["tlogEntries"] = []any{}
		vm["timestampVerificationData"] = map[string]any{}
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, 0o644)
}

// corruptRekorMerkleProofOnly flips a byte in inclusionProof.hashes[0] while
// leaving inclusionPromise.signedEntryTimestamp completely intact so sigstore-go
// executes tlog.VerifyInclusion (Merkle root proof) instead of bailing on SET!
func corruptRekorMerkleProofOnly(srcPath, dstPath string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if vm, ok := m["verificationMaterial"].(map[string]any); ok {
		if entries, ok := vm["tlogEntries"].([]any); ok && len(entries) > 0 {
			if e0, ok := entries[0].(map[string]any); ok {
				if ip, ok := e0["inclusionProof"].(map[string]any); ok {
					if hashes, ok := ip["hashes"].([]any); ok && len(hashes) > 0 {
						if h0, ok := hashes[0].(string); ok {
							if decoded, derr := base64.StdEncoding.DecodeString(h0); derr == nil && len(decoded) > 0 {
								decoded[0] ^= 0xff
								hashes[0] = base64.StdEncoding.EncodeToString(decoded)
							}
						}
					}
				}
			}
		}
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, 0o644)
}

func removeRekorV1FromTrustedRoot(srcPath, dstPath string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	if tlogs, ok := m["tlogs"].([]any); ok {
		var kept []any
		for _, item := range tlogs {
			if tl, ok := item.(map[string]any); ok {
				baseURL, _ := tl["baseUrl"].(string)
				if strings.Contains(baseURL, "rekor.sigstore.dev") && !strings.Contains(baseURL, "log2025") {
					continue
				}
			}
			kept = append(kept, item)
		}
		m["tlogs"] = kept
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, 0o644)
}
