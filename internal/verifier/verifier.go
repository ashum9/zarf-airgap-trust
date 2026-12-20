// Package verifier implements pure-Go offline cryptographic verification built
// directly on github.com/sigstore/sigstore-go v1.3.0 (matching Zarf v1.1.1's
// go.mod) with zero Cosign CLI dependencies and zero network calls.
package verifier

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"gopkg.in/yaml.v3"

	"github.com/ashum9/zarf-airgap-trust/internal/harvester"
	"github.com/ashum9/zarf-airgap-trust/internal/policy"
)

// BundleCheckResult captures complete cryptographic telemetry for a single
// Sigstore bundle verification attempt.
type BundleCheckResult struct {
	Scope                  string   `json:"scope"`
	BundleFile             string   `json:"bundleFile"`
	SubjectDigest          string   `json:"subjectDigest"`
	Verified               bool     `json:"verified"`
	Method                 string   `json:"method"` // "keyless" or "key"
	PredicateType          string   `json:"predicateType,omitempty"`
	CertificateSAN         string   `json:"certificateSAN,omitempty"`
	CertificateIssuer      string   `json:"certificateIssuer,omitempty"`
	SourceRepositoryURI    string   `json:"sourceRepositoryURI,omitempty"`
	SourceRepositoryRef    string   `json:"sourceRepositoryRef,omitempty"`
	BuildConfigURI         string   `json:"buildConfigURI,omitempty"`
	PublicKeyHint          string   `json:"publicKeyHint,omitempty"`
	ConfiguredKeyHint      string   `json:"configuredKeyHint,omitempty"`
	SCTVerified            bool     `json:"sctVerified"`
	RekorLogIndex          int64    `json:"rekorLogIndex,omitempty"`
	RekorLogIDHex          string   `json:"rekorLogIDHex,omitempty"`
	RekorHasInclusionProof bool     `json:"rekorHasInclusionProof"`
	RekorHasSET            bool     `json:"rekorHasSET"`
	RFC3161TimestampCount  int      `json:"rfc3161TimestampCount"`
	VerifiedTimestamp      string   `json:"verifiedTimestamp,omitempty"`
	FailureReason          string   `json:"failureReason,omitempty"`
	Diagnostics            []string `json:"diagnostics,omitempty"`
}

// TargetVerificationResult aggregates all bundle, legacy, BuildKit, and policy
// checks for one harvested target.
type TargetVerificationResult struct {
	TargetID                  string              `json:"targetID"`
	Project                   string              `json:"project"`
	Ecosystem                 string              `json:"ecosystem"`
	Reference                 string              `json:"reference"`
	Kind                      string              `json:"kind"`
	RootDigest                string              `json:"rootDigest"`
	IsMultiArchIndex          bool                `json:"isMultiArchIndex"`
	MatchedRule               string              `json:"matchedRule,omitempty"`
	ExpectedMethod            string              `json:"expectedMethod,omitempty"`
	OverallStatus             string              `json:"overallStatus"` // "VERIFIED", "EXPECTED_UNSIGNED", "LEGACY_SET_ONLY", "FAILED"
	NativeReferrersHTTP       int                 `json:"nativeReferrersHTTP"`
	FallbackTagUsed           bool                `json:"fallbackTagUsed"`
	ORASEmptyTypeTrapHit      bool                `json:"orasEmptyTypeTrapHit"`
	HasIndexSignature         bool                `json:"hasIndexSignature"`
	HasPerPlatformSignature   bool                `json:"hasPerPlatformSignature"`
	PerPlatformSignedArches   []string            `json:"perPlatformSignedArches,omitempty"`
	UnsignedPlatforms         []string            `json:"unsignedPlatforms,omitempty"`
	UnsignedBuildKitCount     int                 `json:"unsignedBuildKitCount"`
	LegacyCosignArtifactCount int                 `json:"legacyCosignArtifactCount"`
	HasRFC3161TSA             bool                `json:"hasRFC3161TSA"`
	TSABundleCount            int                 `json:"tsaBundleCount"`
	HasSLSAProvenance         bool                `json:"hasSLSAProvenance"`
	HasSignedSBOM             bool                `json:"hasSignedSBOM"`
	HasUnsignedLegacySBOM     bool                `json:"hasUnsignedLegacySBOM"`
	BundleResults             []BundleCheckResult `json:"bundleResults,omitempty"`
	Notes                     []string            `json:"notes,omitempty"`
	Error                     string              `json:"error,omitempty"`
}

// OfflineVerificationReport is persisted to results/offline_verification_report.json.
type OfflineVerificationReport struct {
	GeneratedAt           time.Time                  `json:"generatedAt"`
	TrustedRootPath       string                     `json:"trustedRootPath"`
	PolicyPath            string                     `json:"policyPath"`
	AirGapEnforced        bool                       `json:"airGapEnforced"`
	OutboundHTTPBlocked   int64                      `json:"outboundHTTPBlocked"`
	TotalTargets          int                        `json:"totalTargets"`
	VerifiedTargets       int                        `json:"verifiedTargets"`
	ExpectedUnsignedCount int                        `json:"expectedUnsignedCount"`
	LegacyControlCount    int                        `json:"legacyControlCount"`
	FailedTargets         int                        `json:"failedTargets"`
	TotalBundlesChecked   int                        `json:"totalBundlesChecked"`
	TotalBundlesVerified  int                        `json:"totalBundlesVerified"`
	Targets               []TargetVerificationResult `json:"targets"`
}

// TrustedRootDiff compares two Sigstore TrustedRoot JSON snapshots semantically.
type TrustedRootDiff struct {
	LeftPath       string   `json:"leftPath"`
	RightPath      string   `json:"rightPath"`
	LeftSHA256     string   `json:"leftSHA256"`
	RightSHA256    string   `json:"rightSHA256"`
	ByteIdentical  bool     `json:"byteIdentical"`
	LeftTLogIDs    []string `json:"leftTLogIDs"`
	RightTLogIDs   []string `json:"rightTLogIDs"`
	LeftCTLogIDs   []string `json:"leftCTLogIDs"`
	RightCTLogIDs  []string `json:"rightCTLogIDs"`
	LeftFulcioCAs  int      `json:"leftFulcioCAs"`
	RightFulcioCAs int      `json:"rightFulcioCAs"`
	LeftTSAs       int      `json:"leftTSAs"`
	RightTSAs      int      `json:"rightTSAs"`
	AddedTLogIDs   []string `json:"addedTLogIDs,omitempty"`
	RemovedTLogIDs []string `json:"removedTLogIDs,omitempty"`
	Summary        string   `json:"summary"`
}

// Engine executes offline verification against a pinned TrustedRoot.
type Engine struct {
	TrustedRoot     *root.TrustedRoot
	TrustedRootPath string
	BaseDir         string
}

// NewEngine loads an offline Sigstore TrustedRoot JSON file (zero network).
func NewEngine(trustedRootPath, baseDir string) (*Engine, error) {
	tr, err := root.NewTrustedRootFromPath(trustedRootPath)
	if err != nil {
		return nil, fmt.Errorf("load offline trusted root %s: %w", trustedRootPath, err)
	}
	return &Engine{
		TrustedRoot:     tr,
		TrustedRootPath: trustedRootPath,
		BaseDir:         baseDir,
	}, nil
}

// LoadPublicKeyMaterial parses a PEM-encoded public key (RSA, ECDSA P-256/P-384/P-521,
// or Ed25519) into a Sigstore TrustedPublicKeyMaterial keyed by its SPKI SHA-256 base64 hint.
func LoadPublicKeyMaterial(pemPath string) (*root.TrustedPublicKeyMaterial, string, error) {
	raw, err := os.ReadFile(pemPath)
	if err != nil {
		return nil, "", fmt.Errorf("read public key %s: %w", pemPath, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, "", fmt.Errorf("no PEM block found in %s", pemPath)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("parse PKIX public key %s: %w", pemPath, err)
	}
	spkiSum := sha256.Sum256(block.Bytes)
	hint := base64.StdEncoding.EncodeToString(spkiSum[:])

	hashAlg := defaultHashForKey(pub)
	sigVerifier, err := signature.LoadVerifier(pub, hashAlg)
	if err != nil {
		return nil, "", fmt.Errorf("load signature verifier for %s: %w", pemPath, err)
	}
	ek := root.NewExpiringKey(sigVerifier, time.Time{}, time.Time{})
	mat := root.NewTrustedPublicKeyMaterial(func(keyID string) (root.TimeConstrainedVerifier, error) {
		if keyID == "" || keyID == hint {
			return ek, nil
		}
		return nil, fmt.Errorf("bundle key hint %q does not match pinned public key hint %q (%s)", keyID, hint, filepath.Base(pemPath))
	})
	return mat, hint, nil
}

func defaultHashForKey(pub crypto.PublicKey) crypto.Hash {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P384():
			return crypto.SHA384
		case elliptic.P521():
			return crypto.SHA512
		default:
			return crypto.SHA256
		}
	case ed25519.PublicKey:
		return crypto.Hash(0)
	default:
		return crypto.SHA256
	}
}

// VerifyBundleOptions configures one offline bundle verification call.
type VerifyBundleOptions struct {
	BundlePath            string
	ArtifactDigestHex     string // hex SHA-256 digest without "sha256:" prefix
	Scope                 string
	Method                string // "keyless", "key", or "dual"
	CertificateIssuer     string
	CertificateIdentity   string
	CertificateIdentRe    string
	SourceRepositoryURI   string
	SourceRepositoryRef   string
	PublicKeyPath         string
	PublicKeyHint         string
	RequireSCT            bool
	RequireTlog           bool
	RequireTSA            bool
	RequireObserverTime   bool // if true, enforces WithObserverTimestamps(1) even when RequireTlog=false
}

// VerifyBundle runs real sigstore-go v1.3.0 cryptographic verification offline.
func (e *Engine) VerifyBundle(opts VerifyBundleOptions) BundleCheckResult {
	res := BundleCheckResult{
		Scope:         opts.Scope,
		BundleFile:    filepath.Base(opts.BundlePath),
		SubjectDigest: "sha256:" + opts.ArtifactDigestHex,
		Method:        opts.Method,
	}

	b, err := bundle.LoadJSONFromPath(opts.BundlePath)
	if err != nil {
		res.FailureReason = fmt.Sprintf("load sigstore bundle: %v", err)
		return res
	}

	// Extract pre-verification metadata & Rekor log IDs once (#5823).
	inspectBundleMetadata(b, e.TrustedRoot, &res)

	digestBytes, err := hex.DecodeString(strings.TrimPrefix(opts.ArtifactDigestHex, "sha256:"))
	if err != nil || len(digestBytes) != 32 {
		res.FailureReason = fmt.Sprintf("invalid sha256 digest %q", opts.ArtifactDigestHex)
		return res
	}

	// Determine whether bundle is keyless (cert) or static key and STRICTLY enforce opts.Method!
	vc, err := b.VerificationContent()
	if err != nil {
		res.FailureReason = fmt.Sprintf("read bundle verification content: %v", err)
		return res
	}
	hasCert := vc.Certificate() != nil
	actualMethod := "key"
	if hasCert {
		actualMethod = "keyless"
	}
	switch opts.Method {
	case "keyless":
		if !hasCert {
			res.Method = actualMethod
			res.FailureReason = "policy requires keyless Fulcio bundle, but bundle contains static public-key material"
			return res
		}
	case "key":
		if hasCert {
			res.Method = actualMethod
			res.FailureReason = "policy requires static/KMS public-key bundle, but bundle contains keyless Fulcio certificate"
			return res
		}
	case "dual":
		// Both keyless and static-key bundles are accepted per-bundle;
		// VerifyTarget enforces that BOTH roots succeed across the target.
	default:
		res.Method = actualMethod
		res.FailureReason = fmt.Sprintf("unsupported verification method %q", opts.Method)
		return res
	}
	res.Method = actualMethod

	var trustedMaterial root.TrustedMaterial = e.TrustedRoot
	if !hasCert {
		if opts.PublicKeyPath == "" {
			res.FailureReason = "bundle uses static public key but no publicKeyPath was supplied"
			return res
		}
		keyPath := opts.PublicKeyPath
		if !filepath.IsAbs(keyPath) && e.BaseDir != "" {
			keyPath = filepath.Join(e.BaseDir, keyPath)
		}
		keyMat, configuredHint, kerr := LoadPublicKeyMaterial(keyPath)
		if kerr != nil {
			res.FailureReason = kerr.Error()
			return res
		}
		res.ConfiguredKeyHint = configuredHint
		if opts.PublicKeyHint != "" && configuredHint != opts.PublicKeyHint {
			res.FailureReason = fmt.Sprintf("configured public key hint %q does not match policy publicKeyHint %q", configuredHint, opts.PublicKeyHint)
			return res
		}
		if res.PublicKeyHint != "" && res.PublicKeyHint != configuredHint {
			res.Diagnostics = append(res.Diagnostics, fmt.Sprintf(
				"public key hint mismatch: bundle hint=%s vs configured %s hint=%s",
				res.PublicKeyHint, filepath.Base(keyPath), configuredHint,
			))
		}
		// CRITICAL: Combine TrustedRoot (Rekor + TSA!) AND TrustedPublicKeyMaterial
		// in TrustedMaterialCollection so key-signed bundles with Rekor/TSA verify
		// 100% offline — directly demonstrating the fix to Zarf v1.1.1 cosign.go:436!
		trustedMaterial = root.TrustedMaterialCollection{e.TrustedRoot, keyMat}
	}

	var vOpts []verify.VerifierOption
	if hasCert && opts.RequireSCT {
		vOpts = append(vOpts, verify.WithSignedCertificateTimestamps(1))
	}
	if opts.RequireTlog {
		vOpts = append(vOpts, verify.WithTransparencyLog(1))
	}
	if opts.RequireTSA {
		vOpts = append(vOpts, verify.WithSignedTimestamps(1))
	} else if opts.RequireTlog || opts.RequireObserverTime {
		vOpts = append(vOpts, verify.WithObserverTimestamps(1))
	} else {
		vOpts = append(vOpts, verify.WithNoObserverTimestamps())
	}

	sev, err := verify.NewVerifier(trustedMaterial, vOpts...)
	if err != nil {
		res.FailureReason = fmt.Sprintf("create sigstore-go verifier: %v", err)
		return res
	}

	var polOpt verify.PolicyOption
	if hasCert {
		sanMatcher, err := verify.NewSANMatcher(opts.CertificateIdentity, opts.CertificateIdentRe)
		if err != nil {
			res.FailureReason = fmt.Sprintf("invalid SAN matcher: %v", err)
			return res
		}
		issuerMatcher, err := verify.NewIssuerMatcher(opts.CertificateIssuer, "")
		if err != nil {
			res.FailureReason = fmt.Sprintf("invalid issuer matcher: %v", err)
			return res
		}
		exts := certificate.Extensions{
			SourceRepositoryURI: opts.SourceRepositoryURI,
			SourceRepositoryRef: opts.SourceRepositoryRef,
		}
		certID, err := verify.NewCertificateIdentity(sanMatcher, issuerMatcher, exts)
		if err != nil {
			res.FailureReason = fmt.Sprintf("create certificate identity: %v", err)
			return res
		}
		polOpt = verify.WithCertificateIdentity(certID)
	} else {
		polOpt = verify.WithKey()
	}

	pb := verify.NewPolicy(
		verify.WithArtifactDigest("sha256", digestBytes),
		polOpt,
	)

	verRes, err := sev.Verify(b, pb)
	if err != nil {
		res.FailureReason = err.Error()
		return res
	}

	res.Verified = true
	if hasCert && opts.RequireSCT {
		res.SCTVerified = true
	}
	if verRes.Signature != nil && verRes.Signature.Certificate != nil {
		sum := verRes.Signature.Certificate
		res.CertificateSAN = sum.SubjectAlternativeName
		res.CertificateIssuer = sum.Issuer
		res.SourceRepositoryURI = sum.SourceRepositoryURI
		res.SourceRepositoryRef = sum.SourceRepositoryRef
		res.BuildConfigURI = sum.BuildConfigURI
	}
	if verRes.Statement != nil {
		res.PredicateType = verRes.Statement.PredicateType
	}
	if len(verRes.VerifiedTimestamps) > 0 {
		res.VerifiedTimestamp = verRes.VerifiedTimestamps[0].Timestamp.UTC().Format(time.RFC3339)
	}
	return res
}

func inspectBundleMetadata(b *bundle.Bundle, tr *root.TrustedRoot, res *BundleCheckResult) {
	if vc, err := b.VerificationContent(); err == nil {
		if cert := vc.Certificate(); cert != nil {
			if sum, serr := certificate.SummarizeCertificate(cert); serr == nil {
				res.CertificateSAN = sum.SubjectAlternativeName
				res.CertificateIssuer = sum.Issuer
				res.SourceRepositoryURI = sum.SourceRepositoryURI
				res.SourceRepositoryRef = sum.SourceRepositoryRef
				res.BuildConfigURI = sum.BuildConfigURI
			}
		} else if pk := vc.PublicKey(); pk != nil {
			res.PublicKeyHint = pk.Hint()
		}
	}
	if env, err := b.Envelope(); err == nil && env != nil {
		if stmt, serr := env.Statement(); serr == nil && stmt != nil {
			res.PredicateType = stmt.PredicateType
		}
	}
	res.RekorHasInclusionProof = b.HasInclusionProof()
	res.RekorHasSET = b.HasInclusionPromise()
	if ts, err := b.Timestamps(); err == nil {
		res.RFC3161TimestampCount = len(ts)
	}
	if entries, err := b.TlogEntries(); err == nil && len(entries) > 0 {
		e0 := entries[0]
		res.RekorLogIndex = e0.LogIndex()
		res.RekorLogIDHex = hex.EncodeToString([]byte(e0.LogKeyID()))
	}
	res.Diagnostics = append(res.Diagnostics, diagnoseRekorLogIDMismatch(b, tr)...)
}

func diagnoseRekorLogIDMismatch(b *bundle.Bundle, tr *root.TrustedRoot) []string {
	if tr == nil {
		return nil
	}
	entries, err := b.TlogEntries()
	if err != nil || len(entries) == 0 {
		return nil
	}
	known := tr.RekorLogs()
	var knownIDs []string
	for k := range known {
		knownIDs = append(knownIDs, k)
	}
	sort.Strings(knownIDs)

	var diags []string
	for _, entry := range entries {
		logIDHex := hex.EncodeToString([]byte(entry.LogKeyID()))
		if _, ok := known[logIDHex]; !ok {
			diags = append(diags, fmt.Sprintf(
				"rekor log keyID %s (logIndex=%d) is absent from trusted_root.json (available: %s); refresh trusted root or supply matching custom Rekor key (#5823)",
				logIDHex, entry.LogIndex(), strings.Join(knownIDs, ", "),
			))
		}
	}
	return diags
}

// VerifyTarget evaluates all harvested offline evidence for one TargetEvidence
// against the TrustPolicy.
func (e *Engine) VerifyTarget(ev harvester.TargetEvidence, targetDir string, pol *policy.TrustPolicy) TargetVerificationResult {
	out := TargetVerificationResult{
		TargetID:                  ev.Spec.ID,
		Project:                   ev.Spec.Project,
		Ecosystem:                 ev.Spec.Ecosystem,
		Reference:                 ev.Spec.Reference,
		Kind:                      ev.Spec.Kind,
		RootDigest:                ev.RootDigest,
		IsMultiArchIndex:          ev.IsMultiArchIndex,
		NativeReferrersHTTP:       ev.NativeReferrersHTTP,
		FallbackTagUsed:           ev.FallbackTagUsed,
		UnsignedBuildKitCount:     len(ev.BuildKitAttestations),
		LegacyCosignArtifactCount: len(ev.LegacyCosignArtifacts),
	}

	for _, la := range ev.LegacyCosignArtifacts {
		if la.Kind == "sbom" && !la.SignedPayload {
			out.HasUnsignedLegacySBOM = true
		}
	}

	rule, err := pol.Match(ev.Spec.Reference)
	if err != nil {
		out.OverallStatus = "FAILED"
		out.Error = err.Error()
		return out
	}
	if rule == nil {
		out.OverallStatus = "EXPECTED_UNSIGNED"
		out.Notes = append(out.Notes, "no rule matched; permitted by fail-open policy")
		return out
	}
	out.MatchedRule = rule.Name
	out.ExpectedMethod = rule.Method

	reqSCT := policy.EffectiveBool(rule.RequireSCT, pol.RequireSCT)
	reqTlog := policy.EffectiveBool(rule.RequireTlog, pol.RequireTlog)
	reqTSA := policy.EffectiveBool(rule.RequireTSA, pol.RequireTSA)

	// Case 1: Zarf OCI package with embedded zarf.yaml + zarf.bundle.sig.
	if ev.Spec.Kind == "zarf-package" {
		var nonSkeletonTotal, verifiedCount int
		for _, zp := range ev.ZarfEmbeddedPackages {
			if zp.IsSkeleton {
				out.UnsignedPlatforms = append(out.UnsignedPlatforms, zp.Platform)
				out.Notes = append(out.Notes, fmt.Sprintf("zarf skeleton (%s) is unsigned by design (PublishSkeleton has no signing support)", zp.Platform))
				continue
			}
			nonSkeletonTotal++
			if !zp.HasBundleSig || zp.ZarfYAMLFile == "" {
				out.UnsignedPlatforms = append(out.UnsignedPlatforms, zp.Platform)
				out.Error = fmt.Sprintf("non-skeleton zarf package %s is missing zarf.bundle.sig or zarf.yaml", zp.Platform)
				continue
			}
			bPath := filepath.Join(targetDir, zp.BundleSigFile)
			zPath := filepath.Join(targetDir, zp.ZarfYAMLFile)
			zBytes, rerr := os.ReadFile(zPath)
			if rerr != nil {
				out.OverallStatus = "FAILED"
				out.Error = fmt.Sprintf("read %s: %v", zPath, rerr)
				return out
			}
			zSum := sha256.Sum256(zBytes)
			bRes := e.VerifyBundle(VerifyBundleOptions{
				BundlePath:          bPath,
				ArtifactDigestHex:   hex.EncodeToString(zSum[:]),
				Scope:               "zarf-package:" + zp.Platform,
				Method:              rule.Method,
				CertificateIssuer:   rule.CertificateIssuer,
				CertificateIdentity: rule.CertificateIdentity,
				CertificateIdentRe:  rule.CertificateIdentityRe,
				SourceRepositoryURI: rule.SourceRepositoryURI,
				SourceRepositoryRef: rule.SourceRepositoryRef,
				PublicKeyPath:       rule.PublicKeyPath,
				PublicKeyHint:       rule.PublicKeyHint,
				RequireSCT:          reqSCT,
				RequireTlog:         reqTlog,
				RequireTSA:          reqTSA,
			})
			// Signature-first aggregate checksum check: ONLY AFTER signature passes,
			// verify SHA256(checksums.txt) against ALL aggregateChecksum fields in zarf.yaml!
			if bRes.Verified && zp.ChecksumsFile != "" {
				if verifiedCountStr, cerr := VerifyZarfAggregateChecksum(zBytes, filepath.Join(targetDir, zp.ChecksumsFile)); cerr != nil {
					bRes.Verified = false
					bRes.FailureReason = fmt.Sprintf("aggregate checksum mismatch: %v", cerr)
					out.Error = bRes.FailureReason
				} else {
					out.Notes = append(out.Notes, fmt.Sprintf("%s signature-first zarf.yaml + checksums.txt aggregate verified (%s)", zp.Platform, verifiedCountStr))
				}
			}
			out.BundleResults = append(out.BundleResults, bRes)
			if bRes.Verified {
				verifiedCount++
				out.HasPerPlatformSignature = true
				out.PerPlatformSignedArches = append(out.PerPlatformSignedArches, zp.Platform)
				if bRes.RFC3161TimestampCount > 0 {
					out.HasRFC3161TSA = true
					out.TSABundleCount++
				}
			}
		}
		if nonSkeletonTotal > 0 && verifiedCount == nonSkeletonTotal {
			out.OverallStatus = "VERIFIED"
		} else {
			out.OverallStatus = "FAILED"
			if out.Error == "" {
				out.Error = fmt.Sprintf("verified %d/%d non-skeleton zarf package manifests", verifiedCount, nonSkeletonTotal)
			}
		}
		return out
	}

	// Case 2: Expected-unsigned negative control (e.g., google/osv-scanner:v2.8.0).
	if rule.Method == "expect-unsigned" {
		if len(ev.IndexReferrers) == 0 && len(ev.LegacyCosignArtifacts) == 0 {
			out.OverallStatus = "EXPECTED_UNSIGNED"
			if len(ev.BuildKitAttestations) > 0 {
				out.Notes = append(out.Notes, fmt.Sprintf("detected %d UNSIGNED BuildKit attestation-manifest(s); explicitly not trusted", len(ev.BuildKitAttestations)))
			}
			return out
		}
		out.OverallStatus = "FAILED"
		out.Error = fmt.Sprintf("expect-unsigned control unexpectedly has %d OCI referrers / %d legacy artifacts", len(ev.IndexReferrers), len(ev.LegacyCosignArtifacts))
		return out
	}

	// Case 3: Legacy Cosign control (e.g., fluxcd/source-controller:v1.5.0).
	if rule.Method == "legacy-cosign" {
		if len(ev.IndexReferrers) == 0 && len(ev.LegacyCosignArtifacts) > 0 {
			out.OverallStatus = "LEGACY_SET_ONLY"
			out.Notes = append(out.Notes, "discovered legacy Cosign .sig/.att annotation tags (Rekor SET only; no OCI 1.1 Bundle v0.3, no Merkle inclusion proof, no RFC3161 TSA)")
			return out
		}
		out.OverallStatus = "FAILED"
		out.Error = fmt.Sprintf("legacy-cosign control expected 0 OCI 1.1 referrers and >=1 legacy artifact, got %d referrers and %d legacy", len(ev.IndexReferrers), len(ev.LegacyCosignArtifacts))
		return out
	}

	// Case 4: Standard OCI container image or Zarf v1beta1 component with OCI 1.1 referrers.
	verifyRef := func(ref harvester.ReferrerArtifact) BundleCheckResult {
		if ref.ORASEmptyTypeTrap {
			out.ORASEmptyTypeTrapHit = true
		}
		bPath := filepath.Join(targetDir, ref.BundleFile)
		return e.VerifyBundle(VerifyBundleOptions{
			BundlePath:          bPath,
			ArtifactDigestHex:   strings.TrimPrefix(ref.SubjectDigest, "sha256:"),
			Scope:               ref.SubjectScope,
			Method:              rule.Method,
			CertificateIssuer:   rule.CertificateIssuer,
			CertificateIdentity: rule.CertificateIdentity,
			CertificateIdentRe:  rule.CertificateIdentityRe,
			SourceRepositoryURI: rule.SourceRepositoryURI,
			SourceRepositoryRef: rule.SourceRepositoryRef,
			PublicKeyPath:       rule.PublicKeyPath,
			PublicKeyHint:       rule.PublicKeyHint,
			RequireSCT:          reqSCT,
			RequireTlog:         reqTlog,
			RequireTSA:          reqTSA,
		})
	}

	recordPredicatesAndMethod := func(bRes BundleCheckResult, keylessCnt, keyCnt *int) {
		if bRes.Method == "keyless" {
			*keylessCnt++
		} else if bRes.Method == "key" {
			*keyCnt++
		}
		if bRes.RFC3161TimestampCount > 0 {
			out.HasRFC3161TSA = true
			out.TSABundleCount++
		}
		if strings.Contains(bRes.PredicateType, "slsa.dev/provenance") {
			out.HasSLSAProvenance = true
		}
		if strings.Contains(bRes.PredicateType, "spdx.dev") || strings.Contains(bRes.PredicateType, "cyclonedx") {
			out.HasSignedSBOM = true
		}
	}

	verifiedIndex, verifiedKeyless, verifiedKey := 0, 0, 0
	for _, ref := range ev.IndexReferrers {
		if !ref.IsSigstoreBundle || ref.BundleFile == "" {
			continue
		}
		bRes := verifyRef(ref)
		out.BundleResults = append(out.BundleResults, bRes)
		if bRes.Verified {
			verifiedIndex++
			out.HasIndexSignature = true
			recordPredicatesAndMethod(bRes, &verifiedKeyless, &verifiedKey)
		}
	}

	if ev.IsMultiArchIndex {
		for _, pm := range ev.Platforms {
			if pm.OS != "linux" || (pm.Architecture != "amd64" && pm.Architecture != "arm64") {
				continue
			}
			archLabel := pm.OS + "/" + pm.Architecture
			archVerified, archKeyless, archKey := 0, 0, 0
			for _, ref := range pm.Referrers {
				if !ref.IsSigstoreBundle || ref.BundleFile == "" {
					continue
				}
				bRes := verifyRef(ref)
				out.BundleResults = append(out.BundleResults, bRes)
				if bRes.Verified {
					archVerified++
					recordPredicatesAndMethod(bRes, &archKeyless, &archKey)
				}
			}
			verifiedKeyless += archKeyless
			verifiedKey += archKey
			archSatisfied := archVerified > 0
			if rule.Method == "dual" {
				archSatisfied = archKeyless > 0 && archKey > 0
			}
			if archSatisfied {
				out.HasPerPlatformSignature = true
				out.PerPlatformSignedArches = append(out.PerPlatformSignedArches, archLabel)
			} else {
				out.UnsignedPlatforms = append(out.UnsignedPlatforms, archLabel)
			}
		}
	} else if verifiedIndex > 0 {
		out.HasPerPlatformSignature = true
		out.PerPlatformSignedArches = append(out.PerPlatformSignedArches, "single-manifest")
	}

	if len(ev.BuildKitAttestations) > 0 {
		out.Notes = append(out.Notes, fmt.Sprintf("%d inline BuildKit attestation-manifest(s) present and UNSIGNED", len(ev.BuildKitAttestations)))
	}

	if len(out.BundleResults) == 0 {
		out.OverallStatus = "FAILED"
		out.Error = "no Sigstore bundles found"
		return out
	}

	allBundlesOK := true
	for _, br := range out.BundleResults {
		if !br.Verified {
			allBundlesOK = false
		}
	}
	// Dual policy MUST verify BOTH keyless AND static/KMS key roots!
	if rule.Method == "dual" && (verifiedKeyless == 0 || verifiedKey == 0) {
		allBundlesOK = false
		out.Error = fmt.Sprintf("dual policy requires both keyless and key verification (got keyless=%d, key=%d)", verifiedKeyless, verifiedKey)
	}
	// Per-arch policy MUST verify EVERY inspected primary platform (zero unsigned!).
	if rule.RequirePerArchSigning && (!out.HasPerPlatformSignature || len(out.UnsignedPlatforms) > 0) {
		allBundlesOK = false
		out.Error = fmt.Sprintf("policy requires per-platform signatures on all primary arches, but unsigned platforms exist: %v", out.UnsignedPlatforms)
	}

	if allBundlesOK {
		out.OverallStatus = "VERIFIED"
	} else {
		out.OverallStatus = "FAILED"
		if out.Error == "" {
			out.Error = "one or more Sigstore bundle checks failed"
		}
	}
	return out
}

// VerifyZarfAggregateChecksum decodes ALL YAML documents in zarf.yaml (handling
// both single-doc v1alpha1 metadata.aggregateChecksum and 2-doc v1beta1
// metadata.aggregateChecksum + build.aggregateChecksum) and verifies that every
// declared aggregateChecksum equals SHA256(checksums.txt).
func VerifyZarfAggregateChecksum(zarfYAML []byte, checksumsPath string) (string, error) {
	dec := yaml.NewDecoder(bytes.NewReader(zarfYAML))
	type fieldCheck struct {
		location string
		checksum string
	}
	var expected []fieldCheck
	docIdx := 0
	for {
		var doc struct {
			APIVersion string `yaml:"apiVersion"`
			Metadata   struct {
				AggregateChecksum string `yaml:"aggregateChecksum"`
			} `yaml:"metadata"`
			Build struct {
				AggregateChecksum string `yaml:"aggregateChecksum"`
			} `yaml:"build"`
		}
		err := dec.Decode(&doc)
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("parse zarf.yaml doc[%d]: %w", docIdx, err)
		}
		if doc.Metadata.AggregateChecksum != "" {
			expected = append(expected, fieldCheck{
				location: fmt.Sprintf("doc[%d](%s).metadata.aggregateChecksum", docIdx, doc.APIVersion),
				checksum: doc.Metadata.AggregateChecksum,
			})
		}
		if doc.Build.AggregateChecksum != "" {
			expected = append(expected, fieldCheck{
				location: fmt.Sprintf("doc[%d](%s).build.aggregateChecksum", docIdx, doc.APIVersion),
				checksum: doc.Build.AggregateChecksum,
			})
		}
		docIdx++
	}
	if len(expected) == 0 {
		return "", fmt.Errorf("no metadata.aggregateChecksum or build.aggregateChecksum found across %d YAML document(s)", docIdx)
	}
	chkBytes, err := os.ReadFile(checksumsPath)
	if err != nil {
		return "", fmt.Errorf("read checksums.txt: %w", err)
	}
	sum := sha256.Sum256(chkBytes)
	actual := hex.EncodeToString(sum[:])

	var matched []string
	for _, fc := range expected {
		if fc.checksum != actual {
			return "", fmt.Errorf("%s=%s does not match SHA256(checksums.txt)=%s", fc.location, fc.checksum, actual)
		}
		matched = append(matched, fc.location)
	}
	return fmt.Sprintf("%d field(s): %s == sha256:%s...", len(matched), strings.Join(matched, ", "), actual[:12]), nil
}

// ValidateZarfDirSignatureFirst demonstrates the secure ordering that prevents
// Zarf's layout/package.go:234-258,1034-1038 pre-signature Build.ProvenanceFiles
// smuggling vulnerability across ALL files and nested subdirectories:
// provenanceFiles are ONLY excluded from extra-file integrity checks when
// signatureVerified == true.
func ValidateZarfDirSignatureFirst(dir string, signatureVerified bool) error {
	zarfYAMLBytes, err := os.ReadFile(filepath.Join(dir, "zarf.yaml"))
	if err != nil {
		return err
	}

	allowed := map[string]bool{
		"zarf.yaml":       true,
		"checksums.txt":   true,
		"zarf.bundle.sig": true,
		"zarf.yaml.sig":   true,
	}

	chkBytes, err := os.ReadFile(filepath.Join(dir, "checksums.txt"))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(chkBytes)), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			allowed[filepath.ToSlash(filepath.Clean(fields[1]))] = true
		}
	}

	// SECURITY FIX: Only decode & trust Build.ProvenanceFiles AFTER signatureVerified == true!
	if signatureVerified {
		dec := yaml.NewDecoder(bytes.NewReader(zarfYAMLBytes))
		for {
			var doc struct {
				Build struct {
					Signed          bool     `yaml:"signed"`
					ProvenanceFiles []string `yaml:"provenanceFiles"`
				} `yaml:"build"`
			}
			err := dec.Decode(&doc)
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if doc.Build.Signed {
				for _, pf := range doc.Build.ProvenanceFiles {
					allowed[filepath.ToSlash(filepath.Clean(pf))] = true
				}
			}
		}
	}

	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(filepath.Clean(rel))
		if !allowed[rel] {
			return fmt.Errorf("un-checksummed smuggled file %q rejected (signatureVerified=%v; Build.ProvenanceFiles cannot bypass integrity before signature verification)", rel, signatureVerified)
		}
		return nil
	})
}

// DiffTrustedRoots semantically compares two offline Sigstore TrustedRoot JSON files.
func DiffTrustedRoots(leftPath, rightPath string) (*TrustedRootDiff, error) {
	lb, err := os.ReadFile(leftPath)
	if err != nil {
		return nil, err
	}
	rb, err := os.ReadFile(rightPath)
	if err != nil {
		return nil, err
	}
	lTR, err := root.NewTrustedRootFromJSON(lb)
	if err != nil {
		return nil, fmt.Errorf("parse left root %s: %w", leftPath, err)
	}
	rTR, err := root.NewTrustedRootFromJSON(rb)
	if err != nil {
		return nil, fmt.Errorf("parse right root %s: %w", rightPath, err)
	}

	lSum := sha256.Sum256(lb)
	rSum := sha256.Sum256(rb)

	lTLogs := sortedKeys(lTR.RekorLogs())
	rTLogs := sortedKeys(rTR.RekorLogs())
	lCTs := sortedKeys(lTR.CTLogs())
	rCTs := sortedKeys(rTR.CTLogs())

	lSet := toSet(lTLogs)
	rSet := toSet(rTLogs)
	var added, removed []string
	for _, id := range rTLogs {
		if !lSet[id] {
			added = append(added, id)
		}
	}
	for _, id := range lTLogs {
		if !rSet[id] {
			removed = append(removed, id)
		}
	}

	summary := fmt.Sprintf("byteIdentical=%v | left(%d tlogs, %d ctlogs, %d CAs, %d TSAs) vs right(%d tlogs, %d ctlogs, %d CAs, %d TSAs)",
		hex.EncodeToString(lSum[:]) == hex.EncodeToString(rSum[:]),
		len(lTLogs), len(lCTs), len(lTR.FulcioCertificateAuthorities()), len(lTR.TimestampingAuthorities()),
		len(rTLogs), len(rCTs), len(rTR.FulcioCertificateAuthorities()), len(rTR.TimestampingAuthorities()),
	)

	return &TrustedRootDiff{
		LeftPath:       leftPath,
		RightPath:      rightPath,
		LeftSHA256:     hex.EncodeToString(lSum[:]),
		RightSHA256:    hex.EncodeToString(rSum[:]),
		ByteIdentical:  hex.EncodeToString(lSum[:]) == hex.EncodeToString(rSum[:]),
		LeftTLogIDs:    lTLogs,
		RightTLogIDs:   rTLogs,
		LeftCTLogIDs:   lCTs,
		RightCTLogIDs:  rCTs,
		LeftFulcioCAs:  len(lTR.FulcioCertificateAuthorities()),
		RightFulcioCAs: len(rTR.FulcioCertificateAuthorities()),
		LeftTSAs:       len(lTR.TimestampingAuthorities()),
		RightTSAs:      len(rTR.TimestampingAuthorities()),
		AddedTLogIDs:   added,
		RemovedTLogIDs: removed,
		Summary:        summary,
	}, nil
}

func sortedKeys(m map[string]*root.TransparencyLog) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func toSet(xs []string) map[string]bool {
	s := make(map[string]bool, len(xs))
	for _, x := range xs {
		s[x] = true
	}
	return s
}
