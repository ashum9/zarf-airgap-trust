package verifier

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ashum9/zarf-airgap-trust/internal/airgap"
	"github.com/ashum9/zarf-airgap-trust/internal/harvester"
	"github.com/ashum9/zarf-airgap-trust/internal/policy"
)

func TestOfflineCorpusVerificationZeroNetwork(t *testing.T) {
	// Panicking PoisonTransport mathematically guarantees ZERO outbound HTTP calls
	// across the entire 11-target sigstore-go verification replay.
	guard, restore := airgap.Install(true)
	defer restore()

	baseDir := filepath.Join("..", "..")
	corpusDir := filepath.Join(baseDir, "corpus")
	polPath := filepath.Join(corpusDir, "trusted-signers.yaml")

	pol, err := policy.Load(polPath)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	trPath := filepath.Join(baseDir, pol.TrustedRootPath)
	eng, err := NewEngine(trPath, baseDir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	verifiedTargets := 0
	verifiedBundles := 0
	for _, spec := range harvester.DefaultTargets() {
		tDir := filepath.Join(corpusDir, "targets", spec.ID)
		raw, err := os.ReadFile(filepath.Join(tDir, "evidence.json"))
		if err != nil {
			t.Fatalf("read %s/evidence.json: %v", tDir, err)
		}
		var ev harvester.TargetEvidence
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatalf("unmarshal %s: %v", spec.ID, err)
		}
		res := eng.VerifyTarget(ev, tDir, pol)
		if res.OverallStatus == "FAILED" {
			t.Errorf("target %s FAILED offline verification: %s (bundles=%+v)", spec.ID, res.Error, res.BundleResults)
		}
		if res.OverallStatus == "VERIFIED" {
			verifiedTargets++
		}
		for _, br := range res.BundleResults {
			if br.Verified {
				verifiedBundles++
				if len(br.Diagnostics) != 0 {
					t.Errorf("target %s bundle %s verified but had unexpected diagnostics: %v", spec.ID, br.BundleFile, br.Diagnostics)
				}
				if len(br.RekorLogIDHex) != 64 {
					t.Errorf("target %s bundle %s RekorLogIDHex must be 64-char hex, got %q", spec.ID, br.BundleFile, br.RekorLogIDHex)
				}
			}
		}
	}

	if guard.BlockedCount() != 0 {
		t.Fatalf("expected 0 outbound HTTP calls, got %d", guard.BlockedCount())
	}
	if verifiedTargets != 9 {
		t.Fatalf("expected 9 verified signed targets (plus 1 unsigned + 1 legacy control), got %d", verifiedTargets)
	}
	if verifiedBundles < 15 {
		t.Fatalf("expected >=15 real Sigstore bundles verified offline, got %d", verifiedBundles)
	}
}

func TestTamperSuiteAll12ControlsPassOffline(t *testing.T) {
	baseDir := filepath.Join("..", "..")
	corpusDir := filepath.Join(baseDir, "corpus")
	trPath := filepath.Join(corpusDir, "trust_roots", "zarf_v1.1.1_embedded_trusted_root.json")

	rep, err := RunTamperSuite(baseDir, corpusDir, trPath)
	if err != nil {
		t.Fatalf("RunTamperSuite failed: %v", err)
	}
	if rep.TotalControls != 12 {
		t.Fatalf("expected 12 tamper controls, got %d", rep.TotalControls)
	}
	for _, c := range rep.Cases {
		if !c.Passed {
			t.Errorf("control %s (%s) FAILED: expected=%s actual=%s evidence=%s",
				c.ID, c.Name, c.ExpectedOutcome, c.ActualOutcome, c.Evidence)
		}
	}
	if rep.OutboundHTTPBlocked != 0 {
		t.Fatalf("expected 0 outbound HTTP calls during tamper suite, got %d", rep.OutboundHTTPBlocked)
	}
}

func TestTrustedRootSemanticDiff(t *testing.T) {
	baseDir := filepath.Join("..", "..")
	left := filepath.Join(baseDir, "corpus", "trust_roots", "zarf_v1.1.1_embedded_trusted_root.json")
	right := filepath.Join(baseDir, "corpus", "trust_roots", "sigstore_public_tuf_2026-12-17.trusted_root.json")

	diff, err := DiffTrustedRoots(left, right)
	if err != nil {
		t.Fatalf("DiffTrustedRoots failed: %v", err)
	}
	if len(diff.LeftTLogIDs) < 2 || len(diff.RightTLogIDs) < 2 {
		t.Fatalf("expected >=2 tlogs in Sigstore TrustedRoot, got left=%d right=%d", len(diff.LeftTLogIDs), len(diff.RightTLogIDs))
	}
	if diff.LeftTSAs < 1 || diff.RightTSAs < 1 {
		t.Fatalf("expected >=1 TSA in Sigstore TrustedRoot, got left=%d right=%d", diff.LeftTSAs, diff.RightTSAs)
	}
}

func TestVerifyZarfMultiDocAggregateChecksumRealAndTampered(t *testing.T) {
	baseDir := filepath.Join("..", "..")
	v1bDir := filepath.Join(baseDir, "corpus", "targets", "zarf-init-v1beta1-v1.1.1")
	zarfYAML, err := os.ReadFile(filepath.Join(v1bDir, "zarf_amd64_multi_zarf.yaml"))
	if err != nil {
		t.Fatalf("read v1beta1 zarf.yaml: %v", err)
	}
	chkPath := filepath.Join(v1bDir, "zarf_amd64_multi_checksums.txt")

	// Must verify BOTH doc[0].metadata.aggregateChecksum and doc[1].build.aggregateChecksum!
	summary, err := VerifyZarfAggregateChecksum(zarfYAML, chkPath)
	if err != nil {
		t.Fatalf("expected real v1beta1 multi-doc aggregate checksums to pass, got: %v", err)
	}
	if summary == "" {
		t.Fatal("expected non-empty summary naming verified aggregateChecksum fields")
	}

	// Tampered checksums.txt MUST fail!
	badChk := filepath.Join(t.TempDir(), "bad_checksums.txt")
	if err := os.WriteFile(badChk, []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyZarfAggregateChecksum(zarfYAML, badChk); err == nil {
		t.Fatal("expected tampered checksums.txt to fail VerifyZarfAggregateChecksum")
	}
}

func TestMethodAndDualAndPartialArchEnforcement(t *testing.T) {
	guard, restore := airgap.Install(true)
	defer restore()

	baseDir := filepath.Join("..", "..")
	corpusDir := filepath.Join(baseDir, "corpus")
	trPath := filepath.Join(corpusDir, "trust_roots", "zarf_v1.1.1_embedded_trusted_root.json")
	eng, err := NewEngine(trPath, baseDir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Keyless bundle MUST be rejected when policy requires method="key".
	scDir := filepath.Join(corpusDir, "targets", "openssf-scorecard-v5.7.0")
	rawSC, err := os.ReadFile(filepath.Join(scDir, "evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	var scEv harvester.TargetEvidence
	if err := json.Unmarshal(rawSC, &scEv); err != nil {
		t.Fatal(err)
	}
	keyOnlyPol := &policy.TrustPolicy{
		DefaultUnmatched: policy.UnmatchedFailClosed,
		RequireTlog:      true,
		Signers: []policy.SignerRule{{
			Name:          "wrong-method-key-only",
			MatchRef:      "ghcr.io/ossf/scorecard:*",
			Method:        "key",
			PublicKeyPath: "corpus/trust_roots/zarf_agent_cosign.pub",
		}},
	}
	if res := eng.VerifyTarget(scEv, scDir, keyOnlyPol); res.OverallStatus != "FAILED" {
		t.Fatalf("expected keyless bundle to fail under key-only policy, got %s", res.OverallStatus)
	}

	// 2. Dual policy MUST fail when only keyless bundle exists (missing static key root).
	dualPol := &policy.TrustPolicy{
		DefaultUnmatched: policy.UnmatchedFailClosed,
		RequireTlog:      true,
		Signers: []policy.SignerRule{{
			Name:                "dual-requires-both",
			MatchRef:            "ghcr.io/ossf/scorecard:*",
			Method:              "dual",
			CertificateIssuer:   "https://token.actions.githubusercontent.com",
			CertificateIdentity: "https://github.com/ossf/scorecard/.github/workflows/publishimage.yml@refs/tags/v5.7.0",
			PublicKeyPath:       "corpus/trust_roots/sigstore_release_cosign.pub",
		}},
	}
	if res := eng.VerifyTarget(scEv, scDir, dualPol); res.OverallStatus != "FAILED" {
		t.Fatalf("expected dual policy to fail when static key bundle is absent, got %s", res.OverallStatus)
	}

	// 3. RequirePerArchSigning MUST fail when one primary arch (arm64) is unsigned!
	guacDir := filepath.Join(corpusDir, "targets", "openssf-guac-v1.1.0")
	rawGuac, err := os.ReadFile(filepath.Join(guacDir, "evidence.json"))
	if err != nil {
		t.Fatal(err)
	}
	var guacEv harvester.TargetEvidence
	if err := json.Unmarshal(rawGuac, &guacEv); err != nil {
		t.Fatal(err)
	}
	// Strip referrers from arm64 only (leaving amd64 signed).
	for i := range guacEv.Platforms {
		if guacEv.Platforms[i].Architecture == "arm64" {
			guacEv.Platforms[i].Referrers = nil
		}
	}
	perArchPol := &policy.TrustPolicy{
		DefaultUnmatched: policy.UnmatchedFailClosed,
		RequireSCT:       true,
		RequireTlog:      true,
		Signers: []policy.SignerRule{{
			Name:                  "guac-per-arch",
			MatchRef:              "ghcr.io/guacsec/guac:*",
			Method:                "keyless",
			CertificateIssuer:     "https://token.actions.githubusercontent.com",
			CertificateIdentity:   "https://github.com/guacsec/guac/.github/workflows/release.yaml@refs/tags/v1.1.0",
			RequirePerArchSigning: true,
		}},
	}
	if res := eng.VerifyTarget(guacEv, guacDir, perArchPol); res.OverallStatus != "FAILED" {
		t.Fatalf("expected RequirePerArchSigning to fail when arm64 is unsigned, got %s", res.OverallStatus)
	}

	if guard.BlockedCount() != 0 {
		t.Fatalf("expected 0 outbound network calls, got %d", guard.BlockedCount())
	}
}
