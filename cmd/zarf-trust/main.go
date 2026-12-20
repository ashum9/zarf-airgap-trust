// Command zarf-trust is a pure-Go offline supply-chain verification, OCI 1.1
// referrer harvesting, and ZEP-0080 air-gap mirror auditing tool built on
// sigstore-go v1.3.0 and oras-go/v2 (zero Cosign CLI, zero cloud-SDK bloat).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/ashum9/zarf-airgap-trust/internal/airgap"
	"github.com/ashum9/zarf-airgap-trust/internal/charts"
	"github.com/ashum9/zarf-airgap-trust/internal/explorer"
	"github.com/ashum9/zarf-airgap-trust/internal/harvester"
	"github.com/ashum9/zarf-airgap-trust/internal/mirror"
	"github.com/ashum9/zarf-airgap-trust/internal/policy"
	"github.com/ashum9/zarf-airgap-trust/internal/verifier"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "harvest":
		err = runHarvest(args)
	case "verify":
		err = runVerify(args)
	case "mirror-audit":
		err = runMirrorAudit(args)
	case "diff-roots":
		err = runDiffRoots(args)
	case "tamper-audit":
		err = runTamperAudit(args)
	case "render-charts":
		err = runRenderCharts(args)
	case "render-explorer":
		err = runRenderExplorer(args)
	case "version":
		fmt.Println("zarf-trust v0.1.0 (sigstore-go v1.3.0 + oras-go/v2)")
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `zarf-trust — Pure-Go sigstore-go + ORAS v2 air-gap trust toolkit for Zarf & OpenSSF

Usage:
  zarf-trust harvest       [--corpus corpus] [--out results/harvest_summary.json]
  zarf-trust verify        [--corpus corpus] [--policy corpus/trusted-signers.yaml] [--out results/offline_verification_report.json]
  zarf-trust mirror-audit  [--corpus corpus] [--verify-report results/offline_verification_report.json] [--arch amd64] [--out results/zep0080_kyverno_matrix.json]
  zarf-trust diff-roots    [--left corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json] [--right corpus/trust_roots/sigstore_public_tuf_2026-12-17.trusted_root.json] [--out results/trusted_root_diff.json]
  zarf-trust tamper-audit  [--corpus corpus] [--trusted-root corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json] [--out results/tamper_matrix.json]
  zarf-trust render-charts   [--results results] [--out-dir docs/figures]
  zarf-trust render-explorer [--results results] [--out-dir docs]
  zarf-trust version`)
}

func runHarvest(args []string) error {
	fs := flag.NewFlagSet("harvest", flag.ExitOnError)
	corpusDir := fs.String("corpus", "corpus", "output corpus directory")
	outPath := fs.String("out", "results/harvest_summary.json", "summary JSON path")
	_ = fs.Parse(args)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	h := harvester.New()
	specs := harvester.DefaultTargets()
	fmt.Fprintf(os.Stderr, "Harvesting %d live OCI release targets into %s...\n", len(specs), *corpusDir)
	summary, err := h.HarvestAll(ctx, specs, *corpusDir)
	if err != nil {
		return err
	}
	if err := writeJSON(*outPath, summary); err != nil {
		return err
	}
	fmt.Printf("Harvested %d targets -> %s\n", summary.TargetCount, *outPath)
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	corpusDir := fs.String("corpus", "corpus", "corpus directory")
	policyPath := fs.String("policy", "corpus/trusted-signers.yaml", "trust policy YAML")
	outPath := fs.String("out", "results/offline_verification_report.json", "report JSON path")
	baseDir := fs.String("base-dir", ".", "repo base directory")
	_ = fs.Parse(args)

	// Strictly enforce zero-network isolation: ANY outbound HTTP attempt panics!
	guard, restore := airgap.Install(true)
	defer restore()

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	trPath := pol.TrustedRootPath
	if !filepath.IsAbs(trPath) {
		trPath = filepath.Join(*baseDir, trPath)
	}
	eng, err := verifier.NewEngine(trPath, *baseDir)
	if err != nil {
		return err
	}

	report := &verifier.OfflineVerificationReport{
		GeneratedAt:     corpusTimestamp(*corpusDir),
		TrustedRootPath: pol.TrustedRootPath,
		PolicyPath:      *policyPath,
		AirGapEnforced:  true,
	}

	for _, spec := range harvester.DefaultTargets() {
		tDir := filepath.Join(*corpusDir, "targets", spec.ID)
		raw, err := os.ReadFile(filepath.Join(tDir, "evidence.json"))
		if err != nil {
			return fmt.Errorf("read %s/evidence.json: %w", tDir, err)
		}
		var ev harvester.TargetEvidence
		if err := json.Unmarshal(raw, &ev); err != nil {
			return fmt.Errorf("parse %s/evidence.json: %w", tDir, err)
		}
		res := eng.VerifyTarget(ev, tDir, pol)
		report.Targets = append(report.Targets, res)
		report.TotalTargets++
		for _, br := range res.BundleResults {
			report.TotalBundlesChecked++
			if br.Verified {
				report.TotalBundlesVerified++
			}
		}
		switch res.OverallStatus {
		case "VERIFIED":
			report.VerifiedTargets++
		case "EXPECTED_UNSIGNED":
			report.ExpectedUnsignedCount++
		case "LEGACY_SET_ONLY":
			report.LegacyControlCount++
		default:
			report.FailedTargets++
		}
	}
	report.OutboundHTTPBlocked = guard.BlockedCount()

	if err := writeJSON(*outPath, report); err != nil {
		return err
	}
	fmt.Printf("Offline verify (0 outbound HTTP): %d verified, %d expected-unsigned, %d legacy-control, %d failed (%d/%d bundles cryptographically verified) -> %s\n",
		report.VerifiedTargets, report.ExpectedUnsignedCount, report.LegacyControlCount, report.FailedTargets,
		report.TotalBundlesVerified, report.TotalBundlesChecked, *outPath)
	if report.FailedTargets > 0 {
		return fmt.Errorf("%d target(s) failed offline verification", report.FailedTargets)
	}
	return nil
}

func runMirrorAudit(args []string) error {
	fs := flag.NewFlagSet("mirror-audit", flag.ExitOnError)
	corpusDir := fs.String("corpus", "corpus", "corpus directory")
	policyPath := fs.String("policy", "corpus/trusted-signers.yaml", "trust policy YAML")
	baseDir := fs.String("base-dir", ".", "repo base directory")
	verifyPath := fs.String("verify-report", "results/offline_verification_report.json", "offline verification report JSON")
	wantArch := fs.String("arch", "amd64", "target air-gap architecture")
	outPath := fs.String("out", "results/zep0080_kyverno_matrix.json", "output matrix JSON")
	_ = fs.Parse(args)

	// Strictly offline!
	_, restore := airgap.Install(true)
	defer restore()

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return err
	}
	trPath := pol.TrustedRootPath
	if !filepath.IsAbs(trPath) {
		trPath = filepath.Join(*baseDir, trPath)
	}
	eng, err := verifier.NewEngine(trPath, *baseDir)
	if err != nil {
		return err
	}

	rawVR, err := os.ReadFile(*verifyPath)
	if err != nil {
		return err
	}
	var vrReport verifier.OfflineVerificationReport
	if err := json.Unmarshal(rawVR, &vrReport); err != nil {
		return err
	}
	vrByID := map[string]verifier.TargetVerificationResult{}
	for _, t := range vrReport.Targets {
		vrByID[t.TargetID] = t
	}

	tmpLayouts, err := os.MkdirTemp("", "zarf-zep0080-layouts-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpLayouts)

	ctx := context.Background()
	rep := &mirror.MirrorAuditReport{
		GeneratedAt: corpusTimestamp(*corpusDir),
		TargetArch:  "linux/" + *wantArch,
	}

	for _, spec := range harvester.DefaultTargets() {
		if spec.Kind == "zarf-package" {
			continue
		}
		tDir := filepath.Join(*corpusDir, "targets", spec.ID)
		rawEv, err := os.ReadFile(filepath.Join(tDir, "evidence.json"))
		if err != nil {
			return err
		}
		var ev harvester.TargetEvidence
		if err := json.Unmarshal(rawEv, &ev); err != nil {
			return err
		}
		vr := vrByID[spec.ID]
		layoutDir := filepath.Join(tmpLayouts, spec.ID)
		row, err := mirror.AuditTarget(ctx, ev, vr, eng, pol, tDir, layoutDir, *wantArch)
		if err != nil {
			return fmt.Errorf("mirror audit %s: %w", spec.ID, err)
		}
		rep.Rows = append(rep.Rows, row)
		rep.EvaluatedTargets++
		if vr.OverallStatus == "VERIFIED" {
			rep.SignedTargets++
		}
		if row.KyvernoStandardOutcome == "PASS" {
			rep.KyvernoStandardPass++
		}
		if row.KyvernoStandardOutcome == "FAIL_INDEX_ONLY" {
			rep.KyvernoFailIndexOnly++
		}
		if row.ZEP0080BridgeOutcome == "PASS" || row.ZEP0080BridgeOutcome == "PASS_VIA_INDEX_BRIDGE" {
			rep.ZEP0080BridgePass++
		}
	}

	if err := writeJSON(*outPath, rep); err != nil {
		return err
	}
	fmt.Printf("ZEP-0080 / Kyverno audit (%s): %d evaluated (%d signed) | Kyverno stock PASS=%d, FAIL_INDEX_ONLY=%d | ZEP-0080 bridge PASS=%d/%d -> %s\n",
		rep.TargetArch, rep.EvaluatedTargets, rep.SignedTargets, rep.KyvernoStandardPass, rep.KyvernoFailIndexOnly, rep.ZEP0080BridgePass, rep.SignedTargets, *outPath)
	return nil
}

func runDiffRoots(args []string) error {
	fs := flag.NewFlagSet("diff-roots", flag.ExitOnError)
	left := fs.String("left", "corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json", "left trusted root JSON")
	right := fs.String("right", "corpus/trust_roots/sigstore_public_tuf_2026-12-17.trusted_root.json", "right trusted root JSON")
	outPath := fs.String("out", "results/trusted_root_diff.json", "output JSON")
	_ = fs.Parse(args)

	diff, err := verifier.DiffTrustedRoots(*left, *right)
	if err != nil {
		return err
	}
	if err := writeJSON(*outPath, diff); err != nil {
		return err
	}
	fmt.Printf("TrustedRoot diff: %s -> %s\n", diff.Summary, *outPath)
	return nil
}

func runTamperAudit(args []string) error {
	fs := flag.NewFlagSet("tamper-audit", flag.ExitOnError)
	corpusDir := fs.String("corpus", "corpus", "corpus directory")
	trPath := fs.String("trusted-root", "corpus/trust_roots/zarf_v1.1.1_embedded_trusted_root.json", "offline trusted root JSON")
	outPath := fs.String("out", "results/tamper_matrix.json", "output tamper JSON")
	baseDir := fs.String("base-dir", ".", "repo base directory")
	_ = fs.Parse(args)

	rep, err := verifier.RunTamperSuite(*baseDir, *corpusDir, *trPath)
	if err != nil {
		return err
	}
	rep.GeneratedAt = corpusTimestamp(*corpusDir)
	if err := writeJSON(*outPath, rep); err != nil {
		return err
	}
	fmt.Printf("Tamper & air-gap audit: %d/%d controls PASSED (outbound HTTP=%d) -> %s\n",
		rep.PassedControls, rep.TotalControls, rep.OutboundHTTPBlocked, *outPath)
	if rep.PassedControls != rep.TotalControls {
		return fmt.Errorf("tamper audit failed: %d/%d passed", rep.PassedControls, rep.TotalControls)
	}
	return nil
}

func runRenderCharts(args []string) error {
	fs := flag.NewFlagSet("render-charts", flag.ExitOnError)
	resultsDir := fs.String("results", "results", "results JSON directory")
	outDir := fs.String("out-dir", "docs/figures", "SVG output directory")
	_ = fs.Parse(args)

	if err := charts.RenderAll(*resultsDir, *outDir); err != nil {
		return err
	}
	fmt.Printf("Rendered 3 editorial SVG figures from live JSON -> %s\n", *outDir)
	return nil
}

func runRenderExplorer(args []string) error {
	fs := flag.NewFlagSet("render-explorer", flag.ExitOnError)
	resultsDir := fs.String("results", "results", "results JSON directory")
	outDir := fs.String("out-dir", "docs", "explorer output directory")
	_ = fs.Parse(args)

	if err := explorer.RenderAll(*resultsDir, *outDir); err != nil {
		return err
	}
	fmt.Printf("Rendered interactive Daylight explorer + 4 SVG diagrams -> %s\n", *outDir)
	return nil
}

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// corpusTimestamp returns the deterministic latest HarvestedAt timestamp across
// harvested targets in corpusDir so repeated offline replays are byte-identical.
func corpusTimestamp(corpusDir string) time.Time {
	var latest time.Time
	for _, spec := range harvester.DefaultTargets() {
		raw, err := os.ReadFile(filepath.Join(corpusDir, "targets", spec.ID, "evidence.json"))
		if err != nil {
			continue
		}
		var ev struct {
			HarvestedAt time.Time `json:"harvestedAt"`
		}
		if json.Unmarshal(raw, &ev) == nil && ev.HarvestedAt.After(latest) {
			latest = ev.HarvestedAt.UTC()
		}
	}
	if latest.IsZero() {
		return time.Now().UTC()
	}
	return latest
}
