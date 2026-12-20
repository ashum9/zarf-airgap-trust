package mirror

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ashum9/zarf-airgap-trust/internal/airgap"
	"github.com/ashum9/zarf-airgap-trust/internal/harvester"
	"github.com/ashum9/zarf-airgap-trust/internal/policy"
	"github.com/ashum9/zarf-airgap-trust/internal/verifier"
)

func TestSimulateZarfMutatedRefMatchesZarfV111(t *testing.T) {
	// Exact Zarf v1.1.1 transform.CRCTag(image.Name, image.Tag) values
	// (CRC32 over "<registry>/<repository>" WITHOUT ":<tag>").
	cases := []struct {
		in   string
		want string
	}{
		{
			in:   "ghcr.io/ossf/scorecard:v5.7.0",
			want: "127.0.0.1:31999/ossf/scorecard:v5.7.0-zarf-985342196",
		},
		{
			in:   "ghcr.io/zarf-dev/zarf/agent:v1.1.1",
			want: "127.0.0.1:31999/zarf-dev/zarf/agent:v1.1.1-zarf-2203613481",
		},
		{
			in:   "ghcr.io/guacsec/guac@sha256:1d138a384016bd599e4add5fcd2d86a4ca98c1d859a98b31326a403aa47fcf9f",
			want: "127.0.0.1:31999/guacsec/guac@sha256:1d138a384016bd599e4add5fcd2d86a4ca98c1d859a98b31326a403aa47fcf9f",
		},
	}
	for _, tc := range cases {
		if got := SimulateZarfMutatedRef(tc.in); got != tc.want {
			t.Errorf("SimulateZarfMutatedRef(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestZEP0080OfflineMirrorAndKyvernoOutcomes(t *testing.T) {
	guard, restore := airgap.Install(true)
	defer restore()

	baseDir := filepath.Join("..", "..")
	corpusDir := filepath.Join(baseDir, "corpus")
	pol, err := policy.Load(filepath.Join(corpusDir, "trusted-signers.yaml"))
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	eng, err := verifier.NewEngine(filepath.Join(baseDir, pol.TrustedRootPath), baseDir)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	tmpDir := t.TempDir()
	ctx := context.Background()

	check := func(id, wantKyverno, wantBridge string, wantBridgeCrypto bool) {
		t.Helper()
		tDir := filepath.Join(corpusDir, "targets", id)
		raw, err := os.ReadFile(filepath.Join(tDir, "evidence.json"))
		if err != nil {
			t.Fatalf("read %s: %v", id, err)
		}
		var ev harvester.TargetEvidence
		if err := json.Unmarshal(raw, &ev); err != nil {
			t.Fatalf("unmarshal %s: %v", id, err)
		}
		vr := eng.VerifyTarget(ev, tDir, pol)
		row, err := AuditTarget(ctx, ev, vr, eng, pol, tDir, filepath.Join(tmpDir, id), "amd64")
		if err != nil {
			t.Fatalf("AuditTarget(%s): %v", id, err)
		}
		if !row.OCILayoutWritten || row.OCILayoutBlobCount < 2 {
			t.Fatalf("%s: expected real OCI layout blobs written, got written=%v count=%d", id, row.OCILayoutWritten, row.OCILayoutBlobCount)
		}
		if row.KyvernoStandardOutcome != wantKyverno {
			t.Errorf("%s: Kyverno outcome = %s, want %s", id, row.KyvernoStandardOutcome, wantKyverno)
		}
		if row.ZEP0080BridgeOutcome != wantBridge {
			t.Errorf("%s: ZEP-0080 bridge outcome = %s, want %s", id, row.ZEP0080BridgeOutcome, wantBridge)
		}
		if wantBridgeCrypto && !row.BridgeCryptographicallyVerified {
			t.Errorf("%s: expected real read-back sigstore-go verification on OCI layout bridge, got false", id)
		}
	}

	// Per-platform signed targets pass stock Kyverno offline.
	check("openssf-guac-v1.1.0", "PASS", "PASS", true)
	check("sigstore-cosign-v3.1.6", "PASS", "PASS", true)
	check("openssf-oss-crs-runner-latest", "PASS", "PASS", false)

	// Index-only signed targets FAIL stock Kyverno (@AustinAbro321 Dec 16 finding)
	// but PASS via real read-back sigstore-go verification of ZEP-0080 image-index-evidence.v1!
	check("zarf-agent-v1.1.1", "FAIL_INDEX_ONLY", "PASS_VIA_INDEX_BRIDGE", true)
	check("openssf-scorecard-v5.7.0", "FAIL_INDEX_ONLY", "PASS_VIA_INDEX_BRIDGE", true)
	check("sigstore-rekor-server-v1.6.6", "FAIL_INDEX_ONLY", "PASS_VIA_INDEX_BRIDGE", true)

	// Unsigned negative control fails both.
	check("google-osv-scanner-v2.8.0", "FAIL_UNSIGNED", "FAIL_UNSIGNED", false)

	if guard.BlockedCount() != 0 {
		t.Fatalf("expected 0 network calls during ZEP-0080 layout mirror, got %d", guard.BlockedCount())
	}
}
