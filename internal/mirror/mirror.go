// Package mirror implements a pure-Go ZEP-0080 (zarf-dev/proposals#81)
// single-arch OCI-layout extractor (oras-go/v2 content/oci), performs real
// read-back sigstore-go cryptographic verification on the written OCI layout,
// and evaluates Zarf Agent image mutation + Kyverno verifyImages admission outcomes.
package mirror

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	specs "github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/content/oci"
	"oras.land/oras-go/v2/registry"

	"github.com/ashum9/zarf-airgap-trust/internal/harvester"
	"github.com/ashum9/zarf-airgap-trust/internal/policy"
	"github.com/ashum9/zarf-airgap-trust/internal/verifier"
)

const (
	// MediaTypeZarfIndexEvidence matches ZEP-0080 (zarf-dev/proposals#81).
	MediaTypeZarfIndexEvidence = "application/vnd.zarf.image-index-evidence.v1"
	mediaTypeOCIEmpty          = "application/vnd.oci.empty.v1+json"
	mediaTypeOctetStream       = "application/octet-stream"
)

// AdmissionRow captures the exact ZEP-0080 & Kyverno air-gap outcome for one target.
type AdmissionRow struct {
	TargetID                        string  `json:"targetID"`
	Project                         string  `json:"project"`
	Ecosystem                       string  `json:"ecosystem"`
	Reference                       string  `json:"reference"`
	IsMultiArchIndex                bool    `json:"isMultiArchIndex"`
	ArchCount                       int     `json:"archCount"`
	SelectedPlatform                string  `json:"selectedPlatform"`
	PlatformDigest                  string  `json:"platformDigest"`
	IndexDigest                     string  `json:"indexDigest"`
	ZarfMutatedRef                  string  `json:"zarfMutatedRef"`
	AllArchPayloadBytes             int64   `json:"allArchPayloadBytes"`
	SingleArchPayloadBytes          int64   `json:"singleArchPayloadBytes"`
	SingleArchSavingsPct            float64 `json:"singleArchSavingsPct"`
	IndexEvidenceBytes              int64   `json:"indexEvidenceBytes"`
	PlatformReferrersFound          int     `json:"platformReferrersFound"`
	IndexReferrersFound             int     `json:"indexReferrersFound"`
	OCILayoutWritten                bool    `json:"ociLayoutWritten"`
	OCILayoutBlobCount              int     `json:"ociLayoutBlobCount"`
	IndexMembershipVerified         bool    `json:"indexMembershipVerified"`
	BridgeCryptographicallyVerified bool    `json:"bridgeCryptographicallyVerified"`
	BridgeVerifiedBundles           int     `json:"bridgeVerifiedBundles"`
	// Strategy 1: Standard Kyverno verifyImages on Zarf-deployed single-arch pod (127.0.0.1:31999).
	KyvernoStandardOutcome string `json:"kyvernoStandardOutcome"` // "PASS", "FAIL_INDEX_ONLY", "FAIL_UNSIGNED", "FAIL_LEGACY_ONLY"
	// Strategy 2: ZEP-0080 image-index-evidence.v1 consumer bridge verified from OCI layout blobs.
	ZEP0080BridgeOutcome string `json:"zep0080BridgeOutcome"` // "PASS", "PASS_VIA_INDEX_BRIDGE", "FAIL_UNSIGNED", "FAIL_LEGACY_ONLY"
	// Strategy 3: Full multi-arch carry (no single-arch stripping).
	FullMultiArchOutcome   string `json:"fullMultiArchOutcome"`
	RecommendedUpstreamFix string `json:"recommendedUpstreamFix"`
}

// MirrorAuditReport is persisted to results/zep0080_kyverno_matrix.json.
type MirrorAuditReport struct {
	GeneratedAt          time.Time      `json:"generatedAt"`
	TargetArch           string         `json:"targetArch"`
	EvaluatedTargets     int            `json:"evaluatedTargets"`
	SignedTargets        int            `json:"signedTargets"`
	KyvernoStandardPass  int            `json:"kyvernoStandardPass"`
	KyvernoFailIndexOnly int            `json:"kyvernoFailIndexOnly"`
	ZEP0080BridgePass    int            `json:"zep0080BridgePass"`
	Rows                 []AdmissionRow `json:"rows"`
}

// SimulateZarfMutatedRef reproduces Zarf v1.1.1's exact transform.ImageTransformHost
// behavior (zarf-dev/zarf/src/pkg/transform/image.go:26-48):
//   - Digest-pinned refs (@sha256:...) are rewritten to 127.0.0.1:31999/<repo>@<digest>
//     WITHOUT a -zarf-<crc32> suffix.
//   - Tag refs compute CRC32 over "<registry>/<repository>" (WITHOUT ":<tag>") and
//     rewrite to 127.0.0.1:31999/<repo>:<tag>-zarf-<crc32>.
func SimulateZarfMutatedRef(origRef string) string {
	parsed, err := registry.ParseReference(origRef)
	if err != nil {
		return origRef
	}
	if _, derr := parsed.Digest(); derr == nil {
		return fmt.Sprintf("127.0.0.1:31999/%s@%s", parsed.Repository, parsed.Reference)
	}
	tag := parsed.Reference
	if tag == "" {
		tag = "latest"
	}
	imageName := parsed.Registry + "/" + parsed.Repository
	crc := crc32.ChecksumIEEE([]byte(imageName))
	return fmt.Sprintf("127.0.0.1:31999/%s:%s-zarf-%d", parsed.Repository, tag, crc)
}

// AuditTarget builds a real single-arch OCI 1.1 Image Layout in layoutOutDir using
// oras-go/v2 content/oci (attaching ZEP-0080 image-index-evidence.v1 when the
// source is a multi-arch index), reads back the written OCI layout artifacts to
// cryptographically verify index membership + Sigstore bundles via sigstore-go,
// and evaluates all 3 air-gap admission strategies.
func AuditTarget(
	ctx context.Context,
	ev harvester.TargetEvidence,
	vr verifier.TargetVerificationResult,
	eng *verifier.Engine,
	pol *policy.TrustPolicy,
	targetDir string,
	layoutOutDir string,
	wantArch string,
) (AdmissionRow, error) {
	if wantArch == "" {
		wantArch = "amd64"
	}
	row := AdmissionRow{
		TargetID:               ev.Spec.ID,
		Project:                ev.Spec.Project,
		Ecosystem:              ev.Spec.Ecosystem,
		Reference:              ev.Spec.Reference,
		IsMultiArchIndex:       ev.IsMultiArchIndex,
		ArchCount:              len(ev.Platforms),
		IndexDigest:            ev.RootDigest,
		ZarfMutatedRef:         SimulateZarfMutatedRef(ev.Spec.Reference),
		AllArchPayloadBytes:    ev.TotalAllArchImageBytes,
		SingleArchPayloadBytes: ev.SingleArchImageBytes,
		IndexReferrersFound:    len(ev.IndexReferrers),
	}
	if row.AllArchPayloadBytes > 0 && row.SingleArchPayloadBytes > 0 {
		row.SingleArchSavingsPct = float64(row.AllArchPayloadBytes-row.SingleArchPayloadBytes) * 100.0 / float64(row.AllArchPayloadBytes)
	}

	var sel *harvester.PlatformManifest
	for i := range ev.Platforms {
		p := &ev.Platforms[i]
		if p.OS == "linux" && p.Architecture == wantArch {
			sel = p
			break
		}
	}
	if sel == nil && len(ev.Platforms) > 0 {
		sel = &ev.Platforms[0]
	}
	if sel == nil {
		return row, fmt.Errorf("no executable platform manifest found for %s", ev.Spec.ID)
	}
	row.SelectedPlatform = fmt.Sprintf("%s/%s", sel.OS, sel.Architecture)
	row.PlatformDigest = sel.Digest
	row.PlatformReferrersFound = len(sel.Referrers)

	if err := os.RemoveAll(layoutOutDir); err != nil {
		return row, err
	}
	store, err := oci.New(layoutOutDir)
	if err != nil {
		return row, fmt.Errorf("create OCI layout %s: %w", layoutOutDir, err)
	}
	blobCount := 0

	// 1. Push empty JSON config blob {} required by OCI 1.1 artifacts.
	emptyJSON := []byte("{}")
	emptyDesc := ocispec.Descriptor{
		MediaType: mediaTypeOCIEmpty,
		Digest:    digest.FromBytes(emptyJSON),
		Size:      int64(len(emptyJSON)),
	}
	if err := pushIfAbsent(ctx, store, emptyDesc, emptyJSON); err != nil {
		return row, err
	}
	blobCount++

	// 2. Push selected platform manifest bytes into the OCI layout and tag it.
	platManBytes, err := os.ReadFile(filepath.Join(targetDir, sel.ManifestFile))
	if err != nil {
		return row, fmt.Errorf("read platform manifest %s: %w", sel.ManifestFile, err)
	}
	platDesc := ocispec.Descriptor{
		MediaType: sel.MediaType,
		Digest:    digest.FromBytes(platManBytes),
		Size:      int64(len(platManBytes)),
	}
	if err := pushIfAbsent(ctx, store, platDesc, platManBytes); err != nil {
		return row, err
	}
	blobCount++
	layoutTag := ev.Tag + "-" + wantArch
	if err := store.Tag(ctx, platDesc, layoutTag); err != nil {
		return row, err
	}

	// 3. Push platform-level referrer manifests + Sigstore bundle blobs.
	for _, ref := range sel.Referrers {
		added, perr := pushReferrerToLayout(ctx, store, targetDir, ref)
		if perr != nil {
			return row, perr
		}
		blobCount += added
	}

	// 4. For multi-arch indexes, materialize ZEP-0080 image-index-evidence.v1
	//    wrapping the original index bytes + index-level referrer bundles.
	var indexBundleDigests []ocispec.Descriptor
	if ev.IsMultiArchIndex {
		rootBytes, rerr := os.ReadFile(filepath.Join(targetDir, ev.RootManifestFile))
		if rerr != nil {
			return row, rerr
		}
		row.IndexEvidenceBytes = int64(len(rootBytes))

		idxLayerDesc := ocispec.Descriptor{
			MediaType: mediaTypeOctetStream,
			Digest:    digest.FromBytes(rootBytes),
			Size:      int64(len(rootBytes)),
			Annotations: map[string]string{
				"dev.zarf.image-index.digest":    ev.RootDigest,
				"dev.zarf.image-index.mediaType": ev.RootMediaType,
			},
		}
		if err := pushIfAbsent(ctx, store, idxLayerDesc, rootBytes); err != nil {
			return row, err
		}
		blobCount++

		evidenceMan := ocispec.Manifest{
			Versioned:    specs.Versioned{SchemaVersion: 2},
			MediaType:    ocispec.MediaTypeImageManifest,
			ArtifactType: MediaTypeZarfIndexEvidence,
			Config:       emptyDesc,
			Layers:       []ocispec.Descriptor{idxLayerDesc},
			Subject:      &platDesc,
			Annotations: map[string]string{
				"org.opencontainers.image.description": "ZEP-0080 preserved multi-arch index bytes for offline single-arch signature bridge",
			},
		}
		evManBytes, err := json.Marshal(evidenceMan)
		if err != nil {
			return row, err
		}
		evManDesc := ocispec.Descriptor{
			MediaType:    ocispec.MediaTypeImageManifest,
			ArtifactType: MediaTypeZarfIndexEvidence,
			Digest:       digest.FromBytes(evManBytes),
			Size:         int64(len(evManBytes)),
		}
		if err := pushIfAbsent(ctx, store, evManDesc, evManBytes); err != nil {
			return row, err
		}
		blobCount++

		for _, ref := range ev.IndexReferrers {
			added, bDesc, perr := pushReferrerToLayoutWithDesc(ctx, store, targetDir, ref)
			if perr != nil {
				return row, perr
			}
			blobCount += added
			if bDesc.Digest != "" {
				indexBundleDigests = append(indexBundleDigests, bDesc)
			}
		}
	}

	row.OCILayoutWritten = true
	row.OCILayoutBlobCount = blobCount

	// 5. READ-BACK VERIFICATION FROM OCI LAYOUT (proves the written OCI layout is
	//    self-sufficient for offline ZEP-0080 bridge verification!).
	if err := verifyFromOCILayout(ctx, store, layoutTag, ev, eng, pol, indexBundleDigests, &row); err != nil {
		return row, err
	}

	selectedArchSigned := archInList(row.SelectedPlatform, vr.PerPlatformSignedArches) ||
		(!ev.IsMultiArchIndex && archInList("single-manifest", vr.PerPlatformSignedArches))

	// Evaluate the 3 admission & verification strategies!
	switch vr.OverallStatus {
	case "EXPECTED_UNSIGNED":
		row.KyvernoStandardOutcome = "FAIL_UNSIGNED"
		row.ZEP0080BridgeOutcome = "FAIL_UNSIGNED"
		row.FullMultiArchOutcome = "FAIL_UNSIGNED"
		row.RecommendedUpstreamFix = "Sign both multi-arch index and per-platform digests with Cosign v3 Sigstore bundles + TSA; do not rely on unsigned BuildKit attestation-manifests."
	case "LEGACY_SET_ONLY":
		row.KyvernoStandardOutcome = "FAIL_LEGACY_ONLY"
		row.ZEP0080BridgeOutcome = "FAIL_LEGACY_ONLY"
		row.FullMultiArchOutcome = "FAIL_LEGACY_ONLY"
		row.RecommendedUpstreamFix = "Upgrade release pipeline to Cosign v3 OCI 1.1 Sigstore bundles with Rekor inclusion proofs + RFC3161 TSA for offline verification."
	case "VERIFIED":
		if selectedArchSigned {
			row.KyvernoStandardOutcome = "PASS"
			row.ZEP0080BridgeOutcome = "PASS"
			row.FullMultiArchOutcome = "PASS"
			if vr.HasUnsignedLegacySBOM {
				row.RecommendedUpstreamFix = "Per-platform signing already satisfies air-gap Kyverno! Replace unsigned legacy .sbom tag with signed SPDX/CycloneDX OCI 1.1 referrer."
			} else if !vr.HasRFC3161TSA {
				row.RecommendedUpstreamFix = "Per-platform signing already satisfies air-gap Kyverno! Enable Sigstore SigningConfig/RFC3161 TSA timestamps."
			} else {
				row.RecommendedUpstreamFix = "Reference-grade for air-gap Kyverno (per-platform OCI 1.1 bundles + TSA + Rekor)."
			}
		} else if row.IndexMembershipVerified && row.BridgeCryptographicallyVerified {
			// Real read-back sigstore-go cryptographic bridge verified from OCI layout!
			row.KyvernoStandardOutcome = "FAIL_INDEX_ONLY"
			row.ZEP0080BridgeOutcome = "PASS_VIA_INDEX_BRIDGE"
			row.FullMultiArchOutcome = "PASS"
			row.RecommendedUpstreamFix = "Sign each platform manifest digest alongside the multi-arch index in CI (~5-11 KB/arch) so stock Kyverno verifyImages passes under single-arch Zarf air-gap mirror."
		} else {
			row.KyvernoStandardOutcome = "FAIL_UNSIGNED"
			row.ZEP0080BridgeOutcome = "FAIL_UNSIGNED"
			row.FullMultiArchOutcome = "FAIL_UNSIGNED"
			row.RecommendedUpstreamFix = "Attach valid Sigstore v0.3 referrers to both index and platform manifests."
		}
	default:
		row.KyvernoStandardOutcome = "FAIL_UNSIGNED"
		row.ZEP0080BridgeOutcome = "FAIL_UNSIGNED"
		row.FullMultiArchOutcome = "FAIL_UNSIGNED"
		row.RecommendedUpstreamFix = "Resolve verification failures before air-gap handoff."
	}

	return row, nil
}

// verifyFromOCILayout reads the tagged platform manifest, resolves the ZEP-0080
// image-index-evidence.v1 referrer via store.Predecessors, hashes the stored
// index bytes, checks actual stored platform digest membership, and runs real
// sigstore-go verification over the Sigstore bundle blob(s) read back from store!
func verifyFromOCILayout(
	ctx context.Context,
	store *oci.Store,
	layoutTag string,
	ev harvester.TargetEvidence,
	eng *verifier.Engine,
	pol *policy.TrustPolicy,
	indexBundleDescs []ocispec.Descriptor,
	row *AdmissionRow,
) error {
	resolvedPlatDesc, err := store.Resolve(ctx, layoutTag)
	if err != nil {
		return fmt.Errorf("resolve tagged platform %s from OCI layout: %w", layoutTag, err)
	}
	if !ev.IsMultiArchIndex {
		row.IndexMembershipVerified = true
		return nil
	}

	// Traverse store.Predecessors to locate MediaTypeZarfIndexEvidence manifest!
	preds, err := store.Predecessors(ctx, resolvedPlatDesc)
	if err != nil {
		return fmt.Errorf("lookup predecessors for %s: %w", resolvedPlatDesc.Digest, err)
	}
	var idxBytes []byte
	for _, p := range preds {
		manBytes, ferr := fetchAll(ctx, store, p)
		if ferr != nil {
			continue
		}
		var man ocispec.Manifest
		if json.Unmarshal(manBytes, &man) != nil {
			continue
		}
		if man.ArtifactType == MediaTypeZarfIndexEvidence && len(man.Layers) > 0 {
			idxBytes, ferr = fetchAll(ctx, store, man.Layers[0])
			if ferr != nil {
				return fmt.Errorf("fetch ZEP-0080 index layer from OCI layout: %w", ferr)
			}
			break
		}
	}
	if len(idxBytes) == 0 {
		return nil
	}

	storedIdxDigest := "sha256:" + hexSum(idxBytes)
	var idx ocispec.Index
	if err := json.Unmarshal(idxBytes, &idx); err != nil {
		return fmt.Errorf("unmarshal stored ZEP-0080 index: %w", err)
	}
	// Verify ACTUAL stored platform digest (resolvedPlatDesc.Digest) is listed inside stored index!
	for _, m := range idx.Manifests {
		if m.Digest.String() == resolvedPlatDesc.Digest.String() {
			row.IndexMembershipVerified = true
			break
		}
	}
	if !row.IndexMembershipVerified || eng == nil || pol == nil || len(indexBundleDescs) == 0 {
		return nil
	}

	rule, rerr := pol.Match(ev.Spec.Reference)
	if rerr != nil || rule == nil || rule.Method == "expect-unsigned" || rule.Method == "legacy-cosign" {
		return nil
	}
	reqSCT := policy.EffectiveBool(rule.RequireSCT, pol.RequireSCT)
	reqTlog := policy.EffectiveBool(rule.RequireTlog, pol.RequireTlog)
	reqTSA := policy.EffectiveBool(rule.RequireTSA, pol.RequireTSA)

	tmpVerifyDir, err := os.MkdirTemp("", "zarf-zep0080-readback-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpVerifyDir)

	verifiedKeyless, verifiedKey := 0, 0
	for i, bDesc := range indexBundleDescs {
		bBytes, ferr := fetchAll(ctx, store, bDesc)
		if ferr != nil {
			return fmt.Errorf("fetch bundle %s from OCI layout: %w", bDesc.Digest, ferr)
		}
		bFile := filepath.Join(tmpVerifyDir, fmt.Sprintf("bundle_%d.json", i))
		if werr := os.WriteFile(bFile, bBytes, 0o600); werr != nil {
			return werr
		}
		res := eng.VerifyBundle(verifier.VerifyBundleOptions{
			BundlePath:          bFile,
			ArtifactDigestHex:   strings.TrimPrefix(storedIdxDigest, "sha256:"),
			Scope:               "zep0080-oci-layout-readback",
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
		if res.Verified {
			row.BridgeVerifiedBundles++
			if res.Method == "keyless" {
				verifiedKeyless++
			} else if res.Method == "key" {
				verifiedKey++
			}
		}
	}

	if rule.Method == "dual" {
		row.BridgeCryptographicallyVerified = verifiedKeyless > 0 && verifiedKey > 0
	} else {
		row.BridgeCryptographicallyVerified = row.BridgeVerifiedBundles > 0
	}
	return nil
}

func fetchAll(ctx context.Context, store *oci.Store, desc ocispec.Descriptor) ([]byte, error) {
	rc, err := store.Fetch(ctx, desc)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func archInList(want string, list []string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func pushReferrerToLayout(ctx context.Context, store *oci.Store, targetDir string, ref harvester.ReferrerArtifact) (int, error) {
	added, _, err := pushReferrerToLayoutWithDesc(ctx, store, targetDir, ref)
	return added, err
}

func pushReferrerToLayoutWithDesc(ctx context.Context, store *oci.Store, targetDir string, ref harvester.ReferrerArtifact) (int, ocispec.Descriptor, error) {
	added := 0
	var bundleDesc ocispec.Descriptor
	if ref.ManifestFile != "" {
		mb, err := os.ReadFile(filepath.Join(targetDir, ref.ManifestFile))
		if err != nil {
			return added, bundleDesc, err
		}
		md := ocispec.Descriptor{
			MediaType: ocispec.MediaTypeImageManifest,
			Digest:    digest.FromBytes(mb),
			Size:      int64(len(mb)),
		}
		if err := pushIfAbsent(ctx, store, md, mb); err != nil {
			return added, bundleDesc, err
		}
		added++
	}
	if ref.BundleFile != "" {
		bb, err := os.ReadFile(filepath.Join(targetDir, ref.BundleFile))
		if err != nil {
			return added, bundleDesc, err
		}
		bundleDesc = ocispec.Descriptor{
			MediaType: ref.LayerMediaType,
			Digest:    digest.FromBytes(bb),
			Size:      int64(len(bb)),
		}
		if err := pushIfAbsent(ctx, store, bundleDesc, bb); err != nil {
			return added, bundleDesc, err
		}
		added++
	}
	return added, bundleDesc, nil
}

func pushIfAbsent(ctx context.Context, store *oci.Store, desc ocispec.Descriptor, content []byte) error {
	exists, err := store.Exists(ctx, desc)
	if err != nil {
		return err
	}
	if exists {
		return nil
	}
	return store.Push(ctx, desc, bytes.NewReader(content))
}

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
