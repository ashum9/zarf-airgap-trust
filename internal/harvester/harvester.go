package harvester

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"gopkg.in/yaml.v3"
	"oras.land/oras-go/v2/registry"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
)

const (
	mediaTypeOCIEmpty          = "application/vnd.oci.empty.v1+json"
	mediaTypeSigstoreBundleV03 = "application/vnd.dev.sigstore.bundle.v0.3+json"
	mediaTypeSigstoreBundleV02 = "application/vnd.dev.sigstore.bundle.v0.2+json"
	mediaTypeSigstoreBundleV01 = "application/vnd.dev.sigstore.bundle+json;version=0.1"
	mediaTypeDockerManifestLst = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaTypeDockerManifestV2  = "application/vnd.docker.distribution.manifest.v2+json"
	maxMetadataBlobBytes       = 10 * 1024 * 1024 // 10 MiB safety cap for JSON/YAML metadata layers
)

// Harvester fetches compact OCI supply-chain evidence using oras-go/v2.
type Harvester struct {
	Client *auth.Client
}

// New creates a Harvester configured with anonymous OCI Bearer token support.
func New() *Harvester {
	client := &auth.Client{
		Client: &http.Client{Timeout: 45 * time.Second},
		Cache:  auth.NewCache(),
	}
	client.SetUserAgent("zarf-airgap-trust/0.1.0")
	return &Harvester{Client: client}
}

// HarvestAll fetches all provided targets into corpusDir/targets/<id>/ and writes
// evidence.json per target plus returns the aggregate HarvestSummary.
func (h *Harvester) HarvestAll(ctx context.Context, specs []TargetSpec, corpusDir string) (*HarvestSummary, error) {
	summary := &HarvestSummary{
		GeneratedAt: time.Now().UTC(),
		TargetCount: len(specs),
		CorpusDir:   corpusDir,
	}
	for _, spec := range specs {
		ev, err := h.HarvestTarget(ctx, spec, corpusDir)
		if err != nil {
			return nil, fmt.Errorf("harvest %s (%s): %w", spec.ID, spec.Reference, err)
		}
		summary.Targets = append(summary.Targets, *ev)
	}
	return summary, nil
}

// HarvestTarget fetches one live OCI target's manifests, referrers, legacy tags,
// and embedded Zarf layers without downloading large container rootfs blobs.
func (h *Harvester) HarvestTarget(ctx context.Context, spec TargetSpec, corpusDir string) (*TargetEvidence, error) {
	ref, err := registry.ParseReference(spec.Reference)
	if err != nil {
		return nil, fmt.Errorf("parse reference %q: %w", spec.Reference, err)
	}
	repo, err := remote.NewRepository(fmt.Sprintf("%s/%s", ref.Registry, ref.Repository))
	if err != nil {
		return nil, fmt.Errorf("create remote repo: %w", err)
	}
	repo.Client = h.Client

	targetDir := filepath.Join(corpusDir, "targets", spec.ID)
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return nil, err
	}

	rootDesc, rootBytes, err := fetchManifest(ctx, repo, ref.Reference)
	if err != nil {
		return nil, fmt.Errorf("fetch root manifest %s: %w", spec.Reference, err)
	}
	rootRel := "root_manifest.json"
	if err := os.WriteFile(filepath.Join(targetDir, rootRel), rootBytes, 0o644); err != nil {
		return nil, err
	}

	ev := &TargetEvidence{
		Spec:             spec,
		HarvestedAt:      time.Now().UTC(),
		Registry:         ref.Registry,
		Repository:       ref.Repository,
		Tag:              ref.Reference,
		RootDigest:       rootDesc.Digest.String(),
		RootMediaType:    rootDesc.MediaType,
		RootSize:         int64(len(rootBytes)),
		RootManifestFile: rootRel,
	}

	// Probe native OCI 1.1 Referrers API directly to record exact HTTP status.
	ev.NativeReferrersHTTP = h.probeNativeReferrers(ctx, ref.Registry, ref.Repository, rootDesc.Digest.String())
	if ev.NativeReferrersHTTP != http.StatusOK {
		ev.FallbackTagUsed = true
		// Explicitly force ORAS fallback tag discovery when native API returns 404/non-200.
		_ = repo.SetReferrersCapability(false)
	} else {
		_ = repo.SetReferrersCapability(true)
	}

	// Discover index-level OCI 1.1 referrers (empty artifactType bypasses GHCR empty.v1+json trap!).
	idxRefs, err := h.fetchReferrers(ctx, repo, rootDesc, "index", targetDir, "index")
	if err != nil {
		ev.HarvestNotes = append(ev.HarvestNotes, fmt.Sprintf("index referrers error: %v", err))
	}
	ev.IndexReferrers = idxRefs

	// Probe legacy Cosign .sig/.att/.sbom tags at root digest.
	ev.LegacyCosignArtifacts = h.probeLegacyTags(ctx, repo, rootDesc.Digest.String(), targetDir, "index")

	// Branch on Multi-Arch Index / Manifest List vs Single Manifest.
	if rootDesc.MediaType == ocispec.MediaTypeImageIndex || rootDesc.MediaType == mediaTypeDockerManifestLst {
		ev.IsMultiArchIndex = true
		var idx ocispec.Index
		if err := json.Unmarshal(rootBytes, &idx); err != nil {
			return nil, fmt.Errorf("unmarshal OCI index: %w", err)
		}
		for _, child := range idx.Manifests {
			if child.Annotations["vnd.docker.reference.type"] == "attestation-manifest" ||
				(child.Platform != nil && child.Platform.OS == "unknown" && child.Platform.Architecture == "unknown") {
				att := h.inspectBuildKitAttestation(ctx, repo, child)
				ev.BuildKitAttestations = append(ev.BuildKitAttestations, att)
				continue
			}

			if spec.Kind == "zarf-package" {
				zp, err := h.inspectZarfPackageManifest(ctx, repo, child, targetDir)
				if err != nil {
					ev.HarvestNotes = append(ev.HarvestNotes, fmt.Sprintf("zarf child %s error: %v", child.Digest, err))
				} else {
					ev.ZarfEmbeddedPackages = append(ev.ZarfEmbeddedPackages, zp)
					ev.TotalAllArchImageBytes += zp.TotalLayerBytes
					if strings.Contains(zp.Platform, preferredArch(spec)) {
						ev.SingleArchImageBytes = zp.TotalLayerBytes
					}
				}
				continue
			}

			pm, err := h.inspectPlatformManifest(ctx, repo, child, spec, targetDir)
			if err != nil {
				ev.HarvestNotes = append(ev.HarvestNotes, fmt.Sprintf("platform child %s error: %v", child.Digest, err))
				continue
			}
			ev.Platforms = append(ev.Platforms, pm)
			ev.TotalAllArchImageBytes += pm.TotalLayerBytes
			if pm.OS == "linux" && pm.Architecture == preferredArch(spec) {
				ev.SingleArchImageBytes = pm.TotalLayerBytes
			}
		}
	} else {
		// Single manifest (e.g., oss-crs-runner or zarf-component).
		var man ocispec.Manifest
		if err := json.Unmarshal(rootBytes, &man); err != nil {
			return nil, fmt.Errorf("unmarshal single manifest: %w", err)
		}
		var layerTotal int64
		for _, l := range man.Layers {
			layerTotal += l.Size
		}
		pm := PlatformManifest{
			OS:              "linux",
			Architecture:    preferredArch(spec),
			Digest:          rootDesc.Digest.String(),
			MediaType:       rootDesc.MediaType,
			Size:            int64(len(rootBytes)),
			ManifestFile:    rootRel,
			TotalLayerBytes: layerTotal,
			Referrers:       ev.IndexReferrers,
			LegacyArtifacts: ev.LegacyCosignArtifacts,
		}
		ev.Platforms = append(ev.Platforms, pm)
		ev.TotalAllArchImageBytes = layerTotal
		ev.SingleArchImageBytes = layerTotal
	}

	// Deterministic ordering of platforms and referrers for reproducible output.
	sort.Slice(ev.Platforms, func(i, j int) bool {
		return ev.Platforms[i].OS+"/"+ev.Platforms[i].Architecture+"/"+ev.Platforms[i].Variant <
			ev.Platforms[j].OS+"/"+ev.Platforms[j].Architecture+"/"+ev.Platforms[j].Variant
	})

	evJSON, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(targetDir, "evidence.json"), append(evJSON, '\n'), 0o644); err != nil {
		return nil, err
	}
	return ev, nil
}

func preferredArch(spec TargetSpec) string {
	if spec.PreferredArch != "" {
		return spec.PreferredArch
	}
	return "amd64"
}

func fetchManifest(ctx context.Context, repo *remote.Repository, ref string) (ocispec.Descriptor, []byte, error) {
	desc, rc, err := repo.FetchReference(ctx, ref)
	if err != nil {
		return ocispec.Descriptor{}, nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxMetadataBlobBytes))
	if err != nil {
		return ocispec.Descriptor{}, nil, err
	}
	return desc, data, nil
}

func fetchBlob(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor) ([]byte, error) {
	if desc.Size > maxMetadataBlobBytes {
		return nil, fmt.Errorf("blob %s exceeds metadata cap (%d > %d)", desc.Digest, desc.Size, maxMetadataBlobBytes)
	}
	rc, err := repo.Blobs().Fetch(ctx, desc)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, maxMetadataBlobBytes))
}

func (h *Harvester) probeNativeReferrers(ctx context.Context, reg, repoPath, digest string) int {
	url := fmt.Sprintf("https://%s/v2/%s/referrers/%s", reg, repoPath, digest)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Accept", ocispec.MediaTypeImageIndex)
	resp, err := h.Client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (h *Harvester) fetchReferrers(
	ctx context.Context,
	repo *remote.Repository,
	subject ocispec.Descriptor,
	scope string,
	targetDir string,
	prefix string,
) ([]ReferrerArtifact, error) {
	var rawDescs []ocispec.Descriptor
	// CRITICAL WORKAROUND: Always pass empty artifactType "" to Referrers()
	// because GHCR fallback indexes advertise application/vnd.oci.empty.v1+json
	// on descriptors for Sigstore bundles (observed on zarf/agent & guac)!
	err := repo.Referrers(ctx, subject, "", func(referrers []ocispec.Descriptor) error {
		rawDescs = append(rawDescs, referrers...)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(rawDescs, func(i, j int) bool {
		return rawDescs[i].Digest.String() < rawDescs[j].Digest.String()
	})

	var out []ReferrerArtifact
	for i, rd := range rawDescs {
		_, manBytes, err := fetchManifest(ctx, repo, rd.Digest.String())
		if err != nil {
			continue
		}
		manFile := fmt.Sprintf("%s_ref_%02d_manifest.json", prefix, i)
		if err := os.WriteFile(filepath.Join(targetDir, manFile), manBytes, 0o644); err != nil {
			return nil, err
		}

		var man ocispec.Manifest
		if err := json.Unmarshal(manBytes, &man); err != nil {
			continue
		}
		actualType := man.ArtifactType
		if actualType == "" && man.Config.MediaType != "" {
			actualType = man.Config.MediaType
		}
		var layerMT, blobDigest, bundleFile, predType string
		var blobSize int64
		var isBundle bool

		if len(man.Layers) > 0 {
			layer := man.Layers[0]
			layerMT = layer.MediaType
			blobDigest = layer.Digest.String()
			blobSize = layer.Size
			if isSigstoreBundleMediaType(actualType) || isSigstoreBundleMediaType(layerMT) {
				isBundle = true
				if actualType == "" || actualType == mediaTypeOCIEmpty {
					actualType = layerMT
				}
				if blobBytes, berr := fetchBlob(ctx, repo, layer); berr == nil {
					bundleFile = fmt.Sprintf("%s_ref_%02d_bundle.json", prefix, i)
					if werr := os.WriteFile(filepath.Join(targetDir, bundleFile), blobBytes, 0o644); werr != nil {
						return nil, werr
					}
					predType = extractDSSEPredicateType(blobBytes)
				}
			}
		}

		mergedAnn := map[string]string{}
		for k, v := range rd.Annotations {
			mergedAnn[k] = v
		}
		for k, v := range man.Annotations {
			mergedAnn[k] = v
		}

		trap := rd.ArtifactType == mediaTypeOCIEmpty && isBundle

		out = append(out, ReferrerArtifact{
			SubjectDigest:            subject.Digest.String(),
			SubjectScope:             scope,
			ManifestDigest:           rd.Digest.String(),
			ManifestSize:             int64(len(manBytes)),
			IndexClaimedArtifactType: rd.ArtifactType,
			ActualArtifactType:       actualType,
			ORASEmptyTypeTrap:        trap,
			LayerMediaType:           layerMT,
			BlobDigest:               blobDigest,
			BlobSize:                 blobSize,
			BundleFile:               bundleFile,
			ManifestFile:             manFile,
			Annotations:              mergedAnn,
			DSSEPredicateType:        predType,
			IsSigstoreBundle:         isBundle,
		})
	}
	return out, nil
}

func isSigstoreBundleMediaType(mt string) bool {
	return mt == mediaTypeSigstoreBundleV03 ||
		mt == mediaTypeSigstoreBundleV02 ||
		mt == mediaTypeSigstoreBundleV01 ||
		strings.Contains(mt, "sigstore.bundle")
}

func extractDSSEPredicateType(bundleBytes []byte) string {
	var raw struct {
		DSSEEnvelope *struct {
			Payload string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundleBytes, &raw); err != nil || raw.DSSEEnvelope == nil || raw.DSSEEnvelope.Payload == "" {
		return ""
	}
	decoded, err := base64.StdEncoding.DecodeString(raw.DSSEEnvelope.Payload)
	if err != nil {
		return ""
	}
	var stmt struct {
		PredicateType string `json:"predicateType"`
	}
	if err := json.Unmarshal(decoded, &stmt); err != nil {
		return ""
	}
	return stmt.PredicateType
}

func (h *Harvester) probeLegacyTags(
	ctx context.Context,
	repo *remote.Repository,
	digest string,
	targetDir string,
	prefix string,
) []LegacyArtifact {
	hexPart := strings.TrimPrefix(digest, "sha256:")
	if hexPart == digest {
		return nil
	}
	suffixes := []struct {
		kind string
		tag  string
	}{
		{"sig", fmt.Sprintf("sha256-%s.sig", hexPart)},
		{"att", fmt.Sprintf("sha256-%s.att", hexPart)},
		{"sbom", fmt.Sprintf("sha256-%s.sbom", hexPart)},
	}
	var out []LegacyArtifact
	for _, s := range suffixes {
		desc, manBytes, err := fetchManifest(ctx, repo, s.tag)
		if err != nil {
			continue
		}
		manFile := fmt.Sprintf("%s_legacy_%s_manifest.json", prefix, s.kind)
		_ = os.WriteFile(filepath.Join(targetDir, manFile), manBytes, 0o644)

		var man ocispec.Manifest
		if err := json.Unmarshal(manBytes, &man); err != nil {
			continue
		}
		la := LegacyArtifact{
			SubjectDigest:  digest,
			Tag:            s.tag,
			Kind:           s.kind,
			ManifestDigest: desc.Digest.String(),
			ManifestFile:   manFile,
		}
		if len(man.Layers) > 0 {
			l := man.Layers[0]
			la.LayerMediaType = l.MediaType
			la.LayerDigest = l.Digest.String()
			la.LayerSize = l.Size
			la.Annotations = l.Annotations
			if l.Annotations["dev.sigstore.cosign/bundle"] != "" {
				la.HasLegacyBundle = true
			}
			if l.Annotations["dev.sigstore.cosign/certificate"] != "" {
				la.HasCertificate = true
			}
			if l.Annotations["dev.cosignproject.cosign/signature"] != "" {
				la.SignedPayload = true
			}
		}
		out = append(out, la)
	}
	return out
}

func (h *Harvester) inspectBuildKitAttestation(ctx context.Context, repo *remote.Repository, child ocispec.Descriptor) BuildKitAttestation {
	att := BuildKitAttestation{
		Digest:                  child.Digest.String(),
		ReferenceDigest:         child.Annotations["vnd.docker.reference.digest"],
		Size:                    child.Size,
		CryptographicallySigned: false,
	}
	_, manBytes, err := fetchManifest(ctx, repo, child.Digest.String())
	if err != nil {
		return att
	}
	var man ocispec.Manifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return att
	}
	for _, l := range man.Layers {
		att.LayerMediaTypes = append(att.LayerMediaTypes, l.MediaType)
		if pt := l.Annotations["in-toto.io/predicate-type"]; pt != "" {
			att.PredicateTypes = append(att.PredicateTypes, pt)
		}
	}
	return att
}

func (h *Harvester) inspectPlatformManifest(
	ctx context.Context,
	repo *remote.Repository,
	child ocispec.Descriptor,
	spec TargetSpec,
	targetDir string,
) (PlatformManifest, error) {
	pm := PlatformManifest{
		Digest:    child.Digest.String(),
		MediaType: child.MediaType,
		Size:      child.Size,
	}
	if child.Platform != nil {
		pm.OS = child.Platform.OS
		pm.Architecture = child.Platform.Architecture
		pm.Variant = child.Platform.Variant
	}
	_, manBytes, err := fetchManifest(ctx, repo, child.Digest.String())
	if err != nil {
		return pm, err
	}
	platSlug := fmt.Sprintf("%s_%s", pm.OS, pm.Architecture)
	if pm.Variant != "" {
		platSlug += "_" + pm.Variant
	}
	manFile := fmt.Sprintf("platform_%s_manifest.json", platSlug)
	if err := os.WriteFile(filepath.Join(targetDir, manFile), manBytes, 0o644); err != nil {
		return pm, err
	}
	pm.ManifestFile = manFile

	var man ocispec.Manifest
	if err := json.Unmarshal(manBytes, &man); err == nil {
		for _, l := range man.Layers {
			pm.TotalLayerBytes += l.Size
		}
	}

	// Only probe per-platform referrers for linux/amd64 and linux/arm64 to keep
	// harvest fast while covering all primary Kubernetes architectures.
	if pm.OS == "linux" && (pm.Architecture == "amd64" || pm.Architecture == "arm64") {
		scope := fmt.Sprintf("platform:%s/%s", pm.OS, pm.Architecture)
		refs, err := h.fetchReferrers(ctx, repo, child, scope, targetDir, "plat_"+platSlug)
		if err == nil {
			pm.Referrers = refs
		}
		pm.LegacyArtifacts = h.probeLegacyTags(ctx, repo, child.Digest.String(), targetDir, "plat_"+platSlug)
	}
	return pm, nil
}

func (h *Harvester) inspectZarfPackageManifest(
	ctx context.Context,
	repo *remote.Repository,
	child ocispec.Descriptor,
	targetDir string,
) (ZarfEmbeddedPackage, error) {
	plat := "unknown"
	if child.Platform != nil {
		plat = fmt.Sprintf("%s/%s", child.Platform.Architecture, child.Platform.OS)
	}
	slug := strings.ReplaceAll(plat, "/", "_")
	zp := ZarfEmbeddedPackage{
		Platform:       plat,
		ManifestDigest: child.Digest.String(),
		IsSkeleton:     strings.Contains(plat, "skeleton"),
	}

	_, manBytes, err := fetchManifest(ctx, repo, child.Digest.String())
	if err != nil {
		return zp, err
	}
	manFile := fmt.Sprintf("zarf_%s_manifest.json", slug)
	if err := os.WriteFile(filepath.Join(targetDir, manFile), manBytes, 0o644); err != nil {
		return zp, err
	}
	zp.ManifestFile = manFile

	var man ocispec.Manifest
	if err := json.Unmarshal(manBytes, &man); err != nil {
		return zp, err
	}
	zp.LayerCount = len(man.Layers)
	for _, l := range man.Layers {
		zp.TotalLayerBytes += l.Size
		title := l.Annotations[ocispec.AnnotationTitle]
		switch title {
		case "zarf.yaml":
			if data, ferr := fetchBlob(ctx, repo, l); ferr == nil {
				fname := fmt.Sprintf("zarf_%s_zarf.yaml", slug)
				_ = os.WriteFile(filepath.Join(targetDir, fname), data, 0o644)
				sum := sha256.Sum256(data)
				zp.ZarfYAMLFile = fname
				zp.ZarfYAMLSHA256 = hex.EncodeToString(sum[:])
				dec := yaml.NewDecoder(bytes.NewReader(data))
				for {
					var header struct {
						APIVersion string `yaml:"apiVersion"`
					}
					if derr := dec.Decode(&header); derr != nil {
						break
					}
					if header.APIVersion != "" {
						// For multi-doc v1beta1 zarf.yaml (Doc 1 v1alpha1 + Doc 2 v1beta1),
						// prefer the newer v1beta1 apiVersion when present.
						if zp.APIVersion == "" || strings.Contains(header.APIVersion, "v1beta1") {
							zp.APIVersion = header.APIVersion
						}
					}
				}
			}
		case "zarf.bundle.sig":
			if data, ferr := fetchBlob(ctx, repo, l); ferr == nil {
				fname := fmt.Sprintf("zarf_%s_zarf.bundle.sig", slug)
				_ = os.WriteFile(filepath.Join(targetDir, fname), data, 0o644)
				zp.BundleSigFile = fname
				zp.HasBundleSig = true
			}
		case "zarf.yaml.sig":
			if data, ferr := fetchBlob(ctx, repo, l); ferr == nil {
				fname := fmt.Sprintf("zarf_%s_zarf.yaml.sig", slug)
				_ = os.WriteFile(filepath.Join(targetDir, fname), data, 0o644)
				zp.LegacySigFile = fname
				zp.HasLegacySig = true
			}
		case "checksums.txt":
			if data, ferr := fetchBlob(ctx, repo, l); ferr == nil {
				fname := fmt.Sprintf("zarf_%s_checksums.txt", slug)
				_ = os.WriteFile(filepath.Join(targetDir, fname), data, 0o644)
				zp.ChecksumsFile = fname
			}
		}
	}
	return zp, nil
}
