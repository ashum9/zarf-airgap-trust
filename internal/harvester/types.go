// Package harvester collects live OCI manifests, OCI 1.1 referrers, legacy
// Cosign artifacts, BuildKit attestation-manifests, and embedded Zarf package
// layers into a compact, deterministic offline evidence corpus.
package harvester

import "time"

// TargetSpec defines a real-world OCI release target to harvest.
type TargetSpec struct {
	ID            string `json:"id"`
	Project       string `json:"project"`
	Ecosystem     string `json:"ecosystem"` // "Zarf", "OpenSSF", "Sigstore", "CNCF"
	Reference     string `json:"reference"`
	Kind          string `json:"kind"` // "image", "zarf-package", "zarf-component"
	Description   string `json:"description"`
	PreferredArch string `json:"preferredArch,omitempty"` // default "amd64"
}

// TargetEvidence is the complete, self-contained offline evidence snapshot for
// one OCI release target.
type TargetEvidence struct {
	Spec                   TargetSpec            `json:"spec"`
	HarvestedAt            time.Time             `json:"harvestedAt"`
	Registry               string                `json:"registry"`
	Repository             string                `json:"repository"`
	Tag                    string                `json:"tag"`
	RootDigest             string                `json:"rootDigest"`
	RootMediaType          string                `json:"rootMediaType"`
	RootSize               int64                 `json:"rootSize"`
	RootManifestFile       string                `json:"rootManifestFile"`
	IsMultiArchIndex       bool                  `json:"isMultiArchIndex"`
	NativeReferrersHTTP    int                   `json:"nativeReferrersHTTP"`
	FallbackTagUsed        bool                  `json:"fallbackTagUsed"`
	Platforms              []PlatformManifest    `json:"platforms,omitempty"`
	BuildKitAttestations   []BuildKitAttestation `json:"buildKitAttestations,omitempty"`
	IndexReferrers         []ReferrerArtifact    `json:"indexReferrers,omitempty"`
	LegacyCosignArtifacts  []LegacyArtifact      `json:"legacyCosignArtifacts,omitempty"`
	ZarfEmbeddedPackages   []ZarfEmbeddedPackage `json:"zarfEmbeddedPackages,omitempty"`
	TotalAllArchImageBytes int64                 `json:"totalAllArchImageBytes"`
	SingleArchImageBytes   int64                 `json:"singleArchImageBytes"`
	HarvestNotes           []string              `json:"harvestNotes,omitempty"`
}

// PlatformManifest captures one executable arch manifest inside a multi-arch index
// (or the single manifest itself for non-index images).
type PlatformManifest struct {
	OS                string             `json:"os"`
	Architecture      string             `json:"architecture"`
	Variant           string             `json:"variant,omitempty"`
	Digest            string             `json:"digest"`
	MediaType         string             `json:"mediaType"`
	Size              int64              `json:"size"`
	ManifestFile      string             `json:"manifestFile,omitempty"`
	TotalLayerBytes   int64              `json:"totalLayerBytes"`
	Referrers         []ReferrerArtifact `json:"referrers,omitempty"`
	LegacyArtifacts   []LegacyArtifact   `json:"legacyArtifacts,omitempty"`
}

// BuildKitAttestation records inline Docker/BuildKit attestation-manifests
// embedded as children of an OCI image index (typically UNSIGNED).
type BuildKitAttestation struct {
	Digest            string   `json:"digest"`
	ReferenceDigest   string   `json:"referenceDigest,omitempty"`
	Size              int64    `json:"size"`
	LayerMediaTypes   []string `json:"layerMediaTypes,omitempty"`
	PredicateTypes    []string `json:"predicateTypes,omitempty"`
	CryptographicallySigned bool `json:"cryptographicallySigned"`
}

// ReferrerArtifact records one OCI 1.1 referrer (discovered via native API or
// sha256-<hex> fallback tag) and its locally saved Sigstore bundle blob.
type ReferrerArtifact struct {
	SubjectDigest            string            `json:"subjectDigest"`
	SubjectScope             string            `json:"subjectScope"` // "index" or "platform:<os>/<arch>"
	ManifestDigest           string            `json:"manifestDigest"`
	ManifestSize             int64             `json:"manifestSize"`
	IndexClaimedArtifactType string            `json:"indexClaimedArtifactType,omitempty"`
	ActualArtifactType       string            `json:"actualArtifactType,omitempty"`
	ORASEmptyTypeTrap        bool              `json:"orasEmptyTypeTrap"`
	LayerMediaType           string            `json:"layerMediaType,omitempty"`
	BlobDigest               string            `json:"blobDigest,omitempty"`
	BlobSize                 int64             `json:"blobSize,omitempty"`
	BundleFile               string            `json:"bundleFile,omitempty"`
	ManifestFile             string            `json:"manifestFile,omitempty"`
	Annotations              map[string]string `json:"annotations,omitempty"`
	DSSEPredicateType        string            `json:"dssePredicateType,omitempty"`
	IsSigstoreBundle         bool              `json:"isSigstoreBundle"`
}

// LegacyArtifact records Cosign v2 tag-based artifacts (.sig, .att, .sbom).
type LegacyArtifact struct {
	SubjectDigest    string            `json:"subjectDigest"`
	Tag              string            `json:"tag"`
	Kind             string            `json:"kind"` // "sig", "att", "sbom"
	ManifestDigest   string            `json:"manifestDigest"`
	LayerMediaType   string            `json:"layerMediaType,omitempty"`
	LayerDigest      string            `json:"layerDigest,omitempty"`
	LayerSize        int64             `json:"layerSize,omitempty"`
	Annotations      map[string]string `json:"annotations,omitempty"`
	HasLegacyBundle  bool              `json:"hasLegacyBundle"`
	HasCertificate   bool              `json:"hasCertificate"`
	SignedPayload    bool              `json:"signedPayload"`
	ManifestFile     string            `json:"manifestFile,omitempty"`
}

// ZarfEmbeddedPackage captures the extracted metadata layers (zarf.yaml,
// zarf.bundle.sig, zarf.yaml.sig, checksums.txt) of an OCI Zarf package.
type ZarfEmbeddedPackage struct {
	Platform           string `json:"platform"`
	ManifestDigest     string `json:"manifestDigest"`
	ManifestFile       string `json:"manifestFile,omitempty"`
	ZarfYAMLFile       string `json:"zarfYAMLFile,omitempty"`
	ZarfYAMLSHA256     string `json:"zarfYAMLSHA256,omitempty"`
	BundleSigFile      string `json:"bundleSigFile,omitempty"`
	LegacySigFile      string `json:"legacySigFile,omitempty"`
	ChecksumsFile      string `json:"checksumsFile,omitempty"`
	APIVersion         string `json:"apiVersion,omitempty"`
	HasBundleSig       bool   `json:"hasBundleSig"`
	HasLegacySig       bool   `json:"hasLegacySig"`
	IsSkeleton         bool   `json:"isSkeleton"`
	LayerCount         int    `json:"layerCount"`
	TotalLayerBytes    int64  `json:"totalLayerBytes"`
}

// HarvestSummary is written to results/harvest_summary.json.
type HarvestSummary struct {
	GeneratedAt     time.Time        `json:"generatedAt"`
	TargetCount     int              `json:"targetCount"`
	CorpusDir       string           `json:"corpusDir"`
	Targets         []TargetEvidence `json:"targets"`
}

// DefaultTargets returns the 11 live production targets spanning Zarf v1.1.1,
// OpenSSF, Sigstore, and CNCF legacy controls.
func DefaultTargets() []TargetSpec {
	return []TargetSpec{
		{
			ID:            "zarf-agent-v1.1.1",
			Project:       "zarf-dev/zarf (agent)",
			Ecosystem:     "Zarf",
			Reference:     "ghcr.io/zarf-dev/zarf/agent:v1.1.1",
			Kind:          "image",
			Description:   "Zarf v1.1.1 agent container image (AWS KMS RSA-4096 index-only + TSA + ORAS empty-type trap + unsigned BuildKit attestations)",
			PreferredArch: "amd64",
		},
		{
			ID:            "zarf-init-v1alpha1-v1.1.1",
			Project:       "zarf-dev/zarf (init v1alpha1)",
			Ecosystem:     "Zarf",
			Reference:     "ghcr.io/zarf-dev/packages/init:v1.1.1",
			Kind:          "zarf-package",
			Description:   "Zarf v1.1.1 v1alpha1 init package (embedded zarf.bundle.sig via release.yml, 0 TSA, unsigned skeleton)",
			PreferredArch: "amd64",
		},
		{
			ID:            "zarf-init-v1beta1-v1.1.1",
			Project:       "zarf-dev/zarf (init v1beta1)",
			Ecosystem:     "Zarf",
			Reference:     "ghcr.io/zarf-dev/packages/v1beta1/init:v1.1.1",
			Kind:          "zarf-package",
			Description:   "Zarf v1.1.1 default v1beta1 init package (embedded zarf.bundle.sig via reusable publish-v1beta1-init-package.yml, #5743 SAN mismatch, 0 TSA)",
			PreferredArch: "amd64",
		},
		{
			ID:            "zarf-component-agent-v1.1.1",
			Project:       "zarf-dev/zarf (init component)",
			Ecosystem:     "Zarf",
			Reference:     "ghcr.io/zarf-dev/components/init/zarf-agent:v1.1.1",
			Kind:          "zarf-component",
			Description:   "Zarf v1.1.1 v1beta1 init component signed via OCI 1.1 referrer (publish-v1beta1-init-package.yml, 0 TSA, undocumented)",
			PreferredArch: "amd64",
		},
		{
			ID:            "openssf-oss-crs-runner-latest",
			Project:       "ossf/oss-crs-actions (runner)",
			Ecosystem:     "OpenSSF",
			Reference:     "ghcr.io/ossf/oss-crs-runner:latest",
			Kind:          "image",
			Description:   "OpenSSF OSS-CRS runner (gold-standard triple OCI 1.1 Bundle v0.3: signature + SLSA v1 + SPDX v3 + Rekor inactive shard + TSA)",
			PreferredArch: "amd64",
		},
		{
			ID:            "openssf-scorecard-v5.7.0",
			Project:       "ossf/scorecard",
			Ecosystem:     "OpenSSF",
			Reference:     "ghcr.io/ossf/scorecard:v5.7.0",
			Kind:          "image",
			Description:   "OpenSSF Scorecard v5.7.0 (Fulcio keyless Bundle v0.3 index-only + TSA; platform children unsigned)",
			PreferredArch: "amd64",
		},
		{
			ID:            "sigstore-cosign-v3.1.6",
			Project:       "sigstore/cosign",
			Ecosystem:     "Sigstore",
			Reference:     "ghcr.io/sigstore/cosign/cosign:v3.1.6",
			Kind:          "image",
			Description:   "Sigstore Cosign v3.1.6 (gold-standard dual-root Google OIDC + GCP KMS verified on index + linux/amd64 + linux/arm64 of 6 arches)",
			PreferredArch: "amd64",
		},
		{
			ID:            "sigstore-rekor-server-v1.6.6",
			Project:       "sigstore/rekor (server)",
			Ecosystem:     "Sigstore",
			Reference:     "ghcr.io/sigstore/rekor/rekor-server:v1.6.6",
			Kind:          "image",
			Description:   "Sigstore Rekor v1.6.6 (mixed trust roots on one image: keyless SLSA v1 w/ 0 TSA + GCP KMS sig w/ 1 TSA; repo cosign.pub mismatch trap)",
			PreferredArch: "amd64",
		},
		{
			ID:            "openssf-guac-v1.1.0",
			Project:       "guacsec/guac",
			Ecosystem:     "OpenSSF",
			Reference:     "ghcr.io/guacsec/guac:v1.1.0",
			Kind:          "image",
			Description:   "OpenSSF GUAC v1.1.0 (Fulcio keyless Bundle v0.3 on index + amd64 + arm64 + ORAS empty-type trap + unsigned legacy .sbom tag)",
			PreferredArch: "amd64",
		},
		{
			ID:            "google-osv-scanner-v2.8.0",
			Project:       "google/osv-scanner",
			Ecosystem:     "OpenSSF",
			Reference:     "ghcr.io/google/osv-scanner:v2.8.0",
			Kind:          "image",
			Description:   "OSV-Scanner v2.8.0 (negative control: zero cryptographic signatures; only unsigned BuildKit attestation-manifests)",
			PreferredArch: "amd64",
		},
		{
			ID:            "cncf-flux-source-controller-v1.5.0",
			Project:       "fluxcd/source-controller",
			Ecosystem:     "CNCF",
			Reference:     "ghcr.io/fluxcd/source-controller:v1.5.0",
			Kind:          "image",
			Description:   "Flux source-controller v1.5.0 (legacy Cosign v2 control: no OCI 1.1 fallback tag; .sig/.att SET-only annotation bundles, no Merkle proof, no TSA)",
			PreferredArch: "amd64",
		},
	}
}
