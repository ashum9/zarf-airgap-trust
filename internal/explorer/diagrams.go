package explorer

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// RenderDiagrams writes 4 clean architectural SVG flowcharts into outDir.
func RenderDiagrams(outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	files := map[string]string{
		"01-v111-trust-split-and-sigstore-go.svg": diagram01V111TrustSplit(),
		"02-zep0080-single-arch-kyverno.svg":      diagram02ZEP0080Kyverno(),
		"03-12-control-airgap-tamper-gate.svg":    diagram03AirgapTamperGate(),
		"04-12-week-delivery-roadmap.svg":         diagram04DeliveryRoadmap(),
	}
	for name, svg := range files {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte(svg), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

const diagramStyle = `<style>
    .bg { fill: #FAF9F6; }
    .kicker { font: 700 11px -apple-system, BlinkMacSystemFont, "Inter", sans-serif; fill: #0F766E; letter-spacing: 0.08em; }
    .title { font: 800 18px -apple-system, BlinkMacSystemFont, "Inter", sans-serif; fill: #111827; }
    .box-t { font: 700 13px -apple-system, BlinkMacSystemFont, "Inter", sans-serif; fill: #111827; }
    .box-s { font: 500 11px -apple-system, BlinkMacSystemFont, "Inter", sans-serif; fill: #4B5563; }
    .mono { font: 600 10.5px ui-monospace, SFMono-Regular, Menlo, monospace; fill: #1F2937; }
    .pill { font: 700 10px -apple-system, BlinkMacSystemFont, "Inter", sans-serif; fill: #FFFFFF; letter-spacing: 0.04em; }
    .lbl { font: 700 10.5px -apple-system, BlinkMacSystemFont, "Inter", sans-serif; fill: #374151; }
  </style>
  <defs>
    <marker id="arr-teal" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#0F766E"/>
    </marker>
    <marker id="arr-red" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#B91C1C"/>
    </marker>
    <marker id="arr-slate" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569"/>
    </marker>
    <marker id="arr-amber" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#B45309"/>
    </marker>
  </defs>`

func injectStyle(raw string) string {
	return strings.Replace(raw, "{{STYLE}}", diagramStyle, 1)
}

func diagram01V111TrustSplit() string {
	return injectStyle(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 330" width="920" height="330" role="img" aria-label="Zarf v1.1.1 3-way trust split and pure-Go sigstore-go migration">
  {{STYLE}}
  <rect class="bg" width="920" height="330" rx="12"/>
  <text x="28" y="30" class="kicker">ARCHITECTURE 01 · ZARF v1.1.1 (DEC 16) MIGRATION &amp; 3-WAY TRUST SPLIT</text>
  <text x="28" y="54" class="title">Unifying Zarf v1.1.1's Three Release Trust Paths Under Pure-Go sigstore-go v1.3.0</text>

  <!-- Top split row: 3 release surfaces -->
  <rect x="28" y="76" width="272" height="94" rx="10" fill="#FEF2F2" stroke="#DC2626" stroke-width="1.6"/>
  <rect x="206" y="66" width="84" height="20" rx="10" fill="#B91C1C"/>
  <text x="248" y="80" text-anchor="middle" class="pill">AWS KMS</text>
  <text x="42" y="100" class="box-t">1. zarf/agent:v1.1.1 (OCI)</text>
  <text x="42" y="118" class="box-s">Signed via AWS KMS RSA-4096 (index only)</text>
  <text x="42" y="135" class="box-s">cosign.go:436 skips embedded root on Key</text>
  <text x="42" y="152" class="mono">GHCR 404 + empty.v1+json trap + 1 TSA</text>

  <rect x="324" y="76" width="272" height="94" rx="10" fill="#FFFBEB" stroke="#D97706" stroke-width="1.6"/>
  <rect x="494" y="66" width="92" height="20" rx="10" fill="#B45309"/>
  <text x="540" y="80" text-anchor="middle" class="pill">KEYLESS #5743</text>
  <text x="338" y="100" class="box-t">2. init v1alpha1 &amp; v1beta1</text>
  <text x="338" y="118" class="box-s">v1alpha1: release.yml | v1beta1: reusable</text>
  <text x="338" y="135" class="box-s">SAN differs (#5743); 0 RFC3161 TSA today</text>
  <text x="338" y="152" class="mono">Needs Fulcio OID .1.14 caller-ref pin</text>

  <rect x="620" y="76" width="272" height="94" rx="10" fill="#F8FAFC" stroke="#64748B" stroke-width="1.6"/>
  <rect x="782" y="66" width="100" height="20" rx="10" fill="#475569"/>
  <text x="832" y="80" text-anchor="middle" class="pill">GAP #2704</text>
  <text x="634" y="100" class="box-t">3. GoReleaser CLI &amp; OpenSSF</text>
  <text x="634" y="118" class="box-s">zarf_v1.1.1_* &amp; checksums.txt unsigned</text>
  <text x="634" y="135" class="box-s">rekor cosign.pub stale; osv-scanner 0 sigs</text>
  <text x="634" y="152" class="mono">guac .sbom tag unsigned (540 KB)</text>

  <!-- Down arrows into unified engine -->
  <line x1="164" y1="170" x2="164" y2="206" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>
  <line x1="460" y1="170" x2="460" y2="206" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>
  <line x1="756" y1="170" x2="756" y2="206" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <!-- Unified Pure-Go sigstore-go engine -->
  <rect x="28" y="210" width="864" height="100" rx="10" fill="#ECFDF5" stroke="#0F766E" stroke-width="1.8"/>
  <rect x="738" y="200" width="144" height="20" rx="10" fill="#0F766E"/>
  <text x="810" y="214" text-anchor="middle" class="pill">0 COSIGN / 0 CLOUD SDK</text>
  <text x="44" y="235" class="box-t">Unified Air-Gap Engine: Pure-Go sigstore-go v1.3.0 + oras-go/v2 (bin/zarf-trust, 0 Outbound HTTP)</text>
  <text x="44" y="255" class="box-s">1. TrustedMaterialCollection{embedded_trusted_root.json, keyMat} verifies BOTH keyless (CTLog SCTs) &amp; KMS+Rekor+TSA offline (fixes cosign.go:436)</text>
  <text x="44" y="273" class="box-s">2. Declarative trusted-signers.yaml (#4899 / ZEP-0038 fail-closed) enforces exact SAN + Fulcio OID 1.3.6.1.4.1.57264.1.14 + hex log keyID errors (#5823)</text>
  <text x="44" y="293" class="mono">Verified live: 21/21 real Sigstore v0.3 bundles across 11 releases | 12/12 real crypto tamper controls | 0 AWS/Azure/GCP SDKs (#5763)</text>
</svg>
`)
}

func diagram02ZEP0080Kyverno() string {
	return injectStyle(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 326" width="920" height="326" role="img" aria-label="ZEP-0080 single-arch air-gap extraction and Kyverno admission benchmark">
  {{STYLE}}
  <rect class="bg" width="920" height="326" rx="12"/>
  <text x="28" y="30" class="kicker">WORKFLOW 02 · ANSWERING @AUSTINABRO321'S DEC 16 ZEP-0080 (PROPOSALS#81) CHALLENGE</text>
  <text x="28" y="54" class="title">Single-Arch Extraction Saves 47.5% to 82.5%, Yet Breaks Stock Kyverno on 3/7 Signed Images</text>

  <!-- Left input box -->
  <rect x="28" y="84" width="196" height="122" rx="10" fill="#FFFFFF" stroke="#334155" stroke-width="1.6"/>
  <text x="42" y="108" class="box-t">Upstream Multi-Arch</text>
  <text x="42" y="126" class="box-s">9 OCI container targets</text>
  <text x="42" y="143" class="box-s">GHCR /referrers/ = 404</text>
  <text x="42" y="160" class="box-s">Fallback tag + empty-type</text>
  <text x="42" y="177" class="mono">cosign: 386.8 MB (6 arch)</text>
  <text x="42" y="193" class="mono">scorecard: 67.2 MB (2 arch)</text>

  <line x1="224" y1="145" x2="262" y2="145" stroke="#475569" stroke-width="2" marker-end="url(#arr-slate)"/>

  <!-- Middle Zarf Package Create + CRC32 Mutate -->
  <rect x="266" y="84" width="214" height="122" rx="10" fill="#EFF6FF" stroke="#2563EB" stroke-width="1.6"/>
  <rect x="366" y="74" width="104" height="20" rx="10" fill="#1D4ED8"/>
  <text x="418" y="88" text-anchor="middle" class="pill">47.5% to 82.5%</text>
  <text x="280" y="108" class="box-t">Zarf Single-Arch Extract</text>
  <text x="280" y="126" class="box-s">Pulls linux/amd64 only</text>
  <text x="280" y="143" class="box-s">Mutates tag via CRCTag:</text>
  <text x="280" y="160" class="mono">127.0.0.1:31999/...-zarf-CRC</text>
  <text x="280" y="177" class="box-s">Attaches ZEP-0080 index</text>
  <text x="280" y="193" class="mono">evidence.v1 (743 to 1,895 B)</text>

  <!-- Split arrows to 3 outcomes -->
  <path d="M 480 116 C 510 116, 512 96, 540 96" fill="none" stroke="#B91C1C" stroke-width="2" marker-end="url(#arr-red)"/>
  <path d="M 480 145 L 540 145" fill="none" stroke="#B45309" stroke-width="2" marker-end="url(#arr-amber)"/>
  <path d="M 480 174 C 510 174, 512 204, 540 204" fill="none" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <!-- Right outcome 1: Stock Kyverno -->
  <rect x="544" y="70" width="348" height="58" rx="9" fill="#FEF2F2" stroke="#DC2626" stroke-width="1.5"/>
  <text x="558" y="92" class="box-t">Path A: Stock Kyverno verifyImages (4/7 Pass)</text>
  <text x="558" y="110" class="box-s">FAIL_INDEX_ONLY on 3/7: zarf/agent, scorecard, rekor-server</text>

  <!-- Right outcome 2: ZEP-0080 Read-Back Bridge -->
  <rect x="544" y="136" width="348" height="58" rx="9" fill="#FFFBEB" stroke="#D97706" stroke-width="1.5"/>
  <text x="558" y="158" class="box-t">Path B: ZEP-0080 CLI Bridge (7/7 Pass Offline)</text>
  <text x="558" y="176" class="box-s">oras-go Predecessors read-back + sigstore-go index verify</text>

  <!-- Right outcome 3: Upstream Per-Platform Signing -->
  <rect x="544" y="202" width="348" height="58" rx="9" fill="#ECFDF5" stroke="#0F766E" stroke-width="1.6"/>
  <text x="558" y="224" class="box-t">Path C: Upstream Per-Arch Signing (7/7 Native)</text>
  <text x="558" y="242" class="box-s">Costs only ~5 to 11 KB/arch; stock Kyverno passes natively</text>

  <!-- Bottom takeaway strip -->
  <rect x="28" y="274" width="864" height="36" rx="8" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1.2"/>
  <text x="460" y="296" text-anchor="middle" class="mono">Takeaway: Keep ZEP-0080 empty-type referrer preservation + index bridge for CLI, AND ship per-arch signing in Deliverable #4 pilots.</text>
</svg>
`)
}

func diagram03AirgapTamperGate() string {
	return injectStyle(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 318" width="920" height="318" role="img" aria-label="Zero-HTTP air-gap isolation and 12-control cryptographic tamper suite">
  {{STYLE}}
  <rect class="bg" width="920" height="318" rx="12"/>
  <text x="28" y="30" class="kicker">PIPELINE 03 · MATHEMATICALLY ENFORCED AIR-GAP &amp; 12-CONTROL CRYPTO TAMPER SUITE</text>
  <text x="28" y="54" class="title">How PoisonTransport, DNS Poison &amp; 12 Real Cryptographic Controls Prove Offline Integrity</text>

  <!-- Stage 1 -->
  <rect x="28" y="80" width="204" height="126" rx="10" fill="#FFFFFF" stroke="#0F766E" stroke-width="1.6"/>
  <rect x="130" y="70" width="92" height="20" rx="10" fill="#0F766E"/>
  <text x="176" y="84" text-anchor="middle" class="pill">0 HTTP / DNS</text>
  <text x="42" y="106" class="box-t">1. Air-Gap Guard</text>
  <text x="42" y="125" class="box-s">Panicking RoundTripper</text>
  <text x="42" y="142" class="box-s">Poisoned Go DNS resolver</text>
  <text x="42" y="159" class="box-s">CI: docker --network none</text>
  <text x="42" y="178" class="mono">outboundHTTPBlocked = 0</text>
  <text x="42" y="194" class="mono">Root SHA256 identical</text>

  <line x1="232" y1="143" x2="254" y2="143" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <!-- Stage 2 -->
  <rect x="258" y="80" width="204" height="126" rx="10" fill="#FFFFFF" stroke="#2563EB" stroke-width="1.6"/>
  <rect x="366" y="70" width="86" height="20" rx="10" fill="#1D4ED8"/>
  <text x="409" y="84" text-anchor="middle" class="pill">NC-01..05</text>
  <text x="272" y="106" class="box-t">2. Identity &amp; Key Gate</text>
  <text x="272" y="125" class="box-s">1-bit zarf.yaml flip (NC-01)</text>
  <text x="272" y="142" class="box-s">#5743 SAN mismatch (NC-02)</text>
  <text x="272" y="159" class="box-s">OID .1.14 spoof (NC-03)</text>
  <text x="272" y="176" class="box-s">Wrong OIDC issuer (NC-04)</text>
  <text x="272" y="193" class="mono">Rekor stale pubkey (NC-05)</text>

  <line x1="462" y1="143" x2="484" y2="143" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <!-- Stage 3 -->
  <rect x="488" y="80" width="204" height="126" rx="10" fill="#FFFFFF" stroke="#D97706" stroke-width="1.6"/>
  <rect x="596" y="70" width="86" height="20" rx="10" fill="#B45309"/>
  <text x="639" y="84" text-anchor="middle" class="pill">NC-06..08</text>
  <text x="502" y="106" class="box-t">3. Rekor, Merkle &amp; TSA</text>
  <text x="502" y="125" class="box-s">Stripped tlog+TSA (NC-06)</text>
  <text x="502" y="142" class="box-s">Bad Merkle proof with valid</text>
  <text x="502" y="157" class="box-s">SET still caught (NC-07)</text>
  <text x="502" y="176" class="box-s">Hex log keyID error for</text>
  <text x="502" y="193" class="mono">stale root #5823 (NC-08)</text>

  <line x1="692" y1="143" x2="714" y2="143" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <!-- Stage 4 -->
  <rect x="718" y="80" width="174" height="126" rx="10" fill="#ECFDF5" stroke="#0F766E" stroke-width="1.8"/>
  <rect x="794" y="70" width="88" height="20" rx="10" fill="#0F766E"/>
  <text x="838" y="84" text-anchor="middle" class="pill">NC-09..12</text>
  <text x="730" y="106" class="box-t">4. Policy &amp; KMS</text>
  <text x="730" y="125" class="box-s">Unsigned BuildKit (09)</text>
  <text x="730" y="142" class="box-s">Fail-closed glob (10)</text>
  <text x="730" y="159" class="box-s">Provenance smuggle</text>
  <text x="730" y="176" class="box-s">blocked (NC-11)</text>
  <text x="730" y="193" class="mono">AWS KMS offline (12)</text>

  <!-- Bottom verification strip -->
  <rect x="28" y="226" width="864" height="72" rx="10" fill="#F8FAFC" stroke="#CBD5E1" stroke-width="1.3"/>
  <text x="44" y="250" class="box-t">Verified Output Contract (6/6 Go -race Packages + 100% Deterministic SHA-256 Manifest)</text>
  <text x="44" y="270" class="box-s">Signature-first multi-doc zarf.yaml aggregateChecksum verification (v1alpha1 metadata + v1beta1 build) before unpacking layers.</text>
  <text x="44" y="288" class="mono">make all -> go vet + dep-audit (0 Cosign/SDKs) + 21/21 bundles + 12/12 tamper controls + ZEP-0080 OCI read-back + SVGs + manifest</text>
</svg>
`)
}

func diagram04DeliveryRoadmap() string {
	return injectStyle(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 920 264" width="920" height="264" role="img" aria-label="12-week Zarf LFX delivery roadmap">
  {{STYLE}}
  <rect class="bg" width="920" height="264" rx="12"/>
  <text x="28" y="30" class="kicker">ROADMAP 04 · 12-WEEK ZARF LFX DELIVERY PLAN (JAN 18 TO APR 9, 2027)</text>
  <text x="28" y="54" class="title">From Air-Gapped Linux kind + Kyverno Lab to Upstream OpenSSF Release Adoption</text>

  <rect x="28" y="78" width="198" height="118" rx="10" fill="#FFFFFF" stroke="#334155" stroke-width="1.6"/>
  <rect x="116" y="68" width="102" height="20" rx="10" fill="#334155"/>
  <text x="167" y="82" text-anchor="middle" class="pill">LAB + DOCS</text>
  <text x="40" y="104" class="box-t">Weeks 1 to 4</text>
  <text x="40" y="122" class="box-s">Linux kind + Zarf v1.1.1</text>
  <text x="40" y="139" class="box-s">Offline Kyverno lab</text>
  <text x="40" y="156" class="box-s">Deliverable #1 Best</text>
  <text x="40" y="172" class="box-s">Practices (ZEP-0050/80)</text>
  <text x="40" y="188" class="mono">Pilot list signed off</text>

  <line x1="226" y1="137" x2="248" y2="137" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <rect x="252" y="78" width="198" height="118" rx="10" fill="#EFF6FF" stroke="#2563EB" stroke-width="1.6"/>
  <rect x="336" y="68" width="106" height="20" rx="10" fill="#1D4ED8"/>
  <text x="389" y="82" text-anchor="middle" class="pill">WORKFLOW #2A</text>
  <text x="264" y="104" class="box-t">Weeks 5 &amp; 6 (Midterm)</text>
  <text x="264" y="122" class="box-s">Standalone SHA-pinned</text>
  <text x="264" y="139" class="box-s">Cosign v3 + per-arch</text>
  <text x="264" y="156" class="box-s">Signed SPDX/SLSA +</text>
  <text x="264" y="172" class="box-s">Zarf v1beta1 + root</text>
  <text x="264" y="188" class="mono">Live air-gap Kyverno</text>

  <line x1="450" y1="137" x2="472" y2="137" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <rect x="476" y="78" width="198" height="118" rx="10" fill="#FFFBEB" stroke="#D97706" stroke-width="1.6"/>
  <rect x="556" y="68" width="110" height="20" rx="10" fill="#B45309"/>
  <text x="611" y="82" text-anchor="middle" class="pill">ADD-ON + #3</text>
  <text x="488" y="104" class="box-t">Weeks 7 &amp; 8</text>
  <text x="488" y="122" class="box-s">Non-breaking add-on</text>
  <text x="488" y="139" class="box-s">workflow_call + OID .1.14</text>
  <text x="488" y="156" class="box-s">Consumer Playbook (#3)</text>
  <text x="488" y="172" class="box-s">Fresh-cluster replay</text>
  <text x="488" y="188" class="mono">0 outbound HTTP gate</text>

  <line x1="674" y1="137" x2="696" y2="137" stroke="#0F766E" stroke-width="2" marker-end="url(#arr-teal)"/>

  <rect x="700" y="78" width="192" height="118" rx="10" fill="#ECFDF5" stroke="#0F766E" stroke-width="1.8"/>
  <rect x="780" y="68" width="104" height="20" rx="10" fill="#0F766E"/>
  <text x="832" y="82" text-anchor="middle" class="pill">PILOTS #4</text>
  <text x="712" y="104" class="box-t">Weeks 9 to 12</text>
  <text x="712" y="122" class="box-s">Triage upstream issues</text>
  <text x="712" y="139" class="box-s">1-2 OpenSSF pilot PRs</text>
  <text x="712" y="156" class="box-s">(scorecard, guac, rekor)</text>
  <text x="712" y="172" class="box-s">Zarf &amp; OpenSSF talk</text>
  <text x="712" y="188" class="mono">Public docs + CI green</text>

  <rect x="28" y="212" width="864" height="36" rx="8" fill="#F1F5F9" stroke="#CBD5E1" stroke-width="1.2"/>
  <text x="460" y="234" text-anchor="middle" class="mono">Strict Zarf Discipline (#5719 / #5812): Zero unsolicited PRs on zarf-dev/zarf; every upstream proposal triaged first with maintainers.</text>
</svg>
`)
}
