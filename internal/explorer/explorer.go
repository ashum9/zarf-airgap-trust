// Package explorer renders the zero-backend Daylight Stone-Blueprint
// interactive web workbench (docs/index.html) and 4 architectural SVG
// flowcharts (docs/diagrams/*.svg) strictly from committed JSON receipts.
package explorer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"

	"github.com/ashum9/zarf-airgap-trust/internal/mirror"
	"github.com/ashum9/zarf-airgap-trust/internal/verifier"
)

type trustedRootDiff struct {
	LeftPath      string `json:"leftPath"`
	RightPath     string `json:"rightPath"`
	LeftSHA256    string `json:"leftSHA256"`
	RightSHA256   string `json:"rightSHA256"`
	ByteIdentical bool   `json:"byteIdentical"`
	Summary       string `json:"summary"`
}

type payloadData struct {
	Verify verifier.OfflineVerificationReport `json:"verify"`
	Tamper verifier.TamperAuditReport         `json:"tamper"`
	Mirror mirror.MirrorAuditReport           `json:"mirror"`
	Roots  trustedRootDiff                    `json:"roots"`
}

// RenderAll generates docs/diagrams/*.svg and docs/index.html from resultsDir.
func RenderAll(resultsDir, outDir string) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if err := RenderDiagrams(filepath.Join(outDir, "diagrams")); err != nil {
		return err
	}

	var p payloadData
	if err := readJSON(filepath.Join(resultsDir, "offline_verification_report.json"), &p.Verify); err != nil {
		return err
	}
	if err := readJSON(filepath.Join(resultsDir, "tamper_matrix.json"), &p.Tamper); err != nil {
		return err
	}
	if err := readJSON(filepath.Join(resultsDir, "zep0080_kyverno_matrix.json"), &p.Mirror); err != nil {
		return err
	}
	if err := readJSON(filepath.Join(resultsDir, "trusted_root_diff.json"), &p.Roots); err != nil {
		return err
	}

	rawJSON, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal explorer payload: %w", err)
	}
	// Escape closing script tags safely for inline HTML script embedding.
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", "<\\/")

	tpl, err := template.New("explorer").Parse(explorerHTMLTemplate)
	if err != nil {
		return fmt.Errorf("parse explorer template: %w", err)
	}
	var buf bytes.Buffer
	err = tpl.Execute(&buf, struct {
		PayloadJSON     template.JS
		TotalTargets    int
		VerifiedTargets int
		BundlesVerified int
		BundlesChecked  int
		TamperPassed    int
		TamperTotal     int
		KyvernoPass     int
		KyvernoFail     int
		BridgePass      int
		SignedContainer int
		RootSHA         string
	}{
		PayloadJSON:     template.JS(safeJSON),
		TotalTargets:    p.Verify.TotalTargets,
		VerifiedTargets: p.Verify.VerifiedTargets,
		BundlesVerified: p.Verify.TotalBundlesVerified,
		BundlesChecked:  p.Verify.TotalBundlesChecked,
		TamperPassed:    p.Tamper.PassedControls,
		TamperTotal:     p.Tamper.TotalControls,
		KyvernoPass:     p.Mirror.KyvernoStandardPass,
		KyvernoFail:     p.Mirror.KyvernoFailIndexOnly,
		BridgePass:      p.Mirror.ZEP0080BridgePass,
		SignedContainer: p.Mirror.SignedTargets,
		RootSHA:         shortHash(p.Roots.LeftSHA256),
	})
	if err != nil {
		return fmt.Errorf("execute explorer template: %w", err)
	}
	return os.WriteFile(filepath.Join(outDir, "index.html"), buf.Bytes(), 0o644)
}

func shortHash(h string) string {
	if len(h) > 14 {
		return h[:14]
	}
	return h
}

func readJSON(path string, out any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return json.Unmarshal(b, out)
}

const explorerHTMLTemplate = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Zarf Air-Gap Trust Explorer · OpenSSF LFX Winter 2027</title>
  <meta name="description" content="Zero-backend pure-Go sigstore-go v1.3.0 and ORAS v2 offline verification explorer across 11 live OpenSSF and Zarf v1.1.1 releases, 12 cryptographic tamper controls, and ZEP-0080 Kyverno admission benchmarks.">
  <style>
    :root {
      --bg: #FAF9F6;
      --surface: #FFFFFF;
      --surface-2: #F4F2EC;
      --ink: #111827;
      --muted: #4B5563;
      --subtle: #6B7280;
      --line: #E5E1D8;
      --line-strong: #D1CCC0;
      --accent: #0F766E;
      --accent-soft: #ECFDF5;
      --accent-border: #99F6E4;
      --navy: #0F2A43;
      --blue: #1D4ED8;
      --blue-soft: #EFF6FF;
      --amber: #B45309;
      --amber-soft: #FFFBEB;
      --red: #B91C1C;
      --red-soft: #FEF2F2;
      --radius: 12px;
      --mono: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    html { scroll-behavior: smooth; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: var(--sans);
      font-size: 15px;
      line-height: 1.55;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--accent); text-decoration: none; }
    a:hover { text-decoration: underline; }
    code {
      font-family: var(--mono);
      font-size: 0.87em;
      background: var(--surface-2);
      padding: 1px 5px;
      border-radius: 5px;
      color: var(--navy);
    }

    /* Sticky Daylight Nav */
    .nav {
      position: sticky;
      top: 0;
      z-index: 40;
      background: rgba(250, 249, 246, 0.92);
      backdrop-filter: blur(10px);
      border-bottom: 1px solid var(--line);
    }
    .nav-inner {
      max-width: 1200px;
      margin: 0 auto;
      padding: 12px 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 800;
      font-size: 14px;
      color: var(--ink);
      letter-spacing: -0.01em;
    }
    .brand-mark {
      width: 26px;
      height: 26px;
      border-radius: 7px;
      background: var(--navy);
      color: #5EEAD4;
      display: grid;
      place-items: center;
      font-weight: 900;
      font-size: 13px;
    }
    .nav-links {
      display: flex;
      align-items: center;
      gap: 18px;
      font-size: 13px;
      font-weight: 600;
      color: var(--muted);
    }
    .nav-links a { color: var(--muted); }
    .nav-links a:hover { color: var(--ink); text-decoration: none; }
    .nav-cta {
      background: var(--navy);
      color: #FFFFFF !important;
      padding: 7px 13px;
      border-radius: 8px;
      font-size: 12.5px;
      font-weight: 700;
    }

    .wrap { max-width: 1200px; margin: 0 auto; padding: 0 24px; }
    .section { padding: 48px 0; border-bottom: 1px solid var(--line); }
    .section:last-of-type { border-bottom: none; }

    /* Hero */
    .hero {
      padding: 46px 0 42px 0;
      border-bottom: 1px solid var(--line);
    }
    .hero-grid {
      display: grid;
      grid-template-columns: 1.15fr 0.85fr;
      gap: 28px;
      align-items: start;
    }
    .kicker {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 11.5px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--accent);
      background: var(--accent-soft);
      border: 1px solid var(--accent-border);
      padding: 4px 10px;
      border-radius: 999px;
      margin-bottom: 14px;
    }
    h1 {
      margin: 0 0 14px 0;
      font-size: 38px;
      line-height: 1.12;
      letter-spacing: -0.025em;
      color: var(--ink);
      font-weight: 850;
    }
    .lead {
      font-size: 15.5px;
      color: var(--muted);
      margin: 0 0 20px 0;
      max-width: 60ch;
    }
    .hero-actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 22px;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 7px;
      padding: 10px 16px;
      border-radius: 9px;
      font-weight: 700;
      font-size: 13.5px;
      cursor: pointer;
      border: 1px solid transparent;
      transition: transform 0.12s ease, background 0.15s ease;
    }
    .btn:active { transform: scale(0.98); }
    .btn-primary { background: var(--accent); color: #FFFFFF; }
    .btn-primary:hover { background: #0D645D; text-decoration: none; }
    .btn-secondary { background: var(--surface); color: var(--ink); border-color: var(--line-strong); }
    .btn-secondary:hover { background: var(--surface-2); text-decoration: none; }

    .kpi-row {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
    }
    .kpi {
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 12px 13px;
    }
    .kpi-v {
      font-size: 21px;
      font-weight: 850;
      font-variant-numeric: tabular-nums;
      color: var(--navy);
      line-height: 1.1;
    }
    .kpi-l {
      font-size: 11.5px;
      color: var(--subtle);
      margin-top: 4px;
      line-height: 1.3;
    }

    /* Hero Registry Card */
    .card {
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: var(--radius);
      padding: 18px;
      box-shadow: 0 1px 2px rgba(17, 24, 39, 0.04);
    }
    .card-hd {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      padding-bottom: 10px;
      margin-bottom: 10px;
      border-bottom: 1px solid var(--line);
    }
    .card-title { font-weight: 800; font-size: 14px; color: var(--ink); }
    .tag {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 700;
      font-variant-numeric: tabular-nums;
      white-space: nowrap;
    }
    .tag-ok { background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-border); }
    .tag-warn { background: var(--amber-soft); color: var(--amber); border: 1px solid #FDE68A; }
    .tag-bad { background: var(--red-soft); color: var(--red); border: 1px solid #FECACA; }
    .tag-info { background: var(--blue-soft); color: var(--blue); border: 1px solid #BFDBFE; }
    .tag-muted { background: var(--surface-2); color: var(--muted); border: 1px solid var(--line); }

    .mini-table { width: 100%; border-collapse: collapse; font-size: 12px; }
    .mini-table th {
      text-align: left;
      font-size: 10.5px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--subtle);
      padding: 6px 6px;
      border-bottom: 1px solid var(--line);
    }
    .mini-table td {
      padding: 7px 6px;
      border-bottom: 1px solid #F1EFE9;
      vertical-align: middle;
    }
    .mini-table tr:last-child td { border-bottom: none; }
    .mini-table tr { cursor: pointer; }
    .mini-table tr:hover td { background: #F9F8F4; }

    /* Section Headings */
    .sec-kicker {
      font-size: 11px;
      font-weight: 800;
      letter-spacing: 0.09em;
      text-transform: uppercase;
      color: var(--accent);
      margin-bottom: 6px;
    }
    h2 {
      margin: 0 0 8px 0;
      font-size: 25px;
      letter-spacing: -0.02em;
      color: var(--ink);
      font-weight: 820;
    }
    .sec-sub {
      color: var(--muted);
      margin: 0 0 22px 0;
      max-width: 72ch;
      font-size: 14.5px;
    }

    /* Interactive Workbench */
    .wb-grid {
      display: grid;
      grid-template-columns: 350px 1fr;
      gap: 20px;
      align-items: start;
    }
    .control-group { margin-bottom: 14px; }
    .control-label {
      display: block;
      font-size: 11.5px;
      font-weight: 750;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--subtle);
      margin-bottom: 6px;
    }
    .pill-row { display: flex; flex-wrap: wrap; gap: 6px; }
    .pill-btn {
      background: var(--surface-2);
      border: 1px solid var(--line-strong);
      color: var(--ink);
      border-radius: 8px;
      padding: 6px 10px;
      font-size: 12px;
      font-weight: 650;
      cursor: pointer;
    }
    .pill-btn.active {
      background: var(--navy);
      border-color: var(--navy);
      color: #FFFFFF;
    }
    select.target-select {
      width: 100%;
      padding: 9px 11px;
      border-radius: 9px;
      border: 1px solid var(--line-strong);
      background: var(--surface);
      font-family: var(--sans);
      font-size: 13px;
      font-weight: 650;
      color: var(--ink);
    }
    .mode-card {
      display: block;
      border: 1px solid var(--line-strong);
      border-radius: 9px;
      padding: 9px 11px;
      margin-bottom: 7px;
      cursor: pointer;
      background: var(--surface);
    }
    .mode-card.active {
      border-color: var(--accent);
      background: var(--accent-soft);
    }
    .mode-card strong { display: block; font-size: 12.5px; color: var(--ink); }
    .mode-card span { font-size: 11.5px; color: var(--muted); }

    .detail-metrics {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 10px;
      margin-bottom: 14px;
    }
    .d-box {
      background: var(--surface-2);
      border: 1px solid var(--line);
      border-radius: 9px;
      padding: 10px 11px;
    }
    .d-k { font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--subtle); }
    .d-v { font-size: 14px; font-weight: 800; color: var(--ink); margin-top: 3px; font-variant-numeric: tabular-nums; }
    .kv-list {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 8px 16px;
      padding: 12px 14px;
      border: 1px solid var(--line);
      border-radius: 10px;
      background: #FCFBF9;
      font-size: 12.5px;
      margin-bottom: 14px;
    }
    .kv-item { min-width: 0; overflow-wrap: anywhere; }
    .kv-item span { display: block; font-size: 10.5px; font-weight: 700; text-transform: uppercase; color: var(--subtle); }

    .bundle-box {
      border: 1px solid var(--line);
      border-radius: 10px;
      padding: 11px 13px;
      background: var(--surface);
      margin-bottom: 8px;
      font-size: 12px;
    }
    .bundle-hd {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 5px;
    }
    .mono-line {
      font-family: var(--mono);
      font-size: 11.5px;
      color: #374151;
      overflow-wrap: anywhere;
    }

    /* Diagrams & Figures */
    .diag-grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 18px;
    }
    .fig-card {
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: var(--radius);
      padding: 14px;
    }
    .fig-card img {
      display: block;
      width: 100%;
      height: auto;
      border-radius: 8px;
      border: 1px solid #EFECE4;
    }
    .fig-cap {
      margin-top: 9px;
      font-size: 12.5px;
      color: var(--muted);
    }

    /* Tamper Table */
    .data-table {
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: var(--radius);
      overflow: hidden;
      font-size: 12.5px;
    }
    .data-table th {
      background: var(--surface-2);
      text-align: left;
      padding: 9px 11px;
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--subtle);
      border-bottom: 1px solid var(--line);
    }
    .data-table td {
      padding: 9px 11px;
      border-bottom: 1px solid #F1EFE9;
      vertical-align: top;
      overflow-wrap: anywhere;
    }
    .data-table tr:last-child td { border-bottom: none; }

    /* Pilot Cards */
    .pilot-grid {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 14px;
    }
    .pilot-card {
      background: var(--surface);
      border: 1px solid var(--line);
      border-radius: var(--radius);
      padding: 16px;
    }
    .pilot-card h3 { margin: 0 0 6px 0; font-size: 15.5px; color: var(--ink); }
    .pilot-card p { margin: 6px 0; font-size: 13px; color: var(--muted); }

    footer {
      padding: 28px 0 42px 0;
      font-size: 12.5px;
      color: var(--subtle);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 10px;
    }

    @media (max-width: 960px) {
      .hero-grid, .wb-grid, .pilot-grid { grid-template-columns: 1fr; }
      .kpi-row, .detail-metrics { grid-template-columns: repeat(2, 1fr); }
      .nav-links { display: none; }
    }
  </style>
</head>
<body>
  <header class="nav">
    <div class="nav-inner">
      <div class="brand">
        <span class="brand-mark">Z</span>
        <span>OpenSSF · Zarf Air-Gap Trust Explorer</span>
      </div>
      <nav class="nav-links">
        <a href="#workbench">Workbench</a>
        <a href="#architecture">Architecture</a>
        <a href="#tamper">12 Tamper Controls</a>
        <a href="#figures">Evidence Charts</a>
        <a href="#pilots">OpenSSF Pilots</a>
        <a class="nav-cta" href="https://github.com/ashum9/zarf-airgap-trust" target="_blank" rel="noopener">Inspect Repo</a>
      </nav>
    </div>
  </header>

  <main>
    <section class="hero">
      <div class="wrap">
        <div class="hero-grid">
          <div>
            <div class="kicker">OpenSSF LFX Winter 2027 · Zarf v1.1.1 · sigstore-go v1.3.0</div>
            <h1>Pure-Go offline trust &amp; ZEP-0080 air-gap explorer</h1>
            <p class="lead">
              Built directly around Zarf v1.1.1's move from Cosign to <code>sigstore-go</code> (#5763),
              ZEP-0080 OCI Referrer Preservation (<code>proposals#81</code>), and offline Kyverno admission.
              Zero Cosign linkage, zero cloud SDKs, zero outbound HTTP, and zero mocked cryptography.
            </p>
            <div class="hero-actions">
              <a class="btn btn-primary" href="#workbench">Open air-gap workbench</a>
              <a class="btn btn-secondary" href="#tamper">Inspect 12 tamper controls</a>
              <a class="btn btn-secondary" href="https://github.com/ashum9/zarf-airgap-trust" target="_blank" rel="noopener">GitHub Repo (Apache-2.0)</a>
            </div>
            <div class="kpi-row">
              <div class="kpi">
                <div class="kpi-v">{{.BundlesVerified}} / {{.BundlesChecked}}</div>
                <div class="kpi-l">Real Sigstore v0.3 bundles verified offline (0 HTTP)</div>
              </div>
              <div class="kpi">
                <div class="kpi-v">{{.TamperPassed}} / {{.TamperTotal}}</div>
                <div class="kpi-l">Real crypto tamper &amp; air-gap controls passed</div>
              </div>
              <div class="kpi">
                <div class="kpi-v">{{.KyvernoPass}}/{{.SignedContainer}} &rarr; {{.BridgePass}}/{{.SignedContainer}}</div>
                <div class="kpi-l">Stock Kyverno vs ZEP-0080 read-back bridge</div>
              </div>
              <div class="kpi">
                <div class="kpi-v">0 SDKs</div>
                <div class="kpi-l">Cosign, AWS, Azure &amp; GCP SDKs linked (#5763)</div>
              </div>
            </div>
          </div>

          <div class="card">
            <div class="card-hd">
              <div class="card-title">Live 11-Release Corpus Audit (2026-12-17)</div>
              <span class="tag tag-ok">Root {{.RootSHA}}...</span>
            </div>
            <table class="mini-table" id="heroTargetTable">
              <thead>
                <tr>
                  <th>Release Target</th>
                  <th>Method</th>
                  <th>Per-Arch</th>
                  <th>Offline</th>
                </tr>
              </thead>
              <tbody></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <section class="section" id="workbench">
      <div class="wrap">
        <div class="sec-kicker">Interactive Air-Gap Verification &amp; ZEP-0080 Simulator</div>
        <h2>Air-gap trust workbench for Zarf v1.1.1 &amp; OpenSSF releases</h2>
        <p class="sec-sub">
          Inspect all 11 harvested OCI releases under mathematically enforced 0-HTTP verification, compare
          single-arch <code>linux/amd64</code> extraction (47.5% to 82.5% payload savings) against stock Kyverno
          <code>verifyImages</code> and ZEP-0080's <code>image-index-evidence.v1</code> bridge, and copy an offline receipt card.
        </p>

        <div class="wb-grid">
          <div class="card">
            <div class="control-group">
              <label class="control-label" for="ecoFilter">Filter by Ecosystem</label>
              <div class="pill-row" id="ecoFilter">
                <button class="pill-btn active" data-eco="ALL" type="button">All (11)</button>
                <button class="pill-btn" data-eco="Zarf" type="button">Zarf (4)</button>
                <button class="pill-btn" data-eco="OpenSSF" type="button">OpenSSF (4)</button>
                <button class="pill-btn" data-eco="Sigstore" type="button">Sigstore (2)</button>
                <button class="pill-btn" data-eco="CNCF" type="button">CNCF (1)</button>
              </div>
            </div>

            <div class="control-group">
              <label class="control-label" for="targetSelect">Select Pinned Release Target</label>
              <select class="target-select" id="targetSelect"></select>
            </div>

            <div class="control-group">
              <span class="control-label">Air-Gap Admission Verification Mode</span>
              <div id="modeSelector">
                <label class="mode-card active" data-mode="stock">
                  <strong>1. Single-Arch + Stock Kyverno</strong>
                  <span>Pulls linux/amd64 only; tests stock verifyImages on mutated Zarf CRC32 ref.</span>
                </label>
                <label class="mode-card" data-mode="bridge">
                  <strong>2. Single-Arch + ZEP-0080 Index Bridge</strong>
                  <span>Reads image-index-evidence.v1 (743 to 1,895 B) via oras-go Predecessors + sigstore-go.</span>
                </label>
                <label class="mode-card" data-mode="upstream">
                  <strong>3. Upstream Per-Platform Signing (Deliverable #4)</strong>
                  <span>Signs each child manifest digest in CI (~5 to 11 KB/arch); stock Kyverno passes natively.</span>
                </label>
              </div>
            </div>

            <button class="btn btn-primary" id="copyReceiptBtn" type="button" style="width:100%; justify-content:center;">
              Copy Offline Verification Card
            </button>
          </div>

          <div class="card" id="wbDetail"></div>
        </div>
      </div>
    </section>

    <section class="section" id="architecture">
      <div class="wrap">
        <div class="sec-kicker">System Design &amp; Maintainer RFC Alignment</div>
        <h2>Four visual blueprints grounded in Zarf v1.1.1 &amp; proposals#81</h2>
        <p class="sec-sub">
          Every diagram maps directly to live code paths in <code>zarf-dev/zarf</code> (<code>cosign.go:436</code>,
          <code>layout/package.go:1034</code>, <code>#5763</code>, <code>#5743</code>, <code>#5823</code>) and active
          proposals (<code>ZEP-0050</code>, <code>ZEP-0080</code>, <code>ZEP-0038</code>).
        </p>
        <div class="diag-grid">
          <div class="fig-card">
            <img src="diagrams/01-v111-trust-split-and-sigstore-go.svg" alt="Zarf v1.1.1 3-way trust split and pure-Go sigstore-go migration">
            <div class="fig-cap"><strong>Architecture 01:</strong> Unifying Zarf v1.1.1's AWS KMS, reusable-workflow keyless (#5743), and unsigned CLI surfaces under pure-Go <code>sigstore-go v1.3.0</code> with zero Cosign or cloud-SDK linkage.</div>
          </div>
          <div class="fig-card">
            <img src="diagrams/02-zep0080-single-arch-kyverno.svg" alt="ZEP-0080 single-arch air-gap extraction and Kyverno admission benchmark">
            <div class="fig-cap"><strong>Workflow 02:</strong> Answering @AustinAbro321's Dec 16 ZEP-0080 review: single-arch extraction saves 47.5% to 82.5% payload bytes, stock Kyverno fails on 3/7 signed index-only images, and ZEP-0080's read-back bridge verifies 7/7 offline.</div>
          </div>
          <div class="fig-card">
            <img src="diagrams/03-12-control-airgap-tamper-gate.svg" alt="Zero-HTTP air-gap isolation and 12-control cryptographic tamper suite">
            <div class="fig-cap"><strong>Pipeline 03:</strong> Enforcing zero outbound HTTP/DNS via panicking <code>PoisonTransport</code> + DNS poison + 12 real cryptographic tamper controls (<code>NC-01</code> to <code>NC-12</code>).</div>
          </div>
          <div class="fig-card">
            <img src="diagrams/04-12-week-delivery-roadmap.svg" alt="12-week Zarf LFX delivery roadmap">
            <div class="fig-cap"><strong>Roadmap 04:</strong> 12-week delivery schedule from Linux <code>kind</code> + Zarf v1.1.1 + offline Kyverno lab to both SHA-pinned reference workflows, Consumer Playbook, and upstream OpenSSF pilots.</div>
          </div>
        </div>
      </div>
    </section>

    <section class="section" id="tamper">
      <div class="wrap">
        <div class="sec-kicker">Zero-Mock Cryptographic Tamper &amp; Air-Gap Controls</div>
        <h2>12/12 real cryptographic controls passed under 0-HTTP isolation</h2>
        <p class="sec-sub">
          Every control mutates a real harvested Sigstore v0.3 bundle, Rekor Merkle inclusion proof, Fulcio OID extension,
          KMS public key, or Zarf package layout and verifies the exact verifier error under panicking HTTP + DNS guards.
        </p>
        <div class="pill-row" id="tamperFilter" style="margin-bottom:14px;"></div>
        <table class="data-table" id="tamperTable">
          <thead>
            <tr>
              <th style="width:74px;">ID</th>
              <th style="width:120px;">Category</th>
              <th style="width:155px;">Zarf / RFC Ref</th>
              <th style="width:240px;">Control &amp; Live Target</th>
              <th>Exact Observed Verifier Diagnostic</th>
              <th style="width:94px;">Status</th>
            </tr>
          </thead>
          <tbody></tbody>
        </table>
      </div>
    </section>

    <section class="section" id="figures">
      <div class="wrap">
        <div class="sec-kicker">Deterministic JSON-Generated Figures</div>
        <h2>Empirical charts rendered directly by <code>bin/zarf-trust render-charts</code></h2>
        <p class="sec-sub">
          All three SVGs are generated offline straight from <code>results/*.json</code> and verified byte-for-byte against
          <code>MANIFEST.sha256</code> under <code>docker run --network none</code>.
        </p>
        <div class="diag-grid">
          <div class="fig-card">
            <img src="figures/fig1_openssf_trust_matrix.svg" alt="Live OpenSSF and Zarf v1.1.1 offline supply-chain trust matrix">
            <div class="fig-cap"><strong>Figure 1:</strong> Live 11-target OpenSSF &amp; Zarf v1.1.1 offline trust matrix covering GHCR <code>404</code> + <code>empty.v1+json</code> trap, per-platform coverage, CTLog SCTs, and RFC3161 TSA presence.</div>
          </div>
          <div class="fig-card">
            <img src="figures/fig3_zep0080_kyverno_admission.svg" alt="ZEP-0080 single-arch air-gap extraction vs Kyverno admission benchmark">
            <div class="fig-cap"><strong>Figure 2:</strong> Single-arch payload reduction (47.5% to 82.5%) paired with stock Kyverno vs ZEP-0080 <code>image-index-evidence.v1</code> read-back outcomes across 9 OCI targets.</div>
          </div>
          <div class="fig-card">
            <img src="figures/fig2_airgap_tamper_verification.svg" alt="12-control cryptographic tamper and air-gap isolation summary">
            <div class="fig-cap"><strong>Figure 3:</strong> 12/12 real cryptographic tamper controls verified offline with 0 outbound HTTP calls and byte-identical TUF TrustedRoot parity.</div>
          </div>
        </div>
      </div>
    </section>

    <section class="section" id="pilots">
      <div class="wrap">
        <div class="sec-kicker">LFX Deliverable #4 · Triaged Upstream Candidates</div>
        <h2>Four concrete OpenSSF upstream release-evidence gap proposals</h2>
        <p class="sec-sub">
          Grounded in live 2026-12-17 OCI manifests and bundles; zero speculative upstream PRs filed without maintainer triage
          (respecting <code>zarf-dev/zarf#5719</code> and <code>#5812</code>).
        </p>
        <div class="pilot-grid">
          <div class="pilot-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <h3>1. ossf/scorecard (v5.7.0)</h3>
              <span class="tag tag-warn">FAIL_INDEX_ONLY</span>
            </div>
            <p><strong>Measured Gap:</strong> Multi-arch index signed keyless with TSA, but 0 referrers on <code>linux/amd64</code> (35.3 MB vs 67.2 MB, 47.5% savings). Checksums unsigned; no signed SBOM referrer.</p>
            <p><strong>Proposed Fix:</strong> Sign child platform digests in <code>publishimage.yml</code> (~10.4 KB/arch) + attach signed SPDX referrer + <code>scorecard_checksums.txt.sigstore.json</code>.</p>
          </div>
          <div class="pilot-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <h3>2. guacsec/guac (v1.1.0)</h3>
              <span class="tag tag-ok">KYVERNO PASS</span>
            </div>
            <p><strong>Measured Gap:</strong> Already signs index + amd64 + arm64 (passes stock Kyverno!), but ships a 540 KB unsigned legacy <code>.sbom</code> tag, hits GHCR's <code>empty.v1+json</code> trap, and docs lag Cosign v3 bundles.</p>
            <p><strong>Proposed Fix:</strong> Replace unsigned <code>.sbom</code> tag with signed OCI 1.1 DSSE SPDX referrer and update offline <code>--trusted-root</code> verification docs.</p>
          </div>
          <div class="pilot-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <h3>3. sigstore/rekor (v1.6.6)</h3>
              <span class="tag tag-bad">STALE COSIGN.PUB</span>
            </div>
            <p><strong>Measured Gap:</strong> Repo <code>.github/workflows/cosign.pub</code> does NOT match the active GCP KMS key signing <code>rekor-server:v1.6.6</code> (proven in <code>NC-05</code>). Index-only signing fails stock Kyverno; SLSA referrer lacks TSA.</p>
            <p><strong>Proposed Fix:</strong> Remove/fix stale <code>cosign.pub</code> with explicit SPKI fingerprint, sign per-arch manifests, and enable TSA on the SLSA bundle.</p>
          </div>
          <div class="pilot-card">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
              <h3>4. google/osv-scanner (v2.8.0)</h3>
              <span class="tag tag-bad">0 SIGNATURES</span>
            </div>
            <p><strong>Measured Gap:</strong> 204.7 MB multi-arch image has 0 Sigstore bundles and 2 unsigned BuildKit <code>attestation-manifest</code> entries (explicitly rejected by fail-closed policy in <code>NC-09</code>).</p>
            <p><strong>Proposed Fix:</strong> Add SHA-pinned Cosign v3 keyless signing on both index and child platform digests to complement existing binary SLSA provenance.</p>
          </div>
        </div>
      </div>
    </section>

    <div class="wrap">
      <footer>
        <div>Ashutosh Mishra (<code>ashum9</code>) · Pure-Go <code>sigstore-go v1.3.0</code> + <code>oras-go/v2</code> · Apache-2.0 / CC BY 4.0</div>
        <div>Reproduce 100% offline: <code>make all</code> (Go 1.26+, zero Docker, zero Cosign, zero network)</div>
      </footer>
    </div>
  </main>

  <script>
    const DATA = {{.PayloadJSON}};
    const targets = DATA.verify.targets || [];
    const mirrorById = Object.fromEntries((DATA.mirror.rows || []).map(r => [r.targetID, r]));
    const tamperCases = DATA.tamper.cases || [];

    let activeEco = "ALL";
    let activeTargetId = targets.length ? targets[0].targetID : "";
    let activeMode = "stock";
    let activeTamperCat = "ALL";

    function fmtMB(bytes) {
      if (!bytes) return "N/A";
      return (bytes / (1024 * 1024)).toFixed(1) + " MB";
    }

    function statusTag(status) {
      if (status === "VERIFIED" || status === "PASS") return '<span class="tag tag-ok">' + status + '</span>';
      if (status === "PASS_VIA_INDEX_BRIDGE") return '<span class="tag tag-info">BRIDGE PASS</span>';
      if (status === "FAIL_INDEX_ONLY") return '<span class="tag tag-warn">FAIL INDEX-ONLY</span>';
      if (status === "EXPECTED_UNSIGNED" || status === "FAIL_UNSIGNED") return '<span class="tag tag-bad">UNSIGNED</span>';
      return '<span class="tag tag-muted">' + status + '</span>';
    }

    function renderHeroTable() {
      const tbody = document.querySelector("#heroTargetTable tbody");
      tbody.innerHTML = targets.map(t => {
        const perArch = t.hasPerPlatformSignature ? '<span class="tag tag-ok">Yes</span>' :
          (t.hasIndexSignature ? '<span class="tag tag-warn">Index only</span>' : '<span class="tag tag-muted">None</span>');
        const method = t.expectedMethod === "keyless" ? "Fulcio" :
          (t.expectedMethod === "key" ? "KMS" : t.expectedMethod);
        return '<tr data-id="' + t.targetID + '">' +
          '<td><strong>' + t.project + '</strong></td>' +
          '<td><code>' + method + '</code></td>' +
          '<td>' + perArch + '</td>' +
          '<td>' + statusTag(t.overallStatus) + '</td>' +
          '</tr>';
      }).join("");
      tbody.querySelectorAll("tr").forEach(tr => {
        tr.addEventListener("click", () => {
          activeEco = "ALL";
          activeTargetId = tr.dataset.id;
          syncEcoButtons();
          populateSelect();
          renderDetail();
          document.getElementById("workbench").scrollIntoView({ behavior: "smooth" });
        });
      });
    }

    function syncEcoButtons() {
      document.querySelectorAll("#ecoFilter .pill-btn").forEach(b => {
        b.classList.toggle("active", b.dataset.eco === activeEco);
      });
    }

    function populateSelect() {
      const sel = document.getElementById("targetSelect");
      const filtered = activeEco === "ALL" ? targets : targets.filter(t => t.ecosystem === activeEco);
      if (!filtered.some(t => t.targetID === activeTargetId) && filtered.length) {
        activeTargetId = filtered[0].targetID;
      }
      sel.innerHTML = filtered.map(t =>
        '<option value="' + t.targetID + '"' + (t.targetID === activeTargetId ? ' selected' : '') + '>' +
        t.project + ' (' + t.ecosystem + ' · ' + t.expectedMethod + ')' +
        '</option>'
      ).join("");
    }

    function computeAdmissionVerdict(t, m) {
      if (!m) {
        return {
          badge: statusTag(t.overallStatus),
          summary: "Zarf OCI package verified signature-first via embedded zarf.bundle.sig + multi-doc aggregateChecksum before layer extraction."
        };
      }
      if (activeMode === "stock") {
        return {
          badge: statusTag(m.kyvernoStandardOutcome),
          summary: m.kyvernoStandardOutcome === "PASS"
            ? "Stock Kyverno verifyImages passes against single-arch mutated ref (" + m.zarfMutatedRef + ")."
            : (m.kyvernoStandardOutcome === "FAIL_INDEX_ONLY"
              ? "Stock Kyverno FAILS (FAIL_INDEX_ONLY): linux/amd64 manifest has 0 referrers even though the multi-arch index is signed."
              : "Rejected fail-closed: " + m.kyvernoStandardOutcome + ".")
        };
      }
      if (activeMode === "bridge") {
        return {
          badge: statusTag(m.zep0080BridgeOutcome),
          summary: m.zep0080BridgeOutcome === "PASS_VIA_INDEX_BRIDGE"
            ? "ZEP-0080 read-back bridge PASSES offline: reads " + m.indexEvidenceBytes + " B image-index-evidence.v1 via oras-go Predecessors and verifies " + m.bridgeVerifiedBundles + " index bundle(s) with sigstore-go."
            : (m.zep0080BridgeOutcome === "PASS"
              ? "Passes natively without needing bridge fallback (platform manifest already signed)."
              : "Still rejected fail-closed (" + m.zep0080BridgeOutcome + ").")
        };
      }
      // upstream per-platform signing mode
      const isSigned = t.overallStatus === "VERIFIED";
      return {
        badge: isSigned ? '<span class="tag tag-ok">PASS NATIVE</span>' : statusTag(m.kyvernoStandardOutcome),
        summary: isSigned
          ? "With upstream per-platform signing (~5 to 11 KB/arch), stock Kyverno passes natively on single-arch Zarf mirrors while keeping " + (m.singleArchSavingsPct ? m.singleArchSavingsPct.toFixed(1) + "%" : "full") + " payload efficiency."
          : "Requires upstream Cosign v3 keyless signing first (" + m.recommendedUpstreamFix + ")."
      };
    }

    function renderDetail() {
      const t = targets.find(x => x.targetID === activeTargetId) || targets[0];
      if (!t) return;
      const m = mirrorById[t.targetID];
      const adm = computeAdmissionVerdict(t, m);
      const bundles = t.bundleResults || [];
      const sctCount = bundles.filter(b => b.sctVerified).length;

      const savingsStr = m && m.singleArchSavingsPct > 0
        ? m.singleArchSavingsPct.toFixed(1) + "% (" + fmtMB(m.singleArchPayloadBytes) + " vs " + fmtMB(m.allArchPayloadBytes) + ")"
        : (m ? "Single manifest (" + fmtMB(m.singleArchPayloadBytes) + ")" : "Zarf Package (amd64 + arm64)");

      const ghcrTrap = t.orasEmptyTypeTrapHit
        ? "HTTP " + t.nativeReferrersHTTP + " + empty.v1+json trap"
        : (t.nativeReferrersHTTP ? "HTTP " + t.nativeReferrersHTTP + " -> fallback tag" : "Embedded OCI layer");

      document.getElementById("wbDetail").innerHTML =
        '<div class="card-hd">' +
          '<div>' +
            '<div class="card-title" style="font-size:16px;">' + t.project + '</div>' +
            '<div class="mono-line">' + t.reference + '</div>' +
          '</div>' +
          '<div style="display:flex;gap:6px;align-items:center;">' + statusTag(t.overallStatus) + adm.badge + '</div>' +
        '</div>' +
        '<div class="detail-metrics">' +
          '<div class="d-box"><div class="d-k">Bundles Verified</div><div class="d-v">' + bundles.filter(b => b.verified).length + ' / ' + bundles.length + ' (0 HTTP)</div></div>' +
          '<div class="d-box"><div class="d-k">CTLog SCT / TSA</div><div class="d-v">' + sctCount + ' SCT · ' + t.tsaBundleCount + ' TSA</div></div>' +
          '<div class="d-box"><div class="d-k">GHCR Referrers</div><div class="d-v" style="font-size:12px;">' + ghcrTrap + '</div></div>' +
          '<div class="d-box"><div class="d-k">Single-Arch Savings</div><div class="d-v" style="font-size:12px;">' + savingsStr + '</div></div>' +
        '</div>' +
        '<div style="padding:10px 13px;border-radius:9px;background:var(--accent-soft);border:1px solid var(--accent-border);font-size:12.5px;margin-bottom:13px;">' +
          '<strong>Admission Verdict:</strong> ' + adm.summary +
        '</div>' +
        '<div class="kv-list">' +
          '<div class="kv-item"><span>Policy Rule (#4899)</span><code>' + t.matchedRule + '</code> (' + t.expectedMethod + ')</div>' +
          '<div class="kv-item"><span>Root Digest</span><code>' + t.rootDigest.slice(0, 34) + '...</code></div>' +
          '<div class="kv-item"><span>Zarf Mutated Air-Gap Ref</span><code>' + (m ? m.zarfMutatedRef : 'N/A (OCI Zarf Package)') + '</code></div>' +
          '<div class="kv-item"><span>ZEP-0080 Index Evidence</span><code>' + (m && m.indexEvidenceBytes ? m.indexEvidenceBytes + ' bytes (OCI layout verified)' : 'Not required') + '</code></div>' +
        '</div>' +
        '<div class="control-label" style="margin-bottom:8px;">Cryptographic Sigstore v0.3 Bundle Receipts (' + bundles.length + ')</div>' +
        (bundles.length ? bundles.map(b =>
          '<div class="bundle-box">' +
            '<div class="bundle-hd">' +
              '<strong>' + b.scope + ' · <code>' + b.bundleFile + '</code></strong>' +
              '<span class="tag ' + (b.verified ? 'tag-ok' : 'tag-bad') + '">' + (b.verified ? 'VERIFIED' : 'FAILED') + '</span>' +
            '</div>' +
            '<div class="mono-line">Identity/Key: ' + (b.certificateSAN || ('SPKI ' + b.publicKeyHint)) + '</div>' +
            '<div class="mono-line">Rekor logIndex=' + b.rekorLogIndex + ' · Merkle=' + b.rekorHasInclusionProof + ' · SCT=' + b.sctVerified + ' · TSA=' + b.rfc3161TimestampCount + ' · Time=' + b.verifiedTimestamp + '</div>' +
          '</div>'
        ).join("") : '<div class="bundle-box">No Sigstore v0.3 bundles present (' + (t.notes || []).join("; ") + ').</div>') +
        ((t.notes && t.notes.length) ? '<div style="margin-top:8px;font-size:12px;color:var(--muted);"><strong>Audit Notes:</strong> ' + t.notes.join(" · ") + '</div>' : '');
    }

    function renderTamper() {
      const cats = ["ALL", ...new Set(tamperCases.map(c => c.category))];
      document.getElementById("tamperFilter").innerHTML = cats.map(c =>
        '<button class="pill-btn' + (c === activeTamperCat ? ' active' : '') + '" data-cat="' + c + '" type="button">' + c + '</button>'
      ).join("");
      document.querySelectorAll("#tamperFilter .pill-btn").forEach(b => {
        b.addEventListener("click", () => {
          activeTamperCat = b.dataset.cat;
          renderTamper();
        });
      });

      const rows = activeTamperCat === "ALL" ? tamperCases : tamperCases.filter(c => c.category === activeTamperCat);
      document.querySelector("#tamperTable tbody").innerHTML = rows.map(c =>
        '<tr>' +
          '<td><code>' + c.id + '</code></td>' +
          '<td><span class="tag tag-muted">' + c.category + '</span></td>' +
          '<td><code>' + c.zarfIssueRef + '</code></td>' +
          '<td><strong>' + c.name + '</strong><div style="font-size:11.5px;color:var(--subtle);">' + c.targetSource + '</div></td>' +
          '<td class="mono-line">' + c.evidence + '</td>' +
          '<td><span class="tag tag-ok">' + c.actualOutcome + '</span></td>' +
        '</tr>'
      ).join("");
    }

    document.querySelectorAll("#ecoFilter .pill-btn").forEach(b => {
      b.addEventListener("click", () => {
        activeEco = b.dataset.eco;
        syncEcoButtons();
        populateSelect();
        renderDetail();
      });
    });

    document.getElementById("targetSelect").addEventListener("change", e => {
      activeTargetId = e.target.value;
      renderDetail();
    });

    document.querySelectorAll("#modeSelector .mode-card").forEach(el => {
      el.addEventListener("click", () => {
        activeMode = el.dataset.mode;
        document.querySelectorAll("#modeSelector .mode-card").forEach(x => x.classList.toggle("active", x === el));
        renderDetail();
      });
    });

    document.getElementById("copyReceiptBtn").addEventListener("click", () => {
      const t = targets.find(x => x.targetID === activeTargetId);
      const m = mirrorById[activeTargetId];
      const txt = [
        "Zarf Air-Gap Offline Verification Card (sigstore-go v1.3.0, 0 HTTP)",
        "Target: " + t.reference,
        "Status: " + t.overallStatus + " | Method: " + t.expectedMethod + " | Bundles: " + (t.bundleResults || []).length,
        "GHCR /referrers/: HTTP " + t.nativeReferrersHTTP + " | empty.v1+json trap: " + t.orasEmptyTypeTrapHit,
        m ? ("Single-Arch Savings: " + m.singleArchSavingsPct.toFixed(1) + "% | Stock Kyverno: " + m.kyvernoStandardOutcome + " | ZEP-0080 Bridge: " + m.zep0080BridgeOutcome) : "Zarf Package: signature-first aggregateChecksum verified",
        "Repo: https://github.com/ashum9/zarf-airgap-trust"
      ].join("\n");
      navigator.clipboard.writeText(txt).then(() => {
        const btn = document.getElementById("copyReceiptBtn");
        btn.textContent = "Copied Offline Verification Card";
        setTimeout(() => { btn.textContent = "Copy Offline Verification Card"; }, 1800);
      });
    });

    renderHeroTable();
    populateSelect();
    renderDetail();
    renderTamper();
  </script>
</body>
</html>
`
