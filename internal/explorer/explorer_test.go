package explorer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderAllGeneratesCleanSelfContainedExplorerAndDiagrams(t *testing.T) {
	resultsDir := filepath.Join("..", "..", "results")
	tmpDir := t.TempDir()

	if err := RenderAll(resultsDir, tmpDir); err != nil {
		t.Fatalf("RenderAll failed: %v", err)
	}

	htmlBytes, err := os.ReadFile(filepath.Join(tmpDir, "index.html"))
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	htmlStr := string(htmlBytes)
	for _, want := range []string{
		"Zarf Air-Gap Trust Explorer",
		"zarf-agent-v1.1.1",
		"NC-01",
		"NC-12",
		"01-v111-trust-split-and-sigstore-go.svg",
		"02-zep0080-single-arch-kyverno.svg",
		"03-12-control-airgap-tamper-gate.svg",
		"04-12-week-delivery-roadmap.svg",
	} {
		if !strings.Contains(htmlStr, want) {
			t.Errorf("index.html missing expected substring %q", want)
		}
	}
	if strings.Contains(strings.ToLower(htmlStr), "excalidraw") {
		t.Errorf("index.html should not contain excalidraw label text")
	}

	for _, name := range []string{
		"01-v111-trust-split-and-sigstore-go.svg",
		"02-zep0080-single-arch-kyverno.svg",
		"03-12-control-airgap-tamper-gate.svg",
		"04-12-week-delivery-roadmap.svg",
	} {
		b, err := os.ReadFile(filepath.Join(tmpDir, "diagrams", name))
		if err != nil {
			t.Fatalf("read diagram %s: %v", name, err)
		}
		s := string(b)
		if !strings.HasPrefix(s, "<svg ") || !strings.Contains(s, "</svg>") {
			t.Errorf("diagram %s is not valid SVG", name)
		}
		if strings.ContainsAny(s, "\u2013\u2014") {
			t.Errorf("diagram %s contains em/en-dash", name)
		}
	}
}
