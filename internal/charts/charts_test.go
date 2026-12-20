package charts

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderAllProducesValidEditorialSVGs(t *testing.T) {
	resultsDir := filepath.Join("..", "..", "results")
	outDir := t.TempDir()

	if err := RenderAll(resultsDir, outDir); err != nil {
		t.Fatalf("RenderAll failed: %v", err)
	}

	files := []string{
		"fig1_openssf_trust_matrix.svg",
		"fig2_airgap_tamper_verification.svg",
		"fig3_zep0080_kyverno_admission.svg",
	}
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(outDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		var doc any
		if err := xml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s is not valid XML: %v", name, err)
		}
		text := string(raw)
		if strings.Contains(text, "/Users/") {
			t.Errorf("%s leaks local host path", name)
		}
		if strings.Contains(text, "fill:") {
			t.Errorf("%s contains CSS fill: rule that may override SVG fill attributes", name)
		}
		if !strings.Contains(text, "<svg") || !strings.Contains(text, "</svg>") {
			t.Errorf("%s missing svg root tags", name)
		}
	}
}
