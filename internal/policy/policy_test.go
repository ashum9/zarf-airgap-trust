package policy

import (
	"path/filepath"
	"testing"
)

func TestLoadAndSpecificityMatching(t *testing.T) {
	polPath := filepath.Join("..", "..", "corpus", "trusted-signers.yaml")
	pol, err := Load(polPath)
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", polPath, err)
	}
	if pol.DefaultUnmatched != UnmatchedFailClosed {
		t.Fatalf("expected fail-closed default, got %q", pol.DefaultUnmatched)
	}

	// Exact match for Zarf v1beta1 init package with SourceRepositoryRef OID pin.
	r, err := pol.Match("ghcr.io/zarf-dev/packages/v1beta1/init:v1.1.1@sha256:5df0fcac203149800887d624efbf03d736a667267be411bcb928c7a93628bcd1")
	if err != nil {
		t.Fatalf("expected match for v1beta1 init, got error: %v", err)
	}
	if r == nil || r.Name != "zarf-v1.1.1-init-v1beta1" {
		t.Fatalf("expected zarf-v1.1.1-init-v1beta1, got %+v", r)
	}
	if r.SourceRepositoryRef != "refs/tags/v1.1.1" {
		t.Fatalf("expected SourceRepositoryRef pin refs/tags/v1.1.1, got %q", r.SourceRepositoryRef)
	}

	// Unmatched artifact must fail closed (ZEP-0038 proposals#40).
	if _, err := pol.Match("ghcr.io/attacker/unknown:v1.0.0"); err == nil {
		t.Fatal("expected fail-closed rejection for unmatched image")
	}
}

func TestMostSpecificGlobWins(t *testing.T) {
	p := &TrustPolicy{
		DefaultUnmatched: UnmatchedFailClosed,
		Signers: []SignerRule{
			{Name: "broad", MatchRef: "ghcr.io/zarf-dev/**"},
			{Name: "specific", MatchRef: "ghcr.io/zarf-dev/zarf/agent:*"},
		},
	}
	got, err := p.Match("ghcr.io/zarf-dev/zarf/agent:v1.1.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Name != "specific" {
		t.Fatalf("expected more specific rule to win, got %q", got.Name)
	}
}

func TestFailOpenModePermitsUnmatched(t *testing.T) {
	p := &TrustPolicy{
		DefaultUnmatched: UnmatchedFailOpen,
		Signers:          []SignerRule{{Name: "one", MatchRef: "ghcr.io/ossf/*"}},
	}
	got, err := p.Match("docker.io/library/alpine:3.21")
	if err != nil {
		t.Fatalf("expected nil error in fail-open mode, got %v", err)
	}
	if got != nil {
		t.Fatalf("expected nil rule for unmatched artifact, got %+v", got)
	}
}
