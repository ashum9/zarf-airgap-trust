package airgap

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
)

func TestPoisonTransportBlocksRequests(t *testing.T) {
	guard, restore := Install(false)
	defer restore()

	_, err := http.Get("https://tuf-repo-cdn.sigstore.dev/timestamp.json")
	if err == nil {
		t.Fatal("expected outbound request to be blocked in air-gap mode")
	}
	var blocked *NetworkBlockedError
	if !errors.As(err, &blocked) {
		t.Fatalf("expected NetworkBlockedError, got %T: %v", err, err)
	}
	if guard.BlockedCount() != 1 {
		t.Fatalf("expected BlockedCount=1, got %d", guard.BlockedCount())
	}
}

func TestPoisonTransportPanicsWhenConfigured(t *testing.T) {
	guard, restore := Install(true)
	defer restore()

	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic on outbound HTTP call")
		}
		if _, ok := r.(*NetworkBlockedError); !ok {
			t.Fatalf("expected *NetworkBlockedError panic, got %T: %v", r, r)
		}
		if guard.BlockedCount() != 1 {
			t.Fatalf("expected BlockedCount=1, got %d", guard.BlockedCount())
		}
	}()

	_, _ = http.Get("https://rekor.sigstore.dev/api/v1/log")
}

func TestPoisonResolverBlocksDNSLookups(t *testing.T) {
	guard, restore := Install(false)
	defer restore()

	_, err := net.DefaultResolver.LookupHost(context.Background(), "rekor.sigstore.dev")
	if err == nil {
		t.Fatal("expected DNS lookup to be blocked in air-gap mode")
	}
	if guard.BlockedCount() < 1 {
		t.Fatalf("expected BlockedCount >= 1, got %d", guard.BlockedCount())
	}
}
