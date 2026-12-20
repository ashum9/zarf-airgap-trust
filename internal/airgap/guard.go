// Package airgap enforces strict zero-network isolation during offline
// cryptographic verification and tests.
package airgap

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
)

var installMu sync.Mutex

// NetworkBlockedError is returned (or panicked) whenever code attempts an
// outbound HTTP request or Go DNS lookup while air-gap mode is active.
type NetworkBlockedError struct {
	Method string
	URL    string
}

func (e *NetworkBlockedError) Error() string {
	return fmt.Sprintf("airgap violation: outbound network request blocked (%s %s)", e.Method, e.URL)
}

// PoisonTransport is an http.RoundTripper that records and blocks every
// outbound network call. When PanicOnRequest is true, any request panics
// immediately so silent fallbacks cannot swallow the violation.
type PoisonTransport struct {
	PanicOnRequest bool
	blockedCalls   atomic.Int64
}

// RoundTrip implements http.RoundTripper and refuses all network activity.
func (p *PoisonTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	p.blockedCalls.Add(1)
	err := &NetworkBlockedError{
		Method: req.Method,
		URL:    req.URL.String(),
	}
	if p.PanicOnRequest {
		panic(err)
	}
	return nil, err
}

// BlockedCount returns the total number of intercepted outbound network attempts.
func (p *PoisonTransport) BlockedCount() int64 {
	return p.blockedCalls.Load()
}

// Install replaces http.DefaultTransport, http.DefaultClient.Transport, and
// net.DefaultResolver with poisoning implementations and returns the guard
// plus a cleanup function that restores the prior defaults.
// Note: kernel-level socket isolation (blocking custom net.Dialers or CGO)
// is additionally enforced via `docker run --network none` in CI.
func Install(panicOnRequest bool) (*PoisonTransport, func()) {
	installMu.Lock()
	prevDefault := http.DefaultTransport
	prevClient := http.DefaultClient.Transport
	prevResolver := net.DefaultResolver

	guard := &PoisonTransport{PanicOnRequest: panicOnRequest}
	http.DefaultTransport = guard
	http.DefaultClient.Transport = guard
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, network, address string) (net.Conn, error) {
			guard.blockedCalls.Add(1)
			err := &NetworkBlockedError{
				Method: "DNS/" + network,
				URL:    address,
			}
			if guard.PanicOnRequest {
				panic(err)
			}
			return nil, err
		},
	}

	var once sync.Once
	restore := func() {
		once.Do(func() {
			http.DefaultTransport = prevDefault
			http.DefaultClient.Transport = prevClient
			net.DefaultResolver = prevResolver
			installMu.Unlock()
		})
	}
	return guard, restore
}
