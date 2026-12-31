package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cwolsen7905/ubixvault/internal/core"
	"github.com/cwolsen7905/ubixvault/internal/ratelimit"
	"github.com/cwolsen7905/ubixvault/internal/storage"
)

// Behind a proxy, only the address the proxy itself added identifies the caller.
// Everything before it is whatever the caller sent.
func TestClientKeyUsesTheAddressTheProxyAdded(t *testing.T) {
	trusting := &Handler{trustForwarded: true}
	for _, tc := range []struct {
		name string
		xff  []string
		want string
	}{
		{"proxy replaces the header", []string{"198.51.100.7"}, "198.51.100.7"},
		{"proxy appends to the caller's value", []string{"1.2.3.4, 198.51.100.7"}, "198.51.100.7"},
		{"proxy adds a second header line", []string{"1.2.3.4", "198.51.100.7"}, "198.51.100.7"},
		{"IPv6", []string{"1.2.3.4,2001:db8::1"}, "2001:db8::1"},
		{"no header", nil, "192.0.2.1"},
		{"empty last entry", []string{"1.2.3.4, "}, "192.0.2.1"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/v1/x", nil)
		r.Header["X-Forwarded-For"] = tc.xff
		if got := trusting.clientKey(r); got != tc.want {
			t.Errorf("%s: clientKey = %q, want %q", tc.name, got, tc.want)
		}
		if got := (&Handler{}).clientKey(r); got != "192.0.2.1" {
			t.Errorf("%s: header used without trust: %q", tc.name, got)
		}
	}
}

// A caller that sends a new made-up address with every guess is still throttled.
func TestRateLimitCannotBeEvadedWithForwardedFor(t *testing.T) {
	h := NewHandler(core.New(storage.NewMemoryBackend()), WithRateLimit(ratelimit.New(0.001, 5)), WithTrustForwardedFor())
	limited := 0
	for i := range 20 {
		r := httptest.NewRequest(http.MethodPost, "/v1/auth/userpass/login/alice", http.NoBody)
		r.Header.Add("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", i))
		r.Header.Add("X-Forwarded-For", "198.51.100.7") // what the proxy adds
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited != 15 {
		t.Fatalf("%d of 20 requests were limited, want 15", limited)
	}
}
