package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cwolsen7905/ubixvault/internal/audit"
	"github.com/cwolsen7905/ubixvault/internal/core"
	"github.com/cwolsen7905/ubixvault/internal/storage"
)

func TestSnapshotRequiresAuth(t *testing.T) {
	h, _ := unsealedHandler(t)
	if rec := do(t, h, "POST", "/v1/sys/snapshot", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("snapshot without token = %d, want 401", rec.Code)
	}
}

func TestSnapshotStreamsData(t *testing.T) {
	h, root := unsealedHandler(t)
	// Seed a secret so the snapshot has content.
	doAuth(t, h, "POST", "/v1/secret/data/app", `{"data":{"k":"v"}}`, root)

	rec := doAuth(t, h, "POST", "/v1/sys/snapshot", "", root)
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot = %d, body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.HasPrefix(body, "ubixvault-snapshot v1") {
		t.Fatalf("snapshot missing header: %q", body[:min(30, len(body))])
	}
	// The snapshot includes the barrier keyring and the secret's storage keys,
	// but never the plaintext value.
	if !strings.Contains(body, "core/keyring") {
		t.Fatal("snapshot missing keyring entry")
	}
	if strings.Contains(body, `"k":"v"`) || strings.Contains(body, "\"k\":\"v\"") {
		t.Fatal("plaintext secret leaked into snapshot")
	}
}

// failingStorage fails reads of one key once failing is set.
type failingStorage struct {
	storage.Backend
	key     string
	failing atomic.Bool
}

func (s *failingStorage) Get(ctx context.Context, key string) (*storage.Entry, error) {
	if s.failing.Load() && key == s.key {
		return nil, errors.New("storage went away")
	}
	return s.Backend.Get(ctx, key)
}

// statusLog is an audit device that keeps the status of each response.
type statusLog struct {
	mu       sync.Mutex
	statuses []int
}

func (l *statusLog) Log(_ context.Context, e *audit.Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.StatusCode != 0 {
		l.statuses = append(l.statuses, e.StatusCode)
	}
	return nil
}

func (l *statusLog) Close() error { return nil }

func (l *statusLog) last() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.statuses[len(l.statuses)-1]
}

// A snapshot that fails part way must reach the client as an error, not as a
// short file with a 200.
func TestSnapshotFailingPartWayBreaksTheConnection(t *testing.T) {
	for _, tc := range []struct {
		name     string
		size     int // of an entry read before the failing one
		want500  bool
		wantRead bool // reading the body succeeds
	}{
		{"before anything is sent", 1, true, true},
		{"after data is sent", 1 << 20, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			log := &statusLog{}
			back := &failingStorage{Backend: storage.NewMemoryBackend(), key: "zz"}
			srv := httptest.NewServer(NewHandler(core.New(back), WithAudit(audit.NewBroker(log))))
			defer srv.Close()
			call := func(path, body, tok string) *http.Response {
				req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+path, strings.NewReader(body))
				req.Header.Set("X-Vault-Token", tok)
				resp, err := srv.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				return resp
			}
			var init initResponse
			resp := call("/v1/sys/init", `{"secret_shares":1,"secret_threshold":1}`, "")
			if err := json.NewDecoder(resp.Body).Decode(&init); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			_ = call("/v1/sys/unseal", `{"key":"`+init.Keys[0]+`"}`, "").Body.Close()
			for key, size := range map[string]int{"aa": tc.size, "zz": 1} {
				if err := back.Put(ctx, &storage.Entry{Key: key, Value: make([]byte, size)}); err != nil {
					t.Fatal(err)
				}
			}
			back.failing.Store(true)

			resp = call("/v1/sys/snapshot", "", init.RootToken)
			defer func() { _ = resp.Body.Close() }()
			if got := resp.StatusCode == http.StatusInternalServerError; got != tc.want500 {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			if _, err := io.Copy(io.Discard, resp.Body); (err == nil) != tc.wantRead {
				t.Fatalf("reading the body: err = %v", err)
			}
			srv.Close() // waits for the handler, so its audit entry is in
			if got := log.last(); got != http.StatusInternalServerError {
				t.Fatalf("audited outcome = %d, want 500", got)
			}
		})
	}
}
