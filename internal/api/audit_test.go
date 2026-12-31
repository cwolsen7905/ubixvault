package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwolsen7905/ubixvault/internal/audit"
	"github.com/cwolsen7905/ubixvault/internal/core"
	"github.com/cwolsen7905/ubixvault/internal/storage"
)

// auditedHandler returns an unsealed handler whose requests are audited to a
// file, plus the root token and the log path.
func auditedHandler(t *testing.T) (*Handler, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	device, err := audit.NewFileDevice(path)
	if err != nil {
		t.Fatalf("NewFileDevice: %v", err)
	}
	c := core.New(storage.NewMemoryBackend())
	h := NewHandler(c, WithAudit(audit.NewBroker(device)))

	init := decode[initResponse](t, do(t, h, "POST", "/v1/sys/init", `{"secret_shares":2,"secret_threshold":2}`))
	do(t, h, "POST", "/v1/sys/unseal", `{"key":"`+init.Keys[0]+`"}`)
	do(t, h, "POST", "/v1/sys/unseal", `{"key":"`+init.Keys[1]+`"}`)
	return h, init.RootToken, path
}

func auditLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	f, err := os.Open(path) //nolint:gosec // G304: test path from t.TempDir()
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	defer func() { _ = f.Close() }()
	var out []map[string]any
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err == nil {
			out = append(out, m)
		}
	}
	return out
}

func TestAuditLogsRequestAndResponse(t *testing.T) {
	h, root, path := auditedHandler(t)

	doAuth(t, h, "POST", "/v1/secret/data/app", `{"data":{"k":"v"}}`, root)

	lines := auditLines(t, path)
	// Find the request/response pair for the secret write.
	var sawReq, sawResp bool
	for _, l := range lines {
		if l["path"] == "secret/data/app" && l["type"] == "request" && l["operation"] == "update" {
			sawReq = true
		}
		if l["path"] == "secret/data/app" && l["type"] == "response" {
			sawResp = true
			if l["status_code"].(float64) != 200 {
				t.Fatalf("response status = %v, want 200", l["status_code"])
			}
		}
	}
	if !sawReq || !sawResp {
		t.Fatalf("missing audit entries (req=%v resp=%v) in %v", sawReq, sawResp, lines)
	}
}

func TestAuditNeverLogsRawToken(t *testing.T) {
	h, root, path := auditedHandler(t)
	doAuth(t, h, "GET", "/v1/secret/data/app", "", root)

	raw, _ := os.ReadFile(path) //nolint:gosec // G304: test path from t.TempDir()
	if strings.Contains(string(raw), root) {
		t.Fatal("root token leaked into audit log")
	}
	// But a token_hmac should be present for the authenticated request.
	var sawHMAC bool
	for _, l := range auditLines(t, path) {
		if l["token_hmac"] != nil && l["token_hmac"] != "" {
			sawHMAC = true
		}
	}
	if !sawHMAC {
		t.Fatal("expected a token_hmac for the authenticated request")
	}
}

// brokenDevice makes the broker fail, to test fail-closed request handling.
type brokenDevice struct{}

func (brokenDevice) Log(context.Context, *audit.Entry) error { return errors.New("boom") }
func (brokenDevice) Close() error                            { return nil }

func TestAuditFailClosedRefusesRequest(t *testing.T) {
	c := core.New(storage.NewMemoryBackend())
	h := NewHandler(c, WithAudit(audit.NewBroker(brokenDevice{})))

	// Even the unauthenticated seal-status endpoint must be refused if it can't
	// be audited.
	rec := do(t, h, "GET", "/v1/sys/seal-status", "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("audit failure status = %d, want 500 (fail closed)", rec.Code)
	}
}

func TestNoAuditByDefault(t *testing.T) {
	// A handler without WithAudit must still serve normally.
	c := core.New(storage.NewMemoryBackend())
	h := NewHandler(c)
	if rec := do(t, h, "GET", "/v1/sys/seal-status", ""); rec.Code != http.StatusOK {
		t.Fatalf("no-audit handler status = %d, want 200", rec.Code)
	}
}

// TestAuditTokenHMACStableAcrossRestartAndSeal: the audit HMAC key lives in the
// barrier, so the same token HMACs identically after a restart (or on another
// replica over the same storage) and after a seal/unseal. While sealed there is
// no key, and the token is omitted rather than HMAC'd under a throwaway key.
func TestAuditTokenHMACStableAcrossRestartAndSeal(t *testing.T) {
	ctx := context.Background()
	mem := storage.NewMemoryBackend()
	kek := make([]byte, 32)
	kek[0] = 1

	start := func() (*core.Core, *Handler, string) {
		path := filepath.Join(t.TempDir(), "audit.log")
		device, err := audit.NewFileDevice(path)
		if err != nil {
			t.Fatalf("NewFileDevice: %v", err)
		}
		c := core.New(mem, core.WithAutoUnsealKey(kek))
		return c, NewHandler(c, WithAudit(audit.NewBroker(device))), path
	}
	lastHMAC := func(path string) any {
		lines := auditLines(t, path)
		return lines[len(lines)-1]["token_hmac"]
	}

	_, h1, path1 := start()
	init := decode[initResponse](t, do(t, h1, "POST", "/v1/sys/init", `{}`))
	doAuth(t, h1, "GET", "/v1/sys/policies/acl/default", "", init.RootToken)
	first := lastHMAC(path1)
	if first == nil || first == "" {
		t.Fatal("no token_hmac on an unsealed request")
	}

	// Restart: a new process over the same storage.
	c2, h2, path2 := start()
	if err := c2.AutoUnseal(ctx); err != nil {
		t.Fatalf("AutoUnseal: %v", err)
	}
	doAuth(t, h2, "GET", "/v1/sys/policies/acl/default", "", init.RootToken)
	if got := lastHMAC(path2); got != first {
		t.Fatalf("token_hmac after restart = %v, want %v", got, first)
	}

	// Sealed: the token is omitted.
	doAuth(t, h2, "POST", "/v1/sys/seal", "", init.RootToken)
	doAuth(t, h2, "GET", "/v1/sys/policies/acl/default", "", init.RootToken)
	if got := lastHMAC(path2); got != nil {
		t.Fatalf("token_hmac while sealed = %v, want none", got)
	}

	// Unsealed again: same HMAC as before.
	if err := c2.AutoUnseal(ctx); err != nil {
		t.Fatalf("AutoUnseal: %v", err)
	}
	doAuth(t, h2, "GET", "/v1/sys/policies/acl/default", "", init.RootToken)
	if got := lastHMAC(path2); got != first {
		t.Fatalf("token_hmac after seal/unseal = %v, want %v", got, first)
	}
}

// entriesFor returns the request and response entries of the last call to path.
func entriesFor(t *testing.T, logPath, path string) (req, resp map[string]any) {
	t.Helper()
	for _, l := range auditLines(t, logPath) {
		if l["path"] == path {
			if l["type"] == "request" {
				req, resp = l, nil
			} else {
				resp = l
			}
		}
	}
	if req == nil || resp == nil || req["request_id"] == "" || req["request_id"] != resp["request_id"] {
		t.Fatalf("%s: request %v, response %v", path, req, resp)
	}
	return req, resp
}

func TestAuditSaysWho(t *testing.T) {
	h, root, logPath := auditedHandler(t)
	setPolicy(t, h, root, "reader", `{"path":{"secret/data/ok":{"capabilities":["read"]}}}`)
	if rec := doAuth(t, h, "POST", "/v1/auth/userpass/users/alice", `{"password":"correct horse battery","policies":["reader"]}`, root); rec.Code >= 300 {
		t.Fatalf("create user = %d %s", rec.Code, rec.Body.String())
	}
	if req, _ := entriesFor(t, logPath, "auth/userpass/users/alice"); req["auth"].(map[string]any)["display_name"] != "root" {
		t.Fatalf("root's entry = %v", req)
	}

	// A login: nobody on the way in, alice's new token on the way out.
	rec := do(t, h, "POST", "/v1/auth/userpass/login/alice", `{"password":"correct horse battery"}`)
	login := decode[map[string]any](t, rec)["auth"].(map[string]any)
	tok, accessor := login["client_token"].(string), login["accessor"].(string)
	req, resp := entriesFor(t, logPath, "auth/userpass/login/alice")
	issued, _ := resp["issued"].(map[string]any)
	if req["auth"] != nil || issued["display_name"] != "userpass-alice" || issued["accessor"] != accessor || issued["entity_id"] == nil {
		t.Fatalf("login: request %v, response %v", req, resp)
	}

	// Her requests, allowed and denied, carry the same accessor.
	for path, want := range map[string]float64{"secret/data/ok": 404, "secret/data/no": 403} {
		doAuth(t, h, "GET", "/v1/"+path, "", tok)
		req, resp := entriesFor(t, logPath, path)
		for _, e := range []map[string]any{req, resp} {
			who, _ := e["auth"].(map[string]any)
			if who["accessor"] != accessor || who["display_name"] != "userpass-alice" || who["policies"].([]any)[0] != "reader" {
				t.Fatalf("%s: auth = %v", path, who)
			}
		}
		if resp["status_code"] != want {
			t.Fatalf("%s: status = %v, want %v", path, resp["status_code"], want)
		}
	}

	// A bad token is logged, without an identity, and refused.
	if rec := doAuth(t, h, "GET", "/v1/secret/data/bad", "", "uv.nope"); rec.Code != http.StatusForbidden {
		t.Fatalf("bad token = %d", rec.Code)
	}
	if req, _ := entriesFor(t, logPath, "secret/data/bad"); req["auth"] != nil {
		t.Fatalf("bad token's entry = %v", req)
	}

	// The accessor in the log is all it takes to revoke her token.
	if rec := doAuth(t, h, "POST", "/v1/auth/token/revoke-accessor", `{"accessor":"`+accessor+`"}`, root); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if rec := doAuth(t, h, "GET", "/v1/secret/data/ok", "", tok); rec.Code != http.StatusForbidden {
		t.Fatalf("after revoke = %d", rec.Code)
	}
	raw, _ := os.ReadFile(logPath) //nolint:gosec // G304: test path from t.TempDir()
	for _, secret := range []string{tok, root, "correct horse"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("a credential is in the audit log")
		}
	}
}

func TestCreatedTokenDisplayName(t *testing.T) {
	h, root := unsealedHandler(t)
	for asked, want := range map[string]string{
		"":                       "token",
		"backup":                 "token-backup",
		"x\n{\"type\": 1}":       "token-x-type-1",
		"!!!":                    "token",
		strings.Repeat("a", 500): "token-" + strings.Repeat("a", 128),
	} {
		body, _ := json.Marshal(map[string]any{"policies": []string{"p"}, "display_name": asked})
		tok := tokenWith(t, h, root, string(body))
		data := decode[map[string]any](t, doAuth(t, h, "GET", "/v1/auth/token/lookup-self", "", tok))["data"].(map[string]any)
		if data["display_name"] != want {
			t.Errorf("display_name %q gave %v, want %q", asked, data["display_name"], want)
		}
	}
}

// The failure count is the only lasting sign that one of two outputs has a gap, so
// check it where it is scraped.
func TestAuditFailuresAreInMetrics(t *testing.T) {
	works, err := audit.NewFileDevice(filepath.Join(t.TempDir(), "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(core.New(storage.NewMemoryBackend()), WithAudit(audit.NewBroker(works, brokenDevice{})))
	if rec := do(t, h, "GET", "/v1/sys/seal-status", ""); rec.Code != http.StatusOK {
		t.Fatalf("with one working output = %d, want 200", rec.Code)
	}
	// One request entry and one response entry were lost.
	const want = `ubixvault_audit_failures_total{device="other"} 2`
	if body := do(t, h, "GET", "/v1/sys/metrics", "").Body.String(); !strings.Contains(body, want) {
		t.Fatalf("metrics lack %q:\n%s", want, body)
	}
}
