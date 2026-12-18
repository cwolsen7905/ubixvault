package api

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

// writeRoutePaths returns every path registered through handleWrite in sys.go.
func writeRoutePaths(t *testing.T) []string {
	t.Helper()
	src, err := os.ReadFile("sys.go")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, m := range regexp.MustCompile(`handleWrite\(mux, "(/v1/[^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		paths = append(paths, m[1])
	}
	if len(paths) < 50 {
		t.Fatalf("found only %d handleWrite routes; the pattern is out of date", len(paths))
	}
	return paths
}

// Write routes must be registered through handleWrite, never as a bare POST or
// PUT: Vault treats the two as one, and clients split between them.
func TestWriteRoutesUseHandleWrite(t *testing.T) {
	src, err := os.ReadFile("sys.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`mux\.HandleFunc\("(POST|PUT) (/v1/[^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		t.Errorf("%s %s is registered for one method only; use handleWrite", m[1], m[2])
	}
}

// Every write route answers both PUT and POST — whatever the status (401, 400,
// 503...), it must never be 405 Method Not Allowed.
func TestWriteRoutesAcceptPutAndPost(t *testing.T) {
	h, _ := unsealedHandler(t)
	fill := strings.NewReplacer("{path...}", "a/b", "{mode}", "plaintext")
	param := regexp.MustCompile(`\{[a-z_]+\}`)
	for _, p := range writeRoutePaths(t) {
		path := param.ReplaceAllString(fill.Replace(p), "x")
		for _, method := range []string{http.MethodPut, http.MethodPost} {
			if rec := do(t, h, method, path, `{}`); rec.Code == http.StatusMethodNotAllowed {
				t.Errorf("%s %s = 405", method, path)
			}
		}
	}
}

// The clients this is for: the Vault CLI initializes and unseals with PUT.
func TestInitAndUnsealWithPut(t *testing.T) {
	h := newTestHandler()
	rec := do(t, h, http.MethodPut, "/v1/sys/init", `{"secret_shares":3,"secret_threshold":2}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT sys/init = %d, body=%s", rec.Code, rec.Body.String())
	}
	keys := decode[map[string]any](t, rec)["keys"].([]any)
	for _, k := range keys[:2] {
		rec = do(t, h, http.MethodPut, "/v1/sys/unseal", `{"key":"`+k.(string)+`"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT sys/unseal = %d, body=%s", rec.Code, rec.Body.String())
		}
	}
	if sealed := decode[map[string]any](t, rec)["sealed"]; sealed != false {
		t.Fatalf("after two PUT unseals, sealed = %v", sealed)
	}
}

// Vault's client lists with GET ?list=true; it must behave exactly like LIST,
// including at the top of the KV store and under the list ACL capability.
func TestGetListTrueIsList(t *testing.T) {
	h, root := unsealedHandler(t)
	if rec := doAuth(t, h, "POST", "/v1/secret/data/app/one", `{"data":{"k":"v"}}`, root); rec.Code != http.StatusOK {
		t.Fatalf("write = %d, body=%s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/v1/secret/metadata/?list=true", "/v1/secret/metadata/app?list=true"} {
		rec := doAuth(t, h, "GET", path, "", root)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, body=%s", path, rec.Code, rec.Body.String())
		}
		if keys := decode[map[string]any](t, rec)["data"].(map[string]any)["keys"].([]any); len(keys) != 1 {
			t.Fatalf("GET %s keys = %v, want one entry", path, keys)
		}
	}

	// A token that may read but not list is refused a GET ?list=true.
	setPolicy(t, h, root, "readonly", `{"path":{"secret/*":{"capabilities":["read"]}}}`)
	tok := tokenWith(t, h, root, `{"policies":["readonly"],"ttl":"1h"}`)
	if rec := doAuth(t, h, "GET", "/v1/secret/metadata/?list=true", "", tok); rec.Code != http.StatusForbidden {
		t.Fatalf("read-only token GET ?list=true = %d, want 403", rec.Code)
	}
	// ...while a plain GET (a read) is still a read.
	if rec := doAuth(t, h, "GET", "/v1/secret/data/app/one", "", tok); rec.Code != http.StatusOK {
		t.Fatalf("read-only token read = %d, want 200", rec.Code)
	}
}

// Vault's client sends display_name, num_uses, type and entity_alias on every
// token create. Zero values must pass; values that would change what the token
// may do must be refused, never silently ignored.
func TestTokenCreateVaultClientFields(t *testing.T) {
	h, root := unsealedHandler(t)
	ok := `{"policies":["p"],"ttl":"1h","display_name":"","num_uses":0,"type":"","entity_alias":""}`
	if rec := doAuth(t, h, "PUT", "/v1/auth/token/create", ok, root); rec.Code != http.StatusOK {
		t.Fatalf("zero-valued client fields = %d, body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuth(t, h, "PUT", "/v1/auth/token/create", `{"policies":["p"],"display_name":"ci","type":"service"}`, root); rec.Code != http.StatusOK {
		t.Fatalf("display_name + type service = %d, body=%s", rec.Code, rec.Body.String())
	}
	for _, bad := range []string{
		`{"policies":["p"],"num_uses":1}`,
		`{"policies":["p"],"type":"batch"}`,
		`{"policies":["p"],"entity_alias":"someone"}`,
		`{"policies":["p"],"period":"1h"}`,
		`{"policies":["p"],"renewable":false}`,
		`{"policies":["p"],"meta":{"a":"b"}}`,
		`{"policies":["p"],"explicit_max_ttl":"-1s"}`,
		`{"policies":["p"],"ttl":"soon"}`,
	} {
		if rec := doAuth(t, h, "PUT", "/v1/auth/token/create", bad, root); rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", bad, rec.Code)
		}
	}
}

// The bodies the vault and bao CLIs send for `token create`, captured from
// OpenBao's CLI 2.7.3: every duration as "0s" when unset, and renewable true.
func TestTokenCreateCLIBodies(t *testing.T) {
	h, root := unsealedHandler(t)
	for _, body := range []string{
		`{"ttl":"0s","explicit_max_ttl":"0s","period":"0s","display_name":"","num_uses":0,"renewable":true,"type":"service","entity_alias":""}`,
		`{"policies":["a"],"ttl":"1h0m0s","explicit_max_ttl":"2h0m0s","period":"0s","display_name":"","num_uses":0,"renewable":true,"type":"service","entity_alias":""}`,
		`{"ttl":"0s","explicit_max_ttl":"0s","period":"0s","no_parent":true,"no_default_policy":true,"display_name":"ci","num_uses":0,"renewable":true,"type":"service","entity_alias":""}`,
	} {
		rec := doAuth(t, h, "POST", "/v1/auth/token/create", body, root)
		if rec.Code != http.StatusOK {
			t.Errorf("%s = %d, body=%s", body, rec.Code, rec.Body.String())
			continue
		}
		if ld := decode[map[string]any](t, rec)["auth"].(map[string]any)["lease_duration"].(float64); ld <= 0 {
			t.Errorf("%s: lease_duration %v, want the default TTL, not a token that never expires", body, ld)
		}
	}
}

// explicit_max_ttl caps the first lease and every renewal.
func TestTokenCreateExplicitMaxTTL(t *testing.T) {
	h, root := unsealedHandler(t)
	setPolicy(t, h, root, "renewer", `{"path":{"auth/token/renew-self":{"capabilities":["update"]}}}`)
	rec := doAuth(t, h, "POST", "/v1/auth/token/create", `{"policies":["renewer"],"ttl":"1h","explicit_max_ttl":"30m"}`, root)
	if rec.Code != http.StatusOK {
		t.Fatalf("create = %d, body=%s", rec.Code, rec.Body.String())
	}
	auth := decode[map[string]any](t, rec)["auth"].(map[string]any)
	if ld := auth["lease_duration"].(float64); ld > 1800 {
		t.Fatalf("lease_duration = %v, want at most the 30m cap", ld)
	}
	rec = doAuth(t, h, "POST", "/v1/auth/token/renew-self", `{"increment":"24h"}`, auth["client_token"].(string))
	if rec.Code != http.StatusOK {
		t.Fatalf("renew-self = %d, body=%s", rec.Code, rec.Body.String())
	}
	if ld := decode[map[string]any](t, rec)["auth"].(map[string]any)["lease_duration"].(float64); ld > 1800 {
		t.Fatalf("renewed lease_duration = %v, want at most the 30m cap", ld)
	}
}

// no_parent needs root or sudo, as in Vault; without them a token's children are
// always revoked with it.
func TestTokenCreateNoParentNeedsSudo(t *testing.T) {
	h, root := unsealedHandler(t)
	setPolicy(t, h, root, "minter", `{"path":{"auth/token/create":{"capabilities":["update"]}}}`)
	minter := tokenWith(t, h, root, `{"policies":["minter"],"ttl":"1h"}`)
	if rec := doAuth(t, h, "POST", "/v1/auth/token/create", `{"policies":["minter"],"no_parent":true}`, minter); rec.Code != http.StatusBadRequest {
		t.Fatalf("orphan without sudo = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if rec := doAuth(t, h, "POST", "/v1/auth/token/create", `{"policies":["minter"],"no_parent":true}`, root); rec.Code != http.StatusOK {
		t.Fatalf("orphan by root = %d, body=%s", rec.Code, rec.Body.String())
	}
}
