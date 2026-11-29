package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A write to a named entry needs create when the entry is new and update when
// it exists (ADR D-025), as in Vault.
func TestCreateAndUpdateFollowExistence(t *testing.T) {
	h, root := unsealedHandler(t)
	setPolicy(t, h, root, "creator", `{"path":{
	  "auth/userpass/users/*":{"capabilities":["create"]},
	  "secret/data/app/*":{"capabilities":["create"]},
	  "sys/policies/acl/*":{"capabilities":["create"]},
	  "auth/ldap/groups/*":{"capabilities":["create"]}}}`)
	setPolicy(t, h, root, "updater", `{"path":{
	  "auth/userpass/users/*":{"capabilities":["update"]},
	  "secret/data/app/*":{"capabilities":["update"]},
	  "sys/policies/acl/*":{"capabilities":["update"]},
	  "auth/ldap/groups/*":{"capabilities":["update"]}}}`)
	creator := tokenWith(t, h, root, `{"policies":["creator"],"ttl":"1h"}`)
	updater := tokenWith(t, h, root, `{"policies":["updater"],"ttl":"1h"}`)

	writes := []struct {
		name, path, body string
		ok               int
	}{
		{"userpass user", "/v1/auth/userpass/users/bob", `{"password":"pw-1","token_policies":["default"]}`, http.StatusNoContent},
		{"kv secret", "/v1/secret/data/app/cfg", `{"data":{"k":"v"}}`, http.StatusOK},
		{"acl policy", "/v1/sys/policies/acl/team", `{"path":{"secret/data/team/*":{"capabilities":["read"]}}}`, http.StatusNoContent},
		{"ldap group", "/v1/auth/ldap/groups/ops", `{"policies":["default"]}`, http.StatusNoContent},
	}
	for _, w := range writes {
		t.Run(w.name, func(t *testing.T) {
			// New entry: update alone is not enough, create is.
			if rec := doAuth(t, h, "POST", w.path, w.body, updater); rec.Code != http.StatusForbidden {
				t.Fatalf("update-only creating: %d %s, want 403", rec.Code, rec.Body)
			}
			if rec := doAuth(t, h, "POST", w.path, w.body, creator); rec.Code != w.ok {
				t.Fatalf("create-only creating: %d %s, want %d", rec.Code, rec.Body, w.ok)
			}
			// Existing entry: create alone is not enough, update is.
			if rec := doAuth(t, h, "POST", w.path, w.body, creator); rec.Code != http.StatusForbidden {
				t.Fatalf("create-only overwriting: %d %s, want 403", rec.Code, rec.Body)
			}
			if rec := doAuth(t, h, "POST", w.path, w.body, updater); rec.Code != w.ok {
				t.Fatalf("update-only updating: %d %s, want %d", rec.Code, rec.Body, w.ok)
			}
		})
	}
}

// The case found in review: a token that may create users but not update them
// cannot reset an existing user's password by "creating" the same name.
func TestCreateOnlyCannotResetPassword(t *testing.T) {
	h, root := unsealedHandler(t)
	if rec := doAuth(t, h, "POST", "/v1/auth/userpass/users/alice", `{"password":"original","token_policies":["default"]}`, root); rec.Code != http.StatusNoContent {
		t.Fatalf("seed user: %d %s", rec.Code, rec.Body)
	}
	setPolicy(t, h, root, "onboarder", `{"path":{"auth/userpass/users/*":{"capabilities":["create"]}}}`)
	tok := tokenWith(t, h, root, `{"policies":["onboarder"],"ttl":"1h"}`)
	if rec := doAuth(t, h, "POST", "/v1/auth/userpass/users/alice", `{"password":"taken-over"}`, tok); rec.Code != http.StatusForbidden {
		t.Fatalf("create-only reset: %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := doAuth(t, h, "POST", "/v1/auth/userpass/login/alice", `{"password":"original"}`, ""); rec.Code != http.StatusOK {
		t.Fatalf("original password: %d %s, want 200", rec.Code, rec.Body)
	}
}

// A write with no existence check (an action, a singleton) needs update, as in
// Vault: create alone does not allow it.
func TestActionWritesNeedUpdate(t *testing.T) {
	h, root := unsealedHandler(t)
	if rec := doAuth(t, h, "POST", "/v1/transit/keys/app", `{}`, root); rec.Code >= 300 {
		t.Fatalf("create key: %d %s", rec.Code, rec.Body)
	}
	setPolicy(t, h, root, "enc-create", `{"path":{"transit/encrypt/*":{"capabilities":["create"]}}}`)
	setPolicy(t, h, root, "enc-update", `{"path":{"transit/encrypt/*":{"capabilities":["update"]}}}`)
	c := tokenWith(t, h, root, `{"policies":["enc-create"],"ttl":"1h"}`)
	u := tokenWith(t, h, root, `{"policies":["enc-update"],"ttl":"1h"}`)
	body := `{"plaintext":"aGVsbG8="}`
	if rec := doAuth(t, h, "POST", "/v1/transit/encrypt/app", body, c); rec.Code != http.StatusForbidden {
		t.Fatalf("create-only encrypt: %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := doAuth(t, h, "POST", "/v1/transit/encrypt/app", body, u); rec.Code != http.StatusOK {
		t.Fatalf("update encrypt: %d %s, want 200", rec.Code, rec.Body)
	}
}

// Parameter limits come from the rule for the capability the write needs, so
// limits on update cannot be dodged by a create grant on the same entry.
func TestParameterLimitsFollowTheCapabilityUsed(t *testing.T) {
	h, root := unsealedHandler(t)
	setPolicy(t, h, root, "split", `{"path":{
	  "auth/jwt/role/app":{"capabilities":["update"],"allowed_parameters":{"token_policies":["app-read"],"*":[]}},
	  "auth/jwt/role/*":{"capabilities":["create"]}}}`)
	tok := tokenWith(t, h, root, `{"policies":["split"],"ttl":"1h"}`)
	role := `{"token_policies":["%s"]}`
	if rec := doAuth(t, h, "POST", "/v1/auth/jwt/role/app", fmt.Sprintf(role, "anything"), tok); rec.Code != http.StatusNoContent {
		t.Fatalf("create: %d %s, want 204", rec.Code, rec.Body)
	}
	if rec := doAuth(t, h, "POST", "/v1/auth/jwt/role/app", fmt.Sprintf(role, "admin"), tok); rec.Code != http.StatusForbidden {
		t.Fatalf("update outside the limit: %d %s, want 403", rec.Code, rec.Body)
	}
	if rec := doAuth(t, h, "POST", "/v1/auth/jwt/role/app", fmt.Sprintf(role, "app-read"), tok); rec.Code != http.StatusNoContent {
		t.Fatalf("update within the limit: %d %s, want 204", rec.Code, rec.Body)
	}
}

// V-31: reading an LDAP group that has no mapping is a 404, as for the other
// auth methods' roles.
func TestLDAPMissingGroupIsNotFound(t *testing.T) {
	h, root := unsealedHandler(t)
	if rec := doAuth(t, h, "GET", "/v1/auth/ldap/groups/ghost", "", root); rec.Code != http.StatusNotFound {
		t.Fatalf("missing group: %d %s, want 404", rec.Code, rec.Body)
	}
}

// Every route in writeExistence must be a registered write route: a mistyped
// key would silently fall back to "update" for that route.
func TestWriteExistenceRoutesAreRegistered(t *testing.T) {
	h := newTestHandler().(*Handler)
	sample := strings.NewReplacer("{path...}", "a/b", "{name}", "x", "{username}", "x")
	for route := range writeExistence {
		req := httptest.NewRequest("POST", sample.Replace(route), nil)
		if _, pattern := h.mux.Handler(req); routePath(pattern) != route {
			t.Errorf("writeExistence route %q is not a registered write route (matched %q)", route, pattern)
		}
	}
}

// A token with neither create nor update is refused before any existence
// lookup, so a failing lookup cannot turn its 403 into a 500.
func TestNoWriteGrantRefusedBeforeLookup(t *testing.T) {
	h, root := unsealedHandler(t)
	setPolicy(t, h, root, "reader", `{"path":{"secret/data/app/*":{"capabilities":["read"]}}}`)
	tok := tokenWith(t, h, root, `{"policies":["reader"],"ttl":"1h"}`)
	saved := writeExistence["/v1/secret/data/{path...}"]
	writeExistence["/v1/secret/data/{path...}"] = func(*Handler, *http.Request) (bool, error) {
		return false, errors.New("lookup must not run")
	}
	t.Cleanup(func() { writeExistence["/v1/secret/data/{path...}"] = saved })
	if rec := doAuth(t, h, "POST", "/v1/secret/data/app/x", `{"data":{"k":"v"}}`, tok); rec.Code != http.StatusForbidden {
		t.Fatalf("no write grant: %d %s, want 403", rec.Code, rec.Body)
	}
}
