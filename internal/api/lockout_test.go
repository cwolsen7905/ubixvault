package api

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwolsen7905/ubixvault/internal/lockout"
)

func TestLoginLockout(t *testing.T) {
	h, root := unsealedHandler(t)
	doAuth(t, h, "PUT", "/v1/sys/policies/acl/nothing", `{"path":{"secret/data/none":{"capabilities":["read"]}}}`, root)
	doAuth(t, h, "POST", "/v1/auth/userpass/users/alice", `{"password":"right","policies":["nothing"]}`, root)
	login := func(user, pw string) (int, string) {
		rec := do(t, h, "POST", "/v1/auth/userpass/login/"+user, `{"password":"`+pw+`"}`)
		return rec.Code, rec.Body.String()
	}

	wrong, wrongBody := login("alice", "wrong")
	for range 4 {
		login("alice", "wrong")
	}
	// Locked: the right password is refused, and the answer does not say why.
	if code, body := login("alice", "right"); code != wrong || body != wrongBody {
		t.Fatalf("locked login = %d %s, want %d %s", code, body, wrong, wrongBody)
	}

	if rec := do(t, h, "GET", "/v1/sys/locked-users", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("list without a token = %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/v1/sys/locked-users/userpass/unlock/alice", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unlock without a token = %d", rec.Code)
	}
	if b := doAuth(t, h, "GET", "/v1/sys/locked-users", "", root).Body.String(); !strings.Contains(b, `"name":"alice"`) {
		t.Fatalf("locked users = %s", b)
	}
	if b := do(t, h, "GET", "/v1/sys/metrics", "").Body.String(); !strings.Contains(b, `ubixvault_login_lockouts_total{method="userpass"} 1`) {
		t.Fatal("lockout is not in the metrics")
	}
	if rec := doAuth(t, h, "POST", "/v1/sys/locked-users/userpass/unlock/alice", "", root); rec.Code != http.StatusNoContent {
		t.Fatalf("unlock = %d %s", rec.Code, rec.Body)
	}
	if code, body := login("alice", "right"); code != http.StatusOK {
		t.Fatalf("login after unlock = %d %s", code, body)
	}
	// An LDAP name is a DN, with commas and equals signs.
	const dn = "uid=bob,ou=people,dc=test"
	hh := h.(*Handler)
	for range 5 {
		hh.lockout.Failed("ldap", dn)
	}
	doAuth(t, h, "POST", "/v1/sys/locked-users/ldap/unlock/"+dn, "", root)
	if !hh.lockout.Allowed("ldap", dn) {
		t.Fatal("unlock by DN did not work")
	}
}

// Sending many guesses at once must not beat the threshold.
func TestLoginLockoutUnderConcurrency(t *testing.T) {
	h, root := unsealedHandler(t)
	h.(*Handler).lockout.Configure(lockout.Config{Threshold: 3, Duration: time.Minute, Reset: time.Minute})
	doAuth(t, h, "PUT", "/v1/sys/policies/acl/nothing", `{"path":{"secret/data/none":{"capabilities":["read"]}}}`, root)
	doAuth(t, h, "POST", "/v1/auth/userpass/users/alice", `{"password":"right","policies":["nothing"]}`, root)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() { do(t, h, "POST", "/v1/auth/userpass/login/alice", `{"password":"wrong"}`) })
	}
	wg.Wait()
	if rec := do(t, h, "POST", "/v1/auth/userpass/login/alice", `{"password":"right"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("login after a burst of guesses = %d, want 403", rec.Code)
	}
}
