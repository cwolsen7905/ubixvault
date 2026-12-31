package ldapauth

import (
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/cwolsen7905/ubixvault/internal/lockout"
)

// fakeDirectory has one user, found under any spelling of the name, as a real
// directory's case-insensitive match does.
type fakeDirectory struct {
	password string
	down     bool
	binds    int
}

func (d *fakeDirectory) Bind(_, password string) error {
	d.binds++
	if d.down {
		return ldap.NewError(ldap.ErrorNetwork, errors.New("connection reset"))
	}
	if password != d.password {
		return ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials"))
	}
	return nil
}

func (*fakeDirectory) Search(*ldap.SearchRequest) (*ldap.SearchResult, error) {
	return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "uid=alice,ou=people,dc=test"}}}, nil
}

func TestLockoutFollowsTheUserNotTheSpelling(t *testing.T) {
	g := lockout.New(lockout.Config{Threshold: 3, Duration: time.Minute, Reset: time.Minute}, nil)
	d := &fakeDirectory{password: "right"}
	cfg := &Config{UserDN: "ou=people,dc=test"}

	d.down = true
	for range 5 {
		_, _ = authenticate(d, cfg, g, "alice", "right")
	}
	d.down = false
	if _, err := authenticate(d, cfg, g, "alice", "right"); err != nil {
		t.Fatalf("an unreachable directory counted as wrong passwords: %v", err)
	}

	for _, name := range []string{"alice", "ALICE", " Alice "} {
		if _, err := authenticate(d, cfg, g, name, "wrong"); !errors.Is(err, ErrDenied) {
			t.Fatalf("wrong password as %q = %v", name, err)
		}
	}
	before := d.binds
	if _, err := authenticate(d, cfg, g, "aLiCe", "right"); !errors.Is(err, ErrDenied) {
		t.Fatalf("locked user logged in: %v", err)
	}
	if d.binds != before {
		t.Fatal("a locked user's password was still sent to the directory")
	}
}
