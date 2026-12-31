package lockout

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func newTest(onLock func(string, string)) (*Guard, *clock) {
	c := &clock{time.Unix(1_800_000_000, 0)}
	g := New(Config{Threshold: 3, Duration: 10 * time.Minute, Reset: 5 * time.Minute}, onLock)
	g.now = func() time.Time { return c.t }
	return g, c
}

func TestLocksThenUnlocksByItself(t *testing.T) {
	var events []string
	g, c := newTest(func(m, n string) { events = append(events, m+"/"+n) })
	for range 2 {
		g.Failed("userpass", "alice")
	}
	if !g.Allowed("userpass", "alice") {
		t.Fatal("locked before the threshold")
	}
	g.Failed("userpass", "alice")
	if g.Allowed("userpass", "alice") {
		t.Fatal("not locked at the threshold")
	}
	if !g.Allowed("userpass", "bob") || !g.Allowed("ldap", "alice") {
		t.Fatal("another account was locked too")
	}
	// More failures neither extend the lock nor report it again.
	c.add(9 * time.Minute)
	g.Failed("userpass", "alice")
	c.add(time.Minute)
	if !g.Allowed("userpass", "alice") {
		t.Fatal("still locked after the duration")
	}
	if len(events) != 1 || events[0] != "userpass/alice" {
		t.Fatalf("lock events = %v", events)
	}
	// After a lock the count starts over.
	g.Failed("userpass", "alice")
	if !g.Allowed("userpass", "alice") {
		t.Fatal("one failure after a lock locked it again")
	}
}

func TestCountStartsOver(t *testing.T) {
	g, c := newTest(nil)
	g.Failed("userpass", "a")
	g.Failed("userpass", "a")
	if !g.Succeeded("userpass", "a") {
		t.Fatal("success refused")
	}
	g.Failed("userpass", "a")
	g.Failed("userpass", "a")
	c.add(5 * time.Minute) // quiet for the reset time
	g.Failed("userpass", "a")
	if !g.Allowed("userpass", "a") {
		t.Fatal("failures before a success or a quiet period were counted")
	}
}

// Guesses sent at once all pass Allowed; the right one must not get through once the
// others have locked the account.
func TestRightGuessInABurstIsRefused(t *testing.T) {
	g, _ := newTest(nil)
	for range 4 {
		if !g.Allowed("userpass", "alice") {
			t.Fatal("not allowed")
		}
	}
	for range 3 {
		g.Failed("userpass", "alice")
	}
	if g.Succeeded("userpass", "alice") {
		t.Fatal("a right guess got through a locked account")
	}
}

func TestUnlockListAndOff(t *testing.T) {
	g, _ := newTest(nil)
	for range 3 {
		g.Failed("userpass", "b")
		g.Failed("userpass", "a")
	}
	if l := g.Locked(); len(l) != 2 || l[0].Name != "a" || l[1].Name != "b" {
		t.Fatalf("Locked = %+v", l)
	}
	if !g.Unlock("userpass", "a") || !g.Allowed("userpass", "a") || g.Unlock("userpass", "a") {
		t.Fatal("Unlock")
	}
	off := New(Config{}, nil)
	for range 10 {
		off.Failed("userpass", "a")
	}
	var none *Guard
	none.Failed("userpass", "a")
	if !off.Allowed("userpass", "a") || !none.Allowed("userpass", "a") || !none.Succeeded("userpass", "a") {
		t.Fatal("a guard that is off refused a login")
	}
}

func TestMemoryIsBounded(t *testing.T) {
	g, _ := newTest(nil)
	g.max = 50
	for range 3 {
		g.Failed("userpass", "victim")
	}
	g.Failed("userpass", "target") // two of the three guesses that lock it
	g.Failed("userpass", "target")
	for i := range 500 {
		g.Failed("userpass", fmt.Sprint("name", i))
	}
	if len(g.entries) > 50 {
		t.Fatalf("%d entries, want at most 50", len(g.entries))
	}
	if g.Allowed("userpass", "victim") {
		t.Fatal("made-up names pushed out a locked account")
	}
	g.Failed("userpass", "target")
	if g.Allowed("userpass", "target") {
		t.Fatal("made-up names made the vault forget the guesses against an account")
	}
	g.Failed("userpass", strings.Repeat("x", 1<<20))
	for k := range g.entries {
		if len(k.name) > maxName {
			t.Fatal("a huge name was stored")
		}
	}
}
