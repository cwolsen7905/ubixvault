// Package lockout stops password guessing against one account: after several wrong
// passwords in a row, logins to it are refused for a while, right password or not.
//
// It complements rate limiting, which counts per client address and so does not slow
// a guesser with many addresses. State is in memory, on the active replica only: a
// restart or a failover forgets it.
package lockout

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"sync"
	"time"
)

// Config sets when an account locks. A Threshold of 0 turns lockout off.
type Config struct {
	Threshold int           // wrong passwords in a row that lock the account
	Duration  time.Duration // how long it stays locked
	Reset     time.Duration // the count starts over this long after the last failure
}

// Default is Vault's default.
func Default() Config {
	return Config{Threshold: 5, Duration: 15 * time.Minute, Reset: 15 * time.Minute}
}

const (
	maxEntries = 100_000 // names come from the caller, so memory needs a bound
	maxName    = 256     // a longer name is kept as its hash
)

type key struct{ method, name string }

type entry struct {
	failures int
	last     time.Time // of the last failure
	until    time.Time // locked until; zero when not locked
}

// Guard counts failed logins per auth method and account. A nil Guard allows
// everything. It is safe for concurrent use.
type Guard struct {
	mu        sync.Mutex
	cfg       Config
	entries   map[key]*entry
	max       int
	lastSweep time.Time
	onLock    func(method, name string)
	now       func() time.Time
}

// New returns a Guard. onLock, if not nil, is called each time an account locks.
func New(cfg Config, onLock func(method, name string)) *Guard {
	return &Guard{cfg: cfg, entries: map[key]*entry{}, max: maxEntries, onLock: onLock, now: time.Now}
}

// Configure replaces the settings. Call it before serving requests.
func (g *Guard) Configure(cfg Config) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cfg = cfg
}

func makeKey(method, name string) key {
	if len(name) > maxName {
		sum := sha256.Sum256([]byte(name))
		name = "sha256:" + hex.EncodeToString(sum[:])
	}
	return key{method, name}
}

// Allowed reports whether a login to the account may be tried now. Ask before
// checking the password.
func (g *Guard) Allowed(method, name string) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.locked(makeKey(method, name))
}

func (g *Guard) locked(k key) bool {
	e := g.entries[k]
	return e != nil && g.now().Before(e.until)
}

// Failed records a wrong password.
func (g *Guard) Failed(method, name string) {
	if g == nil {
		return
	}
	k := makeKey(method, name)
	if g.fail(k) && g.onLock != nil {
		g.onLock(k.method, k.name)
	}
}

func (g *Guard) fail(k key) (lockedNow bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.cfg.Threshold <= 0 || g.locked(k) {
		return false // a failure while locked does not extend the lock
	}
	now := g.now()
	e := g.entries[k]
	if e == nil {
		g.makeRoom(now)
		e = &entry{}
		g.entries[k] = e
	} else if g.expired(e, now) {
		*e = entry{}
	}
	e.failures++
	e.last = now
	if e.failures < g.cfg.Threshold {
		return false
	}
	e.until = now.Add(g.cfg.Duration)
	return true
}

// Succeeded records a right password and reports whether to let the login through.
// It says no if the account locked while the password was being checked: otherwise
// sending many guesses at once would get around the threshold.
func (g *Guard) Succeeded(method, name string) bool {
	if g == nil {
		return true
	}
	k := makeKey(method, name)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.locked(k) {
		return false
	}
	delete(g.entries, k)
	return true
}

// Unlock forgets an account's failures and reports whether it was locked.
func (g *Guard) Unlock(method, name string) bool {
	k := makeKey(method, name)
	g.mu.Lock()
	defer g.mu.Unlock()
	was := g.locked(k)
	delete(g.entries, k)
	return was
}

// Account is a locked account.
type Account struct {
	Method string
	Name   string
	Until  time.Time
}

// Locked lists the accounts locked now, by method and name.
func (g *Guard) Locked() []Account {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := []Account{}
	for k, e := range g.entries {
		if g.locked(k) {
			out = append(out, Account{k.method, k.name, e.until})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// expired reports whether e no longer matters: its lock ended, or its last failure
// is too old to count.
func (g *Guard) expired(e *entry, now time.Time) bool {
	if !e.until.IsZero() {
		return !now.Before(e.until)
	}
	return now.Sub(e.last) >= g.cfg.Reset
}

// makeRoom keeps the map under its bound. When it is full of live entries it drops
// one.
func (g *Guard) makeRoom(now time.Time) {
	if len(g.entries) < g.max {
		return
	}
	if now.Sub(g.lastSweep) >= time.Minute { // a full pass, so not on every call
		g.lastSweep = now
		for k, e := range g.entries {
			if g.expired(e, now) {
				delete(g.entries, k)
			}
		}
		if len(g.entries) < g.max {
			return
		}
	}
	// Of a sample, drop the one least like a guesser at work: not locked, then the
	// fewest failures, then the oldest. Made-up names have one failure each.
	var victim key
	var worst *entry
	tries := 0
	for k, e := range g.entries { // random order
		if worst == nil || lessWorthKeeping(e, worst) {
			victim, worst = k, e
		}
		if tries++; tries == 100 {
			break
		}
	}
	delete(g.entries, victim)
}

func lessWorthKeeping(a, b *entry) bool {
	if a.until.IsZero() != b.until.IsZero() {
		return a.until.IsZero()
	}
	if a.failures != b.failures {
		return a.failures < b.failures
	}
	return a.last.Before(b.last)
}
