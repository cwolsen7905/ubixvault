package token

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cwolsen7905/ubixvault/internal/storage"
)

// pausingStorage stops a chosen operation just before it reaches storage, so a
// test can run something else in the middle of a read-modify-write.
type pausingStorage struct {
	Storage
	pausePut func(key string) bool // nil: never
	reached  chan struct{}         // closed when the paused write arrives
	resume   chan struct{}         // the write goes ahead once this is closed
}

func (s *pausingStorage) Put(ctx context.Context, e *storage.Entry) error {
	if s.pausePut != nil && s.pausePut(e.Key) {
		s.pausePut = nil
		close(s.reached)
		<-s.resume
	}
	return s.Storage.Put(ctx, e)
}

func newPausing() (*Store, *pausingStorage) {
	p := &pausingStorage{Storage: storage.NewMemoryBackend(), reached: make(chan struct{}), resume: make(chan struct{})}
	return NewStore(p), p
}

// revokeDuring starts op, waits until its write is about to land, starts
// revoking id, gives the revoke time to finish if nothing holds it back, then
// lets the write go.
func revokeDuring(t *testing.T, st *Store, p *pausingStorage, id string, op func() error) (opErr error) {
	t.Helper()
	opDone, revoked := make(chan error, 1), make(chan error, 1)
	go func() { opDone <- op() }()
	<-p.reached
	go func() { revoked <- st.Revoke(context.Background(), id) }()
	select {
	case err := <-revoked:
		revoked <- err
	case <-time.After(50 * time.Millisecond): // waiting for the write: correct
	}
	close(p.resume)
	opErr = <-opDone
	if err := <-revoked; err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	return opErr
}

func TestRenewCannotBringBackARevokedToken(t *testing.T) {
	ctx := context.Background()
	st, p := newPausing()
	tok, err := st.CreateWithTTL(ctx, []string{"p"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p.pausePut = func(key string) bool { return key == storeKey(tok.ID) }
	_ = revokeDuring(t, st, p, tok.ID, func() error {
		_, err := st.Renew(ctx, tok.ID, time.Hour)
		return err
	})
	if _, err := st.Lookup(ctx, tok.ID); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("after revoke, Lookup err = %v, want ErrTokenNotFound", err)
	}
}

func TestChildCreatedDuringRevokeDoesNotSurvive(t *testing.T) {
	ctx := context.Background()
	for _, at := range []string{storePrefix, childPrefix} { // paused at the child's record, then at its index entry
		st, p := newPausing()
		parent, err := st.CreateWithTTL(ctx, []string{"p"}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		p.pausePut = func(key string) bool { return strings.HasPrefix(key, at) }
		var child *Token
		opErr := revokeDuring(t, st, p, parent.ID, func() (err error) {
			child, err = st.CreateChild(ctx, parent, []string{"p"}, time.Hour, 0)
			return err
		})
		if opErr != nil {
			continue // refused: nothing to survive
		}
		if _, err := st.Lookup(ctx, child.ID); !errors.Is(err, ErrTokenNotFound) {
			t.Fatalf("paused at %s: child outlived its revoked parent (err = %v)", at, err)
		}
	}
}

func TestRevokedParentCannotCreateAChild(t *testing.T) {
	ctx := context.Background()
	st, _ := newStore()
	parent, _ := st.CreateWithTTL(ctx, []string{"p"}, time.Hour)
	if err := st.Revoke(ctx, parent.ID); err != nil {
		t.Fatal(err)
	}
	// The request was authenticated before the revoke, so it still holds parent.
	if _, err := st.CreateChild(ctx, parent, []string{"p"}, time.Hour, 0); !errors.Is(err, ErrTokenNotFound) {
		t.Fatalf("CreateChild err = %v, want ErrTokenNotFound", err)
	}
}
