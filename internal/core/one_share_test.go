package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/cwolsen7905/ubixvault/internal/storage"
)

// A single unseal key (1 share, threshold 1), as Vault allows for dev and test
// setups: it unseals, a wrong key does not, and it works for root generation
// and rekey in both directions.
func TestOneShare(t *testing.T) {
	ctx := context.Background()
	c, keys := initCore(t, 1, 1)
	if len(keys) != 1 || len(keys[0]) != masterKeySize+1 {
		t.Fatalf("keys = %d of length %d, want 1 of length %d", len(keys), len(keys[0]), masterKeySize+1)
	}

	wrong := make([]byte, masterKeySize+1)
	if _, err := rand.Read(wrong[:masterKeySize]); err != nil {
		t.Fatal(err)
	}
	wrong[masterKeySize] = oneShareX
	if _, err := c.Unseal(ctx, wrong); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("wrong key: want ErrUnsealFailed, got %v", err)
	}
	if !c.Barrier().Sealed() {
		t.Fatal("a wrong key unsealed the vault")
	}
	st, err := c.Unseal(ctx, keys[0])
	if err != nil || st.Sealed {
		t.Fatalf("Unseal with the one key: %+v, %v", st, err)
	}
	if err := c.Barrier().Put(ctx, &storage.Entry{Key: "app/x", Value: []byte("v")}); err != nil {
		t.Fatal(err)
	}

	gen, err := c.GenerateRootInit(ctx)
	if err != nil || gen.Required != 1 {
		t.Fatalf("GenerateRootInit: %+v, %v", gen, err)
	}
	done, err := c.GenerateRootUpdate(ctx, gen.Nonce, keys[0])
	if err != nil || !done.Complete || done.RootToken == "" {
		t.Fatalf("GenerateRootUpdate: %+v, %v", done, err)
	}

	// 1-of-1 to 3-of-2: the old key stops working, two new ones unseal.
	newKeys := rekeyComplete(t, c, keys, 1, 3, 2)
	c.Seal()
	// Under the new threshold of 2 the old key is only one share of two; with
	// a new share it rebuilds the wrong key and the vault stays sealed.
	_, _ = c.Unseal(ctx, keys[0])
	if _, err := c.Unseal(ctx, newKeys[2]); err == nil || !c.Barrier().Sealed() {
		t.Fatalf("the old single key still counts after rekey: %v", err)
	}
	for _, k := range newKeys[:2] {
		if _, err := c.Unseal(ctx, k); err != nil {
			t.Fatalf("Unseal with a new key: %v", err)
		}
	}
	if c.Barrier().Sealed() {
		t.Fatal("still sealed after the new threshold")
	}

	// And back to a single key, with the data intact.
	single := rekeyComplete(t, c, newKeys, 2, 1, 1)
	c.Seal()
	if _, err := c.Unseal(ctx, single[0]); err != nil {
		t.Fatalf("Unseal with the rekeyed single key: %v", err)
	}
	got, err := c.Barrier().Get(ctx, "app/x")
	if err != nil || !bytes.Equal(got.Value, []byte("v")) {
		t.Fatalf("data after two rekeys = %v, %v", got, err)
	}
}

// Several shares with a threshold of 1 stay refused: each share would be the
// whole key. Rekey follows the same rule as init.
func TestOneShareRules(t *testing.T) {
	ctx := context.Background()
	c, keys := initCore(t, 1, 1)
	if _, err := c.Unseal(ctx, keys[0]); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range [][2]int{{3, 1}, {1, 2}, {0, 0}} {
		if _, err := c.RekeyInit(ctx, cfg[0], cfg[1]); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("RekeyInit(%d, %d) = %v, want ErrInvalidConfig", cfg[0], cfg[1], err)
		}
	}
}

// With auto-unseal, a single recovery key regenerates the root token.
func TestOneRecoveryKey(t *testing.T) {
	ctx := context.Background()
	c := New(storage.NewMemoryBackend(), WithAutoUnsealKey(newKEK(t)))
	res, err := c.Initialize(ctx, InitConfig{SecretShares: 1, SecretThreshold: 1})
	if err != nil || len(res.RecoveryKeys) != 1 {
		t.Fatalf("Initialize: %+v, %v", res, err)
	}
	st, err := c.GenerateRootInit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.GenerateRootUpdate(ctx, st.Nonce, res.RecoveryKeys[0])
	if err != nil || !out.Complete || out.RootToken == "" {
		t.Fatalf("GenerateRootUpdate: %+v, %v", out, err)
	}
}

// combineKey with threshold 1 takes exactly one share in splitKey's layout.
func TestCombineOneShare(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	shares, err := splitKey(key, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err := combineKey(shares, 1)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("combineKey = %x, %v; want the key", got, err)
	}
	other := append([]byte(nil), shares[0]...)
	other[len(other)-1] = oneShareX + 1
	for name, bad := range map[string][][]byte{
		"other x-coordinate": {other},
		"two shares":         {shares[0], other},
		"no shares":          {},
	} {
		if _, err := combineKey(bad, 1); err == nil {
			t.Errorf("%s: combined, want an error", name)
		}
	}
}
