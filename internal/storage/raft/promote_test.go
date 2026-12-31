package raft

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/cwolsen7905/ubixvault/internal/storage"
)

type fakeIssuer struct{ err error }

func (f fakeIssuer) IssueBridge(context.Context) ([]byte, []byte, []byte, time.Time, error) {
	if f.err != nil {
		return nil, nil, nil, time.Time{}, f.err
	}
	return []byte("ca"), []byte("cert"), []byte("key"), time.Now().Add(24 * time.Hour), nil
}

func isVoter(b *Backend, id string) bool {
	s, _ := b.Configuration()
	for _, x := range s {
		if x.ID == id {
			return x.Voter
		}
	}
	return false
}

func TestAcceptJoinAndPromotion(t *testing.T) {
	c := newCluster(t, 1, nil)
	leader := c.waitLeader()
	ctx := ctxT(t)

	tok, _, err := leader.MintJoinToken(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	joiner := c.start("n2", false, nil)
	br, err := leader.AcceptJoin(ctx, fakeIssuer{}, tok, "n2", joiner.cfg.Transport.Addr())
	if err != nil || string(br.CertPEM) != "cert" {
		t.Fatalf("AcceptJoin = %v, %v", br, err)
	}
	if isVoter(leader, "n2") {
		t.Fatal("joiner must start as a non-voter")
	}
	// The token is burned.
	if _, err := leader.AcceptJoin(ctx, fakeIssuer{}, tok, "n3", "x"); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("reuse = %v, want ErrTokenUsed", err)
	}

	p := Promotion{Threshold: 4, Stabilization: 100 * time.Millisecond, Interval: 20 * time.Millisecond}
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	promoted := make(chan string, 1)
	go leader.RunPromotion(pctx, p, func(id string) { promoted <- id })

	// No report: never promoted.
	time.Sleep(300 * time.Millisecond)
	if isVoter(leader, "n2") {
		t.Fatal("promoted without a report")
	}
	// Reports must keep arriving and stay within the threshold.
	go func() {
		for pctx.Err() == nil {
			leader.ReportApplied("n2", joiner.b.AppliedIndex())
			time.Sleep(20 * time.Millisecond)
		}
	}()
	select {
	case id := <-promoted:
		if id != "n2" {
			t.Fatalf("promoted %q", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not promoted")
	}
	if !isVoter(leader, "n2") {
		t.Fatal("n2 not a voter after promotion")
	}
}

func TestAcceptJoinIssuerFailureKeepsToken(t *testing.T) {
	c := newCluster(t, 1, nil)
	leader := c.waitLeader()
	ctx := ctxT(t)
	tok, _, _ := leader.MintJoinToken(ctx, 0)
	if _, err := leader.AcceptJoin(ctx, fakeIssuer{err: errors.New("no CA")}, tok, "n2", "x"); err == nil {
		t.Fatal("want error")
	}
	if err := leader.RedeemJoinToken(ctx, tok); err != nil {
		t.Fatalf("token was spent by a failed issue: %v", err)
	}
}

func TestStaleReportIsNotCaughtUp(t *testing.T) {
	c := newCluster(t, 1, nil)
	leader := c.waitLeader()
	joiner := c.start("n2", false, nil)
	if err := leader.AddNonvoter("n2", joiner.cfg.Transport.Addr()); err != nil {
		t.Fatal(err)
	}
	p := Promotion{Threshold: 4, Stabilization: time.Millisecond, MaxReportAge: time.Second}
	now := time.Now()
	leader.ReportApplied("n2", joiner.b.AppliedIndex())
	leader.promoteOnce(p, now, nil)                     // starts the window
	leader.promoteOnce(p, now.Add(10*time.Second), nil) // report is now stale
	if isVoter(leader, "n2") {
		t.Fatal("promoted on a stale report")
	}
}

// A replica's report is up to a second old when the leader looks at it. On a busy
// cluster more than Threshold entries are written in that time, and that must not
// make a replica that keeps up look as if it is behind.
func TestPromotionWhileWritesContinue(t *testing.T) {
	c := newCluster(t, 1, nil)
	leader := c.waitLeader()
	ctx := ctxT(t)
	tok, _, err := leader.MintJoinToken(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	joiner := c.start("n2", false, nil)
	if err := leader.JoinNode(ctx, tok, "n2", joiner.cfg.Transport.Addr()); err != nil {
		t.Fatal(err)
	}
	write := func(n int) {
		t.Helper()
		for i := range n {
			if err := leader.Put(ctx, &storage.Entry{Key: fmt.Sprintf("k/%d", i), Value: []byte("v")}); err != nil {
				t.Fatal(err)
			}
		}
	}
	p := Promotion{Threshold: 4, Stabilization: time.Millisecond, MaxReportAge: time.Minute}
	const perRound = 8 // over the threshold

	// A replica that stands still while the leader writes stays a non-voter.
	eventually(t, "the replica catches up", func() bool { return joiner.b.AppliedIndex() >= leader.r.LastIndex() })
	stuck := joiner.b.AppliedIndex()
	write(perRound)
	for range 3 {
		leader.ReportApplied("n2", stuck)
		write(perRound)
		leader.promoteOnce(p, time.Now(), nil)
	}
	if isVoter(leader, "n2") {
		t.Fatal("promoted a replica that is not keeping up")
	}

	// After a silence the next report is measured against the leader as it is now, not
	// as it was before.
	leader.ReportApplied("n2", leader.r.LastIndex())
	leader.promoteOnce(p, time.Now().Add(2*p.MaxReportAge), nil)
	if _, ok := leader.promo.reports["n2"]; ok {
		t.Fatal("a stale report was kept")
	}

	// One that has everything the leader had at each report is promoted.
	for i := 0; i < 5 && !isVoter(leader, "n2"); i++ {
		eventually(t, "the replica catches up", func() bool { return joiner.b.AppliedIndex() >= leader.r.LastIndex() })
		leader.ReportApplied("n2", joiner.b.AppliedIndex())
		write(perRound)
		time.Sleep(2 * time.Millisecond)
		leader.promoteOnce(p, time.Now(), nil)
	}
	if !isVoter(leader, "n2") {
		t.Fatal("a replica that keeps up was not promoted while writes continued")
	}
}
