package guard

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/client/internal/peer/ice"
)

type stubSignal struct {
	ready bool
}

func (s stubSignal) SetOnReconnectedListener(func()) {}

func (s stubSignal) Ready() bool { return s.ready }

func TestNewReconnectTickerKeepsImmediateTickWhenReady(t *testing.T) {
	ready := stubSignal{ready: true}
	g := NewGuard(log.WithField("test", "ready"), func() ConnStatus { return ConnStatusDisconnected }, time.Second, NewSRWatcher(ready, ready, nil, ice.Config{}), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ticker := g.newReconnectTicker(ctx)
	defer ticker.Stop()

	select {
	case <-ticker.C:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("signal is ready, so the immediate reconnect tick must stay")
	}
}

func TestNewReconnectTickerDropsImmediateTickWhenSignalDown(t *testing.T) {
	down := stubSignal{ready: false}
	g := NewGuard(log.WithField("test", "down"), func() ConnStatus { return ConnStatusDisconnected }, time.Second, NewSRWatcher(down, down, nil, ice.Config{}), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ticker := g.newReconnectTicker(ctx)
	defer ticker.Stop()

	select {
	case <-ticker.C:
		t.Fatal("signal socket is down, so the immediate tick must not send")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestReconnectLoopImmediateFailureFallsThrough(t *testing.T) {
	ready := stubSignal{ready: true}
	var calls atomic.Int32
	status := ConnStatusConnected
	g := NewGuard(log.WithField("test", "fallthrough"), func() ConnStatus { return status }, time.Second, NewSRWatcher(ready, ready, nil, ice.Config{}), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		g.Start(ctx, func() { calls.Add(1) })
		close(done)
	}()

	// Let the initial 3s ticker consume its immediate tick while the peer is
	// still up. The callback is a no-op in that state.
	time.Sleep(50 * time.Millisecond)
	status = ConnStatusDisconnected
	g.SetRelayedConnDisconnected()

	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) && calls.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("a ready signal must offer without waiting out the 800ms backoff")
	}

	// The callback returns, the way a failed SendOffer does. The ticker keeps
	// running, so another attempt arrives on the next interval.
	deadline = time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) && calls.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatal("a failed immediate send must fall through to the next tick")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("reconnect loop did not stop")
	}
}
