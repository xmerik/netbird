package routemanager

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/statemanager"
)

func TestInitSkipsLookupsWhenRoutingIsANoop(t *testing.T) {
	t.Setenv("NB_DISABLE_CUSTOM_ROUTING", "false")

	previous := resolveHostIPs
	t.Cleanup(func() { resolveHostIPs = previous })
	lookedUp := false
	resolveHostIPs = func(string) ([]net.IP, error) {
		lookedUp = true
		return nil, nil
	}

	var got []net.IP
	manager := testRouteManager()
	manager.installsUnderlayRoutesFn = func() bool { return false }
	manager.setupRoutingFn = func(ips []net.IP) error {
		got = ips
		return nil
	}

	require.NoError(t, manager.Init())
	assert.False(t, lookedUp, "a no-op SetupRouting must not resolve management, signal or relay names")
	assert.Nil(t, got, "SetupRouting is still called, with no addresses")
}

func TestInitResolvesUnderlayNamesInParallelWithoutBlocking(t *testing.T) {
	t.Setenv("NB_DISABLE_CUSTOM_ROUTING", "false")

	previous := resolveHostIPs
	t.Cleanup(func() { resolveHostIPs = previous })

	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	var lookups atomic.Int32
	resolveHostIPs = func(string) ([]net.IP, error) {
		lookups.Add(1)
		entered <- struct{}{}
		<-release
		return []net.IP{net.IPv4(1, 1, 1, 1)}, nil
	}

	var setupOnce sync.Once
	setupDone := make(chan []net.IP, 1)
	manager := testRouteManager()
	manager.installsUnderlayRoutesFn = func() bool { return true }
	manager.setupRoutingFn = func(ips []net.IP) error {
		setupOnce.Do(func() { setupDone <- ips })
		return nil
	}

	start := time.Now()
	require.NoError(t, manager.Init())
	assert.Less(t, time.Since(start), 200*time.Millisecond, "Init must return before host DNS finishes")

	got := 0
	deadline := time.After(time.Second)
	for got < 2 {
		select {
		case <-entered:
			got++
		case <-deadline:
			t.Fatalf("lookups did not run together: saw %d", got)
		}
	}
	close(release)

	select {
	case ips := <-setupDone:
		assert.NotEmpty(t, ips)
	case <-time.After(time.Second):
		t.Fatal("SetupRouting was not called after the lookups")
	}
	manager.stop()
	manager.shutdownWg.Wait()
}

func testRouteManager() *DefaultManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &DefaultManager{
		ctx:            ctx,
		stop:           cancel,
		statusRecorder: peer.NewRecorder("https://mgmt.example"),
		stateManager:   statemanager.NewInMemory(),
	}
}
