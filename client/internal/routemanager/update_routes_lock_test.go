package routemanager

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/routemanager/notifier"
	"github.com/netbirdio/netbird/client/internal/routeselector"
	"github.com/netbirdio/netbird/route"
)

type reenteringListener struct {
	current func() []string
	called  chan struct{}
}

func (r *reenteringListener) OnNetworkChanged(string) {
	_ = r.current()
	select {
	case <-r.called:
	default:
		close(r.called)
	}
}

func (r *reenteringListener) SetInterfaceIP(string, string) {}

func TestUpdateRoutesReleasesTheLockBeforeTheListener(t *testing.T) {
	manager := &DefaultManager{
		ctx:            context.Background(),
		notifier:       notifier.NewNotifier(),
		statusRecorder: peer.NewRecorder("https://mgmt.example"),
		routeSelector:  routeselector.NewRouteSelector(),
	}
	called := make(chan struct{})
	manager.SetRouteChangeListener(&reenteringListener{
		current: manager.CurrentRouteRange,
		called:  called,
	})

	done := make(chan error, 1)
	go func() {
		done <- manager.UpdateRoutes(1, nil, route.HAMap{}, false)
	}()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("UpdateRoutes deadlocked: the listener ran while the route lock was held")
	}
	select {
	case <-called:
	default:
		t.Fatal("the route listener was not called")
	}
}
