package internal

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/peer"
	mgmt "github.com/netbirdio/netbird/shared/management/client"
	signal "github.com/netbirdio/netbird/shared/signal/client"
)

func TestEngine_RenewNetworkTrailingCoalesce(t *testing.T) {
	old := renewNetworkMinInterval
	renewNetworkMinInterval = 40 * time.Millisecond
	t.Cleanup(func() { renewNetworkMinInterval = old })

	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	engine := NewEngine(ctx, cancel, &EngineConfig{
		WgIfaceName:  "utun-test-renew",
		WgAddr:       wgaddr.MustParseWGAddress("100.64.0.1/24"),
		WgPrivateKey: key,
		WgPort:       33100,
		MTU:          iface.DefaultMTU,
	}, EngineServices{
		SignalClient:   &signal.MockClient{},
		MgmClient:      &mgmt.MockClient{},
		StatusRecorder: peer.NewRecorder("https://mgm"),
	}, MobileDependency{})
	t.Cleanup(func() { engine.cancel() })

	require.NoError(t, engine.RenewNetwork())

	engine.syncMsgMux.Lock()
	afterFirst := engine.lastRenewNetwork
	engine.syncMsgMux.Unlock()
	require.False(t, afterFirst.IsZero())

	require.NoError(t, engine.RenewNetwork())

	engine.syncMsgMux.Lock()
	stillFirst := engine.lastRenewNetwork.Equal(afterFirst)
	pendingOrScheduled := engine.renewPending || engine.renewScheduled
	engine.syncMsgMux.Unlock()
	require.True(t, stillFirst, "coalesced call must not run immediately")
	require.True(t, pendingOrScheduled, "coalesced call must be deferred")

	require.Eventually(t, func() bool {
		engine.syncMsgMux.Lock()
		defer engine.syncMsgMux.Unlock()
		return engine.lastRenewNetwork.After(afterFirst)
	}, 300*time.Millisecond, 10*time.Millisecond)
}
