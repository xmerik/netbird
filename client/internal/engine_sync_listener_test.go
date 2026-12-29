package internal

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface"
	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/client/internal/peer"
	"github.com/netbirdio/netbird/client/internal/routemanager"
	nbdns "github.com/netbirdio/netbird/dns"
	mgmt "github.com/netbirdio/netbird/shared/management/client"
	mgmtProto "github.com/netbirdio/netbird/shared/management/proto"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
	signal "github.com/netbirdio/netbird/shared/signal/client"
)

type syncProbeListener struct {
	syncMu   *sync.Mutex
	calls    int
	unlocked bool
}

func (p *syncProbeListener) OnNetworkChanged(string) {
	p.calls++
	if p.syncMu.TryLock() {
		p.unlocked = true
		p.syncMu.Unlock()
	}
}

func (p *syncProbeListener) SetInterfaceIP(string, string) {}

func TestHandleSyncDoesNotCallTheListenerUnderTheSyncLock(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(CtxInitState(context.Background()))
	defer cancel()

	probe := &syncProbeListener{}
	relayMgr := relayClient.NewManager(ctx, nil, key.PublicKey().String(), iface.DefaultMTU)
	engine := NewEngine(ctx, cancel, &EngineConfig{
		WgIfaceName:  "utun102",
		WgAddr:       wgaddr.MustParseWGAddress("100.64.0.1/24"),
		WgPrivateKey: key,
		WgPort:       33100,
		MTU:          iface.DefaultMTU,
	}, EngineServices{
		SignalClient:   &signal.MockClient{},
		MgmClient:      &mgmt.MockClient{},
		RelayManager:   relayMgr,
		StatusRecorder: peer.NewRecorder("https://mgm"),
	}, MobileDependency{NetworkChangeListener: probe})
	probe.syncMu = engine.syncMsgMux

	engine.wgInterface = &MockWGIface{
		NameFunc:            func() string { return "utun102" },
		IsUserspaceBindFunc: func() bool { return true },
		AddressFunc: func() wgaddr.Address {
			return wgaddr.Address{
				IP:      netip.MustParseAddr("10.20.0.1"),
				Network: netip.MustParsePrefix("10.20.0.0/24"),
			}
		},
	}
	engine.routeManager = routemanager.NewManager(routemanager.ManagerConfig{
		Context:             ctx,
		PublicKey:           key.PublicKey().String(),
		DNSRouteInterval:    time.Minute,
		WGInterface:         engine.wgInterface,
		StatusRecorder:      engine.statusRecorder,
		RelayManager:        relayMgr,
		DisableClientRoutes: true,
	})
	require.NoError(t, engine.routeManager.Init())
	engine.routeManager.SetRouteChangeListener(engine.mobileDep.NetworkChangeListener)

	during := 0
	engine.dnsServer = &dns.MockServer{
		UpdateDNSServerFunc: func(uint64, nbdns.Config) error {
			engine.listenerGate.OnNetworkChanged("during-sync")
			during = probe.calls
			return nil
		},
	}
	engine.connMgr = NewConnMgr(engine.config, engine.statusRecorder, engine.peerStore, engine.wgInterface)
	engine.connMgr.Start(ctx)

	err = engine.handleSync(&mgmtProto.SyncResponse{
		NetworkMap: &mgmtProto.NetworkMap{
			Serial:             1,
			RemotePeersIsEmpty: true,
		},
	})
	require.NoError(t, err)
	require.Zero(t, during, "the listener must stay queued while the sync lock is held")
	require.Equal(t, 1, probe.calls, "the queued callback runs after the sync returns")
	require.True(t, probe.unlocked, "the callback must be able to take syncMsgMux")
}
