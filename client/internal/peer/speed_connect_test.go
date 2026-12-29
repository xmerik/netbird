package peer

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/netbirdio/netbird/client/iface/configurer"
	"github.com/netbirdio/netbird/route"
	relayClient "github.com/netbirdio/netbird/shared/relay/client"
	signal "github.com/netbirdio/netbird/shared/signal/client"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

func TestRefreshWireGuardStatsDoesNotHoldTheWriteLock(t *testing.T) {
	status := NewRecorder("https://mgm")
	require.NoError(t, status.AddPeer("abc", "abc.netbird", "100.64.0.1", "fc00::1"))

	lockedDuringWalk := false
	fake := &lockProbeIface{status: status, locked: &lockedDuringWalk}
	status.SetWgIface(fake)

	require.NoError(t, status.RefreshWireGuardStats())
	require.False(t, lockedDuringWalk, "FullStats must run without the status write lock")

	peerState, err := status.GetPeer("abc")
	require.NoError(t, err)
	assert.Equal(t, int64(9), peerState.BytesRx)
	assert.Equal(t, int64(8), peerState.BytesTx)
}

type lockProbeIface struct {
	status *Status
	locked *bool
}

func (l *lockProbeIface) FullStats() (*configurer.Stats, error) {
	if l.status.mux.TryLock() {
		l.status.mux.Unlock()
		*l.locked = false
	} else {
		*l.locked = true
	}
	return &configurer.Stats{Peers: []configurer.Peer{{
		PublicKey: "abc",
		RxBytes:   9,
		TxBytes:   8,
	}}}, nil
}

func TestPeerListSnapshotSkipsTheDevice(t *testing.T) {
	status := NewRecorder("https://mgm")
	require.NoError(t, status.AddPeer("abc", "abc.netbird", "100.64.0.1", "fc00::1"))
	status.ReplaceOfflinePeers([]State{{
		IP:         "100.64.0.2",
		FQDN:       "off.netbird",
		ConnStatus: StatusIdle,
	}})
	fake := &countingWGIface{}
	status.SetWgIface(fake)

	list := status.PeerListSnapshot()
	require.Equal(t, int32(0), fake.calls.Load(), "the list must not walk the device")
	require.Len(t, list, 2)

	got := map[string]PeerListEntry{}
	for _, entry := range list {
		got[entry.FQDN] = entry
	}
	assert.Equal(t, "100.64.0.1", got["abc.netbird"].IP)
	assert.Equal(t, "fc00::1", got["abc.netbird"].IPv6)
	assert.Equal(t, "100.64.0.2", got["off.netbird"].IP)
}

func TestLatencyHubUsesOneTickerAndSkipsIdlePeers(t *testing.T) {
	hub := latencyHubInstance()
	hub.ensure()
	hub.ensure()
	assert.Equal(t, int32(1), latencyTickerCount.Load(), "a second ensure must not start another ticker")

	var owner, idle atomic.Int32
	local := &latencyHub{jobs: map[*latencyJob]struct{}{}}
	ownerJob := &latencyJob{
		ctx:    context.Background(),
		active: func() bool { return true },
		sample: func() { owner.Add(1) },
	}
	idleJob := &latencyJob{
		ctx:    context.Background(),
		active: func() bool { return false },
		sample: func() { idle.Add(1) },
	}
	local.jobs[ownerJob] = struct{}{}
	local.jobs[idleJob] = struct{}{}
	local.sampleAll()

	assert.Equal(t, int32(1), owner.Load(), "a peer that owns a selected route is sampled")
	assert.Equal(t, int32(0), idle.Load(), "a peer with no selected route is not sampled")
}

func TestFirstOfferWaitsForRelayThenSends(t *testing.T) {
	previous := firstOfferRelayWait
	firstOfferRelayWait = 2 * time.Second
	t.Cleanup(func() { firstOfferRelayWait = previous })

	var ready atomic.Bool
	h := newOfferHandshaker(t, func(*sProto.Message) error { return nil })
	h.relayReady = ready.Load

	done := make(chan error, 1)
	go func() { done <- h.SendOffer() }()

	select {
	case err := <-done:
		t.Fatalf("the first offer returned before the relay was ready: %v", err)
	case <-time.After(40 * time.Millisecond):
	}

	ready.Store(true)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("the offer should send once the relay is ready")
	}

	ready.Store(false)
	start := time.Now()
	require.NoError(t, h.SendOffer())
	assert.Less(t, time.Since(start), 150*time.Millisecond, "a later offer must not wait for the relay")
}

func TestFirstOfferDoesNotWaitWhenRelayIsUnconfigured(t *testing.T) {
	previous := firstOfferRelayWait
	firstOfferRelayWait = 2 * time.Second
	t.Cleanup(func() { firstOfferRelayWait = previous })

	h := newOfferHandshaker(t, func(*sProto.Message) error { return nil })
	start := time.Now()
	require.NoError(t, h.SendOffer())
	assert.Less(t, time.Since(start), 150*time.Millisecond, "an unconfigured relay must not delay the offer")
}

func TestHandleRemoteOfferStartsRelayAndICEBeforeTheAnswerReturns(t *testing.T) {
	var orderMu sync.Mutex
	var order []string
	record := func(step string) {
		orderMu.Lock()
		order = append(order, step)
		orderMu.Unlock()
	}

	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	h := newOfferHandshaker(t, func(msg *sProto.Message) error {
		if msg.GetBody().GetType() != sProto.Body_ANSWER {
			return nil
		}
		once.Do(func() { close(started) })
		<-release
		return nil
	})
	h.config.PQ = &orderPQ{order: record}
	h.remoteICESupported.Store(true)
	h.AddRelayListener(func(*OfferAnswer) { record("relay") })
	h.AddICEListener(func(*OfferAnswer) { record("ice") })

	done := make(chan error, 1)
	// Credentials keep RemoteICESupported set. An empty offer clears it in
	// updateRemoteICEState before the listeners run, which would skip ICE.
	go func() {
		done <- h.handleRemoteOffer(OfferAnswer{
			IceCredentials: IceCredentials{UFrag: "ufrag", Pwd: "pwd"},
		})
	}()

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("the answer send did not start")
	}

	require.Eventually(t, func() bool {
		orderMu.Lock()
		defer orderMu.Unlock()
		seen := map[string]bool{}
		for _, step := range order {
			seen[step] = true
		}
		return seen["answer"] && seen["relay"] && seen["ice"]
	}, time.Second, 5*time.Millisecond, "relay and ICE must start while the answer write is still blocked")

	orderMu.Lock()
	require.NotEmpty(t, order)
	assert.Equal(t, "answer", order[0], "AnswerPayload must finish before the workers are notified")
	orderMu.Unlock()

	close(release)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("handleRemoteOffer did not return after the answer write")
	}
}

type orderPQ struct {
	fakePQ
	order func(string)
}

func (o *orderPQ) AnswerPayload(string, []byte, uint16) ([]byte, uint16) {
	o.order("answer")
	return []byte("answer"), 1
}

func newOfferHandshaker(t *testing.T, send func(*sProto.Message) error) *Handshaker {
	t.Helper()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	client := &signal.MockClient{
		ReadyFunc: func() bool { return true },
		SendFunc:  send,
	}
	relay := &WorkerRelay{relayManager: &relayClient.Manager{}}
	return NewHandshaker(log.WithField("test", t.Name()), ConnConfig{Key: "peer"}, NewSignaler(client, key), nil, relay, nil)
}

func TestOwnsSelectedRoute(t *testing.T) {
	status := NewRecorder("https://mgm")
	require.NoError(t, status.AddPeer("peer", "peer.netbird", "100.64.0.1", ""))
	worker := &WorkerICE{
		config:         ConnConfig{Key: "peer"},
		statusRecorder: status,
	}
	assert.False(t, worker.ownsSelectedRoute())

	require.NoError(t, status.AddPeerStateRoute("peer", "10.0.0.0/8", route.ResID("r")))
	assert.True(t, worker.ownsSelectedRoute())
}
