package internal

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/internal/pqkem"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	sProto "github.com/netbirdio/netbird/shared/signal/proto"
)

func TestEarlySignalKeepsLatestAndDropsRemovedPeers(t *testing.T) {
	e := &Engine{}
	first := &sProto.Message{Key: "peer", Body: &sProto.Body{Type: sProto.Body_OFFER, Payload: "old"}}
	e.holdEarlySignal(first)
	first.Body.Payload = "mutated"

	got := e.earlySignals["peer"]
	require.Equal(t, "old", got.GetBody().GetPayload(), "the held message is a clone of the gRPC buffer")

	e.holdEarlySignal(&sProto.Message{Key: "peer", Body: &sProto.Body{Type: sProto.Body_ANSWER, Payload: "new"}})
	require.Equal(t, sProto.Body_ANSWER, e.earlySignals["peer"].GetBody().GetType())
	require.Len(t, e.earlySignals, 1, "one slot per key")

	e.holdEarlySignal(&sProto.Message{Key: "other", Body: &sProto.Body{Type: sProto.Body_CANDIDATE, Payload: "cand"}})
	e.dropStaleEarlySignals([]*mgmProto.RemotePeerConfig{{WgPubKey: "peer"}})
	_, ok := e.earlySignals["other"]
	require.False(t, ok, "a sync that does not contain the peer drops its offer")
	require.Contains(t, e.earlySignals, "peer")

	e.dropEarlySignal("peer")
	require.Empty(t, e.earlySignals)
}

func TestRosenpassFlagSelectsMLKEMWithoutEnablingByDefault(t *testing.T) {
	e := &Engine{config: &EngineConfig{}}
	require.Equal(t, pqkem.ModeOff, e.effectivePQMode(pqkem.ModeOff))
	require.False(t, e.effectivePQMode(pqkem.ModeOff).Enabled())

	e.config.RosenpassEnabled = true
	e.config.RosenpassPermissive = true
	require.Equal(t, pqkem.ModePermissive, e.effectivePQMode(pqkem.ModeOff))

	e.config.RosenpassPermissive = false
	require.Equal(t, pqkem.ModeStrict, e.effectivePQMode(pqkem.ModeOff))

	// An explicit ML-KEM mode wins. Rosenpass does not raise it or replace it.
	e.config.MLKEMEnabled = true
	e.config.MLKEMStrict = false
	e.config.RosenpassPermissive = false
	require.Equal(t, pqkem.ModePermissive, e.effectivePQMode(pqkem.ModeOff))

	e.pqMode = e.effectivePQMode(pqkem.ModeOff)
	require.False(t, e.pqModeChanged(&mgmProto.PeerConfig{}), "a Rosenpass-derived mode must stay stable across an empty PeerConfig")

	e.config = &EngineConfig{}
	e.pqMode = e.effectivePQMode(pqkem.ModeOff)
	require.False(t, e.pqMode.Enabled())
	require.Nil(t, e.rpManager)
}
