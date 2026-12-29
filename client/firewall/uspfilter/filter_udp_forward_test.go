package uspfilter

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	fw "github.com/netbirdio/netbird/client/firewall/manager"
	"github.com/netbirdio/netbird/client/firewall/uspfilter/forwarder"
)

// TestRoutedUDPForwardAppliesACL sends routed UDP through FilterInbound.
// A denied flow must not dial. An accepted flow dials once, and a different
// destination port still does not.
func TestRoutedUDPForwardAppliesACL(t *testing.T) {
	manager := setupRoutedManager(t, "10.10.0.100/16")

	var dials atomic.Int32
	forwarder.SetUDPDialForTest(func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dial blocked in test")
	})
	t.Cleanup(func() { forwarder.SetUDPDialForTest(nil) })

	allowed := createTestPacket(t, "100.64.0.8", "203.0.113.10", fw.ProtocolUDP, 12345, 53)
	require.True(t, manager.FilterInbound(allowed, len(allowed)))
	require.Equal(t, int32(0), dials.Load(), "implicit deny must not dial")

	rule, err := manager.AddFilterRule(
		nil,
		[]netip.Prefix{netip.MustParsePrefix("100.64.0.8/32")},
		fw.Network{Prefix: netip.MustParsePrefix("203.0.113.10/32")},
		fw.ProtocolUDP,
		&fw.Port{Values: []uint16{12345}},
		&fw.Port{Values: []uint16{53}},
		fw.ActionAccept,
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, manager.DeleteFilterRule(rule))
	})

	require.True(t, manager.FilterInbound(allowed, len(allowed)))
	require.Equal(t, int32(1), dials.Load())

	otherPort := createTestPacket(t, "100.64.0.8", "203.0.113.10", fw.ProtocolUDP, 12345, 54)
	require.True(t, manager.FilterInbound(otherPort, len(otherPort)))
	require.Equal(t, int32(1), dials.Load(), "a different destination port must not dial")
}
