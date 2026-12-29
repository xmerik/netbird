//go:build !ios

package dynamic

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"

	nbdns "github.com/netbirdio/netbird/client/internal/dns"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/domain"
)

func TestPublicNameUsesPreVPNResolver(t *testing.T) {
	nbdns.SetProcessHostResolvers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
	nbdns.SetProcessTunnelZones(nil, false)
	t.Cleanup(func() {
		nbdns.SetProcessHostResolvers(nil)
		nbdns.SetProcessTunnelZones(nil, false)
	})

	var preVPN, system int
	origPre := queryPreVPN
	origSys := lookupHostIPs
	queryPreVPN = func(context.Context, string) ([]net.IP, error) {
		preVPN++
		return []net.IP{net.ParseIP("203.0.113.5")}, nil
	}
	lookupHostIPs = func(context.Context, domain.Domain) ([]net.IP, error) {
		system++
		return nil, errors.New("tunnel")
	}
	t.Cleanup(func() {
		queryPreVPN = origPre
		lookupHostIPs = origSys
	})

	r := &Route{route: &route.Route{Domains: domain.List{"example.com"}}}
	results := make(chan resolveResult)
	go r.resolve(context.Background(), results)
	var got []resolveResult
	for res := range results {
		got = append(got, res)
	}
	require.Equal(t, 1, preVPN)
	require.Equal(t, 0, system, "a public name must not use the tunnel resolver")
	require.Len(t, got, 1)
	require.NoError(t, got[0].err)
}

func TestTunnelNameKeepsTunnelResolver(t *testing.T) {
	nbdns.SetProcessHostResolvers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
	nbdns.SetProcessTunnelZones([]string{"corp.internal."}, false)
	t.Cleanup(func() {
		nbdns.SetProcessHostResolvers(nil)
		nbdns.SetProcessTunnelZones(nil, false)
	})

	var preVPN, system int
	origPre := queryPreVPN
	origSys := lookupHostIPs
	queryPreVPN = func(context.Context, string) ([]net.IP, error) {
		preVPN++
		return []net.IP{net.ParseIP("203.0.113.9")}, nil
	}
	lookupHostIPs = func(context.Context, domain.Domain) ([]net.IP, error) {
		system++
		return []net.IP{net.ParseIP("10.1.0.5")}, nil
	}
	t.Cleanup(func() {
		queryPreVPN = origPre
		lookupHostIPs = origSys
	})

	r := &Route{route: &route.Route{Domains: domain.List{"db.corp.internal"}}}
	ips, err := r.getIPsFromResolver(context.Background(), "db.corp.internal")
	require.NoError(t, err)
	require.Equal(t, 0, preVPN, "a name the tunnel DNS owns must not use the pre-VPN resolvers")
	require.Equal(t, 1, system)
	require.True(t, ips[0].Equal(net.ParseIP("10.1.0.5")))
}

func TestPreVPNFailureDoesNotFallThroughToTunnel(t *testing.T) {
	nbdns.SetProcessHostResolvers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
	nbdns.SetProcessTunnelZones(nil, false)
	t.Cleanup(func() {
		nbdns.SetProcessHostResolvers(nil)
		nbdns.SetProcessTunnelZones(nil, false)
	})

	var system int
	origPre := queryPreVPN
	origSys := lookupHostIPs
	queryPreVPN = func(context.Context, string) ([]net.IP, error) {
		return nil, errors.New("timeout")
	}
	lookupHostIPs = func(context.Context, domain.Domain) ([]net.IP, error) {
		system++
		return []net.IP{net.ParseIP("10.9.9.9")}, nil
	}
	t.Cleanup(func() {
		queryPreVPN = origPre
		lookupHostIPs = origSys
	})

	r := &Route{route: &route.Route{Domains: domain.List{"example.com"}}}
	results := make(chan resolveResult)
	go r.resolve(context.Background(), results)
	var got []resolveResult
	for res := range results {
		got = append(got, res)
	}
	require.Equal(t, 0, system)
	require.Len(t, got, 1)
	require.ErrorIs(t, got[0].err, errSkipTunnelFallback)
}

func TestEmptyHostResolversKeepSystemResolver(t *testing.T) {
	nbdns.SetProcessHostResolvers(nil)
	nbdns.SetProcessTunnelZones(nil, false)
	t.Cleanup(func() {
		nbdns.SetProcessHostResolvers(nil)
		nbdns.SetProcessTunnelZones(nil, false)
	})

	var system int
	origSys := lookupHostIPs
	lookupHostIPs = func(context.Context, domain.Domain) ([]net.IP, error) {
		system++
		return []net.IP{net.ParseIP("203.0.113.7")}, nil
	}
	t.Cleanup(func() { lookupHostIPs = origSys })

	r := &Route{}
	ips, err := r.getIPsFromResolver(context.Background(), "example.com")
	require.NoError(t, err)
	require.Equal(t, 1, system)
	require.NotEmpty(t, ips)
}
