package dns

import (
	"net/netip"
	"testing"
)

func TestTunnelOwnsNameSplit(t *testing.T) {
	SetProcessHostResolvers([]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:53")})
	SetProcessTunnelZones([]string{"corp.internal."}, false)
	t.Cleanup(func() {
		SetProcessHostResolvers(nil)
		SetProcessTunnelZones(nil, false)
	})

	if TunnelOwnsName("example.com") {
		t.Fatal("a public name is not owned by the tunnel DNS")
	}
	if !TunnelOwnsName("db.corp.internal") {
		t.Fatal("a name under a tunnel zone stays on the tunnel resolver")
	}
	if got := ProcessHostResolvers(); len(got) != 1 || got[0].String() != "192.0.2.1:53" {
		t.Fatalf("host resolvers = %v", got)
	}

	SetProcessTunnelZones(nil, true)
	if !TunnelOwnsName("example.com") {
		t.Fatal("a primary nameserver group owns every name")
	}
}
