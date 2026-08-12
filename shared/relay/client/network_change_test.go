package client

import (
	"net"
	"net/netip"
	"testing"
)

func mustParseCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("parse %q: %s", s, err)
	}
	// net.InterfaceAddrs reports the interface's own address with the network
	// mask, not the masked network address, so mirror that here.
	ipnet.IP = ip
	return ipnet
}

type stubAddr string

func (s stubAddr) Network() string { return "stub" }
func (s stubAddr) String() string  { return string(s) }

func TestAddrIP(t *testing.T) {
	tests := []struct {
		name string
		addr net.Addr
		want string
		ok   bool
	}{
		{
			name: "tcp addr",
			addr: &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 4433},
			want: "192.168.1.10",
			ok:   true,
		},
		{
			name: "udp addr",
			addr: &net.UDPAddr{IP: net.ParseIP("10.0.0.5"), Port: 51820},
			want: "10.0.0.5",
			ok:   true,
		},
		{
			name: "interface ipnet",
			addr: mustParseCIDR(t, "192.168.1.10/24"),
			want: "192.168.1.10",
			ok:   true,
		},
		{
			name: "ipv6 with zone is normalized",
			addr: &net.TCPAddr{IP: net.ParseIP("fe80::1"), Zone: "wlan0", Port: 443},
			want: "fe80::1",
			ok:   true,
		},
		{
			name: "4in6 is unmapped",
			addr: &net.TCPAddr{IP: net.ParseIP("::ffff:192.168.1.10"), Port: 443},
			want: "192.168.1.10",
			ok:   true,
		},
		{
			name: "unknown type parsed from string",
			addr: stubAddr("192.168.1.10:443"),
			want: "192.168.1.10",
			ok:   true,
		},
		{
			name: "unknown type without port",
			addr: stubAddr("192.168.1.10"),
			want: "192.168.1.10",
			ok:   true,
		},
		{
			name: "garbage is rejected",
			addr: stubAddr("not-an-address"),
			ok:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := addrIP(tc.addr)
			if ok != tc.ok {
				t.Fatalf("ok = %v, want %v", ok, tc.ok)
			}
			if !tc.ok {
				return
			}
			if got != netip.MustParseAddr(tc.want) {
				t.Fatalf("addrIP = %s, want %s", got, tc.want)
			}
		})
	}
}

// A socket bound to an address the host still has must not be torn down: after a
// wifi<->cellular switch the previous interface often lingers and those
// connections keep working.
func TestStaleDetection(t *testing.T) {
	hostAddrs := []net.Addr{
		mustParseCIDR(t, "192.168.1.10/24"),
		mustParseCIDR(t, "10.20.30.40/24"),
	}
	local := localAddrSet(hostAddrs)

	tests := []struct {
		name      string
		localAddr net.Addr
		wantStale bool
	}{
		{
			name:      "address still configured is not stale",
			localAddr: &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 4433},
			wantStale: false,
		},
		{
			name:      "address gone from the host is stale",
			localAddr: &net.TCPAddr{IP: net.ParseIP("172.16.9.9"), Port: 4433},
			wantStale: true,
		},
		{
			name:      "4in6 form of a present address is not stale",
			localAddr: &net.TCPAddr{IP: net.ParseIP("::ffff:10.20.30.40"), Port: 4433},
			wantStale: false,
		},
		{
			name:      "unparseable local address is stale",
			localAddr: stubAddr("garbage"),
			wantStale: true,
		},
		{
			name:      "disconnected client is not stale",
			localAddr: nil,
			wantStale: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rc := clientWithLocalAddr(tc.localAddr)
			if got := isStaleAfterNetworkChange(rc, local); got != tc.wantStale {
				t.Fatalf("stale = %v, want %v", got, tc.wantStale)
			}
		})
	}
}

// When the host address list cannot be read there is nothing to match against, so
// every connected client must be treated as stale rather than silently kept.
func TestStaleWhenHostAddrsUnavailable(t *testing.T) {
	empty := localAddrSet(nil)

	rc := clientWithLocalAddr(&net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 4433})
	if !isStaleAfterNetworkChange(rc, empty) {
		t.Fatal("connected client should be stale when no host addresses are known")
	}

	disconnected := clientWithLocalAddr(nil)
	if isStaleAfterNetworkChange(disconnected, empty) {
		t.Fatal("disconnected client should never be reported stale")
	}
}

// clientWithLocalAddr builds a Client whose LocalAddr reports addr, or reports
// nil (not connected) when addr is nil.
func clientWithLocalAddr(addr net.Addr) *Client {
	c := &Client{}
	if addr != nil {
		c.serviceIsRunning = true
		c.relayConn = stubConn{local: addr}
	}
	return c
}
