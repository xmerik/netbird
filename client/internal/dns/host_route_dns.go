package dns

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// routeDNSSplit is the pre-VPN resolver list and the zones the tunnel DNS
// owns. Domain-route lookups read it so a public name is not sent through the
// VPN DNS. Desktop leaves both empty and keeps the system resolver.
type routeDNSSplit struct {
	mu        sync.RWMutex
	resolvers []netip.AddrPort
	zones     []string
	routeAll  bool
}

var routeDNS routeDNSSplit

// SetProcessHostResolvers records the pre-VPN resolvers from OnUpdatedHostDNS.
func SetProcessHostResolvers(list []netip.AddrPort) {
	routeDNS.mu.Lock()
	routeDNS.resolvers = slices.Clone(list)
	routeDNS.mu.Unlock()
}

// SetProcessTunnelZones records match domains the tunnel DNS is responsible
// for. routeAll means a primary nameserver group handles every name.
func SetProcessTunnelZones(zones []string, routeAll bool) {
	routeDNS.mu.Lock()
	routeDNS.zones = slices.Clone(zones)
	routeDNS.routeAll = routeAll
	routeDNS.mu.Unlock()
}

// ProcessHostResolvers returns a copy of the pre-VPN resolvers.
func ProcessHostResolvers() []netip.AddrPort {
	routeDNS.mu.RLock()
	defer routeDNS.mu.RUnlock()
	return slices.Clone(routeDNS.resolvers)
}

// TunnelOwnsName reports whether name must be resolved through the tunnel DNS.
// A primary nameserver group owns every name. Otherwise only the recorded
// match domains do. Public names return false.
func TunnelOwnsName(name string) bool {
	routeDNS.mu.RLock()
	defer routeDNS.mu.RUnlock()
	if routeDNS.routeAll {
		return true
	}
	n := normalizeDNSName(name)
	for _, zone := range routeDNS.zones {
		if dnsNameInZone(n, normalizeDNSName(zone)) {
			return true
		}
	}
	return false
}

func normalizeDNSName(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	name = strings.TrimSuffix(name, ".")
	return name
}

func dnsNameInZone(name, zone string) bool {
	if name == "" || zone == "" {
		return false
	}
	return name == zone || strings.HasSuffix(name, "."+zone)
}
