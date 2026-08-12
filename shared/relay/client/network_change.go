package client

import (
	"net"
	"net/netip"

	log "github.com/sirupsen/logrus"
)

// hostInterfaceAddrs is swappable in tests.
var hostInterfaceAddrs = net.InterfaceAddrs

// NotifyNetworkChanged tells the manager that the platform reported a default
// network change (e.g. an Android wifi<->cellular switch). Relay connections whose
// local endpoint is gone are closed so the reconnect guard redials over the new
// network immediately, instead of blackholing traffic until the healthcheck
// receiver times out — which takes one to two heartbeat windows (35-70s by
// default) because the server-driven heartbeat is the only liveness signal the
// client has.
//
// Connections whose local address is still configured on the host are left alone:
// after a switch the previous network often lingers (Android keeps the cellular
// interface up for a while after associating with wifi), and those sockets keep
// working until their own interface goes away, at which point the regular
// disconnect path handles them. Churning them would cost a reconnect for nothing.
//
// A client that is not currently connected is skipped — its guard is already
// retrying.
func (m *Manager) NotifyNetworkChanged() {
	addrs, err := hostInterfaceAddrs()
	if err != nil {
		// Without the host's address list a stale socket cannot be told apart from
		// a live one. The network did change, so assume the worst and reconnect:
		// a spurious reconnect costs ~2s, a missed one costs a heartbeat window.
		log.Warnf("failed to list local addresses on network change, reconnecting all relays: %s", err)
		addrs = nil
	}
	local := localAddrSet(addrs)

	for _, rc := range m.allRelayClients() {
		if !isStaleAfterNetworkChange(rc, local) {
			continue
		}
		rc.CloseForNetworkChange()
	}
}

// allRelayClients returns the home relay client plus every connected foreign relay
// client, snapshotted so the close calls do not run under the manager locks.
func (m *Manager) allRelayClients() []*Client {
	var clients []*Client

	m.relayClientMu.RLock()
	if m.relayClient != nil {
		clients = append(clients, m.relayClient)
	}
	m.relayClientMu.RUnlock()

	m.relayClientsMutex.RLock()
	tracks := make([]*RelayTrack, 0, len(m.relayClients))
	for _, rt := range m.relayClients {
		tracks = append(tracks, rt)
	}
	m.relayClientsMutex.RUnlock()

	for _, rt := range tracks {
		rt.RLock()
		rc := rt.relayClient
		rt.RUnlock()
		if rc != nil {
			clients = append(clients, rc)
		}
	}

	return clients
}

// isStaleAfterNetworkChange reports whether a relay client's socket is bound to a
// local address that is no longer configured on this host. A client that is not
// connected is not stale — there is no socket to drop and its guard is already
// reconnecting.
func isStaleAfterNetworkChange(rc *Client, localAddrs map[netip.Addr]struct{}) bool {
	addr := rc.LocalAddr()
	if addr == nil {
		return false
	}

	ip, ok := addrIP(addr)
	if !ok {
		// Unparseable local address: cannot prove it is still valid, and the
		// network is known to have changed, so treat it as stale.
		return true
	}

	_, stillPresent := localAddrs[ip]
	return !stillPresent
}

// localAddrSet normalizes the host's interface addresses into a comparison set.
// Zones are dropped and 4-in-6 addresses unmapped so the lookup matches whatever
// form the socket reports.
func localAddrSet(addrs []net.Addr) map[netip.Addr]struct{} {
	set := make(map[netip.Addr]struct{}, len(addrs))
	for _, a := range addrs {
		if ip, ok := addrIP(a); ok {
			set[ip] = struct{}{}
		}
	}
	return set
}

// addrIP extracts the IP from the address forms relay sockets and interface
// listings produce, normalized for comparison.
func addrIP(a net.Addr) (netip.Addr, bool) {
	var ip net.IP

	switch v := a.(type) {
	case *net.TCPAddr:
		ip = v.IP
	case *net.UDPAddr:
		ip = v.IP
	case *net.IPNet:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	default:
		// Transports that wrap the socket (websocket, quic) may report an address
		// type we do not know; fall back to parsing the textual form.
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return normalizeAddr(ap.Addr()), true
		}
		if parsed, err := netip.ParseAddr(a.String()); err == nil {
			return normalizeAddr(parsed), true
		}
		return netip.Addr{}, false
	}

	parsed, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return normalizeAddr(parsed), true
}

func normalizeAddr(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}
