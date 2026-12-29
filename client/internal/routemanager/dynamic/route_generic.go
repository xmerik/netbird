//go:build !ios

package dynamic

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	mdns "github.com/miekg/dns"

	nbdns "github.com/netbirdio/netbird/client/internal/dns"
	nbnet "github.com/netbirdio/netbird/client/net"
	"github.com/netbirdio/netbird/shared/management/domain"
)

// preVPNQueryTimeout bounds one pre-VPN lookup. It stays well under the
// tunnel DNS UpstreamTimeout so a public name does not sit for 4s.
const preVPNQueryTimeout = time.Second

// queryPreVPN resolves host through the recorded pre-VPN resolvers. Tests
// replace it. A positive answer is the public address. An empty slice with a
// nil error is a definitive miss. A non-nil error is a transport failure.
var queryPreVPN = queryPreVPNDefault

func (r *Route) getIPsFromResolver(ctx context.Context, d domain.Domain) ([]net.IP, error) {
	if !usePreVPNResolver(d) {
		return lookupHostIPs(ctx, d)
	}
	ips, err := queryPreVPN(ctx, d.PunycodeString())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errSkipTunnelFallback, err)
	}
	return ips, nil
}

// usePreVPNResolver reports whether d is a public name that should skip the
// tunnel DNS. No recorded resolvers (desktop, or before OnUpdatedHostDNS)
// keeps the system resolver. Names the tunnel DNS owns stay on that resolver.
func usePreVPNResolver(d domain.Domain) bool {
	if len(nbdns.ProcessHostResolvers()) == 0 {
		return false
	}
	return !nbdns.TunnelOwnsName(d.PunycodeString())
}

func queryPreVPNDefault(ctx context.Context, host string) ([]net.IP, error) {
	resolvers := nbdns.ProcessHostResolvers()
	var queryErr error
	miss := false
	for _, ap := range resolvers {
		ips, err := queryOneResolver(ctx, host, ap)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err == nil {
			miss = true
			continue
		}
		queryErr = err
	}
	if miss && queryErr == nil {
		return nil, nil
	}
	if queryErr != nil {
		return nil, queryErr
	}
	return nil, nil
}

func queryOneResolver(ctx context.Context, host string, ap netip.AddrPort) ([]net.IP, error) {
	timeout := preVPNQueryTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if until := time.Until(deadline); until < timeout {
			timeout = until
		}
	}
	if timeout <= 0 {
		return nil, ctx.Err()
	}

	dialer := nbnet.NewDialer()
	dialer.Timeout = timeout
	client := &mdns.Client{
		Dialer:  dialer.Dialer,
		Timeout: timeout,
		Net:     "udp",
	}

	var ips []net.IP
	var queryErr error
	nameError := false
	for _, qtype := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
		msg := new(mdns.Msg)
		msg.SetQuestion(mdns.Fqdn(host), qtype)
		qctx, cancel := context.WithTimeout(ctx, timeout)
		resp, _, err := nbdns.ExchangeWithFallback(qctx, client, msg, ap.String())
		cancel()
		if err != nil {
			queryErr = err
			continue
		}
		if resp == nil {
			continue
		}
		if resp.Rcode == mdns.RcodeNameError {
			nameError = true
			continue
		}
		if resp.Rcode != mdns.RcodeSuccess {
			continue
		}
		for _, answ := range resp.Answer {
			switch rec := answ.(type) {
			case *mdns.A:
				ips = append(ips, rec.A)
			case *mdns.AAAA:
				ips = append(ips, rec.AAAA)
			}
		}
	}
	if len(ips) > 0 {
		return ips, nil
	}
	if nameError && queryErr == nil {
		return nil, nil
	}
	return nil, queryErr
}
