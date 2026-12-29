package forwarder

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"

	nblog "github.com/netbirdio/netbird/client/firewall/uspfilter/log"
	nftypes "github.com/netbirdio/netbird/client/internal/netflow/types"
)

// dialUDP is the connected-UDP dial used by the splice. Tests replace it.
var dialUDP = defaultDialUDP

func defaultDialUDP(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

// SetUDPDialForTest replaces the UDP dial used by ForwardUDP. Passing nil
// restores the default dialer.
func SetUDPDialForTest(fn func(ctx context.Context, network, address string) (net.Conn, error)) {
	if fn == nil {
		dialUDP = defaultDialUDP
		return
	}
	dialUDP = fn
}

type routeKey struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
}

type udpSession struct {
	conn      net.Conn
	closeOnce sync.Once
	last      atomic.Int64
	flowID    uuid.UUID
	src, dst  netip.Addr
	srcPort   uint16
	dstPort   uint16
}

func (s *udpSession) Close() {
	s.closeOnce.Do(func() {
		_ = s.conn.Close()
	})
}

func (s *udpSession) touch() {
	s.last.Store(time.Now().UnixNano())
}

func (s *udpSession) idle() time.Duration {
	return time.Since(time.Unix(0, s.last.Load()))
}

type udpRoutes struct {
	mu     sync.Mutex
	conns  map[routeKey]*udpSession
	ctx    context.Context
	cancel context.CancelFunc
}

func (r *udpRoutes) stop() {
	r.cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, session := range r.conns {
		session.Close()
		delete(r.conns, key)
	}
}

func (f *Forwarder) ensureRoutes() *udpRoutes {
	f.routesOnce.Do(func() {
		parent := f.ctx
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		f.routes = &udpRoutes{
			conns:  make(map[routeKey]*udpSession),
			ctx:    ctx,
			cancel: cancel,
		}
		go f.routes.cleanup(f)
	})
	return f.routes
}

func (r *udpRoutes) cleanup(f *Forwarder) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
			var idle []routeKey
			r.mu.Lock()
			for key, session := range r.conns {
				if session.idle() > udpTimeout {
					idle = append(idle, key)
				}
			}
			r.mu.Unlock()
			for _, key := range idle {
				f.dropSession(key, nftypes.TypeEnd, 0, 0)
			}
		}
	}
}

// ForwardUDP forwards one routed UDP datagram on a connected host socket.
// TCP and ICMP stay on the gVisor stack. The caller has already applied
// route ACLs. A destination the host would send back into the overlay is
// dropped and no session is kept.
func (f *Forwarder) ForwardUDP(packet []byte) error {
	if f.ctx != nil && f.ctx.Err() != nil {
		return f.ctx.Err()
	}
	if len(packet) == 0 {
		return errors.New("empty packet")
	}
	switch packet[0] >> 4 {
	case 4:
		return f.forwardUDPv4(packet)
	case 6:
		return f.forwardUDPv6(packet)
	default:
		return fmt.Errorf("unknown IP version: %d", packet[0]>>4)
	}
}

func (f *Forwarder) forwardUDPv4(packet []byte) error {
	ip := header.IPv4(packet)
	if len(packet) < header.IPv4MinimumSize || ip.HeaderLength() < header.IPv4MinimumSize {
		return errors.New("ipv4 header too short")
	}
	total := int(ip.TotalLength())
	hdrLen := int(ip.HeaderLength())
	if total < hdrLen || total > len(packet) || ip.Protocol() != uint8(header.UDPProtocolNumber) {
		return errors.New("not a complete ipv4 udp packet")
	}
	if ip.FragmentOffset() != 0 || ip.More() {
		return errors.New("ipv4 udp fragment")
	}
	return f.spliceUDP(ip.SourceAddress(), ip.DestinationAddress(), packet[hdrLen:total])
}

func (f *Forwarder) forwardUDPv6(packet []byte) error {
	ip := header.IPv6(packet)
	if !ip.IsValid(len(packet)) || ip.TransportProtocol() != header.UDPProtocolNumber {
		return errors.New("not a complete ipv6 udp packet")
	}
	return f.spliceUDP(ip.SourceAddress(), ip.DestinationAddress(), ip.Payload())
}

func (f *Forwarder) spliceUDP(srcAddr, dstAddr tcpip.Address, udpBytes []byte) error {
	if len(udpBytes) < header.UDPMinimumSize {
		return errors.New("udp header too short")
	}
	udp := header.UDP(udpBytes)
	payload := udp.Payload()
	if l := int(udp.Length()); l >= header.UDPMinimumSize && l <= len(udpBytes) {
		payload = udpBytes[header.UDPMinimumSize:l]
	}
	src := addrToNetipAddr(srcAddr)
	dst := addrToNetipAddr(dstAddr)
	if !src.IsValid() || !dst.IsValid() {
		return errors.New("udp address missing")
	}
	key := routeKey{src: src, dst: dst, srcPort: udp.SourcePort(), dstPort: udp.DestinationPort()}

	routes := f.ensureRoutes()
	routes.mu.Lock()
	if session, ok := routes.conns[key]; ok {
		session.touch()
		conn := session.conn
		routes.mu.Unlock()
		_, err := conn.Write(payload)
		return err
	}
	routes.mu.Unlock()

	flowID := uuid.New()
	f.noteUDP(nftypes.TypeStart, flowID, src, dst, key.srcPort, key.dstPort, uint64(len(payload)), 0)

	dialAddr := net.JoinHostPort(f.determineDialAddr(dstAddr).String(), strconv.Itoa(int(key.dstPort)))
	ctx := routes.ctx
	out, err := dialUDP(ctx, "udp", dialAddr)
	if err != nil {
		if f.logger != nil {
			f.logger.Debug2("forwarder: UDP dial error for %s: %v", dialAddr, err)
		}
		f.noteUDP(nftypes.TypeDrop, flowID, src, dst, key.srcPort, key.dstPort, uint64(len(payload)), 0)
		return nil
	}

	// The socket is connected but nothing was sent yet. A local address on
	// the overlay would leave with this peer's identity.
	if !f.netstack && f.isOverlayAddr(out.LocalAddr()) {
		if f.logger != nil && f.logger.Enabled(nblog.LevelTrace) {
			f.logger.Trace1("forwarder: dropping UDP packet routed back into the overlay %s", dialAddr)
		}
		_ = out.Close()
		f.noteUDP(nftypes.TypeDrop, flowID, src, dst, key.srcPort, key.dstPort, uint64(len(payload)), 0)
		return nil
	}

	session := &udpSession{
		conn:    out,
		flowID:  flowID,
		src:     src,
		dst:     dst,
		srcPort: key.srcPort,
		dstPort: key.dstPort,
	}
	session.touch()

	routes.mu.Lock()
	if existing, ok := routes.conns[key]; ok {
		routes.mu.Unlock()
		_ = out.Close()
		_, err := existing.conn.Write(payload)
		return err
	}
	if routes.ctx.Err() != nil {
		routes.mu.Unlock()
		_ = out.Close()
		f.noteUDP(nftypes.TypeEnd, flowID, src, dst, key.srcPort, key.dstPort, uint64(len(payload)), 0)
		return routes.ctx.Err()
	}
	routes.conns[key] = session
	routes.mu.Unlock()

	go f.readUDPReplies(key, session)
	_, err = out.Write(payload)
	return err
}

func (f *Forwarder) readUDPReplies(key routeKey, session *udpSession) {
	buf := make([]byte, 65535)
	var rx uint64
	for {
		if err := session.conn.SetReadDeadline(time.Now().Add(udpTimeout)); err != nil {
			break
		}
		n, err := session.conn.Read(buf)
		if err != nil {
			break
		}
		session.touch()
		rx += uint64(n)
		reply := buildUDPReply(key.dst, key.src, key.dstPort, key.srcPort, buf[:n])
		f.writeBack(reply, key.src)
	}
	f.dropSession(key, nftypes.TypeEnd, rx, 0)
}

func (f *Forwarder) dropSession(key routeKey, typ nftypes.Type, rx, tx uint64) {
	routes := f.routes
	if routes == nil {
		return
	}
	routes.mu.Lock()
	session, ok := routes.conns[key]
	if ok {
		delete(routes.conns, key)
	}
	routes.mu.Unlock()
	if !ok {
		return
	}
	session.Close()
	f.noteUDP(typ, session.flowID, session.src, session.dst, session.srcPort, session.dstPort, rx, tx)
}

func (f *Forwarder) writeBack(pkt []byte, dst netip.Addr) {
	if f.endpoint == nil || f.endpoint.device == nil || len(pkt) == 0 {
		return
	}
	if err := f.endpoint.device.CreateOutboundPacket(pkt, dst.AsSlice()); err != nil && f.logger != nil {
		f.logger.Error1("forwarder: UDP reply: %v", err)
	}
}

func (f *Forwarder) noteUDP(typ nftypes.Type, flowID uuid.UUID, src, dst netip.Addr, srcPort, dstPort uint16, rx, tx uint64) {
	if typ != nftypes.TypeStart {
		f.DeleteRuleID(src, dst, srcPort, dstPort)
	}
	if f.flowLogger == nil {
		return
	}
	fields := nftypes.EventFields{
		FlowID:     flowID,
		Type:       typ,
		Direction:  nftypes.Ingress,
		Protocol:   nftypes.UDP,
		SourceIP:   src,
		DestIP:     dst,
		SourcePort: srcPort,
		DestPort:   dstPort,
		RxBytes:    rx,
		TxBytes:    tx,
	}
	if typ == nftypes.TypeStart {
		if ruleID, ok := f.getRuleID(src, dst, srcPort, dstPort); ok {
			fields.RuleID = ruleID
		}
	}
	f.flowLogger.StoreEvent(fields)
}

func buildUDPReply(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	if src.Is4() || src.Is4In6() {
		return buildIPv4UDP(src, dst, srcPort, dstPort, payload)
	}
	return buildIPv6UDP(src, dst, srcPort, dstPort, payload)
}

func buildIPv4UDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	src = src.Unmap()
	dst = dst.Unmap()
	total := header.IPv4MinimumSize + header.UDPMinimumSize + len(payload)
	buf := make([]byte, total)
	ip := header.IPv4(buf)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(total),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4(src.As4()),
		DstAddr:     tcpip.AddrFrom4(dst.As4()),
	})
	ip.SetChecksum(^ip.CalculateChecksum())

	udp := header.UDP(buf[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(header.UDPMinimumSize + len(payload)),
	})
	copy(udp.Payload(), payload)
	udp.SetChecksum(udpChecksum(tcpip.AddrFrom4(src.As4()), tcpip.AddrFrom4(dst.As4()), udp))
	return buf
}

func buildIPv6UDP(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	total := header.UDPMinimumSize + len(payload)
	buf := make([]byte, header.IPv6MinimumSize+total)
	ip := header.IPv6(buf)
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(total),
		TransportProtocol: header.UDPProtocolNumber,
		HopLimit:          64,
		SrcAddr:           tcpip.AddrFrom16(src.As16()),
		DstAddr:           tcpip.AddrFrom16(dst.As16()),
	})
	udp := header.UDP(buf[header.IPv6MinimumSize:])
	udp.Encode(&header.UDPFields{
		SrcPort: srcPort,
		DstPort: dstPort,
		Length:  uint16(total),
	})
	copy(udp.Payload(), payload)
	udp.SetChecksum(udpChecksum(tcpip.AddrFrom16(src.As16()), tcpip.AddrFrom16(dst.As16()), udp))
	return buf
}

func udpChecksum(src, dst tcpip.Address, udp header.UDP) uint16 {
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src, dst, uint16(len(udp)))
	xsum = checksum.Checksum(udp, xsum)
	xsum = ^xsum
	if xsum == 0 {
		xsum = 0xffff
	}
	return xsum
}
