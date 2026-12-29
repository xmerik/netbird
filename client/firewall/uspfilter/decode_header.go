package uspfilter

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// decodePacket parses an IPv4 or IPv6 packet with gVisor header types and
// fills the gopacket layer fields the rest of the filter reads. Fragments
// stop at the network header, matching the previous parser: the first
// fragment's transport header is decoded later by decodeTransport.
func (d *decoder) decodePacket(data []byte) error {
	if len(data) == 0 {
		return errors.New("empty packet")
	}
	d.decoded = d.decoded[:0]
	switch data[0] >> 4 {
	case 4:
		return d.decodeIPv4(data)
	case 6:
		return d.decodeIPv6(data)
	default:
		return fmt.Errorf("unknown IP version %d", data[0]>>4)
	}
}

func (d *decoder) decodeIPv4(data []byte) error {
	if len(data) < header.IPv4MinimumSize {
		return fmt.Errorf("Invalid ip4 header. Length %d less than 20", len(data))
	}
	ip := header.IPv4(data)
	ihl := int(ip.HeaderLength())
	lengthField := int(ip.TotalLength())
	if lengthField == 0 {
		// A zero total length is TCP segmentation offload: the buffer is the packet.
		lengthField = len(data)
	}
	if lengthField < header.IPv4MinimumSize {
		return fmt.Errorf("Invalid (too small) IP length (%d < 20)", lengthField)
	}
	if ihl < header.IPv4MinimumSize {
		return fmt.Errorf("Invalid (too small) IP header length (%d < 5)", ihl/4)
	}
	if ihl > lengthField {
		return fmt.Errorf("Invalid IP header length > IP length (%d > %d)", ihl/4, lengthField)
	}
	end := lengthField
	if end > len(data) {
		if ihl > len(data) {
			return errors.New("Not all IP header bytes available")
		}
		end = len(data)
	}

	tos, _ := ip.TOS()
	d.ip4.Version = 4
	d.ip4.IHL = uint8(data[0] & 0x0f)
	d.ip4.TOS = tos
	d.ip4.Length = uint16(lengthField)
	d.ip4.Id = ip.ID()
	d.ip4.Flags = layers.IPv4Flag(ip.Flags())
	// gVisor reports the offset in bytes. The filter stores 8-byte units.
	d.ip4.FragOffset = ip.FragmentOffset() >> 3
	d.ip4.TTL = ip.TTL()
	d.ip4.Protocol = layers.IPProtocol(ip.Protocol())
	d.ip4.Checksum = ip.Checksum()
	d.ip4.SrcIP = data[12:16]
	d.ip4.DstIP = data[16:20]
	d.ip4.Payload = data[ihl:end]
	d.decoded = append(d.decoded, layers.LayerTypeIPv4)

	if d.ip4.Flags&layers.IPv4MoreFragments != 0 || d.ip4.FragOffset != 0 {
		return nil
	}
	return d.appendTransport(d.ip4.Protocol, d.ip4.Payload)
}

func (d *decoder) decodeIPv6(data []byte) error {
	if len(data) < header.IPv6MinimumSize {
		return fmt.Errorf("Invalid ip6 header. Length %d less than 40", len(data))
	}
	ip := header.IPv6(data)
	trafficClass, flowLabel := ip.TOS()
	d.ip6.Version = 6
	d.ip6.TrafficClass = trafficClass
	d.ip6.FlowLabel = flowLabel
	d.ip6.Length = ip.PayloadLength()
	d.ip6.NextHeader = layers.IPProtocol(ip.NextHeader())
	d.ip6.HopLimit = ip.HopLimit()
	d.ip6.SrcIP = data[8:24]
	d.ip6.DstIP = data[24:40]
	d.ip6.HopByHop = nil

	if d.ip6.Length == 0 {
		return fmt.Errorf("IPv6 length 0, but next header is %v, not HopByHop", d.ip6.NextHeader)
	}
	end := header.IPv6MinimumSize + int(d.ip6.Length)
	if end > len(data) {
		end = len(data)
	}
	d.ip6.Payload = data[header.IPv6MinimumSize:end]
	d.decoded = append(d.decoded, layers.LayerTypeIPv6)

	// Extension headers other than Fragment stay undecoded. The previous
	// parser stopped there too, and isValidPacket drops the packet.
	if d.ip6.NextHeader == layers.IPProtocolIPv6Fragment {
		return nil
	}
	return d.appendTransport(d.ip6.NextHeader, d.ip6.Payload)
}

// appendTransport decodes a complete packet's transport header. An unknown
// protocol leaves the packet at L3 so the caller treats it as invalid rather
// than as a hard decode error.
func (d *decoder) appendTransport(proto layers.IPProtocol, payload []byte) error {
	switch proto {
	case layers.IPProtocolTCP, layers.IPProtocolUDP, layers.IPProtocolICMPv4, layers.IPProtocolICMPv6:
	default:
		return nil
	}
	if !d.decodeTransport(proto, payload) {
		return errors.New("truncated transport header")
	}
	return nil
}

// decodeTransport decodes the transport header of a first fragment (which is
// left undecoded by decodePacket) and appends its layer type to decoded.
// It returns false if the protocol is unsupported or the header is truncated.
func (d *decoder) decodeTransport(proto layers.IPProtocol, payload []byte) bool {
	var err error
	var layerType gopacket.LayerType
	switch proto {
	case layers.IPProtocolTCP:
		err = d.decodeTCP(payload)
		layerType = layers.LayerTypeTCP
	case layers.IPProtocolUDP:
		err = d.decodeUDP(payload)
		layerType = layers.LayerTypeUDP
	case layers.IPProtocolICMPv4:
		err = d.decodeICMPv4(payload)
		layerType = layers.LayerTypeICMPv4
	case layers.IPProtocolICMPv6:
		err = d.decodeICMPv6(payload)
		layerType = layers.LayerTypeICMPv6
	default:
		return false
	}
	if err != nil {
		return false
	}
	d.decoded = append(d.decoded, layerType)
	return true
}

func (d *decoder) decodeTCP(data []byte) error {
	if len(data) < header.TCPMinimumSize {
		return errors.New("tcp header too short")
	}
	tcp := header.TCP(data)
	d.tcp.SrcPort = layers.TCPPort(tcp.SourcePort())
	d.tcp.DstPort = layers.TCPPort(tcp.DestinationPort())
	d.tcp.Seq = tcp.SequenceNumber()
	d.tcp.Ack = tcp.AckNumber()
	d.tcp.DataOffset = data[12] >> 4
	d.tcp.FIN = tcp.Flags()&header.TCPFlagFin != 0
	d.tcp.SYN = tcp.Flags()&header.TCPFlagSyn != 0
	d.tcp.RST = tcp.Flags()&header.TCPFlagRst != 0
	d.tcp.PSH = tcp.Flags()&header.TCPFlagPsh != 0
	d.tcp.ACK = tcp.Flags()&header.TCPFlagAck != 0
	d.tcp.URG = tcp.Flags()&header.TCPFlagUrg != 0
	d.tcp.ECE = tcp.Flags()&header.TCPFlagEce != 0
	d.tcp.CWR = tcp.Flags()&header.TCPFlagCwr != 0
	d.tcp.NS = data[12]&0x01 != 0
	d.tcp.Window = tcp.WindowSize()
	d.tcp.Checksum = tcp.Checksum()
	d.tcp.Urgent = binary.BigEndian.Uint16(data[18:20])
	if d.tcp.DataOffset < 5 {
		return fmt.Errorf("invalid TCP data offset %d < 5", d.tcp.DataOffset)
	}
	dataStart := int(d.tcp.DataOffset) * 4
	if dataStart > len(data) {
		return errors.New("TCP data offset greater than packet length")
	}
	d.tcp.Payload = data[dataStart:]
	d.tcp.Options = d.tcpOpts[:0]
	opts := data[header.TCPMinimumSize:dataStart]
	for len(opts) > 0 {
		kind := layers.TCPOptionKind(opts[0])
		switch kind {
		case layers.TCPOptionKindEndList:
			d.tcp.Options = append(d.tcp.Options, layers.TCPOption{OptionType: kind, OptionLength: 1})
			return nil
		case layers.TCPOptionKindNop:
			d.tcp.Options = append(d.tcp.Options, layers.TCPOption{OptionType: kind, OptionLength: 1})
			opts = opts[1:]
		default:
			if len(opts) < 2 {
				return errors.New("truncated tcp option")
			}
			optLen := int(opts[1])
			if optLen < 2 || optLen > len(opts) {
				return fmt.Errorf("invalid tcp option length %d", optLen)
			}
			d.tcp.Options = append(d.tcp.Options, layers.TCPOption{
				OptionType:   kind,
				OptionLength: opts[1],
				OptionData:   opts[2:optLen],
			})
			opts = opts[optLen:]
		}
	}
	return nil
}

func (d *decoder) decodeUDP(data []byte) error {
	if len(data) < header.UDPMinimumSize {
		return errors.New("udp header too short")
	}
	udp := header.UDP(data)
	d.udp.SrcPort = layers.UDPPort(udp.SourcePort())
	d.udp.DstPort = layers.UDPPort(udp.DestinationPort())
	d.udp.Length = udp.Length()
	d.udp.Checksum = udp.Checksum()
	d.udp.Payload = udp.Payload()
	return nil
}

func (d *decoder) decodeICMPv4(data []byte) error {
	if len(data) < header.ICMPv4MinimumSize {
		return errors.New("icmp header too short")
	}
	icmp := header.ICMPv4(data)
	d.icmp4.TypeCode = layers.CreateICMPv4TypeCode(uint8(icmp.Type()), uint8(icmp.Code()))
	d.icmp4.Checksum = icmp.Checksum()
	d.icmp4.Id = binary.BigEndian.Uint16(data[4:6])
	d.icmp4.Seq = binary.BigEndian.Uint16(data[6:8])
	d.icmp4.Payload = data[header.ICMPv4MinimumSize:]
	return nil
}

func (d *decoder) decodeICMPv6(data []byte) error {
	// gopacket's ICMPv6 header is 4 bytes. Echo ID and sequence live in
	// Payload[0:4], which icmpv6EchoFields reads. gVisor's minimum is 8.
	const icmpv6HeaderLen = 4
	if len(data) < icmpv6HeaderLen {
		return errors.New("icmpv6 header too short")
	}
	icmp := header.ICMPv6(data)
	d.icmp6.TypeCode = layers.CreateICMPv6TypeCode(uint8(icmp.Type()), uint8(icmp.Code()))
	d.icmp6.Checksum = icmp.Checksum()
	d.icmp6.Payload = data[icmpv6HeaderLen:]
	return nil
}
