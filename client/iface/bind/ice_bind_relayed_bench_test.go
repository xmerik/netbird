package bind

import (
	"context"
	"net/netip"
	"testing"

	"github.com/pion/transport/v3/stdnet"

	"github.com/netbirdio/netbird/client/iface/wgaddr"
	"github.com/netbirdio/netbird/client/iface/wgbackend"
)

func BenchmarkReceiveRelayed(b *testing.B) {
	for _, batch := range []int{1, 16, 128} {
		b.Run(itoa(batch), func(b *testing.B) {
			benchReceiveRelayed(b, batch)
		})
	}
}

func benchReceiveRelayed(b *testing.B, batch int) {
	b.Helper()
	transportNet, err := stdnet.NewNet()
	if err != nil {
		b.Fatal(err)
	}
	iceBind := NewICEBind(transportNet, wgaddr.Address{
		IP:      netip.MustParseAddr("100.64.0.1"),
		Network: netip.MustParsePrefix("100.64.0.0/10"),
	}, 1280)

	ep := &Endpoint{AddrPort: netip.MustParseAddrPort("127.1.0.1:51820")}
	payload := make([]byte, 64)
	buffs := make([][]byte, batch)
	for i := range buffs {
		buffs[i] = make([]byte, 128)
	}
	sizes := make([]int, batch)
	eps := make([]wgbackend.Endpoint, batch)
	ctx := context.Background()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for j := 0; j < batch; j++ {
			iceBind.ReceiveFromEndpoint(ctx, ep, payload, nil)
		}
		n, err := iceBind.receiveRelayed(buffs, sizes, eps)
		if err != nil {
			b.Fatal(err)
		}
		if n != batch {
			b.Fatalf("got %d want %d", n, batch)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
