//go:build !js

package bind

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/client/iface/wgbackend"
	"github.com/netbirdio/netbird/shared/relay/messages"
)

type reservedConn struct {
	write func([]byte) (int, error)
}

func (reservedConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (reservedConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (reservedConn) Close() error                     { return nil }
func (reservedConn) LocalAddr() net.Addr              { return nil }
func (reservedConn) RemoteAddr() net.Addr             { return nil }
func (reservedConn) SetDeadline(time.Time) error      { return nil }
func (reservedConn) SetReadDeadline(time.Time) error  { return nil }
func (reservedConn) SetWriteDeadline(time.Time) error { return nil }
func (c reservedConn) WriteReserved(frame []byte) (int, error) {
	return c.write(frame)
}

func TestICEBindSendReservedDoesNotCopyPayload(t *testing.T) {
	payload := []byte("ciphertext-bytes")
	hdr := messages.TransportHeaderLen
	dst := netip.MustParseAddr("127.1.0.2")
	ep := &wgbackend.StdNetEndpoint{AddrPort: netip.AddrPortFrom(dst, 1)}

	t.Run("spare capacity", func(t *testing.T) {
		buf := make([]byte, len(payload), len(payload)+hdr)
		copy(buf, payload)
		base := buf[:cap(buf)]

		var frame []byte
		b := &ICEBind{endpoints: map[netip.Addr]net.Conn{
			dst: reservedConn{write: func(got []byte) (int, error) {
				frame = got
				return len(got), nil
			}},
		}}

		require.NoError(t, b.Send([][]byte{buf}, ep))
		require.NotNil(t, frame)
		require.Same(t, &base[hdr], &frame[hdr])
		require.Equal(t, payload, frame[hdr:hdr+len(payload)])
		require.Len(t, frame, hdr+len(payload))
	})

	t.Run("exact capacity copies once", func(t *testing.T) {
		buf := make([]byte, len(payload))
		copy(buf, payload)

		var frame []byte
		b := &ICEBind{endpoints: map[netip.Addr]net.Conn{
			dst: reservedConn{write: func(got []byte) (int, error) {
				frame = append([]byte(nil), got...)
				require.NotSame(t, &buf[0], &got[0])
				return len(got), nil
			}},
		}}

		require.NoError(t, b.Send([][]byte{buf}, ep))
		require.Equal(t, payload, frame[hdr:hdr+len(payload)])
		require.Equal(t, payload, buf)
	})
}
