package dialer

import (
	"context"
	"net"
)

// Conn is a connection to a relay server.
type Conn interface {
	Read(ctx context.Context, b []byte) (n int, err error)
	// ReadOwned returns the next message without copying it into a caller buffer.
	// Transports that cannot do that return ErrOwnedReadUnavailable from
	// dialer/net without consuming a message.
	ReadOwned(ctx context.Context) ([]byte, error)
	Write(b []byte) (n int, err error)
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	Close() error
	// CloseGracefully lets the server read the written messages before it closes, until ctx ends.
	CloseGracefully(ctx context.Context) error
	// Protocol returns the transport name.
	Protocol() string
	// MaxMessageSize returns the largest message a single Write carries.
	MaxMessageSize() int
}
