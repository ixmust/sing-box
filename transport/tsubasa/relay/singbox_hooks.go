package relay

import (
	"context"
	"time"
)

// PacketWire is the exported alias of packetWire for protocol adapters.
type PacketWire = packetWire

type idleUpstream struct {
	ctx context.Context
}

func (u *idleUpstream) WriteApp([]byte) error { return nil }

func (u *idleUpstream) ReadApp() ([]byte, error) {
	select {
	case <-u.ctx.Done():
		return nil, u.ctx.Err()
	case <-time.After(time.Second):
		return nil, errUpTimeout
	}
}

func (u *idleUpstream) Close() error { return nil }

// NewStreamOnlyServer constructs a Server dedicated to reliable TCP streams and
// UDP datagram flows without a TUN device or fixed UDP upstream.
func NewStreamOnlyServer(conn PacketWire, cfg Config) *Server {
	cfg.Streams = true
	s := NewServer(conn, nil, cfg)
	s.newUpstream = func(ctx context.Context, _ uint32) (upConn, error) {
		return &idleUpstream{ctx: ctx}, nil
	}
	return s
}
