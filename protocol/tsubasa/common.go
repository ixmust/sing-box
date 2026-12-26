package tsubasa

import (
	"context"
	"errors"
	"io"
	stdlog "log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/tsubasa/relay"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	defaultTsubasaMTU       = 1452
	defaultTsubasaFECGen    = 16
	defaultTsubasaFECTarget = 0.001
	defaultTsubasaKeepalive = 15 * time.Second
)

func boolOr(v *bool, def bool) bool {
	if v == nil {
		return def
	}
	return *v
}

type logWriter struct {
	logger logger.ContextLogger
}

func (w logWriter) Write(p []byte) (int, error) {
	if w.logger != nil {
		msg := strings.TrimRight(string(p), "\r\n")
		if msg != "" {
			w.logger.Debug("[tsubasa] ", msg)
		}
	}
	return len(p), nil
}

func newRelayLogger(l logger.ContextLogger) *stdlog.Logger {
	return stdlog.New(logWriter{logger: l}, "", 0)
}

// idlePackets satisfies relay.PacketIO for stream-only client sessions.
type idlePackets struct {
	ctx context.Context
}

func (p *idlePackets) ReadPacket() ([]byte, error) {
	select {
	case <-p.ctx.Done():
	case <-time.After(time.Second):
	}
	return nil, relay.ErrNoPacket
}

func (p *idlePackets) WritePacket([]byte) error { return nil }
func (p *idlePackets) Close() error             { return nil }

type datagramPacket struct {
	data []byte
	addr M.Socksaddr
}

var _ N.PacketConn = (*outboundPacketConn)(nil)

// outboundPacketConn bridges sing-box N.PacketConn over one or more Tsubasa
// per-destination DatagramFlows.
type outboundPacketConn struct {
	client *relay.Client

	mu      sync.Mutex
	flows   map[string]relay.DatagramFlow
	closed  bool
	closeCh chan struct{}
	recvCh  chan datagramPacket
	errCh   chan error
}

func newOutboundPacketConn(client *relay.Client, initialDest M.Socksaddr) (*outboundPacketConn, error) {
	pc := &outboundPacketConn{
		client:  client,
		flows:   make(map[string]relay.DatagramFlow),
		closeCh: make(chan struct{}),
		recvCh:  make(chan datagramPacket, 128),
		errCh:   make(chan error, 1),
	}
	if initialDest.IsValid() && initialDest.Port != 0 {
		if _, err := pc.getOrOpenFlow(initialDest); err != nil {
			return nil, err
		}
	}
	return pc, nil
}

func (c *outboundPacketConn) getOrOpenFlow(destination M.Socksaddr) (relay.DatagramFlow, error) {
	target := destination.String()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if flow, ok := c.flows[target]; ok {
		c.mu.Unlock()
		return flow, nil
	}
	c.mu.Unlock()

	flow, err := c.client.OpenUDP(target)
	if err != nil {
		if errors.Is(err, relay.ErrNoStreams) {
			return nil, errTsubasaNoStreams
		}
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		_ = flow.Close()
		return nil, net.ErrClosed
	}
	if existing, ok := c.flows[target]; ok {
		c.mu.Unlock()
		_ = flow.Close()
		return existing, nil
	}
	c.flows[target] = flow
	c.mu.Unlock()

	go c.readLoop(target, destination, flow)
	return flow, nil
}

func (c *outboundPacketConn) readLoop(target string, addr M.Socksaddr, flow relay.DatagramFlow) {
	defer func() {
		c.mu.Lock()
		if c.flows[target] == flow {
			delete(c.flows, target)
		}
		empty := len(c.flows) == 0
		closed := c.closed
		c.mu.Unlock()
		_ = flow.Close()
		if empty && !closed {
			select {
			case c.errCh <- io.EOF:
			default:
			}
		}
	}()

	for {
		data, err := flow.ReadDatagram()
		if err != nil {
			return
		}
		pkt := datagramPacket{
			data: append([]byte(nil), data...),
			addr: addr,
		}
		select {
		case c.recvCh <- pkt:
		case <-c.closeCh:
			return
		}
	}
}

func (c *outboundPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case pkt := <-c.recvCh:
		if _, err := buffer.Write(pkt.data); err != nil {
			return M.Socksaddr{}, err
		}
		return pkt.addr, nil
	case err := <-c.errCh:
		select {
		case pkt := <-c.recvCh:
			if _, werr := buffer.Write(pkt.data); werr != nil {
				return M.Socksaddr{}, werr
			}
			return pkt.addr, nil
		default:
			return M.Socksaddr{}, err
		}
	case <-c.closeCh:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func (c *outboundPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if !destination.IsValid() || destination.Port == 0 {
		return errors.New("invalid Tsubasa UDP destination")
	}
	flow, err := c.getOrOpenFlow(destination)
	if err != nil {
		return err
	}
	if err := flow.SendDatagram(buffer.Bytes()); err != nil && !errors.Is(err, relay.ErrDatagramTooLarge) {
		return err
	}
	return nil
}

func (c *outboundPacketConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	flows := make([]relay.DatagramFlow, 0, len(c.flows))
	for _, f := range c.flows {
		flows = append(flows, f)
	}
	clear(c.flows)
	close(c.closeCh)
	c.mu.Unlock()

	for _, f := range flows {
		_ = f.Close()
	}
	return nil
}

func (c *outboundPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *outboundPacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *outboundPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *outboundPacketConn) SetWriteDeadline(t time.Time) error { return nil }

var _ N.PacketConn = (*inboundPacketConn)(nil)

type inboundPacketConn struct {
	flow        relay.DatagramFlow
	destination M.Socksaddr
	localAddr   net.Addr
}

func (c *inboundPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	data, err := c.flow.ReadDatagram()
	if err != nil {
		return M.Socksaddr{}, err
	}
	if _, err := buffer.Write(data); err != nil {
		return M.Socksaddr{}, err
	}
	return c.destination, nil
}

func (c *inboundPacketConn) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	defer buffer.Release()
	if err := c.flow.SendDatagram(buffer.Bytes()); err != nil && !errors.Is(err, relay.ErrDatagramTooLarge) {
		return err
	}
	return nil
}

func (c *inboundPacketConn) Close() error                       { return c.flow.Close() }
func (c *inboundPacketConn) LocalAddr() net.Addr                { return c.localAddr }
func (c *inboundPacketConn) SetDeadline(t time.Time) error      { return c.flow.SetReadDeadline(t) }
func (c *inboundPacketConn) SetReadDeadline(t time.Time) error  { return c.flow.SetReadDeadline(t) }
func (c *inboundPacketConn) SetWriteDeadline(t time.Time) error { return nil }
