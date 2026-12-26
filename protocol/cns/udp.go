package cns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	cnsAtypIPv4 = 1
	cnsAtypIPv6 = 3

	cnsIPv4HeaderLen = 12
	cnsIPv6HeaderLen = 24
	cnsMaxFrameLen   = 1<<16 - 1
)

var _ N.PacketConn = (*OverTCPPacketConn)(nil)

// OverTCPPacketConn carries CNS UDP packets over a single TCP connection.
type OverTCPPacketConn struct {
	conn      net.Conn
	password  []byte
	dnsRouter adapter.DNSRouter

	readMu   sync.Mutex
	readSub  int
	writeMu  sync.Mutex
	writeSub int
}

func NewUDPPacketConn(conn net.Conn, password string, dnsRouter adapter.DNSRouter) *OverTCPPacketConn {
	return &OverTCPPacketConn{
		conn:      conn,
		password:  []byte(password),
		dnsRouter: dnsRouter,
	}
}

func (c *OverTCPPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	var lengthBytes [2]byte
	if err := c.readAndDecrypt(lengthBytes[:]); err != nil {
		return M.Socksaddr{}, err
	}

	bodyLen := int(binary.LittleEndian.Uint16(lengthBytes[:]))
	if bodyLen < cnsIPv4HeaderLen-2 {
		return M.Socksaddr{}, fmt.Errorf("invalid CNS UDP frame length: %d", bodyLen)
	}
	body := make([]byte, bodyLen)
	if err := c.readAndDecrypt(body); err != nil {
		return M.Socksaddr{}, err
	}

	if body[0] != 0 || body[1] != 0 || body[2] != 0 {
		return M.Socksaddr{}, errors.New("invalid CNS UDP frame prefix")
	}

	var (
		addr    netip.Addr
		port    uint16
		payload []byte
	)
	switch body[3] {
	case cnsAtypIPv4:
		if len(body) < cnsIPv4HeaderLen-2 {
			return M.Socksaddr{}, errors.New("short CNS IPv4 UDP frame")
		}
		addr = netip.AddrFrom4([4]byte(body[4:8]))
		port = binary.BigEndian.Uint16(body[8:10])
		payload = body[10:]
	case cnsAtypIPv6:
		if len(body) < cnsIPv6HeaderLen-2 {
			return M.Socksaddr{}, errors.New("short CNS IPv6 UDP frame")
		}
		addr = netip.AddrFrom16([16]byte(body[4:20]))
		port = binary.BigEndian.Uint16(body[20:22])
		payload = body[22:]
	default:
		return M.Socksaddr{}, fmt.Errorf("unsupported CNS UDP address type: %d", body[3])
	}

	if _, err := buffer.Write(payload); err != nil {
		return M.Socksaddr{}, err
	}
	return M.SocksaddrFrom(addr, port), nil
}

func (c *OverTCPPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()

	destAddr := destination.Addr
	if destination.IsDomain() {
		resolved, err := c.resolveDomain(destination.Fqdn)
		if err != nil {
			return err
		}
		destAddr = resolved
	}
	destAddr = destAddr.Unmap()
	if !destAddr.IsValid() {
		return errors.New("invalid CNS UDP destination IP")
	}

	var (
		atyp      byte
		ipBytes   []byte
		headerLen int
	)
	if destAddr.Is4() {
		atyp = cnsAtypIPv4
		a4 := destAddr.As4()
		ipBytes = a4[:]
		headerLen = cnsIPv4HeaderLen
	} else {
		atyp = cnsAtypIPv6
		a16 := destAddr.As16()
		ipBytes = a16[:]
		headerLen = cnsIPv6HeaderLen
	}

	payload := buffer.Bytes()
	frameLen := headerLen + len(payload)
	if frameLen-2 > cnsMaxFrameLen {
		return fmt.Errorf("CNS UDP packet too large: %d", len(payload))
	}
	frame := make([]byte, frameLen)
	binary.LittleEndian.PutUint16(frame[:2], uint16(frameLen-2))
	frame[5] = atyp
	copy(frame[6:], ipBytes)
	portOffset := 6 + len(ipBytes)
	binary.BigEndian.PutUint16(frame[portOffset:portOffset+2], destination.Port)
	copy(frame[headerLen:], payload)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	nextSub := Xorcrypt(frame, c.password, c.writeSub)
	if err := writeFull(c.conn, frame); err != nil {
		return err
	}
	c.writeSub = nextSub
	return nil
}

func (c *OverTCPPacketConn) resolveDomain(domain string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c.dnsRouter != nil {
		addrs, err := c.dnsRouter.Lookup(ctx, domain, adapter.DNSQueryOptions{})
		if err == nil && len(addrs) > 0 {
			return addrs[0], nil
		}
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve CNS UDP destination %q: %w", domain, err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve CNS UDP destination %q: no address", domain)
	}
	return addrs[0], nil
}

func (c *OverTCPPacketConn) readAndDecrypt(data []byte) error {
	if _, err := io.ReadFull(c.conn, data); err != nil {
		return err
	}
	c.readSub = Xorcrypt(data, c.password, c.readSub)
	return nil
}

func (c *OverTCPPacketConn) Close() error {
	return c.conn.Close()
}

func (c *OverTCPPacketConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *OverTCPPacketConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *OverTCPPacketConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *OverTCPPacketConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *OverTCPPacketConn) Upstream() any {
	return c.conn
}
