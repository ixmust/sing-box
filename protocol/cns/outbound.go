package cns

import (
	std_bufio "bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	defaultCnsKey  = "Meng"
	defaultCnsFlag = "httpUDP"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.CNSOutboundOptions](registry, C.TypeCNS, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger       logger.ContextLogger
	dialer       N.Dialer
	dnsRouter    adapter.DNSRouter
	tlsConfig    tls.Config
	serverAddr   M.Socksaddr
	fallbackAddr M.Socksaddr
	serverHost   string
	key          string
	password     string
	flag         string
	udp          bool
	headers      map[string]string
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.CNSOutboundOptions) (adapter.Outbound, error) {
	if options.Server == "" {
		return nil, errors.New("missing CNS server")
	}
	if options.ServerPort == 0 {
		return nil, errors.New("missing CNS server_port")
	}
	var fallback M.Socksaddr
	if options.FallbackIPv4 != "" {
		ip, err := netip.ParseAddr(options.FallbackIPv4)
		if err != nil || !ip.Is4() || ip.IsUnspecified() || !options.ServerOptions.Build().Unwrap().IsIPv6() {
			return nil, errors.New("CNS fallback_ipv4 requires an IPv6 server and an IPv4 fallback address")
		}
		fallback = M.SocksaddrFrom(ip, options.ServerPort)
	}
	key := options.Key
	if key == "" {
		key = defaultCnsKey
	}
	flag := options.Flag
	if flag == "" {
		flag = defaultCnsFlag
	}
	if strings.ContainsAny(key, "\r\n") {
		return nil, errors.New("invalid CNS key")
	}
	if strings.ContainsAny(flag, "\r\n") {
		return nil, errors.New("invalid CNS UDP flag")
	}

	headers := make(map[string]string, len(options.Headers))
	for k, values := range options.Headers.Build() {
		if len(values) == 0 {
			continue
		}
		v := values[0]
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return nil, fmt.Errorf("invalid CNS header %q", k)
		}
		headers[k] = v
	}

	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	var tlsConfig tls.Config
	if options.TLS != nil && options.TLS.Enabled {
		tlsConfig, err = tls.NewClient(ctx, logger, options.Server, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			return nil, err
		}
	}

	networks := []string{N.NetworkTCP}
	if options.UDP {
		networks = []string{N.NetworkTCP, N.NetworkUDP}
	}

	return &Outbound{
		Adapter:      outbound.NewAdapterWithDialerOptions(C.TypeCNS, tag, networks, options.DialerOptions),
		logger:       logger,
		dialer:       outboundDialer,
		dnsRouter:    service.FromContext[adapter.DNSRouter](ctx),
		tlsConfig:    tlsConfig,
		serverAddr:   options.ServerOptions.Build(),
		fallbackAddr: fallback,
		serverHost:   options.Server,
		key:          key,
		password:     options.Password,
		flag:         flag,
		udp:          options.UDP,
		headers:      headers,
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		conn, err := h.connect(ctx, destination, false)
		if err != nil {
			return nil, err
		}
		return NewCnsConn(conn, h.password), nil
	case N.NetworkUDP:
		if !h.udp {
			return nil, os.ErrInvalid
		}
		h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
		packetConn, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(packetConn, destination), nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !h.udp {
		return nil, os.ErrInvalid
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)

	dst := destination
	if dst.IsDomain() {
		if h.dnsRouter != nil {
			addrs, err := h.dnsRouter.Lookup(ctx, dst.Fqdn, adapter.DNSQueryOptions{})
			if err == nil && len(addrs) > 0 {
				dst = M.SocksaddrFrom(addrs[0], dst.Port)
			}
		}
	}

	conn, err := h.connect(ctx, dst, true)
	if err != nil {
		return nil, err
	}
	return deadline.NewPacketConn(bufio.NewNetPacketConn(NewUDPPacketConn(conn, h.password, h.dnsRouter))), nil
}

// Keep the configured resolver and any explicit family policy. Detours that
// resolve remotely must still receive the hostname, never a local DNS lookup.
func (h *Outbound) endpoints(ctx context.Context) ([]M.Socksaddr, error) {
	if h.fallbackAddr.IsValid() {
		return []M.Socksaddr{h.serverAddr, h.fallbackAddr}, nil
	}
	resolver, ok := h.dialer.(dialer.ResolveDialer)
	if !h.serverAddr.IsDomain() || !ok || h.dnsRouter == nil {
		return []M.Socksaddr{h.serverAddr}, nil
	}
	query := resolver.QueryOptions()
	if query.Strategy != C.DomainStrategyAsIS && query.Strategy != C.DomainStrategyPreferIPv6 {
		return []M.Socksaddr{h.serverAddr}, nil
	}
	query.Strategy = C.DomainStrategyPreferIPv6
	ips, err := h.dnsRouter.Lookup(ctx, h.serverAddr.Fqdn, query)
	if err != nil {
		return nil, err
	}
	var v6, v4 []M.Socksaddr
	for _, ip := range ips {
		addr := M.SocksaddrFrom(ip.Unmap(), h.serverAddr.Port)
		if addr.IsIPv6() {
			v6 = append(v6, addr)
		} else if addr.IsIPv4() {
			v4 = append(v4, addr)
		}
	}
	if len(v6)+len(v4) == 0 {
		return nil, errors.New("CNS server has no usable IP addresses")
	}
	// Try the other family before walking long lists of unreachable addresses.
	var ordered []M.Socksaddr
	for len(v6) > 0 || len(v4) > 0 {
		if len(v6) > 0 {
			ordered, v6 = append(ordered, v6[0]), v6[1:]
		}
		if len(v4) > 0 {
			ordered, v4 = append(ordered, v4[0]), v4[1:]
		}
	}
	return ordered, nil
}

// Both TCP and UDP tunnels use TCP CONNECT. Retry only before the caller
// receives the tunnel. Never send application data to two servers.
func (h *Outbound) connect(ctx context.Context, dst M.Socksaddr, udp bool) (net.Conn, error) {
	endpoints, err := h.endpoints(ctx)
	if err != nil {
		return nil, err
	}
	var failures []error
	for i, server := range endpoints {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		hasFallback := server.IsIPv6() && i+1 < len(endpoints) && endpoints[i+1].IsIPv4()
		conn, err := h.connectOne(ctx, server, dst, udp, hasFallback)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(endpoints) == 1 {
			return nil, err
		}
		failures = append(failures, err)
		if hasFallback {
			h.logger.DebugContext(ctx, "CNS IPv6 unavailable, trying IPv4")
		}
	}
	return nil, errors.Join(failures...)
}

func (h *Outbound) connectOne(ctx context.Context, server, dst M.Socksaddr, udp, hasFallback bool) (net.Conn, error) {
	if hasFallback {
		budget := 2 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(dl)/2)
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	raw, err := h.dialer.DialContext(ctx, N.NetworkTCP, server)
	if err != nil {
		return nil, err
	}
	if h.tlsConfig != nil {
		tlsConn, err := tls.ClientHandshake(ctx, raw, h.tlsConfig)
		if err != nil {
			raw.Close()
			return nil, err
		}
		raw = tlsConn
	}
	conn, err := h.shakeHand(ctx, raw, dst, udp)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

func (h *Outbound) shakeHand(ctx context.Context, conn net.Conn, destination M.Socksaddr, udp bool) (net.Conn, error) {
	// The dialer's timeout ends when TCP connects. Bound CONNECT separately
	// and detach the close callback before handing back the tunnel.
	ctx, cancel := context.WithTimeout(ctx, C.TCPConnectTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
	})
	defer stop()

	request, err := h.requestHeader(destination, udp)
	if err != nil {
		return nil, err
	}
	if err = writeFull(conn, []byte(request)); err != nil {
		if ctx.Err() != nil {
			return nil, E.Cause(ctx.Err(), "write CNS handshake")
		}
		return nil, E.Cause(err, "write CNS handshake")
	}

	reader := std_bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		if ctx.Err() != nil {
			return nil, E.Cause(ctx.Err(), "read CNS handshake")
		}
		return nil, E.Cause(err, "read CNS handshake")
	}
	if response.StatusCode != http.StatusOK {
		return nil, E.New("CNS handshake rejected: ", response.Status)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	if reader.Buffered() > 0 {
		buffer := buf.NewSize(reader.Buffered())
		_, err = buffer.ReadFullFrom(reader, buffer.FreeLen())
		if err != nil {
			buffer.Release()
			return nil, err
		}
		return bufio.NewCachedConn(conn, buffer), nil
	}
	return conn, nil
}

func (h *Outbound) camouflageHost() string {
	for key, value := range h.headers {
		if strings.EqualFold(key, "Host") && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func (h *Outbound) requestHeader(destination M.Socksaddr, udp bool) (string, error) {
	if !destination.IsValid() || destination.Port == 0 {
		return "", errors.New("invalid CNS destination metadata")
	}

	encodedTarget := EncryptHost(destination.String(), h.password)
	var builder strings.Builder
	builder.Grow(160 + len(encodedTarget))

	// DPI matches the CONNECT request-line, not the Host header.
	// With camouflage Host, emit CONNECT host[:port] (default port 443).
	// Real destination stays in Proxy_key; CNS server ignores CONNECT URI.
	connectTarget := "/"
	if camouflage := h.camouflageHost(); camouflage != "" {
		connectTarget = camouflage
		if _, _, err := net.SplitHostPort(camouflage); err != nil {
			connectTarget = net.JoinHostPort(camouflage, "443")
		}
	}
	builder.WriteString("CONNECT ")
	builder.WriteString(connectTarget)
	builder.WriteString(" HTTP/1.1\r\n")

	// The CNS server selects the first occurrence of Proxy_key, so keep the
	// target-bearing field before camouflage headers (notably when key=Host).
	builder.WriteString(h.key)
	builder.WriteString(": ")
	builder.WriteString(encodedTarget)
	builder.WriteString("\r\n")
	if udp {
		builder.WriteString(h.flag)
		builder.WriteString("\r\n")
	}

	headers := make(map[string]string, len(h.headers)+3)
	headers["Host"] = h.serverHost
	headers["DNT"] = "1"
	headers["Connection"] = "keep-alive"
	for key, value := range h.headers {
		if strings.ContainsAny(key, "\r\n") || strings.ContainsAny(value, "\r\n") {
			return "", fmt.Errorf("invalid CNS header %q", key)
		}
		for existingKey := range headers {
			if strings.EqualFold(existingKey, key) {
				delete(headers, existingKey)
			}
		}
		headers[key] = value
	}

	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		builder.WriteString(key)
		builder.WriteString(": ")
		builder.WriteString(headers[key])
		builder.WriteString("\r\n")
	}

	builder.WriteString("\r\n")
	return builder.String(), nil
}
