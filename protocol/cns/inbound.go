package cns

import (
	std_bufio "bufio"
	"context"
	"errors"
	"net"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const (
	cnsMaxHeaderBytes = 16 * 1024
)

var (
	cnsResponseEstablished = []byte("HTTP/1.1 200 Connection established\r\nServer: CuteBi Network Tunnel, (%>w<%)\r\nConnection: keep-alive\r\n\r\n")
	cnsResponseBadRequest  = []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	cnsResponseForbidden   = []byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.CNSInboundOptions](registry, C.TypeCNS, NewInbound)
}

var _ adapter.TCPInjectableInbound = (*Inbound)(nil)

type Inbound struct {
	inbound.Adapter
	router    adapter.ConnectionRouterEx
	dnsRouter adapter.DNSRouter
	logger    log.ContextLogger
	listener  *listener.Listener
	tlsConfig tls.ServerConfig
	key       string
	password  string
	flag      string
	udp       bool
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.CNSInboundOptions) (adapter.Inbound, error) {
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

	h := &Inbound{
		Adapter:   inbound.NewAdapter(C.TypeCNS, tag),
		router:    router,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		logger:    logger,
		key:       key,
		password:  options.Password,
		flag:      flag,
		udp:       options.UDP,
	}

	if options.TLS != nil && options.TLS.Enabled {
		tlsConfig, err := tls.NewServerWithOptions(tls.ServerOptions{
			Context:        ctx,
			Logger:         logger,
			Options:        common.PtrValueOrDefault(options.TLS),
			KTLSCompatible: true,
		})
		if err != nil {
			return nil, err
		}
		h.tlsConfig = tlsConfig
	}

	h.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: h,
	})
	return h, nil
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	if h.tlsConfig != nil {
		err := h.tlsConfig.Start()
		if err != nil {
			return E.Cause(err, "create TLS config")
		}
		scope.Add(h.tlsConfig.Close)
	}
	err := h.listener.Start()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	return nil
}

func (h *Inbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if h.tlsConfig != nil {
		tlsConn, err := tls.ServerHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": TLS handshake"))
			return
		}
		conn = tlsConn
	}

	handshakeCtx, cancel := context.WithTimeout(ctx, C.TCPConnectTimeout)
	stop := context.AfterFunc(handshakeCtx, func() {
		conn.Close()
	})

	reader := std_bufio.NewReader(conn)
	raw, err := readCNSRequestHeaders(reader)
	if err != nil {
		stop()
		cancel()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		if !E.IsClosedOrCanceled(err) {
			h.logger.ErrorContext(ctx, E.Cause(err, "process connection from ", metadata.Source, ": read CNS request"))
		}
		return
	}

	isUDP := h.flag != "" && strings.Contains(raw, h.flag)
	if isUDP && !h.udp {
		_ = writeFull(conn, cnsResponseForbidden)
		stop()
		cancel()
		N.CloseOnHandshakeFailure(conn, onClose, errors.New("CNS UDP disabled"))
		h.logger.DebugContext(ctx, "CNS UDP connection rejected from ", metadata.Source)
		return
	}

	var destination M.Socksaddr
	encodedHost, hasKey := extractFirstHeader(raw, h.key)
	if isUDP {
		if hasKey && encodedHost != "" {
			host, decErr := DecryptHost(encodedHost, h.password)
			if decErr != nil {
				_ = writeFull(conn, cnsResponseForbidden)
				stop()
				cancel()
				N.CloseOnHandshakeFailure(conn, onClose, decErr)
				h.logger.DebugContext(ctx, "CNS UDP decrypt host failed from ", metadata.Source, ": ", decErr)
				return
			}
			destination = parseCNSTarget(host)
		}
	} else {
		if !hasKey || encodedHost == "" {
			_ = writeFull(conn, cnsResponseBadRequest)
			stop()
			cancel()
			N.CloseOnHandshakeFailure(conn, onClose, errors.New("missing CNS key header"))
			h.logger.DebugContext(ctx, "CNS missing key header ", h.key, " from ", metadata.Source)
			return
		}
		host, decErr := DecryptHost(encodedHost, h.password)
		if decErr != nil {
			_ = writeFull(conn, cnsResponseForbidden)
			stop()
			cancel()
			N.CloseOnHandshakeFailure(conn, onClose, decErr)
			h.logger.DebugContext(ctx, "CNS decrypt host failed from ", metadata.Source, ": ", decErr)
			return
		}
		destination = parseCNSTarget(host)
		if !destination.IsValid() || destination.Port == 0 {
			_ = writeFull(conn, cnsResponseBadRequest)
			stop()
			cancel()
			N.CloseOnHandshakeFailure(conn, onClose, E.New("invalid CNS target: ", host))
			h.logger.DebugContext(ctx, "CNS invalid target ", host, " from ", metadata.Source)
			return
		}
	}

	if err = writeFull(conn, cnsResponseEstablished); err != nil {
		stop()
		cancel()
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}

	if !stop() {
		cancel()
		N.CloseOnHandshakeFailure(conn, onClose, handshakeCtx.Err())
		return
	}
	cancel()

	tunnelConn := conn
	if reader.Buffered() > 0 {
		buffer := buf.NewSize(reader.Buffered())
		_, err = buffer.ReadFullFrom(reader, buffer.FreeLen())
		if err != nil {
			buffer.Release()
			N.CloseOnHandshakeFailure(conn, onClose, err)
			return
		}
		tunnelConn = bufio.NewCachedConn(conn, buffer)
	}

	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	metadata.Destination = destination

	if isUDP {
		if destination.IsValid() {
			h.logger.InfoContext(ctx, "inbound packet connection to ", destination)
		} else {
			h.logger.InfoContext(ctx, "inbound packet connection")
		}
		packetConn := NewUDPPacketConn(tunnelConn, h.password, h.dnsRouter)
		h.router.RoutePacketConnectionEx(ctx, packetConn, metadata, onClose)
		return
	}

	h.logger.InfoContext(ctx, "inbound connection to ", destination)
	h.router.RouteConnectionEx(ctx, NewCnsConn(tunnelConn, h.password), metadata, onClose)
}

func readCNSRequestHeaders(r *std_bufio.Reader) (string, error) {
	var builder strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if builder.Len()+len(line) > cnsMaxHeaderBytes {
			return "", errors.New("CNS request header too large")
		}
		builder.WriteString(line)
		if line == "\r\n" || line == "\n" {
			return builder.String(), nil
		}
	}
}

func extractFirstHeader(raw, key string) (string, bool) {
	prefix := strings.ToLower(key) + ":"
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) >= len(prefix) && strings.EqualFold(line[:len(prefix)], prefix) {
			return strings.TrimSpace(line[len(prefix):]), true
		}
	}
	return "", false
}

func parseCNSTarget(host string) M.Socksaddr {
	host = strings.TrimSpace(host)
	if host == "" {
		return M.Socksaddr{}
	}
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "80")
	}
	return M.ParseSocksaddr(host)
}
