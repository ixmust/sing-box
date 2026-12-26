package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/tsubasa/crypto"
	"github.com/sagernet/sing-box/transport/tsubasa/relay"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/bufio/deadline"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	errTsubasaClosed    = errors.New("tsubasa: outbound is closed")
	errTsubasaNoStreams = errors.New("tsubasa: the server does not take streams (enable streams on server)")
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.TsubasaOutboundOptions](registry, C.TypeTsubasa, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type startAttempt struct {
	done chan struct{}
	err  error
}

type Outbound struct {
	outbound.Adapter
	logger       logger.ContextLogger
	dnsRouter    adapter.DNSRouter
	queryOptions adapter.DNSQueryOptions
	serverAddr   M.Socksaddr
	cfg          relay.Config
	keepalive    time.Duration
	udpEnabled   bool

	mu           sync.Mutex
	client       *relay.Client
	clientCancel context.CancelFunc
	starting     *startAttempt
	closed       bool
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaOutboundOptions) (adapter.Outbound, error) {
	if options.Server == "" {
		return nil, errors.New("missing Tsubasa server")
	}
	if options.ServerPort == 0 {
		return nil, errors.New("missing Tsubasa server_port")
	}
	if options.Password == "" {
		return nil, errors.New("missing Tsubasa password")
	}
	if options.Detour.Tag != "" {
		return nil, errors.New("tsubasa: detour is not supported")
	}

	cfg, err := buildOutboundConfig(ctx, logger, options)
	if err != nil {
		return nil, err
	}

	var queryOptions adapter.DNSQueryOptions
	if options.ServerIsDomain() {
		queryOptions, err = dialer.NewDNSQueryOptions(ctx, options.DomainResolver, false)
		if err != nil {
			return nil, err
		}
	}

	networks := options.Network.Build()
	if options.UDP != nil && !*options.UDP {
		networks = slices.DeleteFunc(slices.Clone(networks), func(n string) bool {
			return n == N.NetworkUDP
		})
	}
	if len(networks) == 0 {
		return nil, errors.New("tsubasa: no network enabled")
	}
	udpEnabled := slices.Contains(networks, N.NetworkUDP)

	keepalive := defaultTsubasaKeepalive
	if options.Keepalive != nil {
		keepalive = time.Duration(*options.Keepalive) * time.Second
	}

	serverAddr := options.ServerOptions.Build()
	if w := relay.ObfsWarning(options.Obfs || cfg.Look != "", serverAddr.String()); w != "" {
		logger.Warn("[tsubasa] ", w)
	}
	if w := relay.FakeTCPWarning(cfg.Transport, options.Obfs, cfg.ObfsPrefix, cfg.Look, serverAddr.String()); w != "" {
		logger.Warn("[tsubasa] ", w)
	}

	return &Outbound{
		Adapter:      outbound.NewAdapterWithDialerOptions(C.TypeTsubasa, tag, networks, options.DialerOptions),
		logger:       logger,
		dnsRouter:    service.FromContext[adapter.DNSRouter](ctx),
		queryOptions: queryOptions,
		serverAddr:   serverAddr,
		cfg:          cfg,
		keepalive:    keepalive,
		udpEnabled:   udpEnabled,
	}, nil
}

func buildOutboundConfig(ctx context.Context, logger logger.ContextLogger, options option.TsubasaOutboundOptions) (relay.Config, error) {
	transport := strings.ToLower(strings.TrimSpace(options.Transport))
	switch transport {
	case "", "udp":
		transport = "udp"
	case "auto", "faketcp-auto":
		transport = "auto"
	case "faketcp":
	case "tcp":
		return relay.Config{}, errors.New("tsubasa: transport=tcp is not supported (it cannot carry streams)")
	default:
		return relay.Config{}, fmt.Errorf("tsubasa: bad transport %q (want udp, faketcp or auto)", options.Transport)
	}

	win, err := relay.ParseWindowIPTotal(options.Window)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: %w", err)
	}
	pol, err := relay.ParsePolicy(options.Policy)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: %w", err)
	}
	streamWindow, err := relay.ParseConnWindow(options.StreamWindow)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: stream_window: %w", err)
	}
	connWindow, err := relay.ParseConnWindow(options.ConnWindow)
	if err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: conn_window: %w", err)
	}

	mtu := options.MTU
	if mtu == 0 {
		mtu = defaultTsubasaMTU
	}
	fecGen := options.FECGen
	if fecGen == 0 {
		fecGen = defaultTsubasaFECGen
	}
	fecTarget := options.FECTarget
	if fecTarget == 0 {
		fecTarget = defaultTsubasaFECTarget
	}

	socketControl, err := buildOutboundSocketControl(ctx, options.DialerOptions)
	if err != nil {
		return relay.Config{}, err
	}

	cfg := relay.Config{
		PSK:       crypto.DerivePSK(options.Password),
		Win:       win,
		MaxWire:   mtu,
		Policy:    pol,
		Calibrate: boolOr(options.Calibrate, true),
		FEC: relay.FECConfig{
			Enabled:        boolOr(options.FEC, false),
			MaxGen:         fecGen,
			MinRedundancy:  options.FECMin,
			MaxRedundancy:  options.FECMax,
			ResidualTarget: fecTarget,
			HARQ:           boolOr(options.HARQ, true),
		},
		Measure:          options.CC || options.Autotune > 0,
		CC:               options.CC,
		Autotune:         time.Duration(options.Autotune) * time.Second,
		Obfs:             options.Obfs,
		ObfsPrefix:       strings.ToLower(strings.TrimSpace(options.ObfsPrefix)),
		Look:             strings.ToLower(strings.TrimSpace(options.Look)),
		LookName:         options.SNI,
		Transport:        transport,
		Control:          socketControl,
		Reorder:          boolOr(options.Reorder, true),
		ReorderHold:      time.Duration(options.ReorderHold) * time.Millisecond,
		ReorderDepth:     options.ReorderDepth,
		Logger:           newRelayLogger(logger),
		Paths:            options.Paths,
		PortRange:        options.PortRange,
		Hop:              time.Duration(options.Hop) * time.Second,
		PortHop:          time.Duration(options.PortHop) * time.Second,
		StreamWindow:     streamWindow,
		ConnWindow:       connWindow,
		StreamSendBuffer: options.StreamSendBuffer,
		NoTailRepair:     options.NoTailRepair,
	}
	cfg.Calib.DiscoverMTU = boolOr(options.PMTU, true)
	if err := cfg.Validate(); err != nil {
		return relay.Config{}, fmt.Errorf("tsubasa: %w", err)
	}
	return cfg, nil
}

func buildOutboundSocketControl(ctx context.Context, options option.DialerOptions) (control.Func, error) {
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	var interfaceFinder control.InterfaceFinder
	if networkManager != nil {
		interfaceFinder = networkManager.InterfaceFinder()
	} else {
		interfaceFinder = control.NewDefaultInterfaceFinder()
	}

	var ctrl control.Func
	if options.BindInterface != "" {
		if !(C.IsLinux || C.IsDarwin || C.IsWindows) {
			return nil, E.New("`bind_interface` is only supported on Linux, macOS and Windows")
		}
		ctrl = control.Append(ctrl, control.BindToInterface(interfaceFinder, options.BindInterface, -1))
	}
	if options.RoutingMark > 0 {
		if !C.IsLinux {
			return nil, E.New("`routing_mark` is only supported on Linux")
		}
		ctrl = control.Append(ctrl, control.RoutingMark(uint32(options.RoutingMark)))
	}
	if options.ProtectPath != "" {
		ctrl = control.Append(ctrl, control.ProtectPath(options.ProtectPath))
	}
	if networkManager != nil && networkManager.AutoDetectInterface() && options.BindInterface == "" {
		if defaultFunc := networkManager.AutoDetectInterfaceFunc(); defaultFunc != nil {
			ctrl = control.Append(ctrl, defaultFunc)
		}
	}
	return ctrl, nil
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(h.Close)
	return nil
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.resetClient()
}

func (h *Outbound) resetClient() {
	h.mu.Lock()
	client := h.client
	cancel := h.clientCancel
	h.client = nil
	h.clientCancel = nil
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if client != nil {
		select {
		case <-client.WireClosed():
		case <-time.After(2 * time.Second):
		}
	}
}

func (h *Outbound) Close() error {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	client := h.client
	cancel := h.clientCancel
	h.client = nil
	h.clientCancel = nil
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if client != nil {
		select {
		case <-client.WireClosed():
		case <-time.After(2 * time.Second):
		}
	}
	return nil
}

func (h *Outbound) ensureClient(ctx context.Context) (*relay.Client, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, errTsubasaClosed
	}
	if h.client != nil {
		c := h.client
		h.mu.Unlock()
		return c, nil
	}
	attempt := h.starting
	if attempt == nil {
		attempt = &startAttempt{done: make(chan struct{})}
		h.starting = attempt
		go h.startSession(attempt)
	}
	h.mu.Unlock()

	select {
	case <-attempt.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, errTsubasaClosed
	}
	if h.client != nil {
		return h.client, nil
	}
	if attempt.err != nil {
		return nil, attempt.err
	}
	return nil, errTsubasaClosed
}

func (h *Outbound) startSession(attempt *startAttempt) {
	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	client, err := h.buildClient(sessionCtx)

	h.mu.Lock()
	if err == nil && h.closed {
		err = errTsubasaClosed
	}
	if err == nil {
		h.client = client
		h.clientCancel = sessionCancel
	} else {
		sessionCancel()
		if client != nil {
			select {
			case <-client.WireClosed():
			case <-time.After(time.Second):
			}
		}
		attempt.err = err
	}
	if h.starting == attempt {
		h.starting = nil
	}
	h.mu.Unlock()
	close(attempt.done)
}

func (h *Outbound) resolveServer(ctx context.Context) (*net.UDPAddr, error) {
	if !h.serverAddr.IsDomain() {
		ip := h.serverAddr.Addr.Unmap()
		return net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, h.serverAddr.Port)), nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, C.TCPConnectTimeout)
	defer cancel()
	var addrs []netip.Addr
	var err error
	if h.dnsRouter != nil {
		addrs, err = h.dnsRouter.Lookup(lookupCtx, h.serverAddr.Fqdn, h.queryOptions)
	}
	if len(addrs) == 0 {
		addrs, err = net.DefaultResolver.LookupNetIP(lookupCtx, "ip", h.serverAddr.Fqdn)
	}
	if err != nil {
		return nil, fmt.Errorf("tsubasa: resolve server %s: %w", h.serverAddr, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("tsubasa: resolve server %s: no address", h.serverAddr)
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(addrs[0].Unmap(), h.serverAddr.Port)), nil
}

func (h *Outbound) buildClient(sessionCtx context.Context) (*relay.Client, error) {
	server, err := h.resolveServer(sessionCtx)
	if err != nil {
		return nil, err
	}
	client := relay.NewPacketClient(&idlePackets{ctx: sessionCtx}, []*net.UDPAddr{server}, h.cfg, h.keepalive)
	if err := client.Start(sessionCtx); err != nil {
		return nil, fmt.Errorf("tsubasa: start session with %s: %w", h.serverAddr, err)
	}
	return client, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination

	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		client, err := h.ensureClient(ctx)
		if err != nil {
			return nil, err
		}
		if !client.StreamsAvailable() {
			return nil, errTsubasaNoStreams
		}
		conn, err := client.OpenStream(destination.String())
		if err != nil {
			if errors.Is(err, relay.ErrNoStreams) {
				return nil, errTsubasaNoStreams
			}
			return nil, fmt.Errorf("tsubasa: open stream to %s: %w", destination, err)
		}
		return conn, nil
	case N.NetworkUDP:
		if !h.udpEnabled {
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
	if !h.udpEnabled {
		return nil, os.ErrInvalid
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)

	client, err := h.ensureClient(ctx)
	if err != nil {
		return nil, err
	}
	if !client.DatagramsAvailable() {
		return nil, errTsubasaNoStreams
	}
	pc, err := newOutboundPacketConn(client, destination)
	if err != nil {
		return nil, err
	}
	return deadline.NewPacketConn(bufio.NewNetPacketConn(pc)), nil
}
