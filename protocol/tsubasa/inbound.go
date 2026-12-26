package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/tsubasa/crypto"
	"github.com/sagernet/sing-box/transport/tsubasa/relay"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.TsubasaInboundOptions](registry, C.TypeTsubasa, NewInbound)
}

var _ adapter.Inbound = (*Inbound)(nil)

type Inbound struct {
	inbound.Adapter
	ctx       context.Context
	router    adapter.ConnectionRouterEx
	logger    log.ContextLogger
	listener  *listener.Listener
	options   option.TsubasaInboundOptions
	cfg       relay.Config
	transport string

	mu        sync.Mutex
	wire      relay.PacketWire
	localAddr M.Socksaddr
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TsubasaInboundOptions) (adapter.Inbound, error) {
	if options.Password == "" && len(options.Users) == 0 {
		return nil, errors.New("tsubasa inbound requires password or users")
	}

	transport := strings.ToLower(strings.TrimSpace(options.Transport))
	switch transport {
	case "", "udp":
		transport = "udp"
	case "faketcp":
	default:
		return nil, fmt.Errorf("tsubasa inbound: bad transport %q (want udp or faketcp)", options.Transport)
	}

	win, err := relay.ParseWindowIPTotal(options.Window)
	if err != nil {
		return nil, fmt.Errorf("tsubasa inbound: %w", err)
	}
	pol, err := relay.ParsePolicy(options.Policy)
	if err != nil {
		return nil, fmt.Errorf("tsubasa inbound: %w", err)
	}
	streamWindow, err := relay.ParseConnWindow(options.StreamWindow)
	if err != nil {
		return nil, fmt.Errorf("tsubasa inbound: stream_window: %w", err)
	}
	connWindow, err := relay.ParseConnWindow(options.ConnWindow)
	if err != nil {
		return nil, fmt.Errorf("tsubasa inbound: conn_window: %w", err)
	}
	maxRate, err := relay.ParseRate(options.MaxRate)
	if err != nil {
		return nil, fmt.Errorf("tsubasa inbound: max_rate: %w", err)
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

	var psk []byte
	if options.Password != "" {
		psk = crypto.DerivePSK(options.Password)
	}
	peers := make([]relay.Peer, 0, len(options.Users))
	for i, user := range options.Users {
		if user.Password == "" {
			return nil, fmt.Errorf("tsubasa inbound: user[%d] missing password", i)
		}
		name := user.Name
		if name == "" {
			name = fmt.Sprintf("user-%d", i)
		}
		peers = append(peers, relay.Peer{
			Name:        name,
			PSK:         crypto.DerivePSK(user.Password),
			StreamsOnly: true,
		})
	}

	cfg := relay.Config{
		PSK:     psk,
		Peers:   peers,
		Win:     win,
		MaxWire: mtu,
		Policy:  pol,
		Idle:    time.Duration(options.IdleTimeout),
		FEC: relay.FECConfig{
			Enabled:        boolOr(options.FEC, false),
			MaxGen:         fecGen,
			MinRedundancy:  options.FECMin,
			MaxRedundancy:  options.FECMax,
			ResidualTarget: fecTarget,
			HARQ:           boolOr(options.HARQ, true),
		},
		Workers:          options.Workers,
		Obfs:             options.Obfs,
		ObfsPrefix:       strings.ToLower(strings.TrimSpace(options.ObfsPrefix)),
		Look:             strings.ToLower(strings.TrimSpace(options.Look)),
		LookTarget:       options.LookTarget,
		Transport:        transport,
		Reorder:          boolOr(options.Reorder, true),
		ReorderHold:      time.Duration(options.ReorderHold) * time.Millisecond,
		ReorderDepth:     options.ReorderDepth,
		Logger:           newRelayLogger(logger),
		Streams:          true,
		NoTailRepair:     options.NoTailRepair,
		StreamWindow:     streamWindow,
		ConnWindow:       connWindow,
		MaxRate:          maxRate,
		StreamSendBuffer: options.StreamSendBuffer,
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("tsubasa inbound: %w", err)
	}

	h := &Inbound{
		Adapter:   inbound.NewAdapter(C.TypeTsubasa, tag),
		ctx:       ctx,
		router:    router,
		logger:    logger,
		options:   options,
		cfg:       cfg,
		transport: transport,
	}
	h.listener = listener.New(listener.Options{
		Context: ctx,
		Logger:  logger,
		Listen:  options.ListenOptions,
	})
	return h, nil
}

func (h *Inbound) ListenAddr() net.Addr {
	h.mu.Lock()
	wire := h.wire
	h.mu.Unlock()
	if wire == nil {
		return nil
	}
	return wire.LocalAddr()
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}

	var (
		wire      relay.PacketWire
		closeWire func() error
		err       error
	)

	if h.options.PortRange != "" || h.transport == "faketcp" {
		listenIP := h.options.Listen.Build(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
		portSpec := strings.TrimSpace(h.options.PortRange)
		if portSpec == "" {
			portSpec = strconv.Itoa(int(h.options.ListenPort))
		}
		listenAddr := net.JoinHostPort(listenIP.String(), portSpec)
		wire, err = relay.ListenWire(listenAddr, h.transport, h.options.Workers > 1)
		if err != nil {
			return E.Cause(err, "listen tsubasa wire on ", listenAddr)
		}
		closeWire = wire.Close
		h.logger.Info("tsubasa server started at ", listenAddr)
	} else {
		packetConn, listenErr := h.listener.ListenUDP()
		if listenErr != nil {
			return listenErr
		}
		udpConn, ok := packetConn.(*net.UDPConn)
		if !ok {
			_ = packetConn.Close()
			return errors.New("tsubasa inbound requires *net.UDPConn listener")
		}
		wire = udpConn
		closeWire = h.listener.Close
	}

	h.mu.Lock()
	h.wire = wire
	h.localAddr = M.SocksaddrFromNet(wire.LocalAddr()).Unwrap()
	h.mu.Unlock()

	cfg := h.cfg
	cfg.StreamHandler = h.handleStream
	cfg.UDPHandler = h.handleUDP

	srv := relay.NewStreamOnlyServer(wire, cfg)
	runCtx, runCancel := context.WithCancel(h.ctx)
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		if runErr := srv.Run(runCtx); runErr != nil && !errors.Is(runErr, context.Canceled) && !E.IsClosed(runErr) {
			h.logger.Error("tsubasa server exited: ", runErr)
		}
	}()

	scope.Add(func() error {
		runCancel()
		closeErr := closeWire()
		select {
		case <-runDone:
		case <-time.After(3 * time.Second):
		}
		return closeErr
	})
	return nil
}

func (h *Inbound) handleStream(ctx context.Context, conn net.Conn, target, user string, source netip.AddrPort) {
	routeCtx := log.ContextWithNewID(ctx)
	destination := M.ParseSocksaddr(target)
	if !destination.IsValid() || destination.Port == 0 {
		h.logger.DebugContext(routeCtx, "tsubasa invalid stream target: ", target)
		_ = conn.Close()
		return
	}

	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.options.Detour
	metadata.OriginDestination = h.localAddr
	if source.IsValid() {
		metadata.Source = M.SocksaddrFromNetIP(source).Unwrap()
	}
	metadata.Destination = destination
	if user != "" {
		metadata.User = user
		h.logger.InfoContext(routeCtx, "[", user, "] inbound connection to ", destination)
	} else {
		h.logger.InfoContext(routeCtx, "inbound connection to ", destination)
	}
	h.router.RouteConnectionEx(routeCtx, conn, metadata, nil)
}

func (h *Inbound) handleUDP(ctx context.Context, flow relay.DatagramFlow, target, user string, source netip.AddrPort) {
	routeCtx := log.ContextWithNewID(ctx)
	destination := M.ParseSocksaddr(target)
	if !destination.IsValid() || destination.Port == 0 {
		h.logger.DebugContext(routeCtx, "tsubasa invalid UDP target: ", target)
		_ = flow.Close()
		return
	}

	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.options.Detour
	metadata.OriginDestination = h.localAddr
	if source.IsValid() {
		metadata.Source = M.SocksaddrFromNetIP(source).Unwrap()
	}
	metadata.Destination = destination
	if user != "" {
		metadata.User = user
		h.logger.InfoContext(routeCtx, "[", user, "] inbound packet connection to ", destination)
	} else {
		h.logger.InfoContext(routeCtx, "inbound packet connection to ", destination)
	}

	localAddr := net.Addr(&net.UDPAddr{})
	if addr := h.ListenAddr(); addr != nil {
		localAddr = addr
	}
	packetConn := &inboundPacketConn{
		flow:        flow,
		destination: destination,
		localAddr:   localAddr,
	}
	h.router.RoutePacketConnectionEx(routeCtx, packetConn, metadata, nil)
}
