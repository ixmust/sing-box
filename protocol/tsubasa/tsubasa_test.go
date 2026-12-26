package tsubasa_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tsubasa"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type tsubasaTestRouter struct {
	adapter.Router

	mu      sync.Mutex
	lastTCP adapter.InboundContext
	lastUDP adapter.InboundContext
}

func (r *tsubasaTestRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.mu.Lock()
	r.lastTCP = metadata
	r.mu.Unlock()

	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	targetConn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", metadata.Destination.String())
	if err != nil {
		return
	}
	defer targetConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, conn)
		if cw, ok := targetConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, targetConn)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func (r *tsubasaTestRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.mu.Lock()
	r.lastUDP = metadata
	r.mu.Unlock()

	defer func() {
		_ = conn.Close()
		if onClose != nil {
			onClose(nil)
		}
	}()

	udpSocket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer udpSocket.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		readBuf := make([]byte, 65535)
		for {
			n, from, rerr := udpSocket.ReadFrom(readBuf)
			if rerr != nil {
				return
			}
			b := buf.NewSize(n)
			_, _ = b.Write(readBuf[:n])
			if werr := conn.WritePacket(b, M.SocksaddrFromNet(from).Unwrap()); werr != nil {
				return
			}
		}
	}()

	for {
		b := buf.NewPacket()
		dest, rerr := conn.ReadPacket(b)
		if rerr != nil {
			b.Release()
			break
		}
		udpAddr := net.UDPAddrFromAddrPort(dest.AddrPort())
		_, _ = udpSocket.WriteTo(b.Bytes(), udpAddr)
		b.Release()
	}
	_ = udpSocket.Close()
	<-done
}

func startTCPEcho(t *testing.T) (M.Socksaddr, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return M.SocksaddrFromNet(ln.Addr()).Unwrap(), func() { _ = ln.Close() }
}

func startUDPEcho(t *testing.T, prefix string) (M.Socksaddr, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			reply := append([]byte(prefix), b[:n]...)
			_, _ = pc.WriteTo(reply, from)
		}
	}()
	return M.SocksaddrFromNet(pc.LocalAddr()).Unwrap(), func() { _ = pc.Close() }
}

func boolPtr(v bool) *bool { return &v }

func TestJSONUnmarshalTsubasaOptions(t *testing.T) {
	inReg := inbound.NewRegistry()
	tsubasa.RegisterInbound(inReg)
	inCtx := service.ContextWith[option.InboundOptionsRegistry](context.Background(), inReg)

	inRaw := `{"type":"tsubasa","tag":"ts-in","listen":"127.0.0.1","listen_port":30000,"password":"shared-secret","users":[{"name":"alice","password":"alice-secret"}],"port_range":"30000-30003","obfs":true,"obfs_prefix":"tls","fec":true,"max_rate":"100M","stream_window":"8M","conn_window":"32M"}`
	var in option.Inbound
	if err := in.UnmarshalJSONContext(inCtx, []byte(inRaw)); err != nil {
		t.Fatal(err)
	}
	inOpts, ok := in.Options.(*option.TsubasaInboundOptions)
	if !ok {
		t.Fatalf("unexpected inbound options type: %T", in.Options)
	}
	if inOpts.Password != "shared-secret" || len(inOpts.Users) != 1 || inOpts.Users[0].Name != "alice" || inOpts.PortRange != "30000-30003" || !inOpts.Obfs || inOpts.ObfsPrefix != "tls" || inOpts.MaxRate != "100M" {
		t.Fatalf("unexpected decoded inbound opts: %+v", inOpts)
	}

	outReg := outbound.NewRegistry()
	tsubasa.RegisterOutbound(outReg)
	outCtx := service.ContextWith[option.OutboundOptionsRegistry](context.Background(), outReg)

	outRaw := `{"type":"tsubasa","tag":"ts-out","server":"127.0.0.1","server_port":30000,"password":"shared-secret","obfs":true,"obfs_prefix":"tls","fec":true,"port_range":"30000-30003","port_hop":30,"paths":2,"cc":true,"stream_window":"8M","conn_window":"32M"}`
	var out option.Outbound
	if err := out.UnmarshalJSONContext(outCtx, []byte(outRaw)); err != nil {
		t.Fatal(err)
	}
	outOpts, ok := out.Options.(*option.TsubasaOutboundOptions)
	if !ok {
		t.Fatalf("unexpected outbound options type: %T", out.Options)
	}
	if outOpts.Server != "127.0.0.1" || outOpts.ServerPort != 30000 || outOpts.Password != "shared-secret" || !outOpts.Obfs || outOpts.PortRange != "30000-30003" || outOpts.PortHop != 30 || outOpts.Paths != 2 || !outOpts.CC {
		t.Fatalf("unexpected decoded outbound opts: %+v", outOpts)
	}
}

func TestTsubasaValidationErrors(t *testing.T) {
	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()

	if _, err := tsubasa.NewOutbound(ctx, nil, logger, "bad", option.TsubasaOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 30000},
	}); err == nil {
		t.Fatal("expected error for missing password")
	}

	if _, err := tsubasa.NewOutbound(ctx, nil, logger, "bad", option.TsubasaOutboundOptions{
		DialerOptions: option.DialerOptions{Detour: option.OutboundReference{Tag: "upstream"}},
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 30000},
		Password:      "secret",
	}); err == nil {
		t.Fatal("expected error for detour")
	}

	if _, err := tsubasa.NewOutbound(ctx, nil, logger, "bad", option.TsubasaOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 30000},
		Password:      "secret",
		Transport:     "tcp",
	}); err == nil {
		t.Fatal("expected error for transport=tcp")
	}

	if _, err := tsubasa.NewInbound(ctx, nil, logger, "bad-in", option.TsubasaInboundOptions{}); err == nil {
		t.Fatal("expected error for inbound without password or users")
	}
}

func TestTsubasaInboundOutboundTCPE2E(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	cases := []struct {
		name       string
		obfs       bool
		obfsPrefix string
		fec        bool
		users      []option.TsubasaUser
		clientPass string
		wantUser   string
	}{
		{
			name:       "shared-password",
			clientPass: "tsubasa-shared-pass",
		},
		{
			name:       "obfs-tls-fec",
			obfs:       true,
			obfsPrefix: "tls",
			fec:        true,
			clientPass: "tsubasa-obfs-fec-pass",
		},
		{
			name: "multi-user-alice",
			users: []option.TsubasaUser{
				{Name: "alice", Password: "alice-password-123"},
				{Name: "bob", Password: "bob-password-456"},
			},
			clientPass: "alice-password-123",
			wantUser:   "alice",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			logger := log.NewNOPFactory().Logger()
			router := &tsubasaTestRouter{}
			listenIP := badoption.Addr(netip.MustParseAddr("127.0.0.1"))

			inOpts := option.TsubasaInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     &listenIP,
					ListenPort: 0,
				},
				Obfs:       tc.obfs,
				ObfsPrefix: tc.obfsPrefix,
				FEC:        boolPtr(tc.fec),
				Users:      tc.users,
			}
			if len(tc.users) == 0 {
				inOpts.Password = tc.clientPass
			}

			rawIn, err := tsubasa.NewInbound(ctx, router, logger, "ts-in", inOpts)
			if err != nil {
				t.Fatal(err)
			}
			in := rawIn.(*tsubasa.Inbound)
			scope := adapter.NewScope(ctx, logger)
			if err := in.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			defer scope.Close()

			port := uint16(in.ListenAddr().(*net.UDPAddr).Port)
			rawOut, err := tsubasa.NewOutbound(ctx, router, logger, "ts-out", option.TsubasaOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: port,
				},
				Password:   tc.clientPass,
				Obfs:       tc.obfs,
				ObfsPrefix: tc.obfsPrefix,
				FEC:        boolPtr(tc.fec),
				Calibrate:  boolPtr(false),
				PMTU:       boolPtr(false),
			})
			if err != nil {
				t.Fatal(err)
			}
			out := rawOut.(*tsubasa.Outbound)
			defer out.Close()

			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			conn, err := out.DialContext(dialCtx, N.NetworkTCP, echoAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

			payload := bytes.Repeat([]byte("sing-box-tsubasa-reliable-stream-"), 2048)
			errCh := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				errCh <- werr
			}()
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("echoed TCP payload mismatch")
			}

			router.mu.Lock()
			meta := router.lastTCP
			router.mu.Unlock()
			if meta.Inbound != "ts-in" || meta.InboundType != "tsubasa" || meta.Destination != echoAddr || meta.User != tc.wantUser {
				t.Fatalf("unexpected metadata: %+v", meta)
			}
		})
	}
}

func TestTsubasaInboundOutboundUDPE2E(t *testing.T) {
	echo1, stop1 := startUDPEcho(t, "u1:")
	defer stop1()
	echo2, stop2 := startUDPEcho(t, "u2:")
	defer stop2()

	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	router := &tsubasaTestRouter{}
	listenIP := badoption.Addr(netip.MustParseAddr("127.0.0.1"))

	rawIn, err := tsubasa.NewInbound(ctx, router, logger, "ts-udp-in", option.TsubasaInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenIP,
			ListenPort: 0,
		},
		Password: "tsubasa-udp-password",
		Obfs:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := rawIn.(*tsubasa.Inbound)
	scope := adapter.NewScope(ctx, logger)
	if err := in.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	defer scope.Close()

	port := uint16(in.ListenAddr().(*net.UDPAddr).Port)
	rawOut, err := tsubasa.NewOutbound(ctx, router, logger, "ts-udp-out", option.TsubasaOutboundOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: port,
		},
		Password:  "tsubasa-udp-password",
		Obfs:      true,
		Calibrate: boolPtr(false),
		PMTU:      boolPtr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := rawOut.(*tsubasa.Outbound)
	defer out.Close()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	pc, err := out.ListenPacket(dialCtx, echo1)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(10 * time.Second))

	for _, tc := range []struct {
		target M.Socksaddr
		msg    string
		want   string
	}{
		{echo1, "hello-udp-1", "u1:hello-udp-1"},
		{echo2, "hello-udp-2", "u2:hello-udp-2"},
		{echo1, "hello-udp-3", "u1:hello-udp-3"},
	} {
		if _, err := pc.WriteTo([]byte(tc.msg), tc.target.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 256)
		n, from, err := pc.ReadFrom(reply)
		if err != nil {
			t.Fatal(err)
		}
		if string(reply[:n]) != tc.want {
			t.Fatalf("got %q, want %q", string(reply[:n]), tc.want)
		}
		if M.SocksaddrFromNet(from).Unwrap() != tc.target {
			t.Fatalf("from %v, want %v", from, tc.target)
		}
	}
}

func findFreeUDPPortPair(t *testing.T) (uint16, uint16) {
	t.Helper()
	for base := 41000; base < 45000; base += 2 {
		c1, err1 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base})
		if err1 != nil {
			continue
		}
		c2, err2 := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: base + 1})
		if err2 != nil {
			_ = c1.Close()
			continue
		}
		_ = c1.Close()
		_ = c2.Close()
		return uint16(base), uint16(base + 1)
	}
	t.Fatal("failed to find two contiguous free UDP ports")
	return 0, 0
}

func TestTsubasaInboundPortRangeE2E(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	p1, p2 := findFreeUDPPortPair(t)
	portRange := fmt.Sprintf("%d-%d", p1, p2)

	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	router := &tsubasaTestRouter{}
	listenIP := badoption.Addr(netip.MustParseAddr("127.0.0.1"))

	rawIn, err := tsubasa.NewInbound(ctx, router, logger, "ts-range-in", option.TsubasaInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen: &listenIP,
		},
		Password:  "range-secret",
		PortRange: portRange,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := rawIn.(*tsubasa.Inbound)
	scope := adapter.NewScope(ctx, logger)
	if err := in.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	defer scope.Close()

	// Connect to the second port in the range to prove multi-port listener works.
	rawOut, err := tsubasa.NewOutbound(ctx, router, logger, "ts-range-out", option.TsubasaOutboundOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: p2,
		},
		Password:  "range-secret",
		PortRange: portRange,
		Calibrate: boolPtr(false),
		PMTU:      boolPtr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	out := rawOut.(*tsubasa.Outbound)
	defer out.Close()

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := out.DialContext(dialCtx, N.NetworkTCP, echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	msg := []byte("port-range-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q, want %q", got, msg)
	}
}

func TestFullBoxIntegrationCNSAndTsubasa(t *testing.T) {
	echoAddr, stopEcho := startTCPEcho(t)
	defer stopEcho()

	// Allocate two ephemeral ports for CNS and Tsubasa inbounds inside one full sing-box instance.
	tcpProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cnsPort := uint16(tcpProbe.Addr().(*net.TCPAddr).Port)
	_ = tcpProbe.Close()

	udpProbe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	tsubasaPort := uint16(udpProbe.LocalAddr().(*net.UDPAddr).Port)
	_ = udpProbe.Close()

	cfgJSON := fmt.Sprintf(`{
		"log": {"level": "error"},
		"inbounds": [
			{
				"type": "cns",
				"tag": "cns-in",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"password": "box-cns-password",
				"udp": true
			},
			{
				"type": "tsubasa",
				"tag": "tsubasa-in",
				"listen": "127.0.0.1",
				"listen_port": %d,
				"password": "box-tsubasa-password",
				"obfs": true
			}
		],
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{
				"type": "cns",
				"tag": "cns-out",
				"server": "127.0.0.1",
				"server_port": %d,
				"password": "box-cns-password",
				"udp": true
			},
			{
				"type": "tsubasa",
				"tag": "tsubasa-out",
				"server": "127.0.0.1",
				"server_port": %d,
				"password": "box-tsubasa-password",
				"obfs": true,
				"calibrate": false,
				"pmtu": false
			}
		],
		"route": {
			"final": "direct"
		}
	}`, cnsPort, tsubasaPort, cnsPort, tsubasaPort)

	ctx := include.Context(context.Background())
	var opts option.Options
	if err := opts.UnmarshalJSONContext(ctx, []byte(cfgJSON)); err != nil {
		t.Fatalf("unmarshal full config: %v", err)
	}

	instance, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := instance.Start(); err != nil {
		t.Fatalf("instance.Start: %v", err)
	}
	defer instance.Close()

	for _, tag := range []string{"cns-out", "tsubasa-out"} {
		t.Run(tag, func(t *testing.T) {
			ob, loaded := instance.Outbound().Outbound(tag)
			if !loaded {
				t.Fatalf("outbound %q not found", tag)
			}
			dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			conn, err := ob.DialContext(dialCtx, N.NetworkTCP, echoAddr)
			if err != nil {
				t.Fatalf("dial via %s: %v", tag, err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

			msg := []byte("full-box-integration-" + tag)
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("got %q, want %q", got, msg)
			}
		})
	}
}
