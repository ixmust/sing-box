package cns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

type cnsTestRouter struct {
	adapter.Router

	mu      sync.Mutex
	lastTCP adapter.InboundContext
	lastUDP adapter.InboundContext
}

func (r *cnsTestRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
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

func (r *cnsTestRouter) RoutePacketConnectionEx(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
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

func startTCPEchoServer(t *testing.T) (M.Socksaddr, func()) {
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

func startUDPEchoServer(t *testing.T, prefix string) (M.Socksaddr, func()) {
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

func generateTestCertPEM(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return string(certPEM), string(keyPEM)
}

func TestJSONUnmarshalCNSInbound(t *testing.T) {
	registry := inbound.NewRegistry()
	RegisterInbound(registry)
	ctx := service.ContextWith[option.InboundOptionsRegistry](context.Background(), registry)

	raw := `{"type":"cns","tag":"cns-in","listen":"127.0.0.1","listen_port":23333,"key":"Meng","password":"secret","flag":"httpUDP","udp":true}`
	var in option.Inbound
	if err := in.UnmarshalJSONContext(ctx, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	opts, ok := in.Options.(*option.CNSInboundOptions)
	if !ok {
		t.Fatalf("unexpected options type: %T", in.Options)
	}
	if opts.ListenPort != 23333 || opts.Key != "Meng" || opts.Password != "secret" || opts.Flag != "httpUDP" || !opts.UDP {
		t.Fatalf("unexpected decoded opts: %+v", opts)
	}
}

func TestCNSInboundOutboundTCPE2E(t *testing.T) {
	echoAddr, stopEcho := startTCPEchoServer(t)
	defer stopEcho()

	cases := []struct {
		name     string
		password string
		key      string
		headers  badoption.HTTPHeader
		useTLS   bool
	}{
		{
			name:     "encrypted-custom-key-camouflage",
			password: "cns-e2e-password",
			key:      "X-Target",
			headers:  badoption.HTTPHeader{"Host": {"m.baidu.com"}},
		},
		{
			name:     "plaintext-default-key",
			password: "",
			key:      "",
		},
		{
			name:     "tls-encrypted",
			password: "cns-tls-password",
			key:      "Meng",
			useTLS:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			logger := log.NewNOPFactory().Logger()
			router := &cnsTestRouter{}

			listenAddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
			inOpts := option.CNSInboundOptions{
				ListenOptions: option.ListenOptions{
					Listen:     &listenAddr,
					ListenPort: 0,
				},
				Key:      tc.key,
				Password: tc.password,
				UDP:      true,
			}
			var outTLS *option.OutboundTLSOptions
			if tc.useTLS {
				certPEM, keyPEM := generateTestCertPEM(t)
				inOpts.TLS = &option.InboundTLSOptions{
					Enabled:     true,
					Certificate: badoption.Listable[string]{certPEM},
					Key:         badoption.Listable[string]{keyPEM},
				}
				outTLS = &option.OutboundTLSOptions{
					Enabled:    true,
					ServerName: "localhost",
					Insecure:   true,
				}
			}

			rawIn, err := NewInbound(ctx, router, logger, "cns-in", inOpts)
			if err != nil {
				t.Fatal(err)
			}
			in := rawIn.(*Inbound)
			scope := adapter.NewScope(ctx, logger)
			if err := in.Start(adapter.StartStateStart, scope); err != nil {
				t.Fatal(err)
			}
			defer scope.Close()

			boundPort := uint16(in.listener.TCPListener().Addr().(*net.TCPAddr).Port)
			rawOut, err := NewOutbound(ctx, router, logger, "cns-out", option.CNSOutboundOptions{
				ServerOptions: option.ServerOptions{
					Server:     "127.0.0.1",
					ServerPort: boundPort,
				},
				Key:      tc.key,
				Password: tc.password,
				UDP:      true,
				Headers:  tc.headers,
				OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
					TLS: outTLS,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			out := rawOut.(*Outbound)

			dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			conn, err := out.DialContext(dialCtx, N.NetworkTCP, echoAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()

			payload := bytes.Repeat([]byte("hello-sing-box-cns-stream!"), 512)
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
			if meta.Inbound != "cns-in" || meta.InboundType != "cns" || meta.Destination != echoAddr {
				t.Fatalf("unexpected metadata: %+v", meta)
			}

			if tc.password != "" {
				badOutRaw, err := NewOutbound(ctx, router, logger, "cns-bad", option.CNSOutboundOptions{
					ServerOptions: option.ServerOptions{
						Server:     "127.0.0.1",
						ServerPort: boundPort,
					},
					Key:      tc.key,
					Password: "wrong-password",
					OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
						TLS: outTLS,
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				badConn, err := badOutRaw.(*Outbound).DialContext(dialCtx, N.NetworkTCP, echoAddr)
				if err == nil {
					_ = badConn.Close()
					t.Fatal("expected wrong password handshake to fail")
				}
			}
		})
	}
}

func TestCNSInboundOutboundUDPE2E(t *testing.T) {
	echo1, stop1 := startUDPEchoServer(t, "s1:")
	defer stop1()
	echo2, stop2 := startUDPEchoServer(t, "s2:")
	defer stop2()

	ctx := context.Background()
	logger := log.NewNOPFactory().Logger()
	router := &cnsTestRouter{}

	listenAddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	rawIn, err := NewInbound(ctx, router, logger, "cns-udp-in", option.CNSInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenAddr,
			ListenPort: 0,
		},
		Password: "udp-e2e-password",
		UDP:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := rawIn.(*Inbound)
	scope := adapter.NewScope(ctx, logger)
	if err := in.Start(adapter.StartStateStart, scope); err != nil {
		t.Fatal(err)
	}
	defer scope.Close()

	boundPort := uint16(in.listener.TCPListener().Addr().(*net.TCPAddr).Port)
	rawOut, err := NewOutbound(ctx, router, logger, "cns-udp-out", option.CNSOutboundOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: boundPort,
		},
		Password: "udp-e2e-password",
		UDP:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := rawOut.(*Outbound)

	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	pc, err := out.ListenPacket(dialCtx, echo1)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))

	for _, tc := range []struct {
		target M.Socksaddr
		msg    string
		want   string
	}{
		{echo1, "ping-one", "s1:ping-one"},
		{echo2, "ping-two", "s2:ping-two"},
		{echo1, "ping-three", "s1:ping-three"},
	} {
		if _, err := pc.WriteTo([]byte(tc.msg), tc.target.UDPAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 256)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if string(buf[:n]) != tc.want {
			t.Fatalf("got %q, want %q", string(buf[:n]), tc.want)
		}
		if M.SocksaddrFromNet(from).Unwrap() != tc.target {
			t.Fatalf("from %v, want %v", from, tc.target)
		}
	}

	// Verify UDP rejection when inbound has udp=false.
	rawNoUDP, err := NewInbound(ctx, router, logger, "cns-noudp", option.CNSInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenAddr,
			ListenPort: 0,
		},
		Password: "udp-e2e-password",
		UDP:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	noUDPIn := rawNoUDP.(*Inbound)
	scope2 := adapter.NewScope(ctx, logger)
	if err := noUDPIn.Start(adapter.StartStateStart, scope2); err != nil {
		t.Fatal(err)
	}
	defer scope2.Close()

	noUDPPort := uint16(noUDPIn.listener.TCPListener().Addr().(*net.TCPAddr).Port)
	rawOut2, err := NewOutbound(ctx, router, logger, "cns-udp-out2", option.CNSOutboundOptions{
		ServerOptions: option.ServerOptions{
			Server:     "127.0.0.1",
			ServerPort: noUDPPort,
		},
		Password: "udp-e2e-password",
		UDP:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if badPC, err := rawOut2.(*Outbound).ListenPacket(dialCtx, echo1); err == nil {
		_ = badPC.Close()
		t.Fatal("expected UDP tunnel to be rejected when inbound udp=false")
	}
}
