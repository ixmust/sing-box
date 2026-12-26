package cns

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func TestXorcryptKeepsStreamPosition(t *testing.T) {
	password := []byte("key")
	plain := []byte("CNS stream payload")
	encrypted := append([]byte(nil), plain...)

	sub := Xorcrypt(encrypted[:5], password, 0)
	Xorcrypt(encrypted[5:], password, sub)
	if string(encrypted) == string(plain) {
		t.Fatal("ciphertext unexpectedly equals plaintext")
	}

	sub = Xorcrypt(encrypted[:2], password, 0)
	sub = Xorcrypt(encrypted[2:11], password, sub)
	Xorcrypt(encrypted[11:], password, sub)
	if string(encrypted) != string(plain) {
		t.Fatalf("round trip = %q, want %q", encrypted, plain)
	}
}

func TestEncryptDecryptHost(t *testing.T) {
	if got := EncryptHost("example.com:443", ""); got != "example.com:443" {
		t.Fatalf("unencrypted host = %q", got)
	}
	got := EncryptHost("example.com:443", "key")
	data, err := base64.StdEncoding.DecodeString(got)
	if err != nil {
		t.Fatal(err)
	}
	Xorcrypt(data, []byte("key"), 0)
	if string(data) != "example.com:443\x00" {
		t.Fatalf("decoded host = %q", data)
	}
	roundTrip, err := DecryptHost(got, "key")
	if err != nil || roundTrip != "example.com:443" {
		t.Fatalf("DecryptHost = %q, %v", roundTrip, err)
	}
}

func TestRequestHeaderCamouflageAndKeyHostOrder(t *testing.T) {
	h := &Outbound{
		serverHost: "cns.example",
		key:        "Host",
		password:   "secret",
		flag:       defaultCnsFlag,
		headers: map[string]string{
			"host": "camouflage.example",
		},
	}
	dst := M.ParseSocksaddrHostPort("target.example", 443)
	header, err := h.requestHeader(dst, false)
	if err != nil {
		t.Fatal(err)
	}
	wantPrefix := "CONNECT camouflage.example:443 HTTP/1.1\r\nHost: " + EncryptHost("target.example:443", "secret") + "\r\n"
	if !strings.HasPrefix(header, wantPrefix) {
		t.Fatalf("header = %q, want prefix %q", header, wantPrefix)
	}
	if strings.Count(strings.ToLower(header), "host: camouflage.example\r\n") != 1 {
		t.Fatalf("camouflage Host not applied once: %q", header)
	}

	h2 := &Outbound{
		serverHost: "cns.example",
		key:        defaultCnsKey,
		flag:       defaultCnsFlag,
	}
	header2, err := h2.requestHeader(dst, true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(header2, "CONNECT / HTTP/1.1\r\n") {
		t.Fatalf("default connect target = %q", header2)
	}
	if !strings.Contains(header2, defaultCnsFlag+"\r\n") {
		t.Fatalf("UDP flag missing: %q", header2)
	}
}

func TestHandshakePreservesBufferedTunnelData(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	h := &Outbound{
		serverHost: "127.0.0.1",
		key:        defaultCnsKey,
		password:   "secret",
		flag:       defaultCnsFlag,
	}

	const tunnelPayload = "first bytes after CNS response"
	serverErr := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(serverRaw)
		var req strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			req.WriteString(line)
			if strings.HasSuffix(req.String(), "\r\n\r\n") {
				break
			}
		}
		enc := []byte(tunnelPayload)
		Xorcrypt(enc, []byte("secret"), 0)
		resp := append([]byte("HTTP/1.1 200 Connection established\r\nConnection: keep-alive\r\n\r\n"), enc...)
		_, err := serverRaw.Write(resp)
		serverErr <- err
	}()

	conn, err := h.shakeHand(context.Background(), clientRaw, M.ParseSocksaddrHostPort("target.example", 443), false)
	if err != nil {
		t.Fatal(err)
	}
	cnsConn := NewCnsConn(conn, "secret")
	got := make([]byte, len(tunnelPayload))
	if _, err := io.ReadFull(cnsConn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != tunnelPayload {
		t.Fatalf("got %q, want %q", got, tunnelPayload)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestUDPPacketConnIPv4AndIPv6(t *testing.T) {
	clientRaw, serverRaw := net.Pipe()
	defer clientRaw.Close()
	defer serverRaw.Close()

	client := NewUDPPacketConn(clientRaw, "udp-password", nil)
	server := NewUDPPacketConn(serverRaw, "udp-password", nil)

	cases := []struct {
		name    string
		dst     M.Socksaddr
		payload string
	}{
		{"IPv4", M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 53), "ipv4 dns payload"},
		{"IPv6", M.SocksaddrFrom(netip.MustParseAddr("2001:4860:4860::8888"), 5353), "ipv6 dns payload"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			errCh := make(chan error, 1)
			go func() {
				b := buf.NewSize(len(tc.payload))
				b.Write([]byte(tc.payload))
				errCh <- client.WritePacket(b, tc.dst)
			}()

			recv := buf.NewSize(256)
			defer recv.Release()
			addr, err := server.ReadPacket(recv)
			if err != nil {
				t.Fatal(err)
			}
			if err := <-errCh; err != nil {
				t.Fatal(err)
			}
			if string(recv.Bytes()) != tc.payload {
				t.Fatalf("payload = %q, want %q", recv.Bytes(), tc.payload)
			}
			if addr != tc.dst {
				t.Fatalf("addr = %v, want %v", addr, tc.dst)
			}
		})
	}
}

func TestJSONUnmarshalCNSOutbound(t *testing.T) {
	registry := outbound.NewRegistry()
	RegisterOutbound(registry)
	ctx := service.ContextWith[option.OutboundOptionsRegistry](context.Background(), registry)

	raw := `{"type":"cns","tag":"proxy","server":"1.2.3.4","server_port":23333,"key":"Meng","password":"secret","flag":"httpUDP","udp":true,"headers":{"Host":"camouflage.example"}}`
	var ob option.Outbound
	if err := ob.UnmarshalJSONContext(ctx, []byte(raw)); err != nil {
		t.Fatal(err)
	}
	opts, ok := ob.Options.(*option.CNSOutboundOptions)
	if !ok {
		t.Fatalf("unexpected options type: %T", ob.Options)
	}
	if opts.Server != "1.2.3.4" || opts.ServerPort != 23333 || opts.Password != "secret" || !opts.UDP {
		t.Fatalf("unexpected decoded opts: %+v", opts)
	}
	if got := opts.Headers["Host"]; len(got) != 1 || got[0] != "camouflage.example" {
		t.Fatalf("unexpected headers: %+v (type %T)", opts.Headers, badoption.HTTPHeader{})
	}
}

func TestHandshakeTimeout(t *testing.T) {
	for _, tc := range []struct {
		name        string
		udp         bool
		readRequest bool
		timeout     time.Duration
	}{
		{"stalled-response", false, true, 0},
		{"stalled-write", true, false, 0},
		{"shorter-parent", true, true, 200 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			// Guard the test even if the handshake timer is removed.
			client.SetDeadline(time.Now().Add(C.TCPConnectTimeout + 3*time.Second))
			if tc.readRequest {
				go io.Copy(io.Discard, server)
			}
			ctx := context.Background()
			limit := C.TCPConnectTimeout
			if tc.timeout > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
				limit = tc.timeout
			}
			h := &Outbound{serverHost: "localhost", key: defaultCnsKey, flag: defaultCnsFlag}
			start := time.Now()
			conn, err := h.shakeHand(ctx, client, M.ParseSocksaddr("192.0.2.1:443"), tc.udp)
			if conn != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > limit+2*time.Second {
				t.Fatalf("expected bounded handshake, got %v, %v after %s", conn, err, time.Since(start))
			}
		})
	}
}

func TestRejectedHandshakeClosesTransport(t *testing.T) {
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		t.Run(network, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			closed := make(chan error, 1)
			go func() {
				c, err := listener.Accept()
				if err != nil {
					closed <- err
					return
				}
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						closed <- err
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, err = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
				if err == nil {
					_, err = r.ReadByte()
				}
				closed <- err
			}()

			h := &Outbound{
				logger: log.NewNOPFactory().Logger(), dialer: N.SystemDialer,
				serverAddr: M.ParseSocksaddr(listener.Addr().String()),
				serverHost: "localhost", key: defaultCnsKey, flag: defaultCnsFlag, udp: true,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := h.DialContext(ctx, network, M.ParseSocksaddr("192.0.2.1:443"))
			if conn != nil || err == nil || !strings.Contains(err.Error(), "403 Forbidden") {
				t.Fatalf("expected rejection, got %v, %v", conn, err)
			}
			if err = <-closed; err != io.EOF {
				t.Fatalf("expected closed transport, got %v", err)
			}
		})
	}
}
