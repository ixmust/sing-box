package cns

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestDualStackTunnel(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			v4, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer v4.Close()
			port := uint16(v4.Addr().(*net.TCPAddr).Port)
			primary := M.ParseSocksaddrHostPort("::1", port)
			h := &Outbound{logger: log.NewNOPFactory().Logger(), dialer: N.SystemDialer, serverAddr: primary,
				fallbackAddr: M.ParseSocksaddr(v4.Addr().String()), serverHost: "::1", key: defaultCnsKey, flag: defaultCnsFlag, udp: true}
			dst := M.ParseSocksaddr("192.0.2.1:443")
			seen := make(chan string, 8)
			listen6 := func() net.Listener {
				l, e := net.Listen("tcp6", primary.String())
				if e != nil {
					t.Skipf("IPv6 loopback unavailable: %v", e)
				}
				return l
			}
			serve := func(l net.Listener, label string, stall bool) {
				go func() {
					for {
						c, e := l.Accept()
						if e != nil {
							return
						}
						c.SetDeadline(time.Now().Add(6 * time.Second))
						r := bufio.NewReader(c)
						isUDP := false
						for {
							line, err := r.ReadString('\n')
							if err != nil {
								c.Close()
								return
							}
							if line == "\r\n" {
								break
							}
							if line == defaultCnsFlag+"\r\n" {
								isUDP = true
							}
						}
						if isUDP != (network == "udp") {
							label = "wrong tunnel type"
						}
						seen <- label
						if !stall {
							io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
						}
						io.Copy(io.Discard, r)
						c.Close()
					}
				}()
			}
			serve(v4, "v4", false)
			dial := func(want ...string) {
				t.Helper()
				ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				defer cancel()
				c, err := h.DialContext(ctx, network, dst)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				for _, expected := range want {
					select {
					case got := <-seen:
						if got != expected {
							t.Fatalf("got %s want %s", got, expected)
						}
					case <-ctx.Done():
						t.Fatal("missing handshake")
					}
				}
			}
			v6 := listen6()
			serve(v6, "v6", false)
			dial("v6")
			v6.Close()
			dial("v4")
			stalled := listen6()
			serve(stalled, "stall", true)
			start := time.Now()
			dial("stall", "v4")
			if elapsed := time.Since(start); elapsed < 1800*time.Millisecond || elapsed > 4*time.Second {
				t.Fatalf("fallback took %v", elapsed)
			}
			stalled.Close()
			restored := listen6()
			defer restored.Close()
			serve(restored, "restored", false)
			dial("restored")
			canceled, cancel := context.WithCancel(context.Background())
			cancel()
			if _, err := h.DialContext(canceled, network, dst); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			select {
			case extra := <-seen:
				t.Fatalf("unexpected attempt %s", extra)
			default:
			}
		})
	}
}

type cnsResolver struct{ dialer.ResolveDialer }

func (cnsResolver) QueryOptions() adapter.DNSQueryOptions { return adapter.DNSQueryOptions{} }

type cnsDNS struct{ adapter.DNSRouter }

func (cnsDNS) Lookup(_ context.Context, host string, q adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if host != "dual.example" || q.Strategy != C.DomainStrategyPreferIPv6 {
		return nil, errors.New("wrong lookup")
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}, nil
}
func TestDualStackDomain(t *testing.T) {
	h := &Outbound{serverAddr: M.ParseSocksaddr("dual.example:443"), dialer: cnsResolver{}, dnsRouter: cnsDNS{}}
	addrs, err := h.endpoints(context.Background())
	if err != nil || len(addrs) != 3 || !addrs[0].IsIPv6() || !addrs[1].IsIPv4() || !addrs[2].IsIPv6() {
		t.Fatalf("%v %v", addrs, err)
	}
}
func TestInvalidFallback(t *testing.T) {
	for _, ip := range []string{"::1", "bad", "0.0.0.0", "127.0.0.1:8888"} {
		o := option.CNSOutboundOptions{ServerOptions: option.ServerOptions{Server: "::1", ServerPort: 443}, FallbackIPv4: ip}
		_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "test", o)
		if err == nil || !strings.Contains(err.Error(), "fallback_ipv4") {
			t.Fatalf("%s: %v", ip, err)
		}
	}
}
