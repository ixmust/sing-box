package http

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"strings"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestHTTPClientDelHost(t *testing.T) {
	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	client, err := NewClient(ClientOptions{
		Server:  M.ParseSocksaddr("127.0.0.1:8080"),
		Path:    "/tunnel",
		DelHost: true,
		Headers: http.Header{"X-Test": []string{"ok"}, "Host": []string{"ignored.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	reqCh := make(chan string, 1)
	go func() {
		r := bufio.NewReader(sRaw)
		var sb strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			sb.WriteString(line)
			if line == "\r\n" {
				break
			}
		}
		reqCh <- sb.String()
		_, _ = sRaw.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	}()

	_, err = client.connect(context.Background(), cRaw, M.ParseSocksaddr("www.gstatic.com:443"))
	if err != nil {
		t.Fatal(err)
	}
	req := <-reqCh
	if !strings.HasPrefix(req, "CONNECT www.gstatic.com:443/tunnel HTTP/1.1\r\n") {
		t.Fatalf("unexpected request line: %q", req)
	}
	if strings.Contains(strings.ToLower(req), "\nhost:") {
		t.Fatalf("Host header should be omitted when del_host=true: %q", req)
	}
	if !strings.Contains(req, "X-Test: ok\r\n") {
		t.Fatalf("custom header missing: %q", req)
	}
}
