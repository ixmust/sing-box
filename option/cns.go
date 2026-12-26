package option

import "github.com/sagernet/sing/common/json/badoption"

type CNSInboundOptions struct {
	ListenOptions
	Key      string `json:"key,omitempty"`
	Password string `json:"password,omitempty"`
	Flag     string `json:"flag,omitempty"`
	UDP      bool   `json:"udp,omitempty"`
	InboundTLSOptionsContainer
}

type CNSOutboundOptions struct {
	DialerOptions
	ServerOptions
	FallbackIPv4 string               `json:"fallback_ipv4,omitempty"`
	Key          string               `json:"key,omitempty"`
	Password     string               `json:"password,omitempty"`
	Flag         string               `json:"flag,omitempty"`
	UDP          bool                 `json:"udp,omitempty"`
	Headers      badoption.HTTPHeader `json:"headers,omitempty"`
	OutboundTLSOptionsContainer
}
