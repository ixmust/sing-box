package option

import "github.com/sagernet/sing/common/json/badoption"

type TsubasaUser struct {
	Name     string `json:"name,omitempty"`
	Password string `json:"password,omitempty"`
}

type TsubasaInboundOptions struct {
	ListenOptions
	Password         string             `json:"password,omitempty"`
	Users            []TsubasaUser      `json:"users,omitempty"`
	PortRange        string             `json:"port_range,omitempty"`
	Transport        string             `json:"transport,omitempty" enum:"udp,faketcp"`
	Obfs             bool               `json:"obfs,omitempty"`
	ObfsPrefix       string             `json:"obfs_prefix,omitempty" enum:"none,tls"`
	Look             string             `json:"look,omitempty" enum:"quic,tls"`
	LookTarget       string             `json:"look_target,omitempty"`
	FEC              *bool              `json:"fec,omitempty"`
	FECGen           int                `json:"fec_gen,omitempty"`
	FECMin           int                `json:"fec_min,omitempty"`
	FECMax           int                `json:"fec_max,omitempty"`
	FECTarget        float64            `json:"fec_target,omitempty"`
	HARQ             *bool              `json:"harq,omitempty"`
	MTU              int                `json:"mtu,omitempty"`
	Window           string             `json:"window,omitempty"`
	Policy           string             `json:"policy,omitempty" enum:"auto,padup,split"`
	Reorder          *bool              `json:"reorder,omitempty"`
	ReorderHold      int                `json:"reorder_hold,omitempty"`
	ReorderDepth     int                `json:"reorder_depth,omitempty"`
	IdleTimeout      badoption.Duration `json:"idle_timeout,omitempty"`
	Workers          int                `json:"workers,omitempty"`
	MaxRate          string             `json:"max_rate,omitempty"`
	StreamWindow     string             `json:"stream_window,omitempty"`
	ConnWindow       string             `json:"conn_window,omitempty"`
	StreamSendBuffer int                `json:"stream_send_buffer,omitempty"`
	NoTailRepair     bool               `json:"no_tail_repair,omitempty"`
}

type TsubasaOutboundOptions struct {
	DialerOptions
	ServerOptions
	Password         string      `json:"password,omitempty"`
	Network          NetworkList `json:"network,omitempty"`
	UDP              *bool       `json:"udp,omitempty"`
	FEC              *bool       `json:"fec,omitempty"`
	FECGen           int         `json:"fec_gen,omitempty"`
	FECMin           int         `json:"fec_min,omitempty"`
	FECMax           int         `json:"fec_max,omitempty"`
	FECTarget        float64     `json:"fec_target,omitempty"`
	HARQ             *bool       `json:"harq,omitempty"`
	Obfs             bool        `json:"obfs,omitempty"`
	ObfsPrefix       string      `json:"obfs_prefix,omitempty" enum:"none,tls"`
	Look             string      `json:"look,omitempty" enum:"quic,tls"`
	SNI              string      `json:"sni,omitempty"`
	Transport        string      `json:"transport,omitempty" enum:"udp,faketcp,auto"`
	Paths            int         `json:"paths,omitempty"`
	PortRange        string      `json:"port_range,omitempty"`
	PortHop          int         `json:"port_hop,omitempty"`
	Hop              int         `json:"hop,omitempty"`
	MTU              int         `json:"mtu,omitempty"`
	Window           string      `json:"window,omitempty"`
	Policy           string      `json:"policy,omitempty" enum:"auto,padup,split"`
	Calibrate        *bool       `json:"calibrate,omitempty"`
	PMTU             *bool       `json:"pmtu,omitempty"`
	Keepalive        *int        `json:"keepalive,omitempty"`
	Reorder          *bool       `json:"reorder,omitempty"`
	ReorderHold      int         `json:"reorder_hold,omitempty"`
	ReorderDepth     int         `json:"reorder_depth,omitempty"`
	CC               bool        `json:"cc,omitempty"`
	Autotune         int         `json:"autotune,omitempty"`
	StreamWindow     string      `json:"stream_window,omitempty"`
	ConnWindow       string      `json:"conn_window,omitempty"`
	StreamSendBuffer int         `json:"stream_send_buffer,omitempty"`
	NoTailRepair     bool        `json:"no_tail_repair,omitempty"`
}
