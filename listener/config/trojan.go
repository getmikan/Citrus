package config

import (
	"encoding/json"

	"github.com/metacubex/mihomo/listener/fallback"
	"github.com/metacubex/mihomo/listener/reality"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/transport/finalmask/option"
)

type TrojanUser struct {
	Username string
	Password string
}

type TrojanServer struct {
	Enable             bool
	Listen             string
	Users              []TrojanUser
	WsPath             string
	GrpcServiceName    string
	FallbackPage       string            // an HTML page for the requests not the inbound's own on an HTTP transport (listener/fallback)
	Fallbacks          []fallback.Target // where the plain TCP transport sends a stream that is not the inbound's own (listener/fallback)
	Certificate        string
	PrivateKey         string
	ClientAuthType     string
	ClientAuthCert     string
	EchKey             string
	ServerNames        []string // certificate mode: the SNIs served, others and none end in an alert (empty: all)
	AllowInsecure      bool
	TrustedProxyHeader string
	TrustedProxies     []string
	ShadowTLS          ShadowTLS      `yaml:"shadow-tls" json:"shadow-tls,omitempty"`
	ResTLS             ResTLS         `yaml:"res-tls" json:"res-tls,omitempty"`
	JLSConfig          JLSConfig      `yaml:"jls-config" json:"jls-config,omitempty"`
	RealityConfig      reality.Config `yaml:"reality-config" json:"reality-config,omitempty"`
	MuxOption          sing.MuxOption
	TrojanSSOption     TrojanSSOption
	FinalMask          option.Option `yaml:"finalmask" json:"finalmask,omitempty"`
}

// TrojanSSOption from https://github.com/p4gefau1t/trojan-go/blob/v0.10.6/tunnel/shadowsocks/config.go#L5
type TrojanSSOption struct {
	Enabled  bool
	Method   string
	Password string
}

func (t TrojanServer) String() string {
	b, _ := json.Marshal(t)
	return string(b)
}
