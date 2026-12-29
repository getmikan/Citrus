package config

import (
	"encoding/json"
	"github.com/metacubex/mihomo/transport/xdrive"

	"github.com/metacubex/mihomo/listener/fallback"
	"github.com/metacubex/mihomo/listener/reality"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/transport/finalmask/option"
)

type VlessUser struct {
	Username string
	UUID     string
	Flow     string
}

type VlessServer struct {
	XDriveConfig       *xdrive.Config `inbound:"xdrive-config,omitempty" yaml:"xdrive-config,omitempty" json:"xdrive-config,omitempty"`
	Enable             bool
	Listen             string
	Users              []VlessUser
	Decryption         string
	WsPath             string
	XHTTPConfig        XHTTPConfig
	ALPN               []string          // with xhttp: which of h3, h2 and http/1.1 to serve; h3 is XHTTP over QUIC on the same UDP port
	FallbackPage       string            // an HTML page for the requests not the inbound's own on an HTTP transport (listener/fallback)
	Fallbacks          []fallback.Target // where the plain TCP transport sends a stream that is not the inbound's own (listener/fallback)
	GrpcServiceName    string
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
	MuxOption          sing.MuxOption `yaml:"mux-option" json:"mux-option,omitempty"`
	FinalMask          option.Option  `yaml:"finalmask" json:"finalmask,omitempty"`
}

type XHTTPConfig struct {
	Path                 string
	Host                 string
	Mode                 string
	XPaddingBytes        string
	XPaddingObfsMode     bool
	XPaddingKey          string
	XPaddingHeader       string
	XPaddingPlacement    string
	XPaddingMethod       string
	UplinkHTTPMethod     string
	SessionPlacement     string
	SessionKey           string
	SeqPlacement         string
	SeqKey               string
	UplinkDataPlacement  string
	UplinkDataKey        string
	UplinkChunkSize      string
	NoSSEHeader          bool
	ScStreamUpServerSecs string
	ScMaxBufferedPosts   string
	ScMaxEachPostBytes   string
	ServerMaxHeaderBytes int
}

func (t VlessServer) String() string {
	b, _ := json.Marshal(t)
	return string(b)
}
