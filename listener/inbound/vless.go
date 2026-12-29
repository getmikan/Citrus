package inbound

import (
	"errors"
	"slices"
	"strings"

	"github.com/metacubex/mihomo/transport/xdrive"

	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/sing_vless"
	"github.com/metacubex/mihomo/log"
	"github.com/metacubex/mihomo/transport/finalmask/option"
)

type VlessOption struct {
	XDriveConfig *xdrive.Config `inbound:"xdrive-config,omitempty" yaml:"xdrive-config,omitempty" json:"xdrive-config,omitempty"`
	BaseOption
	Users              []VlessUser   `inbound:"users"`
	Decryption         string        `inbound:"decryption,omitempty"`
	WsPath             string        `inbound:"ws-path,omitempty"`
	XHTTPConfig        XHTTPConfig   `inbound:"xhttp-config,omitempty"`
	ALPN               []string      `inbound:"alpn,omitempty"`
	GrpcServiceName    string        `inbound:"grpc-service-name,omitempty"`
	FallbackPage       string        `inbound:"fallback-page,omitempty"`
	Fallbacks          []Fallback    `inbound:"fallbacks,omitempty"`
	Certificate        string        `inbound:"certificate,omitempty"`
	PrivateKey         string        `inbound:"private-key,omitempty"`
	ClientAuthType     string        `inbound:"client-auth-type,omitempty"`
	ClientAuthCert     string        `inbound:"client-auth-cert,omitempty"`
	EchKey             string        `inbound:"ech-key,omitempty"`
	ServerNames        []string      `inbound:"server-names,omitempty"`
	AllowInsecure      bool          `inbound:"allow-insecure,omitempty"`
	TrustedProxyHeader string        `inbound:"trusted-proxy-header,omitempty"`
	TrustedProxies     []string      `inbound:"trusted-proxies,omitempty"`
	ShadowTLS          ShadowTLS     `inbound:"shadow-tls,omitempty"`
	ResTLS             ResTLS        `inbound:"res-tls,omitempty"`
	JLSConfig          JLSConfig     `inbound:"jls-config,omitempty"`
	RealityConfig      RealityConfig `inbound:"reality-config,omitempty"`
	MuxOption          MuxOption     `inbound:"mux-option,omitempty"`
	FinalMask          option.Option `inbound:"finalmask,omitempty"`
}

type VlessUser struct {
	Username string `inbound:"username,omitempty"`
	UUID     string `inbound:"uuid"`
	Flow     string `inbound:"flow,omitempty"`
}

type XHTTPConfig struct {
	Path                 string `inbound:"path,omitempty"`
	Host                 string `inbound:"host,omitempty"`
	Mode                 string `inbound:"mode,omitempty"`
	XPaddingBytes        string `inbound:"x-padding-bytes,omitempty"`
	XPaddingObfsMode     bool   `inbound:"x-padding-obfs-mode,omitempty"`
	XPaddingKey          string `inbound:"x-padding-key,omitempty"`
	XPaddingHeader       string `inbound:"x-padding-header,omitempty"`
	XPaddingPlacement    string `inbound:"x-padding-placement,omitempty"`
	XPaddingMethod       string `inbound:"x-padding-method,omitempty"`
	UplinkHTTPMethod     string `inbound:"uplink-http-method,omitempty"`
	SessionPlacement     string `inbound:"session-placement,omitempty"`
	SessionKey           string `inbound:"session-key,omitempty"`
	SeqPlacement         string `inbound:"seq-placement,omitempty"`
	SeqKey               string `inbound:"seq-key,omitempty"`
	UplinkDataPlacement  string `inbound:"uplink-data-placement,omitempty"`
	UplinkDataKey        string `inbound:"uplink-data-key,omitempty"`
	UplinkChunkSize      string `inbound:"uplink-chunk-size,omitempty"`
	NoSSEHeader          bool   `inbound:"no-sse-header,omitempty"`
	ScStreamUpServerSecs string `inbound:"sc-stream-up-server-secs,omitempty"`
	ScMaxBufferedPosts   string `inbound:"sc-max-buffered-posts,omitempty"`
	ScMaxEachPostBytes   string `inbound:"sc-max-each-post-bytes,omitempty"`
	ServerMaxHeaderBytes int    `inbound:"server-max-header-bytes,omitempty"`
}

func (o XHTTPConfig) Build() LC.XHTTPConfig {
	return LC.XHTTPConfig{
		Path:                 o.Path,
		Host:                 o.Host,
		Mode:                 o.Mode,
		NoSSEHeader:          o.NoSSEHeader,
		XPaddingBytes:        o.XPaddingBytes,
		XPaddingObfsMode:     o.XPaddingObfsMode,
		XPaddingKey:          o.XPaddingKey,
		XPaddingHeader:       o.XPaddingHeader,
		XPaddingPlacement:    o.XPaddingPlacement,
		XPaddingMethod:       o.XPaddingMethod,
		UplinkHTTPMethod:     o.UplinkHTTPMethod,
		SessionPlacement:     o.SessionPlacement,
		SessionKey:           o.SessionKey,
		SeqPlacement:         o.SeqPlacement,
		SeqKey:               o.SeqKey,
		UplinkDataPlacement:  o.UplinkDataPlacement,
		UplinkDataKey:        o.UplinkDataKey,
		UplinkChunkSize:      o.UplinkChunkSize,
		ScStreamUpServerSecs: o.ScStreamUpServerSecs,
		ScMaxBufferedPosts:   o.ScMaxBufferedPosts,
		ScMaxEachPostBytes:   o.ScMaxEachPostBytes,
		ServerMaxHeaderBytes: o.ServerMaxHeaderBytes,
	}
}

func (o VlessOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type Vless struct {
	*Base
	config *VlessOption
	l      C.MultiAddrListener
	vs     LC.VlessServer
}

func NewVless(options *VlessOption) (*Vless, error) {
	base, err := newStreamBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	xhttp := options.XHTTPConfig.Path != "" || options.XHTTPConfig.Host != "" || options.XHTTPConfig.Mode != ""
	if options.ProxyProtocol && xhttp && slices.Contains(options.ALPN, "h3") {
		// the PROXY header and proxy-protocol-trusted guard only the TCP
		// listener; the UDP port of h3 would be open to every peer
		return nil, errors.New("proxy-protocol cannot be combined with alpn h3: QUIC carries no PROXY header")
	}
	// here as well as in the listener: a block that does not parse must fail
	// before it is compared with the running one
	if _, err := options.FinalMask.Parse(); err != nil {
		return nil, err
	}
	users := make([]LC.VlessUser, len(options.Users))
	for i, v := range options.Users {
		users[i] = LC.VlessUser{
			Username: v.Username,
			UUID:     v.UUID,
			Flow:     v.Flow,
		}
	}
	return &Vless{
		Base:   base,
		config: options,
		vs: LC.VlessServer{
			Enable:             true,
			XDriveConfig:       options.XDriveConfig,
			Listen:             base.RawAddress(),
			Users:              users,
			Decryption:         options.Decryption,
			WsPath:             options.WsPath,
			XHTTPConfig:        options.XHTTPConfig.Build(),
			ALPN:               options.ALPN,
			GrpcServiceName:    options.GrpcServiceName,
			FallbackPage:       options.FallbackPage,
			Fallbacks:          buildFallbacks(options.Fallbacks),
			Certificate:        options.Certificate,
			PrivateKey:         options.PrivateKey,
			ClientAuthType:     options.ClientAuthType,
			ClientAuthCert:     options.ClientAuthCert,
			EchKey:             options.EchKey,
			ServerNames:        options.ServerNames,
			AllowInsecure:      options.AllowInsecure,
			TrustedProxyHeader: options.TrustedProxyHeader,
			TrustedProxies:     options.TrustedProxies,
			ShadowTLS:          options.ShadowTLS.Build(),
			ResTLS:             options.ResTLS.Build(),
			JLSConfig:          options.JLSConfig.Build(),
			RealityConfig:      options.RealityConfig.Build(),
			MuxOption:          options.MuxOption.Build(),
			FinalMask:          options.FinalMask,
		},
	}, nil
}

// Config implements constant.InboundListener
func (v *Vless) Config() C.InboundConfig {
	return v.config
}

// Address implements constant.InboundListener
func (v *Vless) Address() string {
	var addrList []string
	if v.l != nil {
		for _, addr := range v.l.AddrList() {
			addrList = append(addrList, addr.String())
		}
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (v *Vless) Listen(tunnel C.Tunnel) error {
	var err error
	v.l, err = sing_vless.New(v.vs, v.ListenConfig(), tunnel, v.Additions()...)
	if err != nil {
		return err
	}
	log.Infoln("Vless[%s] proxy listening at: %s", v.Name(), v.Address())
	return nil
}

// Close implements constant.InboundListener
func (v *Vless) Close() error {
	return v.l.Close()
}

// InboundUsers implements constant.InboundUserLister
func (v *Vless) InboundUsers() []string { return userNames(v.Users()) }

func (v *Vless) configUsers() []C.InboundUser {
	users := make([]C.InboundUser, len(v.config.Users))
	for i, user := range v.config.Users {
		users[i] = C.InboundUser{Name: user.Username, Secret: user.UUID, Flow: user.Flow}
	}
	return users
}

var _ C.InboundListener = (*Vless)(nil)
var _ C.InboundUserLister = (*Vless)(nil)

// Users implements constant.InboundUserUpdater
func (v *Vless) Users() []C.InboundUser {
	return listenerUsers(v.l, func() []C.InboundUser { return v.configUsers() })
}

// SetUsers implements constant.InboundUserUpdater
func (v *Vless) SetUsers(users []C.InboundUser) error {
	return setListenerUsers(v.Name(), v.l, users)
}

// SameExceptUsers implements constant.InboundUserUpdater
func (v *Vless) SameExceptUsers(config C.InboundConfig) bool {
	return equalExceptUsers(v.config, config)
}

var _ C.InboundUserUpdater = (*Vless)(nil)
