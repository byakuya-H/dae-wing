/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
	"go.yaml.in/yaml/v3"
)

// ErrNotClashSubscription marks a payload that is not a Clash/mihomo config at
// all, so callers can keep trying other subscription formats without reporting
// this error to the user.
var ErrNotClashSubscription = errors.New("not a clash subscription")

// clashConfig is the subset of a Clash/mihomo config that dae can use.
// proxy-groups, rules, dns, tun and proxy-providers are intentionally ignored:
// dae has its own group/routing model and importing a provider's rules would
// silently override the user's routing.
//
// Known limitation (tracked, not fixed here): decoding into map[string]any lets
// the YAML resolver coerce scalars before we see them, so raw text is lost for
// values like a leading-zero password ("011" becomes int 9), "0x1f", "1_000"
// and timestamps ("2024-01-01" becomes time.Time). Fixing it means decoding
// into yaml.Node and reading Node.Value, which is a separate change.
type clashConfig struct {
	Proxies []clashProxy `yaml:"proxies"`
}

// clashProxy is kept as a map because the shape of "plugin-opts", "ws-opts",
// "grpc-opts", ... depends on the proxy type. Clash is a superset of the dae
// node model, so every unknown field is simply not read.
type clashProxy map[string]any

// clashResolvedNode is one converted proxy. Err is set per node so a single
// unsupported proxy never discards the whole subscription.
type clashResolvedNode struct {
	Name string
	Type string
	Link string
	Err  error
}

// Supported Clash proxy types. Everything else (snell, wireguard, hysteria v1,
// mieru, ...) is skipped with a per-node reason.
const (
	clashTypeSS          = "ss"
	clashTypeShadowsocks = "shadowsocks"
	clashTypeVMess       = "vmess"
	clashTypeVLESS       = "vless"
	clashTypeTrojan      = "trojan"
	clashTypeHysteria2   = "hysteria2"
	clashTypeHy2         = "hy2"
	clashTypeTuic        = "tuic"
	clashTypeJuicity     = "juicity"
	clashTypeAnytls      = "anytls"
	clashTypeHTTP        = "http"
	clashTypeHTTPS       = "https"
	clashTypeSocks5      = "socks5"
	clashTypeSocks       = "socks"
)

// clashProxiesMarker is a cheap pre-check so the YAML parser never runs over
// base64 URI lists or SIP008 JSON bodies. It tolerates whitespace around the
// colon (YAML allows "proxies :"), and base64 payloads cannot hit it because
// ':' is not in the base64 alphabet.
var clashProxiesMarker = regexp.MustCompile(`(?im)(?:^[ \t]*|[{\[,][ \t]*)"?proxies"?[ \t]*:`)

// maxSkipReasons bounds the aggregated error so a 500-node subscription cannot
// turn a GraphQL error (and the dashboard toast) into a multi-KB blob.
const maxSkipReasons = 3

// ResolveSubscriptionAsClash converts a Clash/mihomo YAML subscription into dae
// node links. Proxies that cannot be represented are skipped (and logged); the
// function only fails when nothing at all can be converted, so the caller can
// surface the reason (e.g. "all 12 nodes use alterId=1").
func ResolveSubscriptionAsClash(log *logrus.Logger, b []byte) (nodes []string, err error) {
	if !clashProxiesMarker.Match(b) {
		return nil, ErrNotClashSubscription
	}
	var conf clashConfig
	if e := yaml.Unmarshal(b, &conf); e != nil {
		// The payload advertises "proxies:", so it is a Clash config that does
		// not parse rather than a different subscription format. Surfacing the
		// YAML error is what tells the user their download was truncated.
		return nil, fmt.Errorf("clash subscription is not valid YAML: %w", e)
	}
	if len(conf.Proxies) == 0 {
		return nil, ErrNotClashSubscription
	}

	nodes = make([]string, 0, len(conf.Proxies))
	var skipped []string
	for i, p := range conf.Proxies {
		res := p.resolve()
		if res.Err != nil {
			label := res.Name
			if label == "" {
				label = fmt.Sprintf("#%d", i)
			}
			if res.Type != "" {
				label += " (" + res.Type + ")"
			}
			skipped = append(skipped, fmt.Sprintf("%s: %v", label, res.Err))
			if log != nil {
				// Per-node detail is debug-only: a subscription can have dozens of
				// unsupported nodes and the cron refreshes it every few hours.
				log.Debugf("clash subscription: skip %s: %v", label, res.Err)
			}
			continue
		}
		nodes = append(nodes, res.Link)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("clash subscription has %d node(s) but none can be imported by dae: %s",
			len(conf.Proxies), summarizeSkipReasons(skipped))
	}
	if log != nil && len(skipped) > 0 {
		// One aggregated warning per import/refresh instead of one per node: a
		// 46-node config with 12 unsupported proxies would otherwise log 12
		// warnings every cron tick (up to 48/day). Per-node detail is Debug.
		log.Warnf("clash subscription: imported %d node(s), skipped %d: %s",
			len(nodes), len(skipped), summarizeSkipReasons(skipped))
	}
	return nodes, nil
}

// summarizeSkipReasons joins at most maxSkipReasons per-node reasons, so both
// the aggregated import error and the warning stay readable.
func summarizeSkipReasons(skipped []string) string {
	if len(skipped) > maxSkipReasons {
		skipped = append(skipped[:maxSkipReasons:maxSkipReasons],
			fmt.Sprintf("and %d more", len(skipped)-maxSkipReasons))
	}
	return strings.Join(skipped, "; ")
}

func (p clashProxy) resolve() clashResolvedNode {
	rawType := strings.ToLower(strings.TrimSpace(p.str("type")))
	r := clashResolvedNode{Name: p.str("name"), Type: normalizeClashType(rawType)}
	var err error
	switch r.Type {
	case clashTypeSS:
		r.Link, err = p.ssLink()
	case clashTypeVMess:
		r.Link, err = p.vmessLink()
	case clashTypeVLESS:
		r.Link, err = p.vlessLink()
	case clashTypeTrojan:
		r.Link, err = p.trojanLink()
	case clashTypeHysteria2:
		r.Link, err = p.hysteria2Link()
	case clashTypeTuic:
		r.Link, err = p.tuicLink()
	case clashTypeJuicity:
		r.Link, err = p.juicityLink()
	case clashTypeAnytls:
		r.Link, err = p.anytlsLink()
	case clashTypeHTTP:
		r.Link, err = p.httpLink()
	case clashTypeSocks5:
		r.Link, err = p.socks5Link()
	case "":
		err = errors.New("node has no type")
	case "ssr":
		err = errors.New("ssr import is not implemented yet")
	default:
		err = fmt.Errorf("unsupported proxy type %q", rawType)
	}
	r.Err = err
	return r
}

// normalizeClashType maps the aliases Mihomo accepts onto the canonical type
// constants so the dispatch above has a single entry per protocol.
func normalizeClashType(raw string) string {
	switch raw {
	case clashTypeShadowsocks:
		return clashTypeSS
	case clashTypeHy2:
		return clashTypeHysteria2
	case clashTypeHTTPS:
		return clashTypeHTTP
	case clashTypeSocks:
		return clashTypeSocks5
	default:
		return raw
	}
}

// --- field helpers -----------------------------------------------------------

func (p clashProxy) str(key string) string {
	v, ok := p[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

func (p clashProxy) intv(key string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(p.str(key)))
	return n
}

func (p clashProxy) boolv(key string) bool {
	switch v := p[key].(type) {
	case bool:
		return v
	case string:
		b, _ := strconv.ParseBool(v)
		return b
	case int:
		return v != 0
	}
	return false
}

// obj returns a nested mapping, or nil when absent. yaml.v3 reuses the
// element type for nested mappings, so the dynamic type may be clashProxy
// rather than map[string]any.
func (p clashProxy) obj(key string) map[string]any {
	return asMap(p[key])
}

func asMap(value any) map[string]any {
	switch m := value.(type) {
	case map[string]any:
		return m
	case clashProxy:
		return map[string]any(m)
	}
	return nil
}

// objStr reads key out of a nested mapping.
func objStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	return clashProxy(m).str(key)
}

// objFirstStr returns the first non-empty value of a list-or-string field.
func objFirstStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				return s
			}
		}
	case []string:
		for _, s := range v {
			if s != "" {
				return s
			}
		}
	}
	return ""
}

// header reads a HTTP header from a Clash headers map case-insensitively.
// Values may be a string or a list: Clash's http-opts documents
// `Host: ["a", "b"]`, and keeping the list form out of the link silently
// produces a node that imports but connects to the wrong vhost.
func header(m map[string]any, key string) string {
	for k := range m {
		if strings.EqualFold(k, key) {
			return objFirstStr(m, k)
		}
	}
	return ""
}

func (p clashProxy) serverPort() (string, int, error) {
	server := strings.TrimSpace(p.str("server"))
	port := p.intv("port")
	if server == "" {
		return "", 0, errors.New("missing server")
	}
	if port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", p.str("port"))
	}
	return server, port, nil
}

// buildLink assembles a share link with a deterministic query string.
func buildLink(scheme string, user *url.Userinfo, host string, port int, q url.Values, name string) string {
	u := url.URL{
		Scheme:   scheme,
		User:     user,
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		Fragment: name,
	}
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func setIfNotEmpty(q url.Values, key, value string) {
	if value != "" {
		q.Set(key, value)
	}
}

// --- transport / TLS helpers -------------------------------------------------

// clashTransport maps Clash's "network" to what dae's v2ray-family links expect.
// headerType is only used by vmess/vless ("http" obfuscation over TCP); for
// other networks it is "none".
func (p clashProxy) clashTransport() (network, host, path, headerType string, err error) {
	network = strings.ToLower(strings.TrimSpace(p.str("network")))
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "tcp":
		path = ""
		host = ""
		headerType = "none"
	case "ws":
		wsOpts := p.obj("ws-opts")
		path = objStr(wsOpts, "path")
		if path == "" {
			path = "/"
		}
		host = header(objHeaders(wsOpts), "Host")
		headerType = "none"
	case "h2":
		h2Opts := p.obj("h2-opts")
		host = objFirstStr(h2Opts, "host")
		path = objStr(h2Opts, "path")
		headerType = "none"
	case "grpc":
		path = objStr(p.obj("grpc-opts"), "grpc-service-name")
		host = ""
		headerType = "none"
	case "httpupgrade":
		httpUpgrade := p.obj("httpupgrade-opts")
		path = objStr(httpUpgrade, "path")
		host = objFirstStr(httpUpgrade, "host")
		headerType = "none"
	case "http":
		// Clash's "http" network is HTTP obfuscation on top of TCP (http-opts),
		// which in the v2ray link dialect is net=tcp + headerType=http. Without
		// http-opts, mihomo treats it as an alias of h2.
		if httpOpts := p.obj("http-opts"); httpOpts != nil {
			if method := objStr(httpOpts, "method"); method != "" && !strings.EqualFold(method, "GET") {
				// dae's httpheader dialer always speaks GET; anything else would
				// be silently ignored by the server.
				return "", "", "", "", fmt.Errorf("http-opts.method %q is not supported by dae", method)
			}
			network = "tcp"
			headerType = "http"
			host = headerHost(httpOpts)
			path = objFirstStr(httpOpts, "path")
			break
		}
		network = "h2"
		h2Opts := p.obj("h2-opts")
		host = objFirstStr(h2Opts, "host")
		path = objStr(h2Opts, "path")
		headerType = "none"
	default:
		return "", "", "", "", fmt.Errorf("unsupported network %q", network)
	}
	return network, host, path, headerType, nil
}

func objHeaders(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	return asMap(m["headers"])
}

func headerHost(httpOpts map[string]any) string {
	if h := header(objHeaders(httpOpts), "Host"); h != "" {
		return h
	}
	return objFirstStr(httpOpts, "host")
}

// tlsParams returns the link representation of the proxy's TLS settings.
// plainTLS is "tls"/"reality"/"none"; sni falls back to the server name the way
// Clash does, so a TLS node without an explicit servername still verifies the
// certificate against the dialed host.
func (p clashProxy) tlsParams(server string) (plainTLS, sni, alpn, fingerprint string) {
	alpn = strings.Join(p.strList("alpn"), ",")
	fingerprint = p.str("client-fingerprint")
	sni = p.str("servername")
	if sni == "" {
		sni = p.str("sni")
	}
	reality := p.obj("reality-opts")
	if len(reality) > 0 {
		if sni == "" {
			sni = server
		}
		return "reality", sni, alpn, fingerprint
	}
	if p.boolv("tls") {
		if sni == "" {
			sni = server
		}
		return "tls", sni, alpn, fingerprint
	}
	return "none", sni, alpn, fingerprint
}

func (p clashProxy) strList(key string) []string {
	switch v := p[key].(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	case string:
		if v == "" {
			return nil
		}
		return strings.Split(v, ",")
	}
	return nil
}

// --- shadowsocks -------------------------------------------------------------

// ssLink converts a Shadowsocks proxy. Clash's "udp"/"udp-over-tcp" flags are
// intentionally dropped: dae relays SS UDP natively and has no UDP-over-TCP
// transport, and its shadowsocks dialer disables UDP whenever a SIP003 plugin
// is present, so the flag could not be honoured either way.
func (p clashProxy) ssLink() (string, error) {
	cipher := p.str("cipher")
	password := p.str("password")
	if cipher == "" {
		return "", errors.New("missing cipher")
	}
	if password == "" {
		return "", errors.New("missing password")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	if plugin := strings.ToLower(p.str("plugin")); plugin != "" {
		pluginValue, err := clashSSPlugin(plugin, p.obj("plugin-opts"))
		if err != nil {
			return "", err
		}
		q.Set("plugin", pluginValue)
	}
	user := url.User(base64.RawURLEncoding.EncodeToString([]byte(cipher + ":" + password)))
	return buildLink("ss", user, server, port, q, p.str("name")), nil
}

// clashSSPlugin translates a Clash SIP003 plugin block into the option string
// dae's shadowsocks dialer parses. Note that "obfs" is not a SIP003 plugin
// name: it must be emitted as "obfs-local", otherwise dae silently ignores the
// plugin and the node only looks like it imported correctly.
func clashSSPlugin(name string, opts map[string]any) (string, error) {
	o := clashProxy(opts)
	switch name {
	case "obfs":
		mode := strings.ToLower(o.str("mode"))
		if mode == "" {
			return "", errors.New("obfs plugin requires plugin-opts.mode (http or tls)")
		}
		parts := []string{"obfs-local", "obfs=" + mode}
		if host := o.str("host"); host != "" {
			parts = append(parts, "obfs-host="+host)
		}
		if path := o.str("path"); path != "" {
			parts = append(parts, "obfs-uri="+path)
		}
		return strings.Join(parts, ";"), nil
	case "v2ray-plugin":
		// dae's v2ray-plugin transport always uses the "/" path, so a custom
		// path would produce a node that imports but never connects. The only
		// websocket mode Mihomo ships is "websocket"; anything else (e.g. quic)
		// would be silently downgraded by dae, so reject it instead.
		if mode := strings.ToLower(o.str("mode")); mode != "" && mode != "websocket" {
			return "", fmt.Errorf("v2ray-plugin mode %q is not supported by dae (websocket only)", mode)
		}
		if path := o.str("path"); path != "" && path != "/" {
			return "", fmt.Errorf("v2ray-plugin path %q is not supported by dae (only \"/\")", path)
		}
		parts := []string{"v2ray-plugin"}
		if o.boolv("tls") {
			parts = append(parts, "tls")
		}
		if host := o.str("host"); host != "" {
			parts = append(parts, "host="+host)
		}
		parts = append(parts, "path=/")
		return strings.Join(parts, ";"), nil
	case "shadow-tls":
		parts := []string{"shadow-tls"}
		for _, key := range []string{"password", "version", "host", "sni"} {
			if value := o.str(key); value != "" {
				parts = append(parts, key+"="+value)
			}
		}
		return strings.Join(parts, ";"), nil
	}
	return "", fmt.Errorf("unsupported ss plugin %q", name)
}

// --- vmess -------------------------------------------------------------------

func (p clashProxy) vmessLink() (string, error) {
	uuid := p.str("uuid")
	if uuid == "" {
		return "", errors.New("missing uuid")
	}
	// dae implements VMess AEAD only. alterId > 0 selects the legacy MD5
	// authentication, which dae cannot speak; importing it as AEAD would hide a
	// real protocol mismatch behind "node timeout".
	if aid := p.intv("alterId"); aid != 0 {
		return "", fmt.Errorf("alterId=%d is not supported: dae only speaks VMess AEAD (alterId=0)", aid)
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	network, host, path, headerType, err := p.clashTransport()
	if err != nil {
		return "", err
	}
	tlsMode, sni, alpn, fingerprint := p.tlsParams(server)
	if tlsMode == "reality" {
		return "", errors.New("reality is only supported by vless in dae")
	}
	m := map[string]any{
		"v":    "2",
		"ps":   p.str("name"),
		"add":  server,
		"port": strconv.Itoa(port),
		"id":   uuid,
		"aid":  "0",
		"scy":  "auto",
		"net":  network,
		"type": headerType,
		"host": host,
		"path": path,
		"tls":  mapTLS(tlsMode),
		"sni":  sni,
	}
	if alpn != "" {
		m["alpn"] = alpn
	}
	if fingerprint != "" {
		m["fp"] = fingerprint
	}
	if p.boolv("skip-cert-verify") {
		m["allowInsecure"] = true
	}
	return vmessJSONLink(m)
}

func mapTLS(mode string) string {
	if mode == "tls" {
		return "tls"
	}
	return ""
}

func vmessJSONLink(m map[string]any) (string, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return "vmess://" + base64.RawURLEncoding.EncodeToString(b), nil
}

// --- vless -------------------------------------------------------------------

func (p clashProxy) vlessLink() (string, error) {
	uuid := p.str("uuid")
	if uuid == "" {
		return "", errors.New("missing uuid")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	network, host, path, headerType, err := p.clashTransport()
	if err != nil {
		return "", err
	}
	tlsMode, sni, alpn, fingerprint := p.tlsParams(server)

	q := url.Values{}
	q.Set("encryption", "none")
	q.Set("security", tlsMode)
	q.Set("type", network)
	if network == "grpc" {
		setIfNotEmpty(q, "serviceName", path)
	} else {
		setIfNotEmpty(q, "path", path)
		setIfNotEmpty(q, "host", host)
	}
	if network == "tcp" && headerType == "http" {
		q.Set("headerType", "http")
	}
	setIfNotEmpty(q, "sni", sni)
	if alpn != "" {
		q.Set("alpn", alpn)
	}
	setIfNotEmpty(q, "flow", p.str("flow"))
	if tlsMode == "reality" {
		if network != "tcp" {
			return "", fmt.Errorf("reality over %s is not supported by dae", network)
		}
		reality := clashProxy(p.obj("reality-opts"))
		publicKey := reality.str("public-key")
		if publicKey == "" {
			return "", errors.New("reality-opts.public-key is required")
		}
		q.Set("pbk", publicKey)
		setIfNotEmpty(q, "sid", reality.str("short-id"))
		setIfNotEmpty(q, "fp", fingerprint)
		if p.boolv("skip-cert-verify") {
			// dae's vless parser hardcodes AllowInsecure=false (only the global
			// option can waive verification), so this flag is recorded but not
			// honoured. Keep it for link fidelity.
			q.Set("allowInsecure", "1")
		}
	}
	return buildLink("vless", url.User(uuid), server, port, q, p.str("name")), nil
}

// --- trojan ------------------------------------------------------------------

func (p clashProxy) trojanLink() (string, error) {
	password := p.str("password")
	if password == "" {
		return "", errors.New("missing password")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	_, sni, _, _ := p.tlsParams(server)
	q := url.Values{}
	setIfNotEmpty(q, "sni", sni)
	if p.boolv("skip-cert-verify") {
		q.Set("allowInsecure", "1")
	}
	switch network := strings.ToLower(p.str("network")); network {
	case "", "tcp":
	case "ws":
		wsOpts := p.obj("ws-opts")
		path := objStr(wsOpts, "path")
		if path == "" {
			path = "/"
		}
		q.Set("type", "ws")
		q.Set("path", path)
		setIfNotEmpty(q, "host", header(objHeaders(wsOpts), "Host"))
	case "grpc":
		q.Set("type", "grpc")
		setIfNotEmpty(q, "serviceName", objStr(p.obj("grpc-opts"), "grpc-service-name"))
	case "httpupgrade":
		httpUpgrade := p.obj("httpupgrade-opts")
		q.Set("type", "httpupgrade")
		q.Set("path", objStr(httpUpgrade, "path"))
		setIfNotEmpty(q, "host", objFirstStr(httpUpgrade, "host"))
	default:
		return "", fmt.Errorf("unsupported trojan network %q", network)
	}
	return buildLink("trojan", url.User(password), server, port, q, p.str("name")), nil
}

// --- hysteria2 / tuic / juicity / anytls --------------------------------------

// hysteria2Link converts a Hysteria2 node. Clash's per-node "ports" (port
// hopping) is dropped: dae only has a global udphop_interval, so the node keeps
// working on its main port.
func (p clashProxy) hysteria2Link() (string, error) {
	auth := p.str("password")
	if auth == "" {
		auth = p.str("auth")
	}
	if auth == "" {
		return "", errors.New("missing password")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	setIfNotEmpty(q, "sni", firstNonEmpty(p.str("sni"), p.str("servername"), server))
	if p.boolv("skip-cert-verify") {
		q.Set("insecure", "1")
	}
	if obfs := strings.ToLower(p.str("obfs")); obfs != "" {
		if obfs != "salamander" {
			return "", fmt.Errorf("unsupported hysteria2 obfs %q (dae supports salamander only)", obfs)
		}
		q.Set("obfs", "salamander")
		password := p.str("obfs-password")
		if password == "" {
			return "", errors.New("obfs=salamander requires obfs-password")
		}
		q.Set("obfs-password", password)
	}
	if up := p.str("up"); up != "" {
		if mbps, ok := parseMbps(up); ok {
			q.Set("upmbps", strconv.Itoa(mbps))
		}
	}
	if down := p.str("down"); down != "" {
		if mbps, ok := parseMbps(down); ok {
			q.Set("downmbps", strconv.Itoa(mbps))
		}
	}
	return buildLink("hysteria2", url.User(auth), server, port, q, p.str("name")), nil
}

// parseMbps accepts both "30" and "30 Mbps"/"30mbps" (Mihomo allows both).
func parseMbps(value string) (int, bool) {
	value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(value), "mbps"), "m"))
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func (p clashProxy) tuicLink() (string, error) {
	uuid, password := p.str("uuid"), p.str("password")
	if uuid == "" || password == "" {
		return "", errors.New("missing uuid or password")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	setIfNotEmpty(q, "sni", firstNonEmpty(p.str("sni"), p.str("servername"), server))
	if p.boolv("skip-cert-verify") {
		q.Set("allow_insecure", "1")
	}
	if p.boolv("disable-sni") {
		q.Set("disable_sni", "1")
	}
	setIfNotEmpty(q, "congestion_control", strings.ToLower(p.str("congestion-controller")))
	setIfNotEmpty(q, "udp_relay_mode", strings.ToLower(p.str("udp-relay-mode")))
	if alpn := strings.Join(p.strList("alpn"), ","); alpn != "" {
		q.Set("alpn", alpn)
	}
	return buildLink("tuic", url.UserPassword(uuid, password), server, port, q, p.str("name")), nil
}

func (p clashProxy) juicityLink() (string, error) {
	uuid, password := p.str("uuid"), p.str("password")
	if uuid == "" || password == "" {
		return "", errors.New("missing uuid or password")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	setIfNotEmpty(q, "sni", firstNonEmpty(p.str("sni"), p.str("servername"), server))
	if p.boolv("skip-cert-verify") {
		q.Set("allow_insecure", "1")
	}
	setIfNotEmpty(q, "congestion_control", strings.ToLower(p.str("congestion-controller")))
	setIfNotEmpty(q, "pinned_certchain_sha256", p.str("pinned-certchain-sha256"))
	return buildLink("juicity", url.UserPassword(uuid, password), server, port, q, p.str("name")), nil
}

func (p clashProxy) anytlsLink() (string, error) {
	password := p.str("password")
	if password == "" {
		return "", errors.New("missing password")
	}
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	q := url.Values{}
	setIfNotEmpty(q, "sni", firstNonEmpty(p.str("sni"), p.str("servername"), server))
	if p.boolv("skip-cert-verify") {
		q.Set("insecure", "1")
	}
	return buildLink("anytls", url.User(password), server, port, q, p.str("name")), nil
}

// --- http / socks5 -------------------------------------------------------------

func (p clashProxy) httpLink() (string, error) {
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	scheme := "http"
	// Clash accepts both "type: https" (the scheme itself) and "type: http" +
	// "tls: true". Normalising the type must not drop the implicit TLS: a
	// https node without explicit tls would otherwise be imported as a
	// plaintext http link that can never connect.
	if p.boolv("tls") || strings.EqualFold(strings.TrimSpace(p.str("type")), clashTypeHTTPS) {
		scheme = "https"
	}
	q := url.Values{}
	setIfNotEmpty(q, "sni", p.str("sni"))
	if p.boolv("skip-cert-verify") {
		q.Set("allowInsecure", "1")
	}
	return buildLink(scheme, clashUser(p.str("username"), p.str("password")), server, port, q, p.str("name")), nil
}

func (p clashProxy) socks5Link() (string, error) {
	server, port, err := p.serverPort()
	if err != nil {
		return "", err
	}
	return buildLink("socks5", clashUser(p.str("username"), p.str("password")), server, port, nil, p.str("name")), nil
}

func clashUser(username, password string) *url.Userinfo {
	switch {
	case username == "" && password == "":
		return nil
	case password == "":
		return url.User(username)
	default:
		return url.UserPassword(username, password)
	}
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
